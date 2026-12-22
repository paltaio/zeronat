use super::{is_group_or_zero, ClientAuth, SwitchDevice, SwitchPort, TapSwitch, MAX_DISPLAY_MACS};
use crate::pppoe::discovery::{
    Tags, CODE_PADI, CODE_PADO, CODE_PADR, CODE_PADS, CODE_PADT, TAG_HOST_UNIQ,
};
use crate::pppoe::session::{parse_eth_header, CODE_SESSION, ETH_HDR_LEN, PPPOE_HDR_LEN};
use crate::pppoe::{ETHERTYPE_DISCOVERY, ETHERTYPE_SESSION, VER_TYPE};
use crate::tap::{RawPacket, ReadOutcome, TryTxOutcome, WanMacPool};
use crate::Result;
use std::collections::HashMap;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;

pub(super) const MAX_RAW_PORTS: usize = 32;
pub(super) const RAW_PORT_QUEUE: usize = 64;
const SLOTS: usize = crate::tap::bpf::MAX_RAW_WAN_MACS;
const HEADER: usize = ETH_HDR_LEN + PPPOE_HDR_LEN;
type Mac = [u8; 6];

enum LeaseState {
    Idle,
    Discovering {
        wan_host_uniq: [u8; 8],
        client_host_uniq: Option<Vec<u8>>,
    },
    Requesting {
        ac_mac: Mac,
        wan_host_uniq: [u8; 8],
        client_host_uniq: Option<Vec<u8>>,
    },
    Established {
        ac_mac: Mac,
        session_id: u16,
    },
}

impl LeaseState {
    fn established(&self, ac: Mac, sid: u16) -> bool {
        matches!(self, Self::Established { ac_mac, session_id } if ac == *ac_mac && sid == *session_id)
    }
}

struct RawLease {
    wan_mac: Mac,
    owner: ClientAuth,
    client_mac: Mac,
    port_id: u32,
    state: LeaseState,
}

struct RawState {
    pool: [Mac; SLOTS],
    leases: [Option<RawLease>; SLOTS],
    next_slot: usize,
}

pub(super) struct RawBridge {
    packet: RawPacket,
    // When both locks are needed, take ports before state. Neither crosses a wait.
    state: Mutex<RawState>,
    failed: AtomicBool,
    shutdown: watch::Receiver<bool>,
    fatal_tx: watch::Sender<Option<String>>,
    #[cfg(test)]
    pub(super) faults: Mutex<Faults>,
}

#[cfg(test)]
#[derive(Default)]
pub(super) struct Faults {
    pub filter_calls: usize,
    pub fail_filter_at: Option<usize>,
    pub drop_next: bool,
}

impl TapSwitch {
    /// The caller drives the returned reader and signals shutdown on a fatal error.
    pub fn detached_raw(
        packet: RawPacket,
        pool: WanMacPool,
        shutdown: watch::Receiver<bool>,
        fatal_tx: watch::Sender<Option<String>>,
    ) -> (
        Arc<Self>,
        impl std::future::Future<Output = ()> + Send + 'static,
    ) {
        let raw = RawBridge {
            packet,
            state: Mutex::new(RawState {
                pool: *pool.macs(),
                leases: std::array::from_fn(|_| None),
                next_slot: 0,
            }),
            failed: AtomicBool::new(false),
            shutdown,
            fatal_tx,
            #[cfg(test)]
            faults: Mutex::default(),
        };
        let switch = Self::build(SwitchDevice::Raw(Box::new(raw)), true, false);
        let reader = switch.clone().read_loop();
        (switch, reader)
    }

    pub fn raw_fd(&self) -> Option<RawFd> {
        match &self.device {
            SwitchDevice::Raw(raw) => Some(raw.packet.raw_fd()),
            SwitchDevice::Tap(_) => None,
        }
    }
}

struct Frame<'a> {
    bytes: &'a [u8],
    dst: Mac,
    src: Mac,
    code: u8,
    sid: u16,
}

impl<'a> Frame<'a> {
    fn parse(bytes: &'a [u8], max: usize) -> Option<Self> {
        if !(HEADER..=max).contains(&bytes.len()) || bytes[14] != VER_TYPE {
            return None;
        }
        let (eth, _) = parse_eth_header(bytes).ok()?;
        if is_group_or_zero(&eth.src.0) {
            return None;
        }
        let code = bytes[15];
        let sid = u16::from_be_bytes([bytes[16], bytes[17]]);
        let length = u16::from_be_bytes([bytes[18], bytes[19]]) as usize;
        match (eth.ethertype, code) {
            (ETHERTYPE_SESSION, CODE_SESSION) if sid != 0 => {}
            (ETHERTYPE_DISCOVERY, CODE_PADI | CODE_PADO | CODE_PADR) if sid == 0 => {}
            (ETHERTYPE_DISCOVERY, CODE_PADS | CODE_PADT) => {}
            _ => return None,
        }
        Some(Self {
            bytes: bytes.get(..HEADER + length)?,
            dst: eth.dst.0,
            src: eth.src.0,
            code,
            sid,
        })
    }

    fn tags(&self) -> Option<Discovery<'a>> {
        let mut pos = HEADER;
        let mut host = None;
        for tag in Tags::new(&self.bytes[HEADER..]) {
            let tag = tag.ok()?;
            if tag.tag_type == TAG_HOST_UNIQ {
                if host.is_some() || tag.value.len() > 64 {
                    return None;
                }
                host = Some((pos, tag.value));
            }
            pos += 4 + tag.value.len();
        }
        // Tags stops before End-Of-List. Only an empty final marker is valid.
        let rest = &self.bytes[pos..];
        if !rest.is_empty() && rest != [0; 4] {
            return None;
        }
        Some(Discovery {
            bytes: self.bytes,
            offset: host.map_or(pos, |(start, _)| start),
            host: host.map(|(_, value)| value),
        })
    }
}

struct Discovery<'a> {
    bytes: &'a [u8],
    offset: usize,
    host: Option<&'a [u8]>,
}

impl Discovery<'_> {
    fn rewrite(&self, value: Option<&[u8]>, max: usize) -> Option<Vec<u8>> {
        let old = self.host.map_or(0, |v| 4 + v.len());
        let len = self.bytes.len() - old + value.map_or(0, |v| 4 + v.len());
        if len > max {
            return None;
        }
        let mut out = Vec::with_capacity(len);
        out.extend_from_slice(&self.bytes[..self.offset]);
        if let Some(value) = value {
            out.extend_from_slice(&TAG_HOST_UNIQ.to_be_bytes());
            out.extend_from_slice(&(value.len() as u16).to_be_bytes());
            out.extend_from_slice(value);
        }
        out.extend_from_slice(&self.bytes[self.offset + old..]);
        out[18..20].copy_from_slice(&((len - HEADER) as u16).to_be_bytes());
        Some(out)
    }
}

impl RawLease {
    fn inbound(&mut self, frame: &Frame<'_>, max: usize) -> Option<Vec<u8>> {
        use LeaseState::*;
        let mut out = match (frame.code, &self.state) {
            (
                CODE_PADO,
                Discovering {
                    wan_host_uniq,
                    client_host_uniq,
                }
                | Requesting {
                    wan_host_uniq,
                    client_host_uniq,
                    ..
                },
            )
            | (
                CODE_PADS,
                Requesting {
                    wan_host_uniq,
                    client_host_uniq,
                    ..
                },
            ) => {
                if frame.code == CODE_PADS
                    && !matches!(self.state, Requesting { ac_mac, .. } if frame.src == ac_mac)
                {
                    return None;
                }
                let tags = frame.tags()?;
                if tags.host != Some(wan_host_uniq) {
                    return None;
                }
                let out = tags.rewrite(client_host_uniq.as_deref(), max)?;
                if frame.code == CODE_PADS {
                    self.state = if frame.sid == 0 {
                        Idle
                    } else {
                        Established {
                            ac_mac: frame.src,
                            session_id: frame.sid,
                        }
                    };
                }
                out
            }
            (CODE_SESSION | CODE_PADT, state) if state.established(frame.src, frame.sid) => {
                if frame.code == CODE_PADT {
                    self.state = Idle;
                }
                frame.bytes.to_vec()
            }
            _ => return None,
        };
        out[..6].copy_from_slice(&self.client_mac);
        Some(out)
    }
}

impl RawState {
    fn slot(&self, owner: &ClientAuth, mac: Mac) -> Option<usize> {
        self.leases
            .iter()
            .position(|entry| {
                entry
                    .as_ref()
                    .is_some_and(|l| l.owner == *owner && l.client_mac == mac)
            })
            .or_else(|| {
                (0..SLOTS)
                    .map(|i| (self.next_slot + i) % SLOTS)
                    .find(|&i| self.leases[i].is_none())
            })
    }

    fn prepare(
        &self,
        slot: usize,
        frame: &Frame<'_>,
        port_id: u32,
        max: usize,
    ) -> Option<(Vec<u8>, Option<LeaseState>)> {
        use LeaseState::*;
        let current = self.leases[slot]
            .as_ref()
            .filter(|l| l.port_id == port_id)
            .map(|l| &l.state);
        let (mut bytes, next) = match frame.code {
            CODE_PADI | CODE_PADR => {
                if (frame.code == CODE_PADI && frame.dst != [0xff; 6])
                    || (frame.code == CODE_PADR
                        && (is_group_or_zero(&frame.dst)
                            || matches!(current, Some(Established { .. }))))
                {
                    return None;
                }
                let tags = frame.tags()?;
                let wan_host_uniq = match current {
                    Some(Requesting {
                        ac_mac,
                        wan_host_uniq,
                        client_host_uniq,
                    }) if frame.code == CODE_PADR
                        && *ac_mac == frame.dst
                        && client_host_uniq.as_deref() == tags.host =>
                    {
                        *wan_host_uniq
                    }
                    _ => {
                        let mut nonce = [0; 8];
                        crate::secret::fill_bytes(&mut nonce).ok()?;
                        nonce
                    }
                };
                let bytes = tags.rewrite(Some(&wan_host_uniq), max)?;
                let client_host_uniq = tags.host.map(Vec::from);
                let next = if frame.code == CODE_PADI {
                    Discovering {
                        wan_host_uniq,
                        client_host_uniq,
                    }
                } else {
                    Requesting {
                        ac_mac: frame.dst,
                        wan_host_uniq,
                        client_host_uniq,
                    }
                };
                (bytes, Some(next))
            }
            CODE_SESSION | CODE_PADT if current?.established(frame.dst, frame.sid) => (
                frame.bytes.to_vec(),
                (frame.code == CODE_PADT).then_some(Idle),
            ),
            _ => return None,
        };
        bytes[6..12].copy_from_slice(&self.pool[slot]);
        Some((bytes, next))
    }
}

impl RawBridge {
    pub(super) fn stopped(&self) -> bool {
        self.failed.load(Ordering::Acquire)
            || *self.shutdown.borrow()
            || self.shutdown.has_changed().is_err()
    }

    fn fail(&self, switch: &TapSwitch, ports: &HashMap<u32, SwitchPort>, error: &crate::Error) {
        if !self.failed.swap(true, Ordering::AcqRel) {
            switch.cancel_ports(ports);
            self.fatal_tx.send_replace(Some(error.to_string()));
        }
    }

    fn filter(&self, state: &RawState) -> Result<()> {
        #[cfg(test)]
        {
            let mut faults = self.faults.lock().unwrap();
            faults.filter_calls += 1;
            if faults.fail_filter_at == Some(faults.filter_calls) {
                return Err("filter update failed".into());
            }
        }
        let active: Vec<_> = state.leases.iter().flatten().map(|l| l.wan_mac).collect();
        self.packet.update_filter(&active)
    }

    pub(super) fn evict(&self, switch: &TapSwitch, ports: &HashMap<u32, SwitchPort>, id: u32) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut removed = false;
        for slot in &mut state.leases {
            if slot.as_ref().is_some_and(|l| l.port_id == id) {
                *slot = None;
                removed = true;
            }
        }
        if removed && self.filter(&state).is_err() {
            if let Err(error) = self.filter(&state) {
                self.fail(switch, ports, &error);
            }
        }
    }

    #[cfg(test)]
    pub(super) fn has_idle_lease(&self, id: u32) -> bool {
        self.state
            .lock()
            .unwrap()
            .leases
            .iter()
            .flatten()
            .any(|lease| lease.port_id == id && matches!(lease.state, LeaseState::Idle))
    }

    pub(super) fn macs_for(&self, id: u32) -> Vec<Mac> {
        let mut macs: Vec<_> = self
            .state
            .lock()
            .unwrap()
            .leases
            .iter()
            .flatten()
            .filter(|l| l.port_id == id)
            .map(|l| l.client_mac)
            .collect();
        macs.sort_unstable();
        macs.dedup();
        macs.truncate(MAX_DISPLAY_MACS);
        macs
    }

    pub(super) async fn read_loop(&self, switch: &TapSwitch) {
        let mut fatal = self.fatal_tx.subscribe();
        tokio::select! {
            _ = fatal.wait_for(Option::is_some) => {}
            _ = self.receive(switch) => {}
        }
    }

    async fn receive(&self, switch: &TapSwitch) {
        let mut shutdown = self.shutdown.clone();
        let mut buf = Vec::with_capacity(self.packet.rx_buf_cap());
        let mut batch = crate::tasks::ReceiveBatch::default();
        while !switch.closed.load(Ordering::Acquire) {
            batch.step().await;
            match self.packet.read_frame_into(&mut buf, &mut shutdown).await {
                Ok(ReadOutcome::Frame) => self.ingress(switch, &buf),
                Ok(ReadOutcome::Shutdown) => break,
                Err(error) => {
                    self.fail(
                        switch,
                        &switch.ports.lock().unwrap_or_else(|e| e.into_inner()),
                        &error,
                    );
                    break;
                }
            }
        }
    }

    pub(super) fn ingress(&self, switch: &TapSwitch, bytes: &[u8]) {
        let max = self.packet.max_frame_len();
        let Some(frame) = Frame::parse(bytes, max) else {
            return;
        };
        let ports = switch.ports.lock().unwrap();
        if self.stopped() || switch.closed.load(Ordering::Acquire) {
            return;
        }
        let mut state = self.state.lock().unwrap();
        if frame.src == self.packet.iface_mac() || state.pool.contains(&frame.src) {
            return;
        }
        let Some(lease) = state
            .leases
            .iter_mut()
            .flatten()
            .find(|l| l.wan_mac == frame.dst)
        else {
            return;
        };
        let id = lease.port_id;
        let Some(port) = ports.get(&id) else { return };
        match port.out.try_reserve() {
            Ok(permit) => {
                let Some(out) = lease.inbound(&frame, max) else {
                    return;
                };
                debug_assert_eq!(out.capacity(), out.len());
                permit.send(out);
                return;
            }
            Err(mpsc::error::TrySendError::Full(())) => {
                if frame.code == CODE_PADT && lease.state.established(frame.src, frame.sid) {
                    lease.state = LeaseState::Idle;
                }
                return;
            }
            Err(mpsc::error::TrySendError::Closed(())) => {}
        }
        drop(state);
        drop(ports);
        switch.evict_port(id);
    }

    fn transmit(&self, bytes: &[u8]) -> Result<TryTxOutcome> {
        #[cfg(test)]
        if std::mem::take(&mut self.faults.lock().unwrap().drop_next) {
            return Ok(TryTxOutcome::Dropped);
        }
        self.packet.try_write_frame(bytes)
    }

    fn attempt(
        &self,
        frame: &Frame<'_>,
        id: u32,
        auth: &ClientAuth,
        retry_owner: &mut Option<Option<u32>>,
    ) -> Result<TryTxOutcome> {
        use TryTxOutcome::*;
        let mut state = self.state.lock().unwrap();
        let Some(slot) = state.slot(auth, frame.src) else {
            return Ok(Dropped);
        };
        // A retry can claim a vacancy but must not displace a newer owner.
        let observed = state.leases[slot].as_ref().map(|lease| lease.port_id);
        let expected = *retry_owner.get_or_insert(observed);
        if observed.is_some() && observed != expected {
            return Ok(Dropped);
        }
        let Some((bytes, next)) = state.prepare(slot, frame, id, self.packet.max_frame_len())
        else {
            return Ok(Dropped);
        };
        let new = state.leases[slot].is_none();
        if new {
            state.leases[slot] = Some(RawLease {
                wan_mac: state.pool[slot],
                owner: auth.clone(),
                client_mac: frame.src,
                port_id: id,
                state: LeaseState::Idle,
            });
            if self.filter(&state).is_err() {
                state.leases[slot] = None;
                return Ok(Dropped);
            }
        }
        // Publish the transition before a reply can be observed by ingress.
        let outcome = match self.transmit(&bytes) {
            Ok(outcome) => outcome,
            Err(err) => {
                if new {
                    state.leases[slot] = None;
                }
                return Err(err);
            }
        };
        let lease = state.leases[slot].as_mut().expect("occupied lease");
        match outcome {
            Sent => {
                lease.port_id = id;
                if let Some(next) = next {
                    lease.state = next;
                }
                if new {
                    state.next_slot = (slot + 1) % SLOTS;
                }
            }
            Dropped | WouldBlock if new => {
                state.leases[slot] = None;
                self.filter(&state)?;
            }
            Dropped if lease.port_id != id || frame.code == CODE_PADT => {
                lease.port_id = id;
                lease.state = LeaseState::Idle;
            }
            Dropped | WouldBlock => {}
        }
        Ok(outcome)
    }

    pub(super) async fn write(&self, switch: &TapSwitch, bytes: &[u8], id: u32) -> Result<()> {
        let Some(frame) = Frame::parse(bytes, self.packet.max_frame_len()) else {
            return Ok(());
        };
        let deadline = Instant::now() + Duration::from_millis(200);
        let mut retry_owner = None;
        loop {
            let cancel = {
                let ports = switch.ports.lock().unwrap();
                if self.failed.load(Ordering::Acquire) {
                    return Err("raw bridge failed".into());
                }
                if switch.closed.load(Ordering::Acquire)
                    || self.stopped()
                    || Instant::now() >= deadline
                {
                    return Ok(());
                }
                let Some(port) = ports.get(&id) else {
                    return Ok(());
                };
                let auth = port.auth.as_ref().ok_or("missing raw bridge credential")?;
                match self.attempt(&frame, id, auth, &mut retry_owner) {
                    Ok(TryTxOutcome::WouldBlock) => port.cancel.clone(),
                    Ok(_) => return Ok(()),
                    Err(error) => {
                        self.fail(switch, &ports, &error);
                        return Err(error);
                    }
                }
            };
            if !self
                .packet
                .wait_writable(&cancel, &mut self.shutdown.clone(), deadline)
                .await
            {
                if switch.closed.load(Ordering::Acquire) {
                    cancel.notify_one();
                }
                return Ok(());
            }
        }
    }
}
