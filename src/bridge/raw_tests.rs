use super::*;
use crate::pppoe::discovery::*;
use crate::pppoe::session::build_session_frame;
use crate::tap::{RawPacket, WanMacPool};
use std::io::ErrorKind;
use std::os::unix::net::UnixDatagram;
use tokio::sync::watch;

type Mac = [u8; 6];
const CLIENT: Mac = [2, 0, 0, 1, 0, 1];
const AC: Mac = [2, 0, 0, 2, 0, 1];
const HOST: Mac = [2, 0, 0, 3, 0, 1];
const SID: u16 = 42;
const MAX: usize = 2048;

fn mac(n: u8) -> Mac {
    [2, 0, 0, 0, 0, n]
}

fn auth(id: u8) -> ClientAuth {
    ClientAuth::new(&id.to_string(), &[id; 32])
}

fn pool() -> WanMacPool {
    let mut n = 0;
    WanMacPool::generate_with(&Default::default(), |b| {
        n += 1;
        b.copy_from_slice(&mac(n));
        Ok(())
    })
    .unwrap()
}

fn padr(src: Mac) -> Vec<u8> {
    build_padr(
        src.into(),
        AC.into(),
        b"service",
        Some(b"cookie"),
        Some(b"client"),
    )
}

fn src(frame: &[u8]) -> Mac {
    frame[6..12].try_into().unwrap()
}

fn uniq(frame: &[u8]) -> &[u8] {
    assert_eq!(
        frame.len(),
        20 + u16::from_be_bytes([frame[18], frame[19]]) as usize
    );
    Tags::new(&frame[20..])
        .map(Result::unwrap)
        .find(|t| t.tag_type == TAG_HOST_UNIQ)
        .unwrap()
        .value
}

fn reply(request: &[u8], code: u8, sid: u16) -> Vec<u8> {
    let mut response = request.to_vec();
    response[..6].copy_from_slice(&src(request));
    response[6..12].copy_from_slice(&AC);
    response[15] = code;
    response[16..18].copy_from_slice(&sid.to_be_bytes());
    response
}

fn session(dst: Mac, src: Mac) -> Vec<u8> {
    build_session_frame(dst.into(), src.into(), SID, b"data")
}

fn append(frame: &mut Vec<u8>, bytes: &[u8]) {
    frame.extend_from_slice(bytes);
    let len = frame.len() - 20;
    frame[18..20].copy_from_slice(&(len as u16).to_be_bytes());
}

fn queued(port: &mut SwitchHandle) -> Vec<u8> {
    let frame = port.out_rx.as_mut().unwrap().try_recv().unwrap();
    assert_eq!(frame.capacity(), frame.len());
    frame
}

fn empty(port: &SwitchHandle) {
    assert!(port.out_rx.as_ref().unwrap().is_empty());
}

struct Rig {
    sw: Arc<TapSwitch>,
    peer: UnixDatagram,
    sender: UnixDatagram,
    shutdown: watch::Sender<bool>,
    fatal: watch::Receiver<Option<String>>,
}

impl Rig {
    async fn new() -> Self {
        let (sender, peer) = UnixDatagram::pair().unwrap();
        sender.set_nonblocking(true).unwrap();
        peer.set_nonblocking(true).unwrap();
        let packet =
            RawPacket::test_socket(sender.try_clone().unwrap().into(), HOST, MAX - 14).unwrap();
        assert_eq!(packet.rx_buf_cap(), 2112);
        let (shutdown, mut rx) = watch::channel(false);
        assert!(
            packet
                .wait_writable(
                    &Notify::new(),
                    &mut rx,
                    tokio::time::Instant::now() + Duration::from_secs(1)
                )
                .await
        );
        let (tx, fatal) = watch::channel(None);
        let (sw, reader) = TapSwitch::detached_raw(packet, pool(), rx, tx);
        drop(reader);
        Self {
            sw,
            peer,
            sender,
            shutdown,
            fatal,
        }
    }

    fn raw(&self) -> &RawBridge {
        let SwitchDevice::Raw(raw) = &self.sw.device else {
            unreachable!()
        };
        raw
    }

    fn port(&self, id: u8) -> SwitchHandle {
        self.sw.add_port_with_auth(1, None, auth(id)).unwrap()
    }

    fn ingress(&self, frame: &[u8]) {
        self.raw().ingress(&self.sw, frame);
    }

    fn read(&self) -> Option<Vec<u8>> {
        let mut buf = [0; MAX];
        match self.peer.recv(&mut buf) {
            Ok(n) => Some(buf[..n].to_vec()),
            Err(e) if e.kind() == ErrorKind::WouldBlock => None,
            Err(e) => panic!("{e}"),
        }
    }

    async fn write(&self, port: &SwitchHandle, frame: &[u8]) {
        self.sw
            .learn_and_write_egress(frame, port.port_id)
            .await
            .unwrap();
    }

    async fn send(&self, port: &SwitchHandle, frame: &[u8]) -> Vec<u8> {
        self.write(port, frame).await;
        self.read().expect("missing WAN frame")
    }

    async fn reject(&self, port: &SwitchHandle, frame: &[u8]) {
        self.write(port, frame).await;
        assert!(self.read().is_none());
    }

    async fn establish(&self, port: &mut SwitchHandle) -> Vec<u8> {
        let request = self.send(port, &padr(CLIENT)).await;
        self.ingress(&reply(&request, CODE_PADS, SID));
        assert_eq!(queued(port), reply(&padr(CLIENT), CODE_PADS, SID));
        request
    }

    fn filter_calls(&self) -> usize {
        self.raw().faults.lock().unwrap().filter_calls
    }

    fn drop_next(&self) {
        self.raw().faults.lock().unwrap().drop_next = true;
    }

    fn block(&self) {
        let mut queued = 0;
        loop {
            match self.sender.send(&[0; MAX]) {
                Ok(_) => queued += 1,
                Err(e) => {
                    assert_eq!(e.kind(), ErrorKind::WouldBlock);
                    assert!(queued > 0);
                    break;
                }
            }
        }
    }

    fn drain(&self) {
        while let Some(frame) = self.read() {
            assert_eq!(frame, [0; MAX]);
        }
    }
}

#[test]
fn pool_excludes_host_bridge_and_fdb_macs() {
    let excluded = [HOST, mac(8), mac(9), mac(10)].into_iter().collect();
    let mut candidates = [HOST, mac(8), mac(9), mac(10)]
        .into_iter()
        .chain((1..=64).map(mac));
    let pool = WanMacPool::generate_with(&excluded, |out| {
        out.copy_from_slice(&candidates.next().unwrap());
        Ok(())
    })
    .unwrap();
    let unique = std::collections::HashSet::from(*pool.macs());
    assert_eq!(unique.len(), 32);
    assert!(unique.is_disjoint(&excluded));
    assert!(unique.iter().all(|m| m[0] & 3 == 2));
}

#[tokio::test]
async fn distinct_clients_same_mac_isolated() {
    let r = Rig::new().await;
    let mut a = r.port(1);
    let mut b =
        r.sw.add_dgram_port_with_auth("127.0.0.1:1".parse().unwrap(), auth(2))
            .unwrap();
    a.set_name("same");
    b.set_name("same");
    let first = r.establish(&mut a).await;
    let second = r.establish(&mut b).await;
    assert_ne!(src(&first), src(&second));
    r.ingress(&session(src(&first), AC));
    assert_eq!(queued(&mut a), session(CLIENT, AC));
    empty(&b);
    r.ingress(&session(src(&second), AC));
    assert_eq!(queued(&mut b), session(CLIENT, AC));
    empty(&a);
    let mut rotated =
        r.sw.add_port_with_auth(1, None, ClientAuth::new("1", &[3; 32]))
            .unwrap();
    let third = r.establish(&mut rotated).await;
    assert_ne!(src(&third), src(&first));
    assert_eq!(src(&r.send(&a, &session(AC, CLIENT)).await), src(&first));
}

#[tokio::test]
async fn pool_port_and_retained_capacity_caps_bound_memory() {
    let r = Rig::new().await;
    assert!(r.sw.add_port(1, None).is_err());
    assert!(r.sw.add_dgram_port("127.0.0.1:1".parse().unwrap()).is_err());
    assert!(r
        .sw
        .add_port_with_auth(1, None, ClientAuth::new("", &[0; 32]))
        .is_err());
    let mut ports: Vec<_> = (1..=32).map(|id| r.port(id)).collect();
    assert!(r.sw.add_port_with_auth(1, None, auth(33)).is_err());
    for port in &mut ports {
        let wan = src(&r.establish(port).await);
        let data = build_session_frame(wan.into(), AC.into(), SID, &[0; MAX - 20]);
        for _ in 0..65 {
            r.ingress(&data);
        }
    }
    r.reject(&ports[0], &build_padi(mac(99).into(), b"", None))
        .await;
    let mut retained = 0;
    for port in &mut ports {
        assert_eq!(port.out_rx.as_ref().unwrap().len(), 64);
        for _ in 0..64 {
            retained += queued(port).capacity();
        }
    }
    assert_eq!(retained, 4_194_304);
    drop(ports.pop());
    let mut extra = r.port(33);
    r.establish(&mut extra).await;
    r.sw.close();
    drop(extra);
    assert!(r.sw.add_port_with_auth(1, None, auth(34)).is_err());
}

#[tokio::test]
async fn full_port_queue_preserves_request_for_success_and_error_pads() {
    let r = Rig::new().await;
    let mut p = r.port(1);
    let req = padr(CLIENT);
    for sid in [0, SID] {
        let sent = r.send(&p, &req).await;
        let offer = reply(&sent, CODE_PADO, 0);
        let pads = reply(&sent, CODE_PADS, sid);
        for _ in 0..RAW_PORT_QUEUE {
            r.ingress(&offer);
        }
        r.ingress(&pads);
        for _ in 0..RAW_PORT_QUEUE {
            assert_eq!(queued(&mut p), reply(&req, CODE_PADO, 0));
        }
        assert_eq!(r.send(&p, &req).await, sent);
        r.ingress(&pads);
        assert_eq!(queued(&mut p), reply(&req, CODE_PADS, sid));
    }
}

#[tokio::test]
async fn full_port_queue_only_matching_padt_ends_session() {
    let r = Rig::new().await;
    let mut p = r.port(1);
    let wan = src(&r.establish(&mut p).await);
    for _ in 0..RAW_PORT_QUEUE {
        r.ingress(&session(wan, AC));
    }
    r.ingress(&build_padt(mac(99).into(), wan.into(), SID));
    r.ingress(&build_padt(AC.into(), wan.into(), SID + 1));
    assert_eq!(r.send(&p, &session(AC, CLIENT)).await, session(AC, wan));
    r.ingress(&build_padt(AC.into(), wan.into(), SID));
    for _ in 0..RAW_PORT_QUEUE {
        assert_eq!(queued(&mut p), session(CLIENT, AC));
    }
    r.ingress(&session(wan, AC));
    empty(&p);
    r.reject(&p, &session(AC, CLIENT)).await;
}

#[tokio::test]
async fn pppoe_fsm_and_wan_host_uniq_drop_delayed_and_duplicate_pads() {
    let r = Rig::new().await;
    let mut p = r.port(1);
    let mut padi = build_padi(CLIENT.into(), b"service", None);
    append(&mut padi, &[0; 4]);
    let first = r.send(&p, &padi).await;
    let second = r.send(&p, &padi).await;
    assert_eq!(uniq(&second).len(), 8);
    assert_ne!(uniq(&first), uniq(&second));
    assert!(second.ends_with(&[0; 4]));
    r.ingress(&reply(&first, CODE_PADO, 0));
    r.ingress(&reply(&second, CODE_PADS, SID));
    empty(&p);
    r.ingress(&reply(&second, CODE_PADO, 0));
    assert_eq!(queued(&mut p), reply(&padi, CODE_PADO, 0));
    let request = r.send(&p, &padr(CLIENT)).await;
    assert_ne!(uniq(&request), uniq(&second));
    assert_eq!(request, r.send(&p, &padr(CLIENT)).await);
    r.ingress(&reply(&request, CODE_PADO, 0));
    assert_eq!(queued(&mut p), reply(&padr(CLIENT), CODE_PADO, 0));
    let pads = reply(&request, CODE_PADS, SID);
    r.ingress(&pads);
    assert_eq!(queued(&mut p), reply(&padr(CLIENT), CODE_PADS, SID));
    for sid in [SID, SID + 1, 0] {
        r.ingress(&reply(&request, CODE_PADS, sid));
    }
    r.ingress(&reply(&request, CODE_PADO, 0));
    empty(&p);
    let wan = src(&request);
    r.ingress(&session(wan, AC));
    assert_eq!(queued(&mut p), session(CLIENT, AC));
    r.ingress(&build_padt(AC.into(), wan.into(), SID));
    assert_eq!(queued(&mut p), build_padt(AC.into(), CLIENT.into(), SID));
    r.ingress(&pads);
    r.ingress(&session(wan, AC));
    empty(&p);
    let changed_ac = build_padr(CLIENT.into(), mac(99).into(), b"", None, Some(b"client"));
    let changed_host = build_padr(CLIENT.into(), mac(99).into(), b"", None, Some(b"new"));
    let ac = r.send(&p, &changed_ac).await;
    let host = r.send(&p, &changed_host).await;
    assert_ne!(uniq(&ac), uniq(&host));
    let fresh = r.send(&p, &padr(CLIENT)).await;
    assert_ne!(uniq(&fresh), uniq(&host));
    assert_ne!(uniq(&fresh), uniq(&request));
    r.ingress(&pads);
    empty(&p);
    r.ingress(&reply(&fresh, CODE_PADS, 0));
    assert_eq!(queued(&mut p), reply(&padr(CLIENT), CODE_PADS, 0));
    r.ingress(&reply(&fresh, CODE_PADS, SID));
    empty(&p);
    let redial = r.establish(&mut p).await;
    assert_ne!(uniq(&redial), uniq(&fresh));
    let padt = build_padt(CLIENT.into(), AC.into(), SID);
    assert_eq!(
        r.send(&p, &padt).await,
        build_padt(wan.into(), AC.into(), SID)
    );
    r.reject(&p, &session(AC, CLIENT)).await;
}

#[tokio::test]
async fn delayed_padr_in_established_and_rewrite_overflow_leave_state_intact() {
    let r = Rig::new().await;
    let mut p = r.port(1);
    let overflow = build_padi(CLIENT.into(), &[1; MAX - 24], None);
    let overflow_req = build_padr(CLIENT.into(), AC.into(), &[1; MAX - 24], None, None);
    for f in [&overflow, &overflow_req] {
        r.reject(&p, f).await;
    }
    {
        let counters = crate::secret::test_hooks::Counters::default();
        let _rng = counters.install("/dev/random", "/dev/null", false);
        crate::secret::check_entropy_readiness(Duration::ZERO, None).unwrap();
        r.reject(&p, &padr(CLIENT)).await;
    }
    assert_eq!(r.filter_calls(), 0);
    assert!(r.sw.macs_for(p.port_id).is_empty());
    let long = build_padr(CLIENT.into(), AC.into(), b"", None, Some(&[1; 64]));
    let request = r.send(&p, &long).await;
    let mut pads = reply(&request, CODE_PADS, SID);
    let extra = MAX - pads.len() - 4;
    let mut tag = vec![1, 1];
    tag.extend_from_slice(&(extra as u16).to_be_bytes());
    tag.resize(4 + extra, 0);
    append(&mut pads, &tag);
    r.ingress(&pads);
    empty(&p);
    assert_eq!(request, r.send(&p, &long).await);
    r.ingress(&reply(&request, CODE_PADS, SID));
    assert_eq!(queued(&mut p), reply(&long, CODE_PADS, SID));
    let other = r.port(1);
    r.reject(&p, &long).await;
    r.reject(&p, &overflow).await;
    r.reject(&other, &overflow_req).await;
    {
        let counters = crate::secret::test_hooks::Counters::default();
        let _rng = counters.install("/dev/random", "/dev/null", false);
        r.reject(&other, &long).await;
        r.reject(&p, &build_padi(CLIENT.into(), b"", None)).await;
    }
    assert_eq!(src(&r.send(&p, &session(AC, CLIENT)).await), src(&request));
    r.ingress(&session(src(&request), AC));
    assert_eq!(queued(&mut p), session(CLIENT, AC));
}

#[tokio::test]
async fn same_client_takeover_clears_session_and_survives_stale_eviction() {
    let r = Rig::new().await;
    let mut old = r.port(1);
    let mut new = r.port(1);
    let original = r.establish(&mut old).await;
    let next = r.send(&new, &padr(CLIENT)).await;
    assert_eq!(src(&original), src(&next));
    assert_ne!(uniq(&original), uniq(&next));
    r.ingress(&session(src(&next), AC));
    r.ingress(&reply(&original, CODE_PADS, SID));
    empty(&new);
    empty(&old);
    r.reject(&old, &session(AC, CLIENT)).await;
    drop(old);
    assert_eq!(r.sw.ports_snapshot()[0].macs, [CLIENT]);
    r.ingress(&reply(&next, CODE_PADS, SID));
    assert_eq!(queued(&mut new), reply(&padr(CLIENT), CODE_PADS, SID));
    r.ingress(&session(src(&next), AC));
    assert_eq!(queued(&mut new), session(CLIENT, AC));
    drop(new.out_rx.take());
    r.ingress(&session(src(&next), AC));
    assert!(r.sw.ports_snapshot().is_empty());
    assert!(r.sw.macs_for(new.port_id).is_empty());
}

#[tokio::test]
async fn saturated_slot_reuse_and_oversized_host_uniq() {
    let r = Rig::new().await;
    let old = r.port(1);
    let mut p = r.port(2);
    for mut f in [
        build_padi(CLIENT.into(), b"", Some(&[1; 65])),
        build_padr(CLIENT.into(), AC.into(), b"", None, Some(&[1; 65])),
    ] {
        r.reject(&p, &f).await;
        f.truncate(24);
        for bad in [
            &[1, 3, 0, 0, 1, 3, 0, 0][..],
            &[1, 3, 0, 1],
            &[1, 1, 0],
            &[0, 0, 0, 1],
            &[0, 0, 0, 0, 1, 3, 0, 0],
        ] {
            f.truncate(24);
            append(&mut f, bad);
            r.reject(&p, &f).await;
        }
    }
    assert_eq!(r.filter_calls(), 0);
    let original = r.send(&old, &padr(CLIENT)).await;
    for n in (1..=31).rev() {
        r.send(&p, &padr(mac(n))).await;
    }
    assert_eq!(
        r.sw.macs_for(p.port_id),
        (1..=16).map(mac).collect::<Vec<_>>()
    );
    r.reject(&p, &padr(CLIENT)).await;
    drop(old);
    let next = r.send(&p, &padr(CLIENT)).await;
    assert_eq!(src(&original), src(&next));
    assert_ne!(uniq(&original), uniq(&next));
    r.ingress(&reply(&original, CODE_PADS, SID));
    let mut duplicate = reply(&next, CODE_PADS, SID);
    append(&mut duplicate, &[1, 3, 0, 0]);
    r.ingress(&duplicate);
    empty(&p);
    r.ingress(&reply(&next, CODE_PADS, SID));
    assert_eq!(queued(&mut p), reply(&padr(CLIENT), CODE_PADS, SID));
}

#[tokio::test]
async fn atomic_tx_backpressure_and_dropped_padr_cases() {
    let r = Rig::new().await;
    let mut p = r.port(1);
    let req = padr(CLIENT);
    let data = session(AC, CLIENT);
    r.drop_next();
    r.reject(&p, &req).await;
    assert!(r.sw.macs_for(p.port_id).is_empty());
    assert_eq!(r.filter_calls(), 2);

    r.block();
    let start = Instant::now();
    r.write(&p, &req).await;
    assert!(start.elapsed() >= Duration::from_millis(200));
    assert!(start.elapsed() < Duration::from_secs(2));
    assert!(r.sw.macs_for(p.port_id).is_empty());
    assert_eq!(r.filter_calls(), 4);
    r.drain();

    // The owner disconnects while the reconnect waits for socket space.
    let old = r.port(1);
    r.send(&old, &req).await;
    r.block();
    let retry = r.sw.learn_and_write_egress(&req, p.port_id);
    tokio::pin!(retry);
    tokio::select! { biased; _ = &mut retry => panic!("expected backpressure"), _ = tokio::task::yield_now() => {} }
    assert_eq!(r.sw.macs_for(old.port_id), [CLIENT]);
    drop(old);
    assert!(r.sw.macs_for(p.port_id).is_empty());
    r.drain();
    retry.await.unwrap();
    let sent = r.read().expect("missing PADR after owner disconnect");
    assert_eq!(r.sw.macs_for(p.port_id), [CLIENT]);

    r.drop_next();
    r.reject(&p, &req).await;
    assert_eq!(sent, r.send(&p, &req).await);

    // A reply to the first request wins while the retransmit waits for space.
    r.block();
    let retry = r.sw.learn_and_write_egress(&req, p.port_id);
    tokio::pin!(retry);
    tokio::select! { biased; _ = &mut retry => panic!("expected backpressure"), _ = tokio::task::yield_now() => {} }
    r.ingress(&reply(&sent, CODE_PADS, SID));
    assert_eq!(queued(&mut p), reply(&req, CODE_PADS, SID));
    r.drain();
    retry.await.unwrap();
    assert!(r.read().is_none());
    r.drop_next();
    r.reject(&p, &data).await;
    r.send(&p, &data).await;

    // A dropped takeover severs ownership even while old session TX is blocked.
    let mut other = r.port(1);
    r.block();
    let retry = r.sw.learn_and_write_egress(&data, p.port_id);
    tokio::pin!(retry);
    tokio::select! { biased; _ = &mut retry => panic!("expected backpressure"), _ = tokio::task::yield_now() => {} }
    r.drop_next();
    r.write(&other, &req).await;
    assert_eq!(r.sw.macs_for(other.port_id), [CLIENT]);
    assert!(r.sw.macs_for(p.port_id).is_empty());
    r.drain();
    retry.await.unwrap();
    assert!(r.read().is_none());
    r.ingress(&reply(&sent, CODE_PADS, SID));
    r.ingress(&session(src(&sent), AC));
    empty(&other);
    r.reject(&other, &data).await;
    r.establish(&mut other).await;
    r.drop_next();
    r.reject(&other, &build_padt(CLIENT.into(), AC.into(), SID))
        .await;
    r.reject(&other, &data).await;

    // An old PADR blocked before takeover must not reclaim the new port on wakeup.
    r.send(&p, &req).await;
    r.block();
    let retry = r.sw.learn_and_write_egress(&req, p.port_id);
    tokio::pin!(retry);
    tokio::select! { biased; _ = &mut retry => panic!("expected backpressure"), _ = tokio::task::yield_now() => {} }
    r.drain();
    let takeover = r.send(&other, &req).await;
    retry.await.unwrap();
    assert!(r.read().is_none(), "stale PADR transmitted after takeover");
    assert_eq!(r.sw.macs_for(other.port_id), [CLIENT]);
    r.ingress(&reply(&takeover, CODE_PADS, 0));
    queued(&mut other);

    r.block();
    let retry = r.sw.learn_and_write_egress(&req, other.port_id);
    tokio::pin!(retry);
    tokio::select! { biased; _ = &mut retry => panic!("expected backpressure"), _ = tokio::task::yield_now() => {} }
    drop(other);
    timeout(Duration::from_millis(100), retry)
        .await
        .unwrap()
        .unwrap();
    assert!(r.sw.macs_for(p.port_id).is_empty());
    let retry = r.sw.learn_and_write_egress(&req, p.port_id);
    tokio::pin!(retry);
    tokio::select! { biased; _ = &mut retry => panic!("expected backpressure"), _ = tokio::task::yield_now() => {} }
    assert!(r.sw.macs_for(p.port_id).is_empty());
    r.shutdown.send_replace(true);
    timeout(Duration::from_millis(100), retry)
        .await
        .unwrap()
        .unwrap();
    r.drain();
    assert!(r.sw.macs_for(p.port_id).is_empty());
}

#[tokio::test]
#[ignore = "requires root netns"]
async fn link_down_drops_padr_and_recovers() -> crate::Result<()> {
    use crate::tap::netns_test::{
        open_packet_socket, set_link_down, set_link_up, BridgedVethTopology,
    };
    use crate::tap::{bpf, TryTxOutcome};

    const WAIT: Duration = Duration::from_secs(2);
    async fn receive(port: &mut SwitchHandle) -> Vec<u8> {
        timeout(WAIT, port.out_rx.as_mut().unwrap().recv())
            .await
            .unwrap()
            .unwrap()
    }

    crate::tap::netns_test::assert_root_netns();
    let _topology = BridgedVethTopology::new()?;
    let packet = RawPacket::open("wan0_veth")?;
    let code = bpf::build_pppoe_filter(&[AC, [0xff; 6]])?;
    let peer = open_packet_socket("wan0_peer", Some(bpf::as_libc_slice(&code)))?;
    let (shutdown, mut rx) = watch::channel(false);
    let (fatal, failure) = watch::channel(None);
    let req = padr(CLIENT);
    assert!(
        packet
            .wait_writable(&Notify::new(), &mut rx, tokio::time::Instant::now() + WAIT)
            .await
    );
    set_link_down("wan0_veth")?;
    assert_eq!(packet.try_write_frame(&req)?, TryTxOutcome::Dropped);
    let (sw, reader) = TapSwitch::detached_raw(packet, pool(), rx, fatal);
    let mut old = sw.add_port_with_auth(1, None, auth(1))?;
    sw.learn_and_write_egress(&req, old.port_id).await?;
    assert!(sw.macs_for(old.port_id).is_empty());
    let SwitchDevice::Raw(raw) = &sw.device else {
        unreachable!()
    };
    assert_eq!(raw.faults.lock().unwrap().filter_calls, 2);
    let mut filter = bpf::build_pppoe_filter(&[AC])?;
    let mut len = filter.len() as libc::socklen_t;
    // SO_GET_FILTER measures the buffer in instructions.
    // SAFETY: filter has room for len instructions and the switch owns the fd.
    let rc = unsafe {
        libc::getsockopt(
            sw.raw_fd().unwrap(),
            libc::SOL_SOCKET,
            libc::SO_GET_FILTER,
            filter.as_mut_ptr().cast(),
            &mut len,
        )
    };
    assert_eq!(rc, 0);
    assert_eq!(&filter[..len as usize], bpf::build_pppoe_filter(&[])?);

    set_link_up("wan0_veth")?;
    let reader = crate::spawn(reader);
    // The veth peer can still lack carrier immediately after link-up.
    let exchange = async |id, frame: &[u8]| -> crate::Result<Vec<u8>> {
        timeout(WAIT, async {
            loop {
                sw.learn_and_write_egress(frame, id).await?;
                if let Some(sent) = peer.recv_frame_timeout(Duration::from_millis(20))? {
                    return Ok(sent);
                }
                tokio::task::yield_now().await;
            }
        })
        .await?
    };
    let sent = exchange(old.port_id, &req).await?;
    set_link_down("wan0_veth")?;
    sw.learn_and_write_egress(&req, old.port_id).await?;
    set_link_up("wan0_veth")?;
    let pads = reply(&sent, CODE_PADS, SID);
    let restore = async {
        loop {
            peer.send_frame(&pads)?;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::select! {
        result = receive(&mut old) => assert_eq!(result, reply(&req, CODE_PADS, SID)),
        error = restore => return error,
    }
    let mut new = sw.add_port_with_auth(1, None, auth(1))?;
    set_link_down("wan0_veth")?;
    sw.learn_and_write_egress(&req, new.port_id).await?;
    assert!(sw.macs_for(old.port_id).is_empty());
    assert_eq!(sw.macs_for(new.port_id), [CLIENT]);
    assert!(raw.has_idle_lease(new.port_id));
    set_link_up("wan0_veth")?;
    let data = session(AC, CLIENT);
    for id in [old.port_id, new.port_id] {
        sw.learn_and_write_egress(&data, id).await?;
    }
    let padi = build_padi(CLIENT.into(), b"", Some(b"client"));
    let discovery = exchange(new.port_id, &padi).await?;
    assert_eq!(discovery[15], CODE_PADI);
    let wan = src(&discovery);
    assert_eq!(wan, src(&sent));
    peer.send_frame(&reply(&discovery, CODE_PADO, 0))?;
    assert_eq!(receive(&mut new).await, reply(&padi, CODE_PADO, 0));
    let request = exchange(new.port_id, &req).await?;
    assert_eq!(request[15], CODE_PADR);
    peer.send_frame(&reply(&request, CODE_PADS, SID))?;
    assert_eq!(receive(&mut new).await, reply(&req, CODE_PADS, SID));
    assert_eq!(exchange(new.port_id, &data).await?, session(AC, wan));
    peer.send_frame(&session(wan, AC))?;
    assert_eq!(receive(&mut new).await, session(CLIENT, AC));
    empty(&old);
    shutdown.send_replace(true);
    timeout(WAIT, reader).await??;
    assert!(failure.borrow().is_none());
    Ok(())
}

#[tokio::test]
async fn forged_session_spoofed_codes_and_single_port_bypass_blocked() {
    let r = Rig::new().await;
    let mut p = r.port(1);
    let req = r.send(&p, &padr(CLIENT)).await;
    let wan = src(&req);
    let mut forged = reply(&req, CODE_PADS, SID);
    forged[6..12].copy_from_slice(&mac(99));
    r.ingress(&forged);
    r.ingress(&session(wan, AC));
    empty(&p);
    r.ingress(&reply(&req, CODE_PADS, SID));
    queued(&mut p);
    for bad in [[0; 6], [1; 6], HOST, mac(2), mac(99)] {
        r.ingress(&session(wan, bad));
        r.ingress(&session(bad, AC));
        r.reject(&p, &session(bad, CLIENT)).await;
        r.reject(&p, &session(AC, bad)).await;
    }
    let reader = crate::spawn(r.sw.clone().read_loop());
    for (index, byte) in [
        (12, 8),
        (13, 0x63),
        (14, 0x21),
        (15, CODE_PADT),
        (17, 0),
        (17, 9),
        (18, 9),
    ] {
        let mut input = session(wan, AC);
        input[index] = byte;
        r.ingress(&input);
        r.peer.send(&input).unwrap();
        let mut output = session(AC, CLIENT);
        output[index] = byte;
        r.reject(&p, &output).await;
    }
    for input in [
        vec![0; 19],
        vec![0; MAX + 1],
        reply(&req, CODE_PADI, 0),
        reply(&req, CODE_PADR, 0),
        build_padt(AC.into(), wan.into(), SID + 1),
        session([0xff; 6], AC),
    ] {
        r.ingress(&input);
    }
    empty(&p);
    r.peer.send(&session(wan, AC)).unwrap();
    let frame = timeout(Duration::from_secs(1), p.out_rx.as_mut().unwrap().recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(frame, session(CLIENT, AC));
    r.shutdown.send_replace(true);
    timeout(Duration::from_secs(1), reader)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn poisoned_ports_allow_close_and_handle_drop() {
    let r = Rig::new().await;
    let port = r.port(1);
    let sw = r.sw.clone();
    assert!(std::thread::spawn(move || {
        let _ports = sw.ports.lock().unwrap();
        panic!("poison ports");
    })
    .join()
    .is_err());
    r.sw.close();
    timeout(Duration::from_secs(1), port.cancel.notified())
        .await
        .unwrap();
    drop(port);
}

#[tokio::test]
async fn filter_failure_alloc_and_eviction_fail_closed() {
    let r = Rig::new().await;
    let p = r.port(1);
    crate::tap::netns_test::lock_socket_filter(r.sw.raw_fd().unwrap()).unwrap();
    r.reject(&p, &padr(CLIENT)).await;
    r.reject(&p, &build_padi(CLIENT.into(), b"", None)).await;
    assert!(r.sw.macs_for(p.port_id).is_empty());
    assert!(r.fatal.borrow().is_none());

    for intermediate in [false, true] {
        let r = Rig::new().await;
        let mut a = r.port(1);
        let b = r.port(2);
        let wan = src(&r.establish(&mut a).await);
        if intermediate {
            r.send(&b, &padr(CLIENT)).await;
        }
        let reader = crate::spawn(r.sw.clone().read_loop());
        tokio::task::yield_now().await;
        let before = r.filter_calls();
        crate::tap::netns_test::lock_socket_filter(r.sw.raw_fd().unwrap()).unwrap();
        drop(a);
        assert_eq!(r.filter_calls(), before + 2);
        timeout(Duration::from_secs(1), reader)
            .await
            .unwrap()
            .unwrap();
        assert!(r.fatal.borrow().is_some());
        timeout(Duration::from_millis(50), b.cancel.notified())
            .await
            .unwrap();
        assert!(r.sw.add_port_with_auth(1, None, auth(3)).is_err());
        assert!(r
            .sw
            .learn_and_write_egress(&padr(CLIENT), b.port_id)
            .await
            .is_err());
        r.ingress(&session(wan, AC));
        empty(&b);
        assert!(r.read().is_none());
    }

    let r = Rig::new().await;
    let p = r.port(1);
    r.send(&p, &padr(CLIENT)).await;
    r.raw().faults.lock().unwrap().fail_filter_at = Some(2);
    drop(p);
    assert_eq!(r.filter_calls(), 3);
    assert!(r.fatal.borrow().is_none());
    for blocked in [false, true] {
        let r = Rig::new().await;
        let p = r.port(1);
        r.raw().faults.lock().unwrap().fail_filter_at = Some(2);
        if blocked {
            r.block();
        } else {
            r.drop_next();
        }
        assert!(r
            .sw
            .learn_and_write_egress(&padr(CLIENT), p.port_id)
            .await
            .is_err());
        assert!(r.fatal.borrow().is_some());
        assert!(r.sw.macs_for(p.port_id).is_empty());
    }

    let r = Rig::new().await;
    let p = r.port(1);
    drop(r.peer);
    assert!(r
        .sw
        .learn_and_write_egress(&padr(CLIENT), p.port_id)
        .await
        .is_err());
    assert!(r.sw.macs_for(p.port_id).is_empty());
    assert!(r.fatal.borrow().is_some());
    assert!(r.sw.add_port_with_auth(1, None, auth(2)).is_err());
}
