//! Linux Ethernet packet I/O and startup MAC exclusions.

use crate::map::{HashMap, HashSet};
use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use tokio::io::{unix::AsyncFd, Interest, Ready};
use tokio::sync::{watch, Notify};

use super::{bpf, validate_iface_name};
use crate::Result;

type Mac = [u8; 6];
const FDB_LIMIT: usize = 4096;
const DUMP_TIMEOUT: Duration = Duration::from_secs(2);
const SYSFS_NET: &str = "/sys/class/net";

pub struct WanMacPool {
    macs: [Mac; bpf::MAX_RAW_WAN_MACS],
}

impl WanMacPool {
    pub fn generate(excluded: &HashSet<Mac>) -> Result<Self> {
        Self::generate_with(excluded, crate::secret::fill_bytes)
    }

    pub(crate) fn generate_with(
        excluded: &HashSet<Mac>,
        mut fill: impl FnMut(&mut [u8]) -> io::Result<()>,
    ) -> Result<Self> {
        let mut macs = [[0; 6]; bpf::MAX_RAW_WAN_MACS];
        let mut used = 0;
        for _ in 0..1024 {
            let mut mac = [0; 6];
            fill(&mut mac)?;
            mac[0] = (mac[0] & 0xfe) | 0x02;
            if !valid_mac(mac) || excluded.contains(&mac) || macs[..used].contains(&mac) {
                continue;
            }
            macs[used] = mac;
            used += 1;
            if used == macs.len() {
                return Ok(Self { macs });
            }
        }
        Err(errf!("could not allocate unique WAN MAC addresses"))
    }

    pub fn macs(&self) -> &[Mac; bpf::MAX_RAW_WAN_MACS] {
        &self.macs
    }
}

fn valid_mac(mac: Mac) -> bool {
    mac != [0; 6] && mac[0] & 1 == 0
}

fn socket(domain: i32, kind: i32, protocol: i32) -> io::Result<OwnedFd> {
    // SAFETY: socket takes only integer parameters.
    let fd = unsafe { libc::socket(domain, kind, protocol) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: socket returned a new descriptor with no other owner.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn control_socket() -> io::Result<OwnedFd> {
    socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0)
}

fn ifreq(name: &str) -> io::Result<libc::ifreq> {
    if name.len() >= libc::IFNAMSIZ || name.as_bytes().contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // SAFETY: ifreq consists of a byte array and a union that admits all zeros.
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    for (out, byte) in req.ifr_name.iter_mut().zip(name.bytes()) {
        *out = byte as libc::c_char;
    }
    Ok(req)
}

fn link_ioctl(fd: &OwnedFd, name: &str, request: libc::c_ulong) -> io::Result<libc::ifreq> {
    let mut req = ifreq(name)?;
    // SAFETY: the SIOCGIF* calls below write only the supplied live ifreq.
    if unsafe { libc::ioctl(fd.as_raw_fd(), request as _, &mut req) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(req)
}

fn ifindex(fd: &OwnedFd, name: &str) -> io::Result<i32> {
    let req = link_ioctl(fd, name, libc::SIOCGIFINDEX)?;
    // SAFETY: SIOCGIFINDEX initialized the index member.
    Ok(unsafe { req.ifr_ifru.ifru_ifindex })
}

fn ethernet_mac(fd: &OwnedFd, name: &str) -> Result<Mac> {
    let req = link_ioctl(fd, name, libc::SIOCGIFHWADDR)?;
    // SAFETY: SIOCGIFHWADDR initialized the hardware address member.
    let addr = unsafe { req.ifr_ifru.ifru_hwaddr };
    let mac = std::array::from_fn(|i| addr.sa_data[i] as u8);
    if addr.sa_family != libc::ARPHRD_ETHER || !valid_mac(mac) {
        return Err(errf!("{name} has no valid unicast Ethernet address"));
    }
    Ok(mac)
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct FdbEntry {
    mac_addr: Mac,
    port_no: u8,
    is_local: u8,
    ageing_timer_value: u32,
    port_hi: u8,
    pad0: u8,
    unused: u16,
}

const _: () = assert!(size_of::<FdbEntry>() == 16);

fn fdb_batch(fd: &OwnedFd, bridge: &str, buf: &mut [FdbEntry], offset: usize) -> io::Result<usize> {
    const SIOCDEVPRIVATE: libc::c_ulong = 0x89f0;
    const BRCTL_GET_FDB_ENTRIES: libc::c_ulong = 18;
    let mut req = ifreq(bridge)?;
    let mut args = [
        BRCTL_GET_FDB_ENTRIES,
        buf.as_mut_ptr() as libc::c_ulong,
        buf.len() as libc::c_ulong,
        offset as libc::c_ulong,
    ];
    req.ifr_ifru.ifru_data = args.as_mut_ptr().cast();
    // SAFETY: req points to four native unsigned longs. The output slice holds
    // exactly args[2] kernel FDB records and both allocations outlive ioctl.
    let n = unsafe { libc::ioctl(fd.as_raw_fd(), SIOCDEVPRIVATE as _, &mut req) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    if n as usize > buf.len() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(n as usize)
}

fn bridge_ifindices(fd: &OwnedFd) -> io::Result<Option<Vec<i32>>> {
    const SIOCGIFBR: libc::c_ulong = 0x8940;
    const BRCTL_GET_BRIDGES: libc::c_ulong = 1;
    enumerate_bridges(|indices| {
        let mut args = [
            BRCTL_GET_BRIDGES,
            indices.as_mut_ptr() as libc::c_ulong,
            indices.len() as libc::c_ulong,
        ];
        // SAFETY: args holds three native unsigned longs. The output slice
        // remains writable for args[2] interface indices until ioctl returns.
        let n = unsafe { libc::ioctl(fd.as_raw_fd(), SIOCGIFBR as _, args.as_mut_ptr()) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(n as usize)
    })
}

fn enumerate_bridges(
    mut query: impl FnMut(&mut [libc::c_int]) -> io::Result<usize>,
) -> io::Result<Option<Vec<i32>>> {
    // BRCTL_GET_BRIDGES rejects buffers of 2048 indices or more.
    const MAX_INDICES: usize = 2047;
    let mut cap = 64;
    loop {
        let mut indices = vec![0; cap];
        let n = match query(&mut indices) {
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(libc::EOPNOTSUPP | libc::ENOSYS | libc::ENOPKG)
                ) =>
            {
                return Ok(None)
            }
            result => result?,
        };
        if n > cap {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if n < cap {
            indices.truncate(n);
            return Ok(Some(indices));
        }
        if cap == MAX_INDICES {
            return Err(crate::secret::io_other("bridge enumeration exceeded limit"));
        }
        cap = (cap * 2).min(MAX_INDICES);
    }
}

fn classify_bridge_interface(
    fd: &OwnedFd,
    iface: &str,
    iface_ifindex: i32,
    link_info_kind: Option<&str>,
) -> io::Result<bool> {
    let bridges = if link_info_kind.is_none() {
        bridge_ifindices(fd)
    } else {
        Ok(None)
    };
    classify_bridge_with(
        iface,
        iface_ifindex,
        link_info_kind,
        bridges,
        Path::new(SYSFS_NET),
    )
}

fn classify_bridge_with(
    iface: &str,
    iface_ifindex: i32,
    link_info_kind: Option<&str>,
    bridges: io::Result<Option<Vec<i32>>>,
    sysfs_dir: &Path,
) -> io::Result<bool> {
    if let Some(kind) = link_info_kind {
        return Ok(kind == "bridge");
    }
    if let Some(indices) = bridges? {
        return Ok(indices.contains(&iface_ifindex));
    }
    if validate_iface_name(iface).is_ok() {
        let dir = sysfs_dir.join(iface);
        match dir.join("bridge").metadata() {
            Ok(meta) if meta.is_dir() => return Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound && dir.is_dir() => return Ok(false),
            _ => {}
        }
    }
    let message = format!("cannot verify whether {iface} is a bridge");
    Err(crate::secret::io_other(message))
}

pub fn is_bridge_interface(iface: &str, link_info_kind: Option<&str>) -> bool {
    if validate_iface_name(iface).is_err() {
        return false;
    }
    if let Some(kind) = link_info_kind {
        return kind == "bridge";
    }
    // A caller with only a boolean result must reject an indeterminate raw port.
    let Ok(fd) = control_socket() else {
        return true;
    };
    match ifindex(&fd, iface) {
        Ok(index) => classify_bridge_interface(&fd, iface, index, None).unwrap_or(true),
        Err(e) => !matches!(e.raw_os_error(), Some(libc::ENODEV | libc::ENXIO)),
    }
}

fn check_cancel(cancel: Option<&AtomicBool>) -> io::Result<()> {
    if cancel.is_some_and(|flag| flag.load(Ordering::Acquire)) {
        return Err(io::ErrorKind::Interrupted.into());
    }
    Ok(())
}

fn read_fdb_ioctl(
    fd: &OwnedFd,
    bridge: &Link,
    cancel: Option<&AtomicBool>,
) -> io::Result<Vec<Mac>> {
    let mut entries = Vec::new();
    let mut buf = [FdbEntry::default(); 128];
    while entries.len() < FDB_LIMIT {
        check_cancel(cancel)?;
        if ifindex(fd, &bridge.name)? != bridge.index {
            return Err(io::Error::from_raw_os_error(libc::ENODEV));
        }
        let n = fdb_batch(fd, &bridge.name, &mut buf, entries.len())?;
        entries.extend(buf[..n].iter().map(|entry| entry.mac_addr));
        if n < buf.len() {
            break;
        }
    }
    Ok(entries)
}

// Netlink headers and attributes are native-endian and padded to four bytes.
// Read from byte slices because the datagram itself can be unaligned.
const HEADER: usize = 16;
const LINK_HEADER: usize = 16;
const NEIGH_HEADER: usize = 12;

fn invalid_dump() -> io::Error {
    crate::secret::io_error(io::ErrorKind::InvalidData, "invalid netlink dump")
}

fn bytes<const N: usize>(data: &[u8]) -> io::Result<[u8; N]> {
    data.first_chunk().copied().ok_or_else(invalid_dump)
}

fn take_record<'a>(input: &mut &'a [u8], len: usize, header: usize) -> io::Result<&'a [u8]> {
    let body = input.get(header..len).ok_or_else(invalid_dump)?;
    *input = &input[len.next_multiple_of(4).min(input.len())..];
    Ok(body)
}

fn attributes(
    mut input: &[u8],
    mut visit: impl FnMut(u16, &[u8]) -> io::Result<()>,
) -> io::Result<()> {
    while !input.is_empty() {
        let len = u16::from_ne_bytes(bytes(input)?) as usize;
        let kind = u16::from_ne_bytes(bytes(&input[2..])?) & libc::NLA_TYPE_MASK as u16;
        visit(kind, take_record(&mut input, len, 4)?)?;
    }
    Ok(())
}

fn start_dump(request: u16, family: i32) -> io::Result<OwnedFd> {
    let fd = socket(
        libc::AF_NETLINK,
        libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
        libc::NETLINK_ROUTE,
    )?;
    let mut msg = [0u8; HEADER + LINK_HEADER];
    msg[HEADER] = family as u8;
    let len = if request == libc::RTM_GETNEIGH {
        HEADER + NEIGH_HEADER
    } else {
        HEADER + LINK_HEADER
    };
    msg[..4].copy_from_slice(&(len as u32).to_ne_bytes());
    msg[4..6].copy_from_slice(&request.to_ne_bytes());
    msg[6..8].copy_from_slice(&((libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16).to_ne_bytes());
    msg[8..12].copy_from_slice(&1u32.to_ne_bytes());
    // SAFETY: msg contains len initialized bytes. The default netlink destination is the kernel.
    let n = unsafe { libc::send(fd.as_raw_fd(), msg.as_ptr().cast(), len, 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    if n as usize != len {
        return Err(io::ErrorKind::WriteZero.into());
    }
    Ok(fd)
}

fn remaining(deadline: Instant, cancel: Option<&AtomicBool>) -> io::Result<Duration> {
    check_cancel(cancel)?;
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(left)
}

fn recv_dump(
    fd: RawFd,
    buf: &mut [u8],
    deadline: Instant,
    cancel: Option<&AtomicBool>,
) -> io::Result<usize> {
    let mut pollfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        let ms = remaining(deadline, cancel)?
            .as_nanos()
            .div_ceil(1_000_000)
            .min(50);
        // SAFETY: pollfd is writable for one poll record and fd is live.
        let ready = unsafe { libc::poll(&mut pollfd, 1, ms as i32) };
        if ready == 0 {
            continue;
        }
        if ready > 0 {
            remaining(deadline, cancel)?;
            // SAFETY: sockaddr_nl contains only integer fields, all zero is valid.
            let mut source: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            let mut len = size_of::<libc::sockaddr_nl>() as libc::socklen_t;
            // SAFETY: both output buffers are writable for the passed sizes.
            // MSG_TRUNC may report a larger size, checked before slicing.
            let n = unsafe {
                libc::recvfrom(
                    fd,
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    libc::MSG_TRUNC | libc::MSG_DONTWAIT,
                    (&raw mut source).cast(),
                    &mut len,
                )
            };
            if n >= 0 {
                if n == 0 || n as usize > buf.len() || source.nl_pid != 0 {
                    return Err(invalid_dump());
                }
                return Ok(n as usize);
            }
        }
        let e = io::Error::last_os_error();
        if !matches!(
            e.kind(),
            io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
        ) {
            return Err(e);
        }
    }
}

fn netlink_dump<T: Default>(
    deadline: Instant,
    cancel: Option<&AtomicBool>,
    mut start: impl FnMut() -> io::Result<OwnedFd>,
    mut visit: impl FnMut(&mut T, u16, &[u8]) -> io::Result<()>,
) -> io::Result<T> {
    let mut buf = vec![0; 65536];
    // A fresh socket and accumulator discard every part of an interrupted dump.
    'attempt: for _ in 0..=3 {
        remaining(deadline, cancel)?;
        let fd = start()?;
        let mut result = T::default();
        loop {
            let n = recv_dump(fd.as_raw_fd(), &mut buf, deadline, cancel)?;
            let mut input = &buf[..n];
            while !input.is_empty() {
                let header = bytes::<HEADER>(input)?;
                let len = u32::from_ne_bytes(bytes(&header)?) as usize;
                let kind = u16::from_ne_bytes(bytes(&header[4..])?);
                let flags = u16::from_ne_bytes(bytes(&header[6..])?);
                let body = take_record(&mut input, len, HEADER)?;
                if u32::from_ne_bytes(bytes(&header[8..])?) != 1 {
                    return Err(invalid_dump());
                }
                if flags & libc::NLM_F_DUMP_INTR as u16 != 0 {
                    continue 'attempt;
                }
                match i32::from(kind) {
                    libc::NLMSG_DONE | libc::NLMSG_ERROR => {
                        if !body.is_empty() || i32::from(kind) == libc::NLMSG_ERROR {
                            let status = i32::from_ne_bytes(bytes(body)?);
                            if status != 0 {
                                return Err(io::Error::from_raw_os_error(status.saturating_neg()));
                            }
                        }
                        if i32::from(kind) == libc::NLMSG_DONE {
                            remaining(deadline, cancel)?;
                            return Ok(result);
                        }
                    }
                    libc::NLMSG_NOOP => {}
                    _ => visit(&mut result, kind, body)?,
                }
            }
        }
    }
    Err(crate::secret::io_other(
        "netlink dump interrupted after three retries",
    ))
}

#[derive(Default)]
struct Link {
    index: i32,
    name: String,
    mac: Option<Mac>,
    master: Option<i32>,
    kind: Option<String>,
}

impl Link {
    fn master_index(&self, bridge_masters: &HashMap<i32, i32>) -> Option<i32> {
        // Older kernels report bridge membership only in the AF_BRIDGE dump.
        self.master
            .or_else(|| bridge_masters.get(&self.index).copied())
    }
}

fn link_text(value: &[u8]) -> io::Result<String> {
    let name = value.strip_suffix(&[0]).ok_or_else(invalid_dump)?;
    Ok(String::from_utf8_lossy(name).into_owned())
}

fn links(deadline: Instant, cancel: Option<&AtomicBool>) -> io::Result<Vec<Link>> {
    netlink_dump(
        deadline,
        cancel,
        || start_dump(libc::RTM_GETLINK, libc::AF_UNSPEC),
        |links: &mut Vec<Link>, kind, body| {
            if kind != libc::RTM_NEWLINK || body.len() < LINK_HEADER {
                return Err(invalid_dump());
            }
            let mut link = Link {
                index: i32::from_ne_bytes(bytes(&body[4..])?),
                ..Link::default()
            };
            attributes(&body[LINK_HEADER..], |tag, value| {
                match tag {
                    libc::IFLA_IFNAME => link.name = link_text(value)?,
                    libc::IFLA_ADDRESS => link.mac = value.try_into().ok(),
                    libc::IFLA_MASTER => link.master = Some(i32::from_ne_bytes(bytes(value)?)),
                    libc::IFLA_LINKINFO => attributes(value, |key, data| {
                        if key == libc::IFLA_INFO_KIND {
                            link.kind = Some(link_text(data)?);
                        }
                        Ok(())
                    })?,
                    _ => {}
                }
                Ok(())
            })?;
            let hardware = u16::from_ne_bytes(bytes(&body[2..])?);
            if link.name.is_empty() || (hardware == libc::ARPHRD_ETHER && link.mac.is_none()) {
                return Err(invalid_dump());
            }
            links.push(link);
            Ok(())
        },
    )
}

fn collect_bridge_master(
    masters: &mut HashMap<i32, i32>,
    kind: u16,
    body: &[u8],
) -> io::Result<()> {
    if kind != libc::RTM_NEWLINK || body.len() < LINK_HEADER {
        return Err(invalid_dump());
    }
    let index = i32::from_ne_bytes(bytes(&body[4..])?);
    attributes(&body[LINK_HEADER..], |tag, value| {
        if tag == libc::IFLA_MASTER {
            let master = i32::from_ne_bytes(bytes(value)?);
            if masters
                .insert(index, master)
                .is_some_and(|old| old != master)
            {
                return Err(invalid_dump());
            }
        }
        Ok(())
    })
}

fn bridge_masters(deadline: Instant, cancel: Option<&AtomicBool>) -> io::Result<HashMap<i32, i32>> {
    match netlink_dump(
        deadline,
        cancel,
        || start_dump(libc::RTM_GETLINK, libc::AF_BRIDGE),
        collect_bridge_master,
    ) {
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(libc::EOPNOTSUPP | libc::EAFNOSUPPORT)
            ) =>
        {
            remaining(deadline, cancel)?;
            Ok(HashMap::new())
        }
        result => result,
    }
}

fn collect_fdb_entry(
    (entries, saw_bridge): &mut (Vec<Mac>, bool),
    kind: u16,
    body: &[u8],
    bridge: i32,
    ports: &HashSet<i32>,
) -> io::Result<()> {
    // libc exposes NDA_MASTER only on some Linux targets.
    const NDA_MASTER: u16 = 9;
    if kind != libc::RTM_NEWNEIGH || body.len() < NEIGH_HEADER {
        return Err(invalid_dump());
    }
    if body[0] != libc::AF_BRIDGE as u8 {
        return Ok(());
    }
    *saw_bridge = true;
    if entries.len() >= FDB_LIMIT {
        return Ok(());
    }
    let index = i32::from_ne_bytes(bytes(&body[4..])?);
    let mut matches = index == bridge || ports.contains(&index);
    let mut mac = None;
    attributes(&body[NEIGH_HEADER..], |tag, value| {
        match tag {
            libc::NDA_LLADDR => mac = Mac::try_from(value).ok(),
            NDA_MASTER => matches |= i32::from_ne_bytes(bytes(value)?) == bridge,
            _ => {}
        }
        Ok(())
    })?;
    if let Some(mac) = mac.filter(|_| matches) {
        entries.push(mac);
    }
    Ok(())
}

fn read_fdb_netlink(
    bridge: i32,
    links: &[Link],
    bridge_masters: &HashMap<i32, i32>,
    cancel: Option<&AtomicBool>,
) -> io::Result<(Vec<Mac>, bool)> {
    let ports = links
        .iter()
        .filter(|l| l.master_index(bridge_masters) == Some(bridge))
        .map(|l| l.index)
        .collect();
    netlink_dump(
        Instant::now() + DUMP_TIMEOUT,
        cancel,
        || start_dump(libc::RTM_GETNEIGH, libc::AF_BRIDGE),
        |snapshot, kind, body| collect_fdb_entry(snapshot, kind, body, bridge, &ports),
    )
}

fn fdb_fallback(ioctl_err: io::Error, snapshot: (Vec<Mac>, bool)) -> io::Result<Vec<Mac>> {
    let (entries, saw_bridge) = snapshot;
    if !saw_bridge {
        return Err(crate::secret::io_other(format!(
            "ioctl failed ({ioctl_err}), FDB snapshot could not be verified by netlink"
        )));
    }
    Ok(entries)
}

pub struct RawStartupDiscovery {
    pub iface_mac: Mac,
    pub master_bridge: Option<String>,
    pub excluded: HashSet<Mac>,
    pub fdb_count: usize,
}

fn find_link<'a>(links: &'a [Link], iface: &str) -> Result<&'a Link> {
    links
        .iter()
        .find(|link| link.name == iface)
        .ok_or_else(|| errf!("interface {iface} missing from link dump"))
}

fn read_sysfs_master(sysfs_dir: &Path, iface: &str) -> io::Result<Option<String>> {
    let target = match std::fs::read_link(sysfs_dir.join(iface).join("master")) {
        Ok(target) => target,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let Some(name) = target.file_name().and_then(|n| n.to_str()) else {
        let message = "invalid sysfs master symlink";
        return Err(crate::secret::io_error(io::ErrorKind::InvalidData, message));
    };
    Ok(Some(name.to_owned()))
}

fn resolve_master<'a>(
    links: &'a [Link],
    port: &Link,
    bridge_masters: &HashMap<i32, i32>,
    sysfs_dir: &Path,
    explicit_bridge: Option<&str>,
) -> Result<Option<&'a str>> {
    let iface = &port.name;
    let check_bridge = |actual: &str| -> Result<()> {
        if let Some(br) = explicit_bridge {
            if actual != br {
                return Err(errf!("{iface} belongs to {actual}, not {br}"));
            }
        }
        Ok(())
    };
    let master = if let Some(index) = port.master_index(bridge_masters) {
        let link = links
            .iter()
            .find(|l| l.index == index)
            .ok_or_else(|| errf!("missing master of {iface}"))?;
        if !link.mac.is_some_and(valid_mac) {
            return Err(errf!("missing master MAC for {iface}"));
        }
        check_bridge(&link.name)?;
        link
    } else if let Some(name) = read_sysfs_master(sysfs_dir, iface)? {
        check_bridge(&name)?;
        find_link(links, &name)
            .map_err(|_| errf!("master {name} of {iface} missing from link dump"))?
    } else {
        return Ok(None);
    };
    Ok(Some(&master.name))
}

pub fn discover_raw_exclusions(
    iface: &str,
    explicit_bridge: Option<&str>,
    cancel: Option<&AtomicBool>,
) -> Result<RawStartupDiscovery> {
    validate_iface_name(iface)?;
    if let Some(br) = explicit_bridge {
        validate_iface_name(br)?;
    }
    check_cancel(cancel)?;
    let fd = control_socket()?;
    let iface_mac = ethernet_mac(&fd, iface)?;
    let deadline = Instant::now() + DUMP_TIMEOUT;
    let links = links(deadline, cancel)?;
    let port = find_link(&links, iface)?;
    if classify_bridge_interface(&fd, iface, port.index, port.kind.as_deref())? {
        return Err(errf!("raw interface {iface} is a bridge"));
    }
    let masters = if port.master.is_none() {
        bridge_masters(deadline, cancel)?
    } else {
        HashMap::new()
    };
    let sysfs = Path::new(SYSFS_NET);
    let master = resolve_master(&links, port, &masters, sysfs, explicit_bridge)?;
    // Include the master's MAC even when it belongs to a bond or VRF.
    let mut excluded: HashSet<_> = links.iter().filter_map(|l| l.mac).collect();
    excluded.insert(iface_mac);

    let bridge = if let Some(br) = explicit_bridge {
        let link = find_link(&links, br)?;
        if !classify_bridge_interface(&fd, br, link.index, link.kind.as_deref())? {
            return Err(errf!("{br} is not a bridge"));
        }
        excluded.insert(ethernet_mac(&fd, br)?);
        Some(link)
    } else {
        let mut bridge = None;
        for name in master.into_iter().chain(["br0"]) {
            let Ok(link) = find_link(&links, name) else {
                continue;
            };
            if classify_bridge_interface(&fd, name, link.index, link.kind.as_deref())? {
                bridge = Some(link);
                break;
            }
        }
        bridge
    };

    let mut fdb_count = 0;
    if let Some(link) = bridge {
        let br = &link.name;
        let snapshot = read_fdb_ioctl(&fd, link, cancel).or_else(|ioctl_err| {
            let snapshot = read_fdb_netlink(link.index, &links, &masters, cancel)?;
            fdb_fallback(ioctl_err, snapshot)
        });
        check_cancel(cancel)?;
        match snapshot {
            Ok(entries) => {
                fdb_count = entries.len();
                if fdb_count == FDB_LIMIT {
                    crate::elog!("warning: {br} FDB snapshot truncated at {FDB_LIMIT} entries");
                }
                excluded.extend(entries);
            }
            Err(e) => crate::elog!("warning: cannot read {br} FDB: {e}"),
        }
    }
    Ok(RawStartupDiscovery {
        iface_mac,
        master_bridge: bridge.map(|link| link.name.clone()),
        excluded,
        fdb_count,
    })
}

#[derive(Debug, PartialEq, Eq)]
pub enum ReadOutcome {
    Frame,
    Shutdown,
}

#[derive(Debug, PartialEq, Eq)]
pub enum TryTxOutcome {
    Sent,
    WouldBlock,
    Dropped,
}

#[derive(Default)]
struct Drops {
    truncated: AtomicUsize,
    oversized: AtomicUsize,
    short: AtomicUsize,
    outgoing: AtomicUsize,
    enobufs: AtomicUsize,
    tx: AtomicUsize,
}

#[cfg(test)]
static AFTER_LINK_ERROR: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>> =
    std::sync::Mutex::new(None);

#[derive(Clone, Copy, PartialEq, Eq)]
enum LinkState {
    Up,
    Down,
    Fatal,
}

pub struct RawPacket {
    fd: AsyncFd<OwnedFd>,
    // Aborted relays may retain the packet socket until their next poll.
    firewall: Option<Arc<super::EbtablesGuard>>,
    iface_lock: Option<Arc<super::RawIfaceLock>>,
    iface: String,
    ifindex: i32,
    iface_mac: Mac,
    iface_mtu: usize,
    // Both directions consume the same socket error. Hold this lock through
    // the syscall and any resulting name and index checks.
    link: Mutex<LinkState>,
    link_changed: Notify,
    drops: Drops,
}

fn register_socket(fd: OwnedFd) -> io::Result<AsyncFd<OwnedFd>> {
    let interest = Interest::READABLE | Interest::WRITABLE | Interest::ERROR;
    // SAFETY: OwnedFd keeps the same nonblocking descriptor open until AsyncFd deregisters it.
    unsafe { AsyncFd::register_with_interest(fd, interest) }.map_err(io::Error::from)
}

fn packet_socket() -> io::Result<OwnedFd> {
    let flags = libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
    match socket(libc::AF_PACKET, flags, 0) {
        Err(e) if e.raw_os_error() == Some(libc::EINVAL) => {
            let fd = socket(libc::AF_PACKET, libc::SOCK_RAW, 0)?;
            for (op, value) in [
                (libc::F_SETFL, libc::O_NONBLOCK),
                (libc::F_SETFD, libc::FD_CLOEXEC),
            ] {
                // SAFETY: both commands take an integer flag on a live descriptor.
                if unsafe { libc::fcntl(fd.as_raw_fd(), op, value) } < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(fd)
        }
        result => result,
    }
}

fn attach_filter(fd: RawFd, macs: &[Mac]) -> Result<()> {
    let code = bpf::build_pppoe_filter(macs)?;
    let program = libc::sock_fprog {
        len: u16::try_from(code.len())?,
        filter: bpf::as_libc_slice(&code).as_ptr().cast_mut(),
    };
    // SAFETY: setsockopt copies the program and its len live instructions without modifying them.
    if unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            (&raw const program).cast(),
            size_of::<libc::sock_fprog>() as _,
        )
    } < 0
    {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

fn packet_addr(index: i32, protocol: u16) -> libc::sockaddr_ll {
    libc::sockaddr_ll {
        sll_family: libc::AF_PACKET as _,
        sll_protocol: protocol.to_be(),
        sll_ifindex: index,
        sll_hatype: 0,
        sll_pkttype: 0,
        sll_halen: 0,
        sll_addr: [0; 8],
    }
}

fn bound_ifindex(fd: RawFd) -> io::Result<i32> {
    let mut addr = packet_addr(0, 0);
    let mut len = size_of::<libc::sockaddr_ll>() as libc::socklen_t;
    // SAFETY: addr is writable for len bytes and len is a live in/out parameter.
    if unsafe { libc::getsockname(fd, (&raw mut addr).cast(), &mut len) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(addr.sll_ifindex)
}

fn bind_and_drain(fd: RawFd, index: i32) -> io::Result<bool> {
    let addr = packet_addr(index, libc::ETH_P_ALL as u16);
    // SAFETY: addr is an initialized packet address of the passed size.
    if unsafe {
        libc::bind(
            fd,
            (&raw const addr).cast(),
            size_of::<libc::sockaddr_ll>() as _,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut byte = 0u8;
    for _ in 0..64 {
        // SAFETY: byte is writable for one byte. recv consumes the whole datagram.
        if unsafe { libc::recv(fd, (&raw mut byte).cast(), 1, libc::MSG_DONTWAIT) } < 0 {
            let e = io::Error::last_os_error();
            match e.kind() {
                io::ErrorKind::WouldBlock => break,
                io::ErrorKind::Interrupted => continue,
                _ if e.raw_os_error() == Some(libc::ENETDOWN) => return Ok(true),
                _ => return Err(e),
            }
        }
    }
    Ok(false)
}

fn is_link_error(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::ENETDOWN | libc::ENETUNREACH | libc::EHOSTDOWN)
    )
}

fn recv_packet(fd: RawFd, buf: &mut [u8]) -> io::Result<(usize, u8)> {
    let mut addr = packet_addr(0, 0);
    let mut len = size_of::<libc::sockaddr_ll>() as libc::socklen_t;
    // SAFETY: buf and addr are writable for their supplied lengths. MSG_TRUNC
    // returns the wire length, checked against buf.len() before use.
    let n = unsafe {
        libc::recvfrom(
            fd,
            buf.as_mut_ptr().cast(),
            buf.len(),
            libc::MSG_TRUNC,
            (&raw mut addr).cast(),
            &mut len,
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((n as usize, addr.sll_pkttype))
}

impl RawPacket {
    pub(crate) fn retain_guards(
        &mut self,
        firewall: Option<Arc<super::EbtablesGuard>>,
        lock: Arc<super::RawIfaceLock>,
    ) {
        self.firewall = firewall;
        self.iface_lock = Some(lock);
    }

    #[cfg(test)]
    pub(crate) fn test_socket(fd: OwnedFd, iface_mac: Mac, iface_mtu: usize) -> Result<Self> {
        attach_filter(fd.as_raw_fd(), &[])?;
        Ok(Self {
            fd: register_socket(fd)?,
            firewall: None,
            iface_lock: None,
            iface: String::new(),
            ifindex: 0,
            iface_mac,
            iface_mtu,
            link: Mutex::new(LinkState::Up),
            link_changed: Notify::new(),
            drops: Drops::default(),
        })
    }

    pub fn open(iface: &str) -> Result<Self> {
        Self::open_with_cancel(iface, None)
    }

    pub fn open_with_cancel(iface: &str, cancel: Option<&AtomicBool>) -> Result<Self> {
        check_cancel(cancel)?;
        validate_iface_name(iface)?;
        let links = links(Instant::now() + DUMP_TIMEOUT, cancel)?;
        let link = find_link(&links, iface)?;
        let control = control_socket()?;
        if classify_bridge_interface(&control, iface, link.index, link.kind.as_deref())? {
            return Err(errf!("raw interface {iface} is a bridge"));
        }

        let index = ifindex(&control, iface)?;
        if index != link.index {
            return Err(errf!("interface {iface} changed during open"));
        }
        let iface_mac = ethernet_mac(&control, iface)?;
        let req = link_ioctl(&control, iface, libc::SIOCGIFMTU)?;
        // SAFETY: SIOCGIFMTU initialized the MTU member.
        let mtu = unsafe { req.ifr_ifru.ifru_mtu };
        drop(control);
        if mtu < 68 {
            return Err(errf!("{iface} MTU {mtu} is below 68"));
        }
        if mtu < 1500 {
            crate::elog!("warning: {iface} MTU {mtu} is below 1500");
        }
        check_cancel(cancel)?;
        let fd = packet_socket()?;
        attach_filter(fd.as_raw_fd(), &[])?;
        let down = bind_and_drain(fd.as_raw_fd(), index)?;
        let raw = Self {
            fd: register_socket(fd)?,
            firewall: None,
            iface_lock: None,
            iface: iface.to_owned(),
            ifindex: index,
            iface_mac,
            iface_mtu: mtu as usize,
            link: Mutex::new(if down { LinkState::Down } else { LinkState::Up }),
            link_changed: Notify::new(),
            drops: Drops::default(),
        };
        raw.refresh_link_state(&mut *raw.link_state()?)?;
        Ok(raw)
    }

    pub fn raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    fn verify_bound_link(&self) -> io::Result<()> {
        if bound_ifindex(self.raw_fd())? != self.ifindex {
            return Err(io::Error::from_raw_os_error(libc::ENODEV));
        }
        Ok(())
    }

    fn link_state(&self) -> io::Result<MutexGuard<'_, LinkState>> {
        let link = self
            .link
            .lock()
            .map_err(|_| crate::secret::io_other("link state poisoned"))?;
        if *link == LinkState::Fatal {
            return Err(io::Error::from_raw_os_error(libc::ENODEV));
        }
        Ok(link)
    }

    fn refresh_link_state(&self, state: &mut LinkState) -> io::Result<()> {
        match self.check_link() {
            Ok(current) => {
                *state = current;
                Ok(())
            }
            Err(e) => {
                *state = LinkState::Fatal;
                self.link_changed.notify_one();
                Err(e)
            }
        }
    }

    fn check_link(&self) -> io::Result<LinkState> {
        self.verify_bound_link()?;
        let mut buf = [0; libc::IFNAMSIZ];
        // SAFETY: buf holds IFNAMSIZ writable characters for the current name.
        let name = unsafe { libc::if_indextoname(self.ifindex as libc::c_uint, buf.as_mut_ptr()) };
        if name.is_null() {
            return Err(io::Error::from_raw_os_error(libc::ENODEV));
        }
        // SAFETY: if_indextoname returned a NUL-terminated name in buf.
        let name = unsafe { std::ffi::CStr::from_ptr(name) };
        // The firewall rules and interface lock follow the configured name.
        if name.to_bytes() != self.iface.as_bytes() {
            return Err(io::Error::from_raw_os_error(libc::ENODEV));
        }
        let control = control_socket()?;
        let name = self.iface.as_str();
        if ifindex(&control, name)? != self.ifindex {
            return Err(io::Error::from_raw_os_error(libc::ENODEV));
        }
        let req = match link_ioctl(&control, name, libc::SIOCGIFFLAGS) {
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENODEV | libc::ENXIO)) => {
                return Err(io::Error::from_raw_os_error(libc::ENODEV));
            }
            result => result?,
        };
        // SAFETY: SIOCGIFFLAGS initialized the flags member.
        let flags = unsafe { req.ifr_ifru.ifru_flags };
        let is_up = flags & libc::IFF_UP as i16 != 0;
        Ok(if is_up {
            LinkState::Up
        } else {
            LinkState::Down
        })
    }

    pub fn iface_mac(&self) -> Mac {
        self.iface_mac
    }

    pub fn iface_mtu(&self) -> usize {
        self.iface_mtu
    }

    pub fn max_frame_len(&self) -> usize {
        (self.iface_mtu + 14).min(2048)
    }

    pub fn rx_buf_cap(&self) -> usize {
        self.max_frame_len() + 64
    }

    pub fn update_filter(&self, wan_macs: &[Mac]) -> Result<()> {
        attach_filter(self.raw_fd(), wan_macs)
    }

    pub async fn read_frame_into(
        &self,
        buf: &mut Vec<u8>,
        shutdown: &mut watch::Receiver<bool>,
    ) -> Result<ReadOutcome> {
        let cap = self.rx_buf_cap();
        if buf.capacity() != cap {
            *buf = Vec::with_capacity(cap);
        }
        buf.clear();
        buf.resize(cap, 0);
        let mut batch = crate::tasks::ReceiveBatch::default();
        loop {
            batch.step().await;
            if *shutdown.borrow() {
                return Ok(ReadOutcome::Shutdown);
            }
            let down = *self.link_state()? == LinkState::Down;
            let mut guard = tokio::select! {
                biased;
                _ = shutdown.wait_for(|&s| s) => return Ok(ReadOutcome::Shutdown),
                _ = self.link_changed.notified() => continue,
                // Deletion and idle recovery can both leave a down socket silent.
                _ = async { tokio::time::sleep(Duration::from_millis(250)).await },
                    if down => {
                    self.refresh_link_state(&mut *self.link_state()?)?;
                    continue;
                }
                // Link loss can signal EPOLLERR without EPOLLIN.
                ready = self.fd.ready(Interest::READABLE | Interest::ERROR) => ready?,
            };
            let error = {
                let mut state = self.link_state()?;
                let Ok(packet) = guard.try_io(|inner| recv_packet(inner.as_raw_fd(), buf)) else {
                    continue;
                };
                // recvfrom can consume the socket error without returning WouldBlock.
                let signalled = guard.ready().is_error();
                if signalled {
                    guard.clear_ready_matching(Ready::ERROR);
                }
                let link_error = packet.as_ref().is_err_and(is_link_error);
                #[cfg(test)]
                if link_error {
                    if let Some(hook) = AFTER_LINK_ERROR.lock().unwrap().take() {
                        hook();
                    }
                }
                if signalled || link_error || *state == LinkState::Down {
                    self.refresh_link_state(&mut state)?;
                }
                match packet {
                    Ok((n, kind)) => {
                        let counter = if n > buf.len() {
                            &self.drops.truncated
                        } else if n > self.max_frame_len() {
                            &self.drops.oversized
                        } else if n < 14 {
                            &self.drops.short
                        } else if kind == libc::PACKET_OUTGOING {
                            &self.drops.outgoing
                        } else {
                            buf.truncate(n);
                            return Ok(ReadOutcome::Frame);
                        };
                        counter.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => {
                        self.drops.enobufs.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    Err(e) if link_error => e,
                    Err(e) => {
                        *state = LinkState::Fatal;
                        return Err(e.into());
                    }
                }
            };
            if !down {
                crate::elog!("warning: interface {} unavailable: {error}", self.ifindex);
            }
            tokio::select! {
                biased;
                _ = shutdown.wait_for(|&s| s) => return Ok(ReadOutcome::Shutdown),
                _ = self.link_changed.notified() => {}
                _ = tokio::time::sleep(Duration::from_millis(100)) => {}
            }
            self.refresh_link_state(&mut *self.link_state()?)?;
        }
    }

    pub fn try_write_frame(&self, frame: &[u8]) -> Result<TryTxOutcome> {
        let mut state = self.link_state()?;
        if *state == LinkState::Down {
            self.refresh_link_state(&mut state)?;
            if *state == LinkState::Down {
                self.drops.tx.fetch_add(1, Ordering::Relaxed);
                return Ok(TryTxOutcome::Dropped);
            }
        }
        if !(14..=self.max_frame_len()).contains(&frame.len()) {
            self.drops.tx.fetch_add(1, Ordering::Relaxed);
            return Ok(TryTxOutcome::Dropped);
        }
        // send() selects the bound device atomically. Unregister invalidates po->ifindex,
        // so send() returns ENXIO even after index reuse. SOCK_RAW keeps the EtherType
        // in frame[12..14] intact.
        let result = self.fd.try_io(Interest::WRITABLE, |inner| {
            // SAFETY: frame is readable for its entire length and send retains no pointer.
            let n = unsafe { libc::send(inner.as_raw_fd(), frame.as_ptr().cast(), frame.len(), 0) };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(n as usize)
        });
        match result {
            Ok(n) if n == frame.len() => return Ok(TryTxOutcome::Sent),
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                return Ok(TryTxOutcome::WouldBlock)
            }
            Err(e) if is_link_error(&e) => {
                // send can consume the only link error before recvfrom sees it.
                self.refresh_link_state(&mut state)?;
                self.link_changed.notify_one();
            }
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOBUFS | libc::EMSGSIZE)) => {}
            Err(e) => {
                *state = LinkState::Fatal;
                self.link_changed.notify_one();
                return Err(e.into());
            }
        }
        self.drops.tx.fetch_add(1, Ordering::Relaxed);
        Ok(TryTxOutcome::Dropped)
    }

    pub async fn wait_writable(
        &self,
        cancel: &Notify,
        shutdown: &mut watch::Receiver<bool>,
        deadline: tokio::time::Instant,
    ) -> bool {
        if *shutdown.borrow() || tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::select! {
            biased;
            _ = shutdown.wait_for(|&s| s) => false,
            _ = cancel.notified() => false,
            _ = tokio::time::sleep_until(deadline) => false,
            res = self.fd.writable() => res.is_ok(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tap::netns_test::{self, BridgedVethTopology};
    use std::fs;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::symlink;
    use std::os::unix::net::UnixDatagram;
    use tokio::time::{sleep, timeout};

    #[test]
    fn validate_iface_name_rejects_invalid_and_wildcards() {
        for name in [
            "",
            ".",
            "..",
            "0123456789abcdef",
            "eth+",
            "eth+1",
            "a/b",
            "a b",
            "a\0b",
            "ñ",
        ] {
            assert!(validate_iface_name(name).is_err(), "{name:?}");
        }
        for name in ["wan0", "eth0.100", "br0", "veth-1_a:0", "0123456789abcde"] {
            validate_iface_name(name).unwrap();
        }
    }

    #[test]
    fn cancelled_open_returns_interrupted_before_discovery() {
        let cancel = AtomicBool::new(true);
        let Err(error) = RawPacket::open_with_cancel("wan0_veth", Some(&cancel)) else {
            panic!("cancelled open succeeded");
        };
        assert_eq!(
            error.downcast_ref::<io::Error>().unwrap().kind(),
            io::ErrorKind::Interrupted
        );
    }

    #[test]
    fn bridge_enumeration_requires_a_complete_result() {
        for errno in [libc::EOPNOTSUPP, libc::ENOSYS, libc::ENOPKG] {
            let result = enumerate_bridges(|_| Err(io::Error::from_raw_os_error(errno)));
            assert_eq!(result.unwrap(), None);
        }
        for errno in [libc::EPERM, libc::EINTR, libc::ENOMEM] {
            let result = enumerate_bridges(|_| Err(io::Error::from_raw_os_error(errno)));
            assert_eq!(result.unwrap_err().raw_os_error(), Some(errno));
        }
        assert_eq!(
            enumerate_bridges(|buf| Ok(buf.len() + 1))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        let mut sizes = Vec::new();
        let full = enumerate_bridges(|buf| {
            sizes.push(buf.len());
            Ok(buf.len())
        });
        assert_eq!(full.unwrap_err().kind(), io::ErrorKind::Other);
        assert_eq!(sizes, [64, 128, 256, 512, 1024, 2047]);
        let last = enumerate_bridges(|buf| Ok(buf.len().min(2046)));
        assert_eq!(last.unwrap().unwrap().len(), 2046);
        let bridges = enumerate_bridges(|buf| {
            if buf.len() == 64 {
                return Ok(64);
            }
            buf[..2].copy_from_slice(&[7, 42]);
            Ok(2)
        });
        assert_eq!(bridges.unwrap(), Some(vec![7, 42]));
        assert_eq!(enumerate_bridges(|_| Ok(0)).unwrap(), Some(vec![]));
    }

    struct Sysfs(std::path::PathBuf);

    impl Sysfs {
        fn new() -> io::Result<Self> {
            let root = std::env::temp_dir().join(crate::secret::generate()?);
            fs::create_dir(&root)?;
            Ok(Self(root))
        }
    }

    impl Drop for Sysfs {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn bridge_classification_requires_positive_evidence() -> io::Result<()> {
        let sysfs = Sysfs::new()?;
        let net = sysfs.0.join("net");
        let classify = |kind, bridges| classify_bridge_with("wan0", 3, kind, bridges, &net);
        let denied = || Err(io::Error::from_raw_os_error(libc::EPERM));
        assert!(classify(Some("bridge"), denied())?);
        assert!(!classify(Some("veth"), denied())?);
        assert!(classify(None, Ok(Some(vec![3])))?);
        assert!(!classify(None, Ok(Some(vec![4])))?);
        assert!(classify(None, Ok(None)).is_err());

        fs::create_dir(&net)?;
        assert!(classify(None, Ok(None)).is_err());
        let dir = net.join("wan0");
        fs::create_dir(&dir)?;
        assert!(!classify(None, Ok(None))?);
        let bridge = dir.join("bridge");
        fs::write(&bridge, [])?;
        assert!(classify(None, Ok(None)).is_err());
        fs::remove_file(&bridge)?;
        symlink("bridge", &bridge)?;
        assert!(classify(None, Ok(None)).is_err());
        fs::remove_file(&bridge)?;
        fs::create_dir(&bridge)?;
        assert!(classify(None, Ok(None))?);
        let error = classify(None, denied()).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EPERM));
        Ok(())
    }

    #[test]
    fn sysfs_master_errors_abort_discovery() -> Result<()> {
        let sysfs = Sysfs::new()?;
        let dir = sysfs.0.join("wan0");
        fs::create_dir(&dir)?;
        let master = dir.join("master");
        let links = ["wan0", "br0"].map(|name| Link {
            name: name.to_owned(),
            ..Link::default()
        });
        let masters = HashMap::new();
        let resolve = || resolve_master(&links, &links[0], &masters, &sysfs.0, None);
        let read = || read_sysfs_master(&sysfs.0, "wan0");
        assert_eq!(read()?, None);
        assert_eq!(resolve()?, None);

        fs::write(&master, [])?;
        assert_eq!(read().unwrap_err().raw_os_error(), Some(libc::EINVAL));
        let err = resolve().unwrap_err();
        assert_eq!(
            err.downcast_ref::<io::Error>().unwrap().raw_os_error(),
            Some(libc::EINVAL)
        );
        fs::remove_file(&master)?;
        for target in [b"../br\xff".as_slice(), b"/"] {
            symlink(std::ffi::OsStr::from_bytes(target), &master)?;
            assert_eq!(read().unwrap_err().kind(), io::ErrorKind::InvalidData);
            let err = resolve().unwrap_err();
            assert_eq!(
                err.downcast_ref::<io::Error>().unwrap().kind(),
                io::ErrorKind::InvalidData
            );
            fs::remove_file(&master)?;
        }
        symlink("../br0", &master)?;
        assert_eq!(read()?.as_deref(), Some("br0"));
        assert_eq!(resolve()?, Some("br0"));
        Ok(())
    }

    #[test]
    fn bridge_family_master_precedes_sysfs_and_explicit_bridge() -> Result<()> {
        let mut body = [0u8; LINK_HEADER + 8];
        body[0] = libc::AF_BRIDGE as u8;
        body[4..8].copy_from_slice(&3i32.to_ne_bytes());
        body[16..18].copy_from_slice(&8u16.to_ne_bytes());
        body[18..20].copy_from_slice(&libc::IFLA_MASTER.to_ne_bytes());
        body[20..].copy_from_slice(&5i32.to_ne_bytes());
        let mut masters = HashMap::new();
        collect_bridge_master(&mut masters, libc::RTM_NEWLINK, &body).unwrap();
        assert_eq!(masters.get(&3), Some(&5));

        let link = |index, name: &str| Link {
            index,
            name: name.to_owned(),
            mac: Some([2, 0, 0, 0, 0, index as u8]),
            ..Link::default()
        };
        let mut links = [link(3, "wan0"), link(5, "br0"), link(6, "br1")];
        let sysfs = Sysfs::new()?;
        fs::create_dir(sysfs.0.join("wan0"))?;
        let master = sysfs.0.join("wan0/master");
        symlink("../br1", &master)?;
        let actual = resolve_master(&links, &links[0], &masters, &sysfs.0, None)?;
        assert_eq!(actual, Some("br0"));
        let err = resolve_master(&links, &links[0], &masters, &sysfs.0, Some("br1"));
        assert!(err.unwrap_err().to_string().contains("belongs to br0"));
        for invalid in [None, Some([0; 6]), Some([1; 6])] {
            links[1].mac = invalid;
            assert!(resolve_master(&links, &links[0], &masters, &sysfs.0, None).is_err());
        }
        let [port, _, other] = links;
        let links = [port, other];
        let masters = HashMap::new();
        fs::remove_file(&master)?;
        symlink("../br0", &master)?;
        let resolve = |br| resolve_master(&links, &links[0], &masters, &sysfs.0, br);
        assert_eq!(
            resolve(Some("br1")).unwrap_err().to_string(),
            "wan0 belongs to br0, not br1"
        );
        for br in [None, Some("br0")] {
            assert_eq!(
                resolve(br).unwrap_err().to_string(),
                "master br0 of wan0 missing from link dump"
            );
        }
        Ok(())
    }

    #[test]
    fn failed_fdb_ioctl_requires_bridge_family_evidence() {
        let mut snapshot = (Vec::new(), false);
        let mut body = [0; NEIGH_HEADER];
        body[0] = libc::AF_INET as u8;
        let ports = HashSet::new();
        collect_fdb_entry(&mut snapshot, libc::RTM_NEWNEIGH, &body, 5, &ports).unwrap();
        let error = fdb_fallback(io::Error::other("ioctl unavailable"), snapshot.clone())
            .unwrap_err()
            .to_string();
        assert!(error.contains("ioctl unavailable"));
        assert!(error.contains("could not be verified"));
        body[0] = libc::AF_BRIDGE as u8;
        collect_fdb_entry(&mut snapshot, libc::RTM_NEWNEIGH, &body, 5, &ports).unwrap();
        assert!(
            fdb_fallback(io::Error::other("ioctl unavailable"), snapshot)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn wan_mac_pool_generates_32_unique_unicast_laa_and_respects_exclusions() {
        let excluded = HashSet::from([[2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2]]);
        let pool = WanMacPool::generate(&excluded).unwrap();
        let unique = HashSet::from(*pool.macs());
        assert_eq!(unique.len(), 32);
        assert!(unique.is_disjoint(&excluded));
        assert!(unique.iter().all(|m| m[0] & 3 == 2 && valid_mac(*m)));
        for last in [1, 3] {
            let mut calls = 0;
            let result = WanMacPool::generate_with(&excluded, |buf| {
                calls += 1;
                buf.copy_from_slice(&[1, 0, 0, 0, 0, last]);
                Ok(())
            });
            assert!(result.is_err());
            assert_eq!(calls, 1024);
        }
    }

    fn pair() -> io::Result<(UnixDatagram, OwnedFd)> {
        let (tx, rx) = UnixDatagram::pair()?;
        tx.set_nonblocking(true)?;
        rx.set_nonblocking(true)?;
        Ok((tx, rx.into()))
    }

    fn header(kind: u16, flags: i32) -> [u8; HEADER] {
        let mut msg = [0u8; HEADER];
        msg[..4].copy_from_slice(&(HEADER as u32).to_ne_bytes());
        msg[4..6].copy_from_slice(&kind.to_ne_bytes());
        msg[6..8].copy_from_slice(&(flags as u16).to_ne_bytes());
        msg[8..12].copy_from_slice(&1u32.to_ne_bytes());
        msg
    }

    fn count_link(count: &mut usize, kind: u16, _: &[u8]) -> io::Result<()> {
        assert_eq!(kind, libc::RTM_NEWLINK);
        *count += 1;
        Ok(())
    }

    #[test]
    fn netlink_multipart_interrupted_and_absolute_deadline() {
        let link = header(libc::RTM_NEWLINK, libc::NLM_F_MULTI);
        let done = header(libc::NLMSG_DONE as u16, 0);
        let interrupted = header(libc::NLMSG_DONE as u16, libc::NLM_F_DUMP_INTR);
        for failures in [1, 4] {
            let mut attempts = 0;
            let result = netlink_dump(
                Instant::now() + DUMP_TIMEOUT,
                None,
                || {
                    attempts += 1;
                    let (tx, rx) = pair()?;
                    tx.send(&link)?;
                    tx.send(if attempts <= failures {
                        &interrupted
                    } else {
                        &done
                    })?;
                    Ok(rx)
                },
                count_link,
            );
            if failures == 1 {
                assert_eq!(result.unwrap(), 1);
                assert_eq!(attempts, 2);
            } else {
                assert!(result.is_err());
                assert_eq!(attempts, 4);
            }
        }

        let (tx, rx) = pair().unwrap();
        let start = Instant::now();
        let feed = std::thread::spawn(move || {
            for _ in 0..12 {
                if tx.send(&link).is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            let _ = tx.send(&done);
        });
        let result = netlink_dump(
            start + Duration::from_millis(125),
            None,
            || rx.try_clone(),
            count_link,
        );
        let elapsed = start.elapsed();
        feed.join().unwrap();
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(elapsed >= Duration::from_millis(125) && elapsed < Duration::from_millis(275));

        let (_tx, rx) = pair().unwrap();
        let cancel = AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(Duration::from_millis(25));
                cancel.store(true, Ordering::Release);
            });
            let start = Instant::now();
            let result = netlink_dump(
                start + DUMP_TIMEOUT,
                Some(&cancel),
                || rx.try_clone(),
                count_link,
            );
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Interrupted);
            assert!(start.elapsed() < Duration::from_millis(250));
        });
    }

    #[test]
    fn netlink_rejects_bad_lengths_and_failed_completion() {
        let mut failed = header(libc::NLMSG_DONE as u16, 0).to_vec();
        failed.extend_from_slice(&(-libc::ENOBUFS).to_ne_bytes());
        failed[..4].copy_from_slice(&20u32.to_ne_bytes());
        for msg in [
            vec![0; HEADER - 1],
            vec![0; HEADER],
            vec![0xff; HEADER],
            failed,
        ] {
            let (tx, rx) = pair().unwrap();
            tx.send(&msg).unwrap();
            let error = netlink_dump(
                Instant::now() + DUMP_TIMEOUT,
                None,
                || rx.try_clone(),
                count_link,
            )
            .unwrap_err();
            assert!(
                error.kind() == io::ErrorKind::InvalidData
                    || error.raw_os_error() == Some(libc::ENOBUFS)
            );
        }
    }

    const WAN: Mac = [2, 0, 0, 0, 0, 99];
    const STATION: Mac = [2, 0, 0, 0, 1, 42];
    const WAIT: Duration = Duration::from_secs(1);

    fn frame(len: usize) -> Vec<u8> {
        let mut buf = vec![0; len];
        buf[..6].copy_from_slice(&WAN);
        buf[6..12].copy_from_slice(&STATION);
        buf[12..14].copy_from_slice(&0x8863u16.to_be_bytes());
        buf
    }

    #[tokio::test]
    async fn tx_would_block_clears_readiness_until_peer_drains() -> Result<()> {
        let (peer, fd) = pair()?;
        let probe = UnixDatagram::from(fd.try_clone()?);
        let raw = RawPacket {
            fd: register_socket(fd)?,
            firewall: None,
            iface_lock: None,
            iface: String::new(),
            ifindex: 0,
            iface_mac: WAN,
            iface_mtu: 1500,
            link: Mutex::new(LinkState::Up),
            link_changed: Notify::new(),
            drops: Drops::default(),
        };
        let (_tx, mut shutdown) = watch::channel(false);
        let cancel = Notify::new();
        let deadline = || tokio::time::Instant::now() + WAIT;
        assert!(raw.wait_writable(&cancel, &mut shutdown, deadline()).await);
        let sent = frame(1500);
        let mut queued = 0;
        loop {
            match raw.try_write_frame(&sent)? {
                TryTxOutcome::Sent => queued += 1,
                TryTxOutcome::WouldBlock => break,
                TryTxOutcome::Dropped => panic!("unexpected datagram drop"),
            }
        }
        assert!(queued > 0);
        assert_eq!(
            probe.send(&sent).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        let soon = tokio::time::Instant::now() + Duration::from_millis(20);
        assert!(!raw.wait_writable(&cancel, &mut shutdown, soon).await);
        let mut buf = [0; 1500];
        for _ in 0..queued {
            assert_eq!(peer.recv(&mut buf)?, sent.len());
        }
        assert!(raw.wait_writable(&cancel, &mut shutdown, deadline()).await);
        assert_eq!(raw.try_write_frame(&sent)?, TryTxOutcome::Sent);
        assert_eq!(peer.recv(&mut buf)?, sent.len());
        assert_eq!(buf.as_slice(), sent.as_slice());
        assert_eq!(raw.drops.tx.load(Ordering::Relaxed), 0);
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires root netns"]
    async fn deleting_up_or_down_link_ends_pending_read_and_fails_tx() -> Result<()> {
        netns_test::assert_root_netns();
        for down in [false, true] {
            let _topology = BridgedVethTopology::new()?;
            let iface = "wan0_veth";
            let raw = RawPacket::open(iface)?;
            let (_tx, mut shutdown) = watch::channel(false);
            let cancel = Notify::new();
            let deadline = tokio::time::Instant::now() + WAIT;
            assert!(raw.wait_writable(&cancel, &mut shutdown, deadline).await);
            if down {
                netns_test::set_link_down(iface)?;
                assert_eq!(raw.try_write_frame(&frame(60))?, TryTxOutcome::Dropped);
                assert_eq!(raw.drops.tx.load(Ordering::Relaxed), 1);
            }

            let mut buf = Vec::new();
            let read = raw.read_frame_into(&mut buf, &mut shutdown);
            tokio::pin!(read);
            // Let the down case consume ENETDOWN and finish its initial backoff.
            assert!(timeout(Duration::from_millis(180), &mut read)
                .await
                .is_err());
            assert_eq!(*raw.link_state()? == LinkState::Down, down);
            netns_test::delete_link(iface)?;
            let error = timeout(WAIT, read).await?.unwrap_err();
            assert_eq!(
                error.downcast_ref::<io::Error>().unwrap().raw_os_error(),
                Some(libc::ENODEV)
            );
            let error = raw.try_write_frame(&frame(60)).unwrap_err();
            assert!(matches!(
                error.downcast_ref::<io::Error>().unwrap().raw_os_error(),
                Some(libc::ENXIO | libc::ENODEV)
            ));
        }
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires root netns"]
    async fn queued_frame_cannot_hide_deletion_while_down() -> Result<()> {
        netns_test::assert_root_netns();
        let _topology = BridgedVethTopology::new()?;
        let raw = RawPacket::open("wan0_veth")?;
        raw.update_filter(&[WAN])?;
        let peer = netns_test::open_raw_packet_socket("wan0_peer")?;
        let sent = frame(60);
        peer.send_frame(&sent)?;
        drop(timeout(WAIT, raw.fd.readable()).await??);
        netns_test::set_link_down("wan0_veth")?;

        let (_tx, mut shutdown) = watch::channel(false);
        let mut buf = Vec::new();
        assert_eq!(
            timeout(WAIT, raw.read_frame_into(&mut buf, &mut shutdown)).await??,
            ReadOutcome::Frame
        );
        assert_eq!(buf, sent);
        assert!(*raw.link_state()? == LinkState::Down);
        netns_test::delete_link("wan0_veth")?;
        let read = raw.read_frame_into(&mut buf, &mut shutdown);
        let error = timeout(WAIT, read).await?.unwrap_err();
        assert_eq!(
            error.downcast_ref::<io::Error>().unwrap().raw_os_error(),
            Some(libc::ENODEV)
        );
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires root netns"]
    async fn idle_link_recovers_with_drop_all_filter() -> Result<()> {
        netns_test::assert_root_netns();
        let _topology = BridgedVethTopology::new()?;
        netns_test::set_link_down("wan0_veth")?;
        let raw = RawPacket::open("wan0_veth")?;
        raw.update_filter(&[])?;
        assert!(*raw.link_state()? == LinkState::Down);
        let (_tx, mut shutdown) = watch::channel(false);
        let mut buf = Vec::new();
        let read = raw.read_frame_into(&mut buf, &mut shutdown);
        tokio::pin!(read);
        netns_test::set_link_up("wan0_veth")?;
        assert!(timeout(WAIT, &mut read).await.is_err());
        assert!(*raw.link_state()? != LinkState::Down);
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "requires root netns"]
    async fn concurrent_rx_tx_stop_on_rename_after_link_error() -> Result<()> {
        netns_test::assert_root_netns();
        let _topology = BridgedVethTopology::new()?;
        let raw = Arc::new(RawPacket::open("wan0_veth")?);
        raw.update_filter(&[WAN])?;
        let filter = bpf::build_pppoe_filter(&[WAN])?;
        let peer = netns_test::open_packet_socket("wan0_peer", Some(bpf::as_libc_slice(&filter)))?;
        drop(timeout(WAIT, raw.fd.writable()).await??);
        let (consumed, blocked) = tokio::sync::oneshot::channel();
        let (release, resume) = std::sync::mpsc::channel();
        *AFTER_LINK_ERROR.lock().unwrap() = Some(Box::new(move || {
            consumed.send(()).unwrap();
            resume.recv_timeout(Duration::from_secs(5)).unwrap();
        }));
        let rx = raw.clone();
        let reader = crate::spawn(async move {
            let (_tx, mut shutdown) = watch::channel(false);
            let mut buf = Vec::new();
            loop {
                if let Err(e) = rx.read_frame_into(&mut buf, &mut shutdown).await {
                    break e;
                }
            }
        });
        netns_test::set_link_down("wan0_veth")?;
        timeout(WAIT, blocked).await??;
        netns_test::ip(&["link", "set", "wan0_veth", "name", "renamed0"])?;
        netns_test::set_link_up("renamed0")?;
        let tx = raw.clone();
        let (attempt, started) = tokio::sync::oneshot::channel();
        let writer = crate::spawn(async move {
            let packet = frame(60);
            attempt.send(()).unwrap();
            loop {
                match tx.try_write_frame(&packet) {
                    Ok(TryTxOutcome::Sent) => panic!("sent on renamed interface"),
                    Ok(_) => tokio::task::yield_now().await,
                    Err(e) => break e,
                }
            }
        });
        timeout(WAIT, started).await??;
        let leaked = peer.recv_frame_timeout(Duration::from_millis(100))?;
        release.send(())?;
        let rx = timeout(WAIT, reader).await??;
        let tx = timeout(WAIT, writer).await?;
        let queued = peer.recv_frame_timeout(Duration::ZERO)?;
        netns_test::delete_link("renamed0")?;
        for error in [rx, tx?, raw.try_write_frame(&frame(60)).unwrap_err()] {
            assert_eq!(
                error.downcast_ref::<io::Error>().unwrap().raw_os_error(),
                Some(libc::ENODEV)
            );
        }
        assert!(leaked.is_none());
        assert!(queued.is_none());
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires root netns"]
    async fn tx_rejects_rename_before_reader_observes_link_loss() -> Result<()> {
        netns_test::assert_root_netns();
        let _topology = BridgedVethTopology::new()?;
        let raw = RawPacket::open("wan0_veth")?;
        drop(timeout(WAIT, raw.fd.writable()).await??);
        netns_test::set_link_down("wan0_veth")?;
        netns_test::ip(&["link", "set", "wan0_veth", "name", "renamed0"])?;
        netns_test::set_link_up("renamed0")?;
        let mut result = raw.try_write_frame(&frame(60));
        if matches!(result, Ok(TryTxOutcome::Dropped)) {
            result = raw.try_write_frame(&frame(60));
        }
        netns_test::delete_link("renamed0")?;
        let error = result.unwrap_err();
        assert_eq!(
            error.downcast_ref::<io::Error>().unwrap().raw_os_error(),
            Some(libc::ENODEV)
        );
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires root netns"]
    async fn tx_rejects_reused_ifindex_before_first_read() -> Result<()> {
        netns_test::assert_root_netns();
        let _topology = BridgedVethTopology::new()?;
        let raw = RawPacket::open("wan0_veth")?;
        let orig_ifindex = raw.ifindex;
        drop(timeout(WAIT, raw.fd.writable()).await??);
        let code = bpf::build_pppoe_filter(&[WAN])?;
        let peer = netns_test::open_packet_socket("wan0_peer", Some(bpf::as_libc_slice(&code)))?;
        for ether_type in [0x8863u16, 0x8864] {
            let mut sent = frame(60);
            sent[12..14].copy_from_slice(&ether_type.to_be_bytes());
            assert_eq!(raw.try_write_frame(&sent)?, TryTxOutcome::Sent);
            assert_eq!(peer.recv_frame_timeout(WAIT)?, Some(sent));
        }
        drop(peer);
        netns_test::delete_link("wan0_veth")?;

        struct Replacement;
        impl Drop for Replacement {
            fn drop(&mut self) {
                let _ = netns_test::delete_link("repl_veth");
            }
        }
        let missing = netns_test::get_ifindex("repl_veth").unwrap_err();
        assert_eq!(missing.raw_os_error(), Some(libc::ENODEV));
        let _replacement = Replacement;
        netns_test::ip(&[
            "link",
            "add",
            "repl_veth",
            "index",
            &orig_ifindex.to_string(),
            "type",
            "veth",
            "peer",
            "name",
            "repl_peer",
        ])?;
        assert_eq!(netns_test::get_ifindex("repl_veth")?, orig_ifindex);
        netns_test::set_link_up("repl_veth")?;
        netns_test::set_link_up("repl_peer")?;
        let monitor = netns_test::open_packet_socket("repl_peer", Some(bpf::as_libc_slice(&code)))?;
        let error = raw.try_write_frame(&frame(60)).unwrap_err();
        assert!(matches!(
            error.downcast_ref::<io::Error>().unwrap().raw_os_error(),
            Some(libc::ENXIO | libc::ENODEV)
        ));
        assert_eq!(
            monitor.recv_frame_timeout(Duration::from_millis(100))?,
            None
        );
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires root netns"]
    async fn opens_down_link_and_receives_after_link_up() -> Result<()> {
        netns_test::assert_root_netns();
        let _topology = BridgedVethTopology::new()?;
        netns_test::set_link_down("wan0_veth")?;
        let raw = RawPacket::open("wan0_veth")?;
        raw.update_filter(&[WAN])?;
        let (_tx, mut shutdown) = watch::channel(false);
        let mut buf = Vec::new();
        let sent = frame(60);
        netns_test::set_link_up("wan0_veth")?;
        let peer = netns_test::open_raw_packet_socket("wan0_peer")?;
        let send = async {
            loop {
                peer.send_frame(&sent)?;
                sleep(Duration::from_millis(20)).await;
            }
        };
        let outcome = tokio::select! {
            result = timeout(WAIT, raw.read_frame_into(&mut buf, &mut shutdown)) => result??,
            error = send => return error,
        };
        assert_eq!(outcome, ReadOutcome::Frame);
        assert_eq!(buf, sent);
        assert!(*raw.link_state()? != LinkState::Down);
        Ok(())
    }

    #[test]
    #[ignore = "requires root netns"]
    fn fdb_ioctl_and_netlink_fallback_and_interrupted_dump() -> Result<()> {
        netns_test::assert_root_netns();
        let topology = BridgedVethTopology::new()?;
        assert!(!topology.macs.values().any(|&m| m == STATION));
        let sender = netns_test::open_raw_packet_socket("lan_peer")?;
        let monitor = netns_test::open_raw_packet_socket("wan0_peer")?;
        let sent = frame(60);
        sender.send_frame(&sent)?;
        let start = Instant::now();
        loop {
            let packet = monitor.recv_frame_timeout(WAIT.saturating_sub(start.elapsed()))?;
            assert!(
                packet.is_some() && start.elapsed() < WAIT,
                "bridge did not forward frame"
            );
            if packet.as_ref() == Some(&sent) {
                break;
            }
        }
        let snapshot = discover_raw_exclusions("wan0_veth", None, None)?;
        assert_eq!(snapshot.iface_mac, topology.macs["wan0_veth"]);
        assert_eq!(snapshot.master_bridge.as_deref(), Some("br0"));
        assert!(topology
            .macs
            .values()
            .all(|m| snapshot.excluded.contains(m)));
        assert!(snapshot.fdb_count > 0 && snapshot.excluded.contains(&STATION));

        let fd = control_socket()?;
        let links = links(Instant::now() + DUMP_TIMEOUT, None)?;
        let br = find_link(&links, "br0")?;
        assert!(classify_bridge_interface(&fd, "br0", br.index, None)?);
        assert!(!classify_bridge_interface(
            &fd,
            "wan0_veth",
            ifindex(&fd, "wan0_veth")?,
            None,
        )?);
        let masters = bridge_masters(Instant::now() + DUMP_TIMEOUT, None)?;
        assert_eq!(masters.get(&ifindex(&fd, "wan0_veth")?), Some(&br.index));
        match read_fdb_ioctl(&fd, br, None) {
            Ok(macs) => assert!(macs.contains(&STATION)),
            Err(e) => assert!(matches!(
                e.raw_os_error(),
                Some(libc::EOPNOTSUPP | libc::EINVAL)
            )),
        }
        let (macs, saw_bridge) = read_fdb_netlink(br.index, &links, &masters, None)?;
        assert!(saw_bridge);
        assert!(macs.contains(&STATION));
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires root netns"]
    async fn rejects_bridge_iface_and_mismatched_raw_bridge() -> Result<()> {
        netns_test::assert_root_netns();
        let _topology = BridgedVethTopology::new()?;
        struct SecondBridge;
        impl Drop for SecondBridge {
            fn drop(&mut self) {
                let _ = netns_test::delete_link("br1");
            }
        }
        netns_test::ip(&["link", "add", "br1", "type", "bridge"])?;
        let _second = SecondBridge;
        assert!(is_bridge_interface("br0", Some("bridge")));
        assert!(discover_raw_exclusions("br0", None, None).is_err());
        assert!(RawPacket::open("br0").is_err());
        for br in ["br1", "lan_veth"] {
            assert!(discover_raw_exclusions("wan0_veth", Some(br), None).is_err());
        }
        let snapshot = discover_raw_exclusions("wan0_veth", Some("br0"), None)?;
        assert!(snapshot
            .excluded
            .contains(&netns_test::get_link_mac("br1")?));
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires root netns"]
    async fn rx_buffer_stays_bounded() -> Result<()> {
        netns_test::assert_root_netns();
        let topology = BridgedVethTopology::new()?;
        let (_tx, mut shutdown) = watch::channel(false);
        let mut buf = Vec::with_capacity(8192);
        for (mtu, max, cap) in [(1500, 1514, 1578), (4000, 2048, 2112)] {
            for name in ["wan0_veth", "wan0_peer"] {
                netns_test::set_link_mtu(name, mtu)?;
            }
            let raw = RawPacket::open("wan0_veth")?;
            assert_eq!(raw.iface_mtu(), mtu as usize);
            assert_eq!(raw.iface_mac(), topology.macs["wan0_veth"]);
            assert_eq!(raw.max_frame_len(), max);
            assert_eq!(raw.rx_buf_cap(), cap);
            raw.update_filter(&[WAN])?;
            let peer = netns_test::open_raw_packet_socket("wan0_peer")?;
            peer.send_frame(&frame(max))?;
            assert_eq!(
                timeout(WAIT, raw.read_frame_into(&mut buf, &mut shutdown)).await??,
                ReadOutcome::Frame
            );
            assert_eq!(buf, frame(max));
            assert!(buf.capacity() <= cap && cap <= 2112);
            // Veth can discard oversized frames before AF_PACKET. Raise the live
            // MTUs after open to exercise both checks against the original limit.
            if mtu == 1500 {
                netns_test::set_link_mtu("wan0_peer", 4000)?;
                netns_test::set_link_mtu("wan0_veth", 3000)?;
            }
            for size in [max + 1, cap + 100] {
                peer.send_frame(&frame(size))?;
                peer.send_frame(&frame(max))?;
                assert_eq!(
                    timeout(WAIT, raw.read_frame_into(&mut buf, &mut shutdown)).await??,
                    ReadOutcome::Frame
                );
                assert_eq!(buf, frame(max));
                assert!(buf.capacity() <= raw.rx_buf_cap() && raw.rx_buf_cap() <= 2112);
            }
            assert_eq!(raw.drops.oversized.load(Ordering::Relaxed), 1);
            assert_eq!(raw.drops.truncated.load(Ordering::Relaxed), 1);
            assert_eq!(raw.try_write_frame(&[0; 13])?, TryTxOutcome::Dropped);
            assert_eq!(raw.try_write_frame(&frame(max + 1))?, TryTxOutcome::Dropped);
            netns_test::lock_socket_filter(raw.raw_fd())?;
            let err = raw.update_filter(&[]).unwrap_err();
            assert_eq!(
                err.downcast_ref::<io::Error>().unwrap().raw_os_error(),
                Some(libc::EPERM)
            );
        }
        Ok(())
    }

    fn shrink_receive_queue(fd: RawFd) -> io::Result<()> {
        let limit = 1024i32;
        // SAFETY: limit is a live integer and the supplied length matches its size.
        if unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&raw const limit).cast(),
                size_of::<i32>() as _,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn kernel_drops(fd: RawFd) -> io::Result<u32> {
        let mut stats = libc::tpacket_stats {
            tp_packets: 0,
            tp_drops: 0,
        };
        let mut len = size_of::<libc::tpacket_stats>() as libc::socklen_t;
        // SAFETY: the default packet socket version writes at most len bytes to stats.
        if unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_PACKET,
                libc::PACKET_STATISTICS,
                (&raw mut stats).cast(),
                &mut len,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(stats.tp_drops)
    }

    #[tokio::test]
    #[ignore = "requires root netns"]
    async fn absorbs_enobufs_and_enetdown_recovers() -> Result<()> {
        netns_test::assert_root_netns();
        let _topology = BridgedVethTopology::new()?;
        let raw = RawPacket::open("wan0_veth")?;
        let peer = netns_test::open_raw_packet_socket("wan0_peer")?;
        let (tx, mut shutdown) = watch::channel(false);
        let mut buf = Vec::new();
        let sent = frame(60);
        peer.send_frame(&sent)?;
        assert!(timeout(
            Duration::from_millis(30),
            raw.read_frame_into(&mut buf, &mut shutdown)
        )
        .await
        .is_err());
        raw.update_filter(&[WAN])?;
        shrink_receive_queue(raw.raw_fd())?;
        for _ in 0..512 {
            peer.send_frame(&sent)?;
        }
        // AF_PACKET can report queue overflow only in PACKET_STATISTICS.
        assert!(kernel_drops(raw.raw_fd())? > 0);
        while let Ok(outcome) = timeout(
            Duration::from_millis(30),
            raw.read_frame_into(&mut buf, &mut shutdown),
        )
        .await
        {
            assert_eq!(outcome?, ReadOutcome::Frame);
            assert_eq!(buf, sent);
        }
        let fresh = frame(100);
        peer.send_frame(&fresh)?;
        assert_eq!(
            timeout(WAIT, raw.read_frame_into(&mut buf, &mut shutdown)).await??,
            ReadOutcome::Frame
        );
        assert_eq!(buf, fresh);

        netns_test::set_link_down("wan0_veth")?;
        let stop = async {
            sleep(Duration::from_millis(15)).await;
            tx.send(true).unwrap();
        };
        let (result, ()) = tokio::join!(
            timeout(
                Duration::from_millis(80),
                raw.read_frame_into(&mut buf, &mut shutdown)
            ),
            stop
        );
        assert_eq!(result??, ReadOutcome::Shutdown);
        assert!(*raw.link_state()? == LinkState::Down);

        let (tx, mut shutdown) = watch::channel(false);
        let restore = async {
            sleep(Duration::from_millis(20)).await;
            netns_test::set_link_up("wan0_veth")?;
            // Link-up can precede carrier recovery on the other end of the veth.
            loop {
                peer.send_frame(&fresh)?;
                sleep(Duration::from_millis(20)).await;
            }
        };
        let outcome = tokio::select! {
            result = timeout(WAIT, raw.read_frame_into(&mut buf, &mut shutdown)) => result??,
            error = restore => return error,
        };
        assert_eq!(outcome, ReadOutcome::Frame);
        assert_eq!(buf, fresh);
        assert!(*raw.link_state()? != LinkState::Down);

        let cancel = Notify::new();
        let deadline = tokio::time::Instant::now() + WAIT;
        cancel.notify_one();
        assert!(!raw.wait_writable(&cancel, &mut shutdown, deadline).await);
        assert!(
            !raw.wait_writable(&cancel, &mut shutdown, tokio::time::Instant::now())
                .await
        );
        assert!(raw.wait_writable(&cancel, &mut shutdown, deadline).await);
        let code = bpf::build_pppoe_filter(&[WAN])?;
        let monitor = netns_test::open_packet_socket("wan0_peer", Some(bpf::as_libc_slice(&code)))?;
        assert_eq!(raw.try_write_frame(&sent)?, TryTxOutcome::Sent);
        assert_eq!(monitor.recv_frame_timeout(WAIT)?, Some(sent));
        drop(tx);
        assert!(!raw.wait_writable(&cancel, &mut shutdown, deadline).await);
        assert_eq!(
            timeout(WAIT, raw.read_frame_into(&mut buf, &mut shutdown)).await??,
            ReadOutcome::Shutdown
        );
        Ok(())
    }
}
