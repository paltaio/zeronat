//! Test fixtures for an isolated Linux network namespace.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::process::Command;
use std::time::{Duration, Instant};

pub fn assert_root_netns() {
    // SAFETY: geteuid takes no arguments and has no preconditions.
    assert_eq!(unsafe { libc::geteuid() }, 0);
}

pub(super) fn ip(args: &[&str]) -> io::Result<String> {
    let output = Command::new("timeout")
        .args(["-k", "1s", "5s", "ip"])
        .args(args)
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "ip {} ({}): {}",
            args.join(" "),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

pub fn set_link_down(iface: &str) -> io::Result<()> {
    ip(&["link", "set", "dev", iface, "down"])?;
    Ok(())
}

pub fn set_link_up(iface: &str) -> io::Result<()> {
    ip(&["link", "set", "dev", iface, "up"])?;
    Ok(())
}

pub fn delete_link(iface: &str) -> io::Result<()> {
    ip(&["link", "delete", "dev", iface])?;
    Ok(())
}

pub fn set_link_mtu(iface: &str, mtu: u32) -> io::Result<()> {
    ip(&["link", "set", "dev", iface, "mtu", &mtu.to_string()])?;
    Ok(())
}

pub fn set_link_mac(iface: &str, mac: [u8; 6]) -> io::Result<()> {
    let [a, b, c, d, e, f] = mac;
    let address = format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}");
    ip(&["link", "set", "dev", iface, "address", &address])?;
    Ok(())
}

pub fn get_link_mac(iface: &str) -> io::Result<[u8; 6]> {
    // The sysfs mount can belong to a different network namespace.
    let link = ip(&["-o", "link", "show", "dev", iface])?;
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "missing or invalid link MAC");
    let address = link
        .split_once("link/ether ")
        .and_then(|(_, rest)| rest.split_whitespace().next())
        .ok_or_else(invalid)?;
    let mut bytes = address.split(':');
    let mut mac = [0; 6];
    for byte in &mut mac {
        *byte = u8::from_str_radix(bytes.next().ok_or_else(invalid)?, 16).map_err(|_| invalid())?;
    }
    if bytes.next().is_some() {
        return Err(invalid());
    }
    Ok(mac)
}

pub fn get_ifindex(iface: &str) -> io::Result<i32> {
    let name = CString::new(iface)?;
    // SAFETY: name is NUL-terminated and lives through the call.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 {
        return Err(io::Error::last_os_error());
    }
    i32::try_from(index).map_err(io::Error::other)
}

pub struct BridgedVethTopology {
    created: Vec<&'static str>,
    pub macs: BTreeMap<&'static str, [u8; 6]>,
}

impl BridgedVethTopology {
    pub fn new() -> io::Result<Self> {
        Self::new_with_ip(ip)
    }

    pub(super) fn new_with_ip(
        mut ip: impl FnMut(&[&str]) -> io::Result<String>,
    ) -> io::Result<Self> {
        assert_root_netns();
        let interfaces = ["br0", "wan0_veth", "wan0_peer", "lan_veth", "lan_peer"];
        for name in interfaces {
            match get_ifindex(name) {
                Ok(_) => return Err(io::Error::new(io::ErrorKind::AlreadyExists, name)),
                Err(err) if err.raw_os_error() == Some(libc::ENODEV) => {}
                Err(err) => return Err(err),
            }
        }
        let mut topology = Self {
            created: Vec::with_capacity(3),
            macs: BTreeMap::new(),
        };
        // The kernel can create a link before ip times out or loses its reply.
        topology.created.push("br0");
        ip(&[
            "link",
            "add",
            "br0",
            "type",
            "bridge",
            "stp_state",
            "0",
            "forward_delay",
            "0",
        ])?;
        for (port, peer) in [("wan0_veth", "wan0_peer"), ("lan_veth", "lan_peer")] {
            topology.created.push(port);
            ip(&["link", "add", port, "type", "veth", "peer", "name", peer])?;
            ip(&["link", "set", "dev", port, "master", "br0"])?;
            set_link_up(port)?;
            set_link_up(peer)?;
        }
        set_link_up("br0")?;
        for iface in interfaces {
            topology.macs.insert(iface, get_link_mac(iface)?);
        }
        Ok(topology)
    }
}

impl Drop for BridgedVethTopology {
    fn drop(&mut self) {
        // Deleting either veth end removes its peer. A test may already have removed it.
        for iface in self.created.iter().rev() {
            let _ = delete_link(iface);
        }
    }
}

pub struct RawSocket(OwnedFd);

impl AsRawFd for RawSocket {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

pub fn open_raw_packet_socket(iface: &str) -> io::Result<RawSocket> {
    open_packet_socket(iface, None)
}

pub fn open_packet_socket(
    iface: &str,
    filter: Option<&[libc::sock_filter]>,
) -> io::Result<RawSocket> {
    let addr = libc::sockaddr_ll {
        sll_family: libc::AF_PACKET as _,
        sll_protocol: (libc::ETH_P_ALL as u16).to_be(),
        sll_ifindex: get_ifindex(iface)?,
        sll_hatype: 0,
        sll_pkttype: 0,
        sll_halen: 0,
        sll_addr: [0; 8],
    };
    let flags = libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
    // SAFETY: socket takes only integer arguments. Protocol zero defers RX until bind.
    let fd = unsafe { libc::socket(libc::AF_PACKET, flags, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: socket returned a new descriptor with no other owner.
    let socket = RawSocket(unsafe { OwnedFd::from_raw_fd(fd) });
    if let Some(filter) = filter {
        socket.attach_filter(filter)?;
    }
    // SAFETY: addr is an initialized AF_PACKET address of the supplied length.
    let result = unsafe {
        libc::bind(
            fd,
            (&raw const addr).cast(),
            size_of::<libc::sockaddr_ll>() as _,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(socket)
}

impl RawSocket {
    pub fn send_frame(&self, frame: &[u8]) -> io::Result<()> {
        // SAFETY: frame is readable for its entire length and send retains no pointer.
        let n = unsafe { libc::send(self.as_raw_fd(), frame.as_ptr().cast(), frame.len(), 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if n as usize != frame.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short packet send",
            ));
        }
        Ok(())
    }

    pub fn recv_frame_timeout(&self, timeout: Duration) -> io::Result<Option<Vec<u8>>> {
        let start = Instant::now();
        let mut pollfd = libc::pollfd {
            fd: self.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let mut frame = vec![0; 65535];
        loop {
            let remaining = timeout.saturating_sub(start.elapsed());
            let ms = remaining.as_nanos().div_ceil(1_000_000);
            let ms = i32::try_from(ms).unwrap_or(i32::MAX);
            // SAFETY: pollfd is writable and holds one live descriptor.
            let ready = unsafe { libc::poll(&mut pollfd, 1, ms) };
            if ready > 0 {
                // SAFETY: frame is writable for the supplied length. MSG_TRUNC can
                // report a longer wire length, which is checked before returning.
                let n = unsafe {
                    libc::recv(
                        self.as_raw_fd(),
                        frame.as_mut_ptr().cast(),
                        frame.len(),
                        libc::MSG_TRUNC,
                    )
                };
                if n >= 0 {
                    if n as usize > frame.len() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "truncated frame",
                        ));
                    }
                    frame.truncate(n as usize);
                    return Ok(Some(frame));
                }
            }
            if ready != 0 {
                let error = io::Error::last_os_error();
                if !matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) {
                    return Err(error);
                }
            }
            if start.elapsed() >= timeout {
                return Ok(None);
            }
        }
    }

    pub fn attach_filter(&self, filters: &[libc::sock_filter]) -> io::Result<()> {
        let program = libc::sock_fprog {
            len: u16::try_from(filters.len()).map_err(io::Error::other)?,
            filter: filters.as_ptr().cast_mut(),
        };
        // SAFETY: program and filters live through setsockopt, which copies
        // exactly len instructions without modifying the filter array.
        let result = unsafe {
            libc::setsockopt(
                self.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_ATTACH_FILTER,
                (&raw const program).cast(),
                size_of::<libc::sock_fprog>() as _,
            )
        };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

pub fn lock_socket_filter(fd: RawFd) -> io::Result<()> {
    let lock = 1i32;
    // SAFETY: lock is a readable integer of the supplied length throughout the call.
    let result = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_LOCK_FILTER,
            (&raw const lock).cast(),
            size_of::<i32>() as _,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
