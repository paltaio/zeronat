//! Virtual network device. Backs both the L2 `--tap` bridge and the L3 `--tun`
//! all-ports mode: the read/write path is identical (one syscall is one frame),
//! only the open flags and post-open configuration differ (a TAP enslaves to a
//! bridge; a TUN is assigned an IP). The device implementation is Linux-only (it
//! speaks the Linux tun/tap, bridge, and address ioctls); `TapConfig`/`TunConfig`
//! are plain data shared by all platforms so the CLI and run loops compile
//! everywhere and report a clear error when the mode is requested off Linux.

use std::net::Ipv4Addr;

#[derive(Clone, Debug)]
pub struct RawConfig {
    pub iface: String,
    pub bridge: Option<String>,
    pub ebtables: bool,
    pub lock_dir: Option<std::path::PathBuf>,
}

pub fn validate_iface_name(name: &str) -> crate::Result<()> {
    if !(1..=15).contains(&name.len())
        || matches!(name, "." | "..")
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
    {
        return Err(errf!("invalid interface name {name:?}"));
    }
    Ok(())
}

/// L2 bridge-mode configuration parsed from the CLI.
#[derive(Clone)]
pub struct TapConfig {
    pub name: String,
    pub mtu: usize,
    pub bridge: Option<String>,
}

/// L3 tunnel-mode configuration. `addr`/`prefix_len` are this node's address on
/// the secret-derived tunnel subnet (server `.1`, client `.2`).
#[derive(Clone)]
pub struct TunConfig {
    pub name: String,
    pub mtu: usize,
    pub addr: Ipv4Addr,
    pub prefix_len: u8,
}

#[cfg(target_os = "linux")]
pub mod bpf;
#[cfg(target_os = "linux")]
pub mod ebtables;
#[cfg(target_os = "linux")]
pub use ebtables::{EbtablesGuard, RawIfaceLock};
#[cfg(target_os = "linux")]
mod linux;
#[cfg(all(target_os = "linux", test))]
pub(crate) mod netns_test;
#[cfg(target_os = "linux")]
pub mod raw_linux;
#[cfg(target_os = "linux")]
pub use raw_linux::{
    discover_raw_exclusions, is_bridge_interface, RawPacket, RawStartupDiscovery, ReadOutcome,
    TryTxOutcome, WanMacPool,
};

#[cfg(target_os = "linux")]
pub enum BridgeDevice {
    Tap(TapDevice),
    Raw(RawPacket),
}

#[cfg(target_os = "linux")]
pub use linux::{has_net_admin, TapDevice};
#[cfg(all(target_os = "linux", test))]
pub(crate) use linux::{read_device, write_device, DeviceFd};

#[cfg(all(target_os = "linux", test))]
mod netns_tests {
    use super::netns_test::{self, *};
    use std::io;
    use std::time::Duration;

    #[test]
    #[ignore = "requires root netns"]
    fn bridged_veth_faults_and_cleanup() -> io::Result<()> {
        assert_root_netns();
        let topology = BridgedVethTopology::new()?;
        let iface = "lan_veth";
        let index = get_ifindex(iface)?;
        let socket = open_raw_packet_socket(iface)?;
        set_link_down(iface)?;
        let error = socket.send_frame(&[0; 60]).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::ENETDOWN));
        // A send on a down link leaves the socket's pending error for the next receive.
        let error = socket
            .recv_frame_timeout(Duration::from_secs(1))
            .unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::ENETDOWN));
        let mac = [2, 0, 0, 0, 0, 42];
        set_link_mac(iface, mac)?;
        assert_eq!(get_link_mac(iface)?, mac);
        set_link_mtu(iface, 2000)?;
        set_link_up(iface)?;
        assert_eq!(get_ifindex(iface)?, index);
        socket.send_frame(&[0; 60])?;
        delete_link(iface)?;
        assert!(get_ifindex("lan_peer").is_err());
        let unwind = std::panic::catch_unwind(move || {
            let _topology = topology;
            panic!("interrupt fixture");
        });
        assert!(unwind.is_err());
        for name in ["br0", "wan0_peer", "wan0_veth", "lan_veth", "lan_peer"] {
            assert!(get_ifindex(name).is_err());
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires root netns"]
    fn bridged_veth_interrupted_setup_and_retry() -> io::Result<()> {
        netns_test::assert_root_netns();
        let result = BridgedVethTopology::new_with_ip(|args| {
            let output = netns_test::ip(args)?;
            if args.starts_with(&["link", "add", "wan0_veth"]) {
                for name in ["br0", "wan0_veth", "wan0_peer"] {
                    get_ifindex(name)?;
                }
                return Err(io::ErrorKind::TimedOut.into());
            }
            Ok(output)
        });
        assert_eq!(result.err().unwrap().kind(), io::ErrorKind::TimedOut);
        for name in ["br0", "wan0_veth", "wan0_peer"] {
            assert!(get_ifindex(name).is_err(), "{name} survived failed setup");
        }
        drop(BridgedVethTopology::new()?);

        netns_test::ip(&["link", "add", "br0", "type", "bridge"])?;
        let index = get_ifindex("br0")?;
        let result = BridgedVethTopology::new();
        assert_eq!(result.err().unwrap().kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(get_ifindex("br0")?, index);
        delete_link("br0")
    }
}
