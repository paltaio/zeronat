#![cfg(target_os = "linux")]

#[path = "raw_veth_ebtables/load.rs"]
mod load;
#[path = "../src/tap/netns_test.rs"]
mod netns_test;

use std::ffi::CString;
use std::fs;
use std::future::Future;
use std::io;
use std::mem::size_of;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use netns_test::{open_raw_packet_socket, BridgedVethTopology, RawSocket};
use sha2::{Digest, Sha256};
use tokio::io::unix::AsyncFd;
use tokio::io::Interest;
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use zeronat::identity::PROTO_VERSION;
use zeronat::kcp::{BRIDGE_ID, CLASS_DGRAM, CLASS_KCP};
use zeronat::noise::{client_handshake_remote, derive_psk, AuthRole, Noise};
use zeronat::pppoe::discovery::{
    build_padi, build_padr, parse_discovery_frame, CODE_PADI, CODE_PADO, CODE_PADR, CODE_PADS,
};
use zeronat::pppoe::session::{build_session_frame, parse_session_frame};
use zeronat::pppoe::{MacAddr, ETHERTYPE_DISCOVERY, ETHERTYPE_SESSION};
use zeronat::proto::{BridgeEntry, Msg};
use zeronat::seed::Seed;
use zeronat::server::{boot, ServerSettings};
use zeronat::tap::{ebtables::chain_name, RawConfig, RawIfaceLock};
use zeronat::Result;

const IFACE: &str = "wan0_veth";
const WAN: &str = "wan0_peer";
const PORT: u16 = 2222;
const AC: MacAddr = MacAddr([2, 0, 0, 0, 1, 1]);
const STATION: MacAddr = MacAddr([2, 0, 0, 0, 2, 2]);
const UNIQ: &[u8] = b"station";
const SID: u16 = 42;
const WAIT: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(100);
const SHUTDOWN: Duration = Duration::from_secs(12);
const NORMAL: Duration = Duration::from_millis(500);

static NETNS_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn in_netns(test: impl Future<Output = Result<()>>) -> Result<()> {
    // Keep the namespace exclusive until the runtime drops all server tasks.
    let _guard = NETNS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    assert_eq!(
        unsafe { libc::geteuid() },
        0,
        "must run as root inside unshare -n"
    );
    assert_ne!(
        fs::read_link("/proc/self/ns/net")?,
        fs::read_link("/proc/1/ns/net")?,
        "run inside unshare -n"
    );
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let out = runtime.block_on(test);
    drop(runtime);
    out
}

fn packet_socket(iface: &str) -> io::Result<AsyncFd<RawSocket>> {
    let socket = open_raw_packet_socket(iface)?;
    // SAFETY: RawSocket owns the same nonblocking descriptor until deregistration.
    unsafe { AsyncFd::register_with_interest(socket, Interest::READABLE) }.map_err(io::Error::from)
}

async fn recv(socket: &AsyncFd<RawSocket>, limit: Duration) -> io::Result<Option<Vec<u8>>> {
    let read = socket.async_io(Interest::READABLE, |raw| {
        raw.recv_frame_timeout(Duration::ZERO)?
            .ok_or_else(|| io::ErrorKind::WouldBlock.into())
    });
    match timeout(limit, read).await {
        Ok(frame) => frame.map(Some),
        Err(_) => Ok(None),
    }
}

struct Lab {
    links: BridgedVethTopology,
    wan: AsyncFd<RawSocket>,
    lan: AsyncFd<RawSocket>,
    seed: Seed,
}

impl Lab {
    fn new() -> Result<Self> {
        netns_test::set_link_up("lo")?;
        let mut links = BridgedVethTopology::new()?;
        netns_test::set_link_down(WAN)?;
        netns_test::set_link_mac(WAN, AC.0)?;
        netns_test::set_link_up(WAN)?;
        links.macs.insert(WAN, netns_test::get_link_mac(WAN)?);
        Ok(Self {
            links,
            wan: packet_socket(WAN)?,
            lan: packet_socket("lan_peer")?,
            seed: Seed::parse(&zeronat::secret::generate()?)?,
        })
    }

    fn settings(&self, ebtables: bool) -> ServerSettings {
        ServerSettings {
            raw: Some(RawConfig {
                iface: IFACE.into(),
                bridge: Some("br0".into()),
                ebtables,
                lock_dir: None,
            }),
            bind: Ipv4Addr::LOCALHOST,
            control_port: PORT,
            secret: self.seed.network(),
            admin_secret: Some(self.seed.admin()),
            cli_clients: ["one", "two"]
                .map(|id| zeronat::config::CfgClient {
                    id: id.into(),
                    secret: Some(self.seed.client(id)),
                })
                .into(),
            held_window: Duration::ZERO,
            server_id: "0".into(),
            exit_after: None,
            discovery: None,
            seed: None,
            tap: None,
            tun: None,
            dht: None,
            listeners: vec![],
            routes: vec![],
            config_path: None,
            malformed_config: None,
            file_id: None,
            file_control: None,
            file_seed: None,
            file_admin_secret: None,
            file_clients: vec![],
            file_exit: None,
            file_exit_iface: None,
        }
    }

    fn serve(&self, ebtables: bool) -> Result<Server> {
        let booted = boot(self.settings(ebtables))?;
        let fd = booted.raw_fd().expect("missing raw socket");
        assert!(RawIfaceLock::acquire(IFACE, None).is_err());
        let mut tasks = JoinSet::new();
        tasks.spawn(booted.serve());
        Ok(Server { fd, tasks })
    }

    async fn ports(&self) -> Result<Vec<BridgeEntry>> {
        let addr = format!("127.0.0.1:{PORT}");
        let psk = derive_psk(&self.seed.admin());
        Ok(timeout(WAIT, zeronat::admin::fetch_snapshot(&addr, &psk))
            .await??
            .bridge_clients)
    }

    async fn wait_for_disconnect(&self) -> Result<()> {
        timeout(WAIT, async {
            while !self.ports().await?.is_empty() {
                sleep(Duration::from_millis(10)).await;
            }
            Ok::<_, zeronat::Error>(())
        })
        .await?
    }

    async fn connect(&self, id: &str) -> Result<Client> {
        let psk = derive_psk(&self.seed.client(id));
        let dial = || async {
            let tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, PORT)).await?;
            tcp.set_nodelay(true)?;
            client_handshake_remote(tcp, &psk, AuthRole::Client).await
        };
        timeout(WAIT, async {
            let mut control = dial().await?;
            control
                .1
                .send(
                    &Msg::ClientHello {
                        version: PROTO_VERSION,
                        client_id: id.into(),
                    }
                    .encode(),
                )
                .await?;
            let Msg::ClientHelloAck {
                client_id,
                bridge_capability,
            } = Msg::decode(control.0.recv().await?)?
            else {
                return Err("missing client acknowledgement".into());
            };
            assert_eq!(client_id, id);
            let mut data = dial().await?;
            data.1
                .send(
                    &Msg::Data {
                        version: PROTO_VERSION,
                        id: BRIDGE_ID,
                        capability: bridge_capability,
                    }
                    .encode(),
                )
                .await?;
            Ok(Client { control, data })
        })
        .await?
    }

    async fn upstream(&self) -> Result<Vec<u8>> {
        let start = Instant::now();
        while start.elapsed() < WAIT {
            let Some(frame) = recv(&self.wan, WAIT.saturating_sub(start.elapsed())).await? else {
                break;
            };
            if is_pppoe(&frame) {
                return Ok(frame);
            }
        }
        Err("timed out waiting for upstream PPPoE".into())
    }

    async fn discovery(&self, code: u8) -> Result<(MacAddr, Vec<u8>)> {
        let request = parse_discovery_frame(&self.upstream().await?)?;
        assert_eq!(request.code, code);
        assert_eq!(request.session_id, 0);
        assert_eq!(
            request.eth.dst,
            if code == CODE_PADI {
                MacAddr::BROADCAST
            } else {
                AC
            }
        );
        let lease = request.eth.src;
        assert_eq!(lease.0[0] & 3, 2);
        assert_ne!(lease, STATION);
        assert_ne!(lease, AC);
        assert!(!self.links.macs.values().any(|mac| *mac == lease.0));
        let uniq = request.host_uniq.expect("WAN Host-Uniq");
        assert_eq!(uniq.len(), 8);
        let reply = if code == CODE_PADI {
            CODE_PADO
        } else {
            CODE_PADS
        };
        self.wan
            .get_ref()
            .send_frame(&discovery_reply(lease, reply, &uniq))?;
        Ok((lease, uniq))
    }

    async fn establish(&self, id: &str) -> Result<(Client, MacAddr)> {
        self.establish_from(id, STATION).await
    }

    async fn establish_from(&self, id: &str, station: MacAddr) -> Result<(Client, MacAddr)> {
        let mut client = self.connect(id).await?;
        client.send(&build_padi(station, &[], Some(UNIQ))).await?;
        let (lease, first) = self.discovery(CODE_PADI).await?;
        client
            .expect(&discovery_reply(station, CODE_PADO, UNIQ))
            .await?;
        client
            .send(&build_padr(station, AC, &[], None, Some(UNIQ)))
            .await?;
        let (same, second) = self.discovery(CODE_PADR).await?;
        assert_eq!(lease, same);
        assert_ne!(first, second);
        client
            .expect(&discovery_reply(station, CODE_PADS, UNIQ))
            .await?;
        Ok((client, lease))
    }

    fn host_traffic(&self) -> Result<()> {
        for name in [IFACE, "br0"] {
            let host = MacAddr(self.links.macs[name]);
            self.wan
                .get_ref()
                .send_frame(&discovery_reply(host, CODE_PADO, UNIQ))?;
            self.wan
                .get_ref()
                .send_frame(&session(host, AC, b"host session"))?;
        }
        Ok(())
    }

    async fn exchange(&self, client: &mut Client, lease: MacAddr) -> Result<()> {
        client.send(&session(AC, STATION, b"upstream")).await?;
        assert_eq!(self.upstream().await?, session(AC, lease, b"upstream"));
        self.wan
            .get_ref()
            .send_frame(&session(lease, AC, b"downstream"))?;
        client.expect(&session(STATION, AC, b"downstream")).await
    }

    async fn check_lan(&self, lease: MacAddr, blocked: bool) -> Result<()> {
        let downstream = session(lease, AC, b"downstream");
        let mut copied = false;
        let start = Instant::now();
        while start.elapsed() < WAIT {
            let Some(frame) = recv(&self.lan, QUIET).await? else {
                break;
            };
            if frame.starts_with(&lease.0) {
                assert!(!blocked, "leased traffic reached the LAN");
                copied |= frame == downstream;
            }
        }
        assert!(start.elapsed() < WAIT);
        assert_eq!(copied, !blocked);
        Ok(())
    }
}

fn is_pppoe(frame: &[u8]) -> bool {
    frame.len() >= 14
        && matches!(
            u16::from_be_bytes([frame[12], frame[13]]),
            ETHERTYPE_DISCOVERY | ETHERTYPE_SESSION
        )
}

fn discovery_reply(dst: MacAddr, code: u8, uniq: &[u8]) -> Vec<u8> {
    // The reply carries the same Service-Name and Host-Uniq tags as PADR.
    let mut frame = build_padr(AC, dst, &[], None, Some(uniq));
    frame[15] = code;
    if code == CODE_PADS {
        frame[16..18].copy_from_slice(&SID.to_be_bytes());
    }
    frame
}

fn session(dst: MacAddr, src: MacAddr, data: &[u8]) -> Vec<u8> {
    build_session_frame(dst, src, SID, data)
}

struct Client {
    control: Noise,
    data: Noise,
}

impl Client {
    async fn send(&mut self, frame: &[u8]) -> Result<()> {
        timeout(WAIT, self.data.1.send(frame)).await?
    }

    async fn expect(&mut self, frame: &[u8]) -> Result<()> {
        assert_eq!(timeout(WAIT, self.data.0.recv()).await??, frame);
        Ok(())
    }
}

struct Server {
    fd: RawFd,
    tasks: JoinSet<Result<()>>,
}

impl Server {
    async fn finish(mut self, error: Option<i32>) -> Result<()> {
        if error.is_none() {
            // serve registers SIGTERM before accepting the first client.
            assert_eq!(unsafe { libc::raise(libc::SIGTERM) }, 0);
        }
        let result = timeout(SHUTDOWN, self.tasks.join_next()).await?.unwrap()?;
        if let Some(errno) = error {
            let message = result.unwrap_err().to_string();
            assert!(
                message.contains(&format!("(os error {errno})")),
                "{message}"
            );
        } else {
            result?;
        }
        assert_eq!(unsafe { libc::fcntl(self.fd, libc::F_GETFD) }, -1);
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EBADF));
        Ok(())
    }
}

fn check_cleanup() -> Result<()> {
    assert!(!ebtables(&["-L"])?.contains(&chain_name(IFACE)?));
    drop(RawIfaceLock::acquire(IFACE, None)?);
    Ok(())
}

fn ebtables(args: &[&str]) -> Result<String> {
    let out = Command::new("timeout")
        .args(["-k", "1s", "5s", "ebtables", "-t", "filter"])
        .env_remove("EBTABLES_ATOMIC_FILE")
        .args(args)
        .output()?;
    if !out.status.success() {
        return Err(zeronat::errf!(
            "ebtables {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(String::from_utf8(out.stdout)?)
}

struct ForeignChain<'a>(&'a str);

impl Drop for ForeignChain<'_> {
    fn drop(&mut self) {
        let _ = ebtables(&["-F", self.0]);
        let _ = ebtables(&["-X", self.0]);
    }
}

// PACKET_STATISTICS counts packets admitted by cBPF and resets on read.
fn admitted(fd: RawFd) -> io::Result<u32> {
    let mut stats = libc::tpacket_stats {
        tp_packets: 0,
        tp_drops: 0,
    };
    let mut len = size_of::<libc::tpacket_stats>() as libc::socklen_t;
    // SAFETY: stats and len are writable for the sizes passed to getsockopt.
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
    assert_eq!(stats.tp_drops, 0);
    Ok(stats.tp_packets)
}

// Watch the executable itself. A rule listing alone misses redundant commands.
struct ExecWatch(OwnedFd);

impl ExecWatch {
    fn new() -> io::Result<Self> {
        let path = std::env::split_paths(&std::env::var_os("PATH").unwrap())
            .map(|dir| dir.join("ebtables"))
            .find(|file| file.is_file())
            .expect("ebtables must be on PATH");
        let path = CString::new(path.as_os_str().as_encoded_bytes())?;
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: inotify_init1 returned a new descriptor and path is NUL-terminated.
        let watch = Self(unsafe { OwnedFd::from_raw_fd(fd) });
        if unsafe { libc::inotify_add_watch(fd, path.as_ptr(), libc::IN_OPEN) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(watch)
    }

    fn opened(&self) -> io::Result<bool> {
        let mut buf = [0u8; 4096];
        // SAFETY: the buffer is writable for its full length.
        let n = unsafe { libc::read(self.0.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        if n >= 0 {
            return Ok(n > 0);
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::WouldBlock {
            return Ok(false);
        }
        Err(err)
    }
}

#[test]
#[ignore = "requires root netns"]
fn test_bridged_veth_pppoe_isolation_and_ebtables() -> Result<()> {
    in_netns(async {
        let lab = Lab::new()?;
        for blocked in [true, false] {
            let watch = ExecWatch::new()?;
            let server = lab.serve(blocked)?;
            assert_eq!(watch.opened()?, blocked);
            let (mut client, lease) = lab.establish("one").await?;
            assert_eq!(admitted(server.fd)?, 2);
            lab.host_traffic()?;
            lab.exchange(&mut client, lease).await?;
            assert_eq!(admitted(server.fd)?, 1);
            lab.check_lan(lease, blocked).await?;
            assert!(timeout(QUIET, client.data.0.recv()).await.is_err());
            drop(client);
            lab.wait_for_disconnect().await?;
            assert!(!watch.opened()?);
            server.finish(None).await?;
            assert_eq!(watch.opened()?, blocked);
            check_cleanup()?;
        }
        Ok(())
    })
}

#[test]
#[ignore = "requires root netns"]
fn test_oversized_truncated_and_non_pppoe_dropped() -> Result<()> {
    in_netns(async {
        let lab = Lab::new()?;
        netns_test::set_link_mtu(IFACE, 1500)?;
        let server = lab.serve(false)?;
        let (mut client, lease) = lab.establish("one").await?;
        assert_eq!(admitted(server.fd)?, 2);
        // The socket keeps its original limit. Raise both live MTUs to prevent
        // veth from discarding the packets before AF_PACKET sees them.
        netns_test::set_link_mtu(WAN, 3000)?;
        netns_test::set_link_mtu(IFACE, 3000)?;
        const MAX: usize = 1514;
        for len in [MAX + 1, MAX + 64 + 1] {
            lab.wan
                .get_ref()
                .send_frame(&session(lease, AC, &vec![0x55; len - 20]))?;
        }
        let mut frame = session(lease, AC, b"invalid");
        // Linux refuses a short SOCK_RAW Ethernet send. Exercise the same
        // boundary on the authenticated port, where arbitrary lengths are legal.
        assert_eq!(
            lab.wan
                .get_ref()
                .send_frame(&frame[..13])
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EINVAL)
        );
        client.send(&frame[..13]).await?;
        for ether in [0x0800u16, 0x0806, 0x8100, 0x86dd] {
            frame[12..14].copy_from_slice(&ether.to_be_bytes());
            lab.wan.get_ref().send_frame(&frame)?;
        }
        let payload = vec![0x77; MAX - 20];
        lab.wan
            .get_ref()
            .send_frame(&session(lease, AC, &payload))?;
        client.expect(&session(STATION, AC, &payload)).await?;
        assert_eq!(
            admitted(server.fd)?,
            3,
            "both oversized frames must reach the packet socket"
        );
        client
            .send(&session(AC, STATION, &vec![0x55; MAX + 1 - 20]))
            .await?;
        lab.assert_no_tx().await?;
        client.send(&session(AC, STATION, &payload)).await?;
        assert_eq!(lab.upstream().await?, session(AC, lease, &payload));
        assert!(timeout(QUIET, client.data.0.recv()).await.is_err());
        server.finish(None).await?;
        check_cleanup()
    })
}

#[test]
#[ignore = "requires root netns"]
fn test_empty_leases_drop_all_and_zero_wan_tx() -> Result<()> {
    in_netns(async {
        let lab = Lab::new()?;
        let watch = ExecWatch::new()?;
        let server = lab.serve(true)?;
        assert!(watch.opened()?);
        assert!(lab.ports().await?.is_empty());
        let mut other = session(STATION, AC, b"other");
        other[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        for _ in 0..128 {
            lab.wan
                .get_ref()
                .send_frame(&discovery_reply(STATION, CODE_PADO, UNIQ))?;
            lab.wan
                .get_ref()
                .send_frame(&session(STATION, AC, b"idle"))?;
            lab.wan.get_ref().send_frame(&other)?;
        }
        lab.assert_no_tx().await?;
        assert_eq!(admitted(server.fd)?, 0);
        for id in ["one", "two"] {
            let (client, lease) = lab.establish(id).await?;
            assert_eq!(admitted(server.fd)?, 2);
            drop(client);
            lab.wait_for_disconnect().await?;
            lab.wan
                .get_ref()
                .send_frame(&session(lease, AC, b"expired"))?;
            lab.assert_no_tx().await?;
            assert_eq!(admitted(server.fd)?, 0);
        }
        assert!(!watch.opened()?);
        server.finish(None).await?;
        assert!(watch.opened()?);
        check_cleanup()
    })
}

impl Lab {
    async fn assert_no_tx(&self) -> Result<()> {
        let start = Instant::now();
        while let Some(frame) = recv(&self.wan, QUIET).await? {
            // Bridge membership reports and IPv6 neighbor discovery run independently.
            let igmp = frame.starts_with(&[1, 0, 0x5e])
                && frame[12..14] == [8, 0]
                && frame.get(23) == Some(&2);
            let ipv6 = frame.starts_with(&[0x33, 0x33]) && frame[12..14] == [0x86, 0xdd];
            let local = self.links.macs.values().any(|mac| *mac == frame[6..12]);
            assert!(
                local && (igmp || ipv6),
                "unexpected WAN TX {:02x?}",
                &frame[..14]
            );
            assert!(start.elapsed() < WAIT);
        }
        Ok(())
    }
}

#[test]
#[ignore = "requires root netns"]
fn test_so_lock_filter_real_kernel_alloc_and_eviction_failure() -> Result<()> {
    in_netns(async {
        let lab = Lab::new()?;
        let server = lab.serve(true)?;
        netns_test::lock_socket_filter(server.fd)?;
        let mut client = lab.connect("one").await?;
        for count in 1..=2 {
            client.send(&build_padi(STATION, &[], Some(UNIQ))).await?;
            timeout(WAIT, async {
                loop {
                    let ports = lab.ports().await?;
                    if let [port] = ports.as_slice() {
                        if port.rx_frames == count {
                            assert!(port.macs.is_empty(), "failed allocation retained a lease");
                            return Ok::<_, zeronat::Error>(());
                        }
                    }
                    sleep(Duration::from_millis(10)).await;
                }
            })
            .await??;
            lab.assert_no_tx().await?;
        }
        drop(client);
        lab.wait_for_disconnect().await?;
        server.finish(None).await?;
        check_cleanup()?;

        for intermediate in [true, false] {
            let server = lab.serve(true)?;
            let (first, lease) = lab.establish("one").await?;
            let remaining = if intermediate {
                let (mut second, other) = lab.establish("two").await?;
                assert_ne!(lease, other);
                lab.exchange(&mut second, other).await?;
                Some((second, other))
            } else {
                None
            };
            installed(&chain_name(IFACE)?)?;
            netns_test::lock_socket_filter(server.fd)?;
            // Closing control revokes its data port. Wait for that port to close
            // before testing the other lease, without waiting for server exit.
            let start = Instant::now();
            drop(first.control);
            let mut revoked = first.data.0;
            assert!(timeout(WAIT, revoked.recv()).await?.is_err());
            if let Some((mut second, other)) = remaining {
                lab.wan
                    .get_ref()
                    .send_frame(&session(other, AC, b"after eviction"))?;
                assert!(timeout(WAIT, second.data.0.recv()).await?.is_err());
            }
            server.finish(Some(libc::EPERM)).await?;
            check_cleanup()?;
            assert!(start.elapsed() <= SHUTDOWN);
        }
        Ok(())
    })
}

#[test]
#[ignore = "requires root netns"]
fn test_interface_deletion_triggers_terminal_shutdown() -> Result<()> {
    in_netns(async {
        let lab = Lab::new()?;
        let server = lab.serve(true)?;
        let (_client, _) = lab.establish("one").await?;
        installed(&chain_name(IFACE)?)?;
        let start = Instant::now();
        netns_test::delete_link(IFACE)?;
        server.finish(Some(libc::ENODEV)).await?;
        check_cleanup()?;
        assert!(start.elapsed() <= SHUTDOWN);
        Ok(())
    })
}

#[test]
#[ignore = "requires root netns"]
fn test_renamed_interface_stops_forwarding_and_shuts_down() -> Result<()> {
    in_netns(async {
        let lab = Lab::new()?;
        let sockets = || fs::read_to_string("/proc/net/packet").map(|s| s.lines().count());
        let before = sockets()?;
        let mut server = lab.server_process(false).await?;
        let (mut client, lease) = lab.establish("one").await?;
        lab.exchange(&mut client, lease).await?;
        installed(&chain_name(IFACE)?)?;
        assert!(sockets()? > before);
        netns_test::set_link_down(IFACE)?;
        netns_test::ip(&["link", "set", IFACE, "name", "renamed0"])?;
        netns_test::set_link_up("renamed0")?;
        lab.wan
            .get_ref()
            .send_frame(&session(lease, AC, b"after rename"))?;
        let _ = client.send(&session(AC, STATION, b"after rename")).await;
        let status = server.wait(WAIT).await?;
        assert_eq!(status.code(), Some(1));
        assert!(timeout(WAIT, client.data.0.recv()).await?.is_err());
        lab.assert_no_tx().await?;
        assert_eq!(sockets()?, before);
        netns_test::delete_link("renamed0")?;
        check_cleanup()
    })
}

struct Process(Child);

impl Process {
    async fn wait(&mut self, limit: Duration) -> io::Result<ExitStatus> {
        let start = Instant::now();
        loop {
            if let Some(status) = self.0.try_wait()? {
                return Ok(status);
            }
            if start.elapsed() >= limit {
                return Err(io::ErrorKind::TimedOut.into());
            }
            sleep(Duration::from_millis(5)).await;
        }
    }

    async fn kill(&mut self) -> io::Result<()> {
        self.0.kill()?;
        assert_eq!(self.wait(WAIT).await?.signal(), Some(libc::SIGKILL));
        Ok(())
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            tokio::task::block_in_place(|| {
                let _ = tokio::runtime::Handle::current().block_on(self.wait(WAIT));
            });
        }
    }
}

impl Lab {
    async fn server_process(&self, timed: bool) -> Result<Process> {
        self.start_server(Path::new(env!("CARGO_BIN_EXE_zeronat")), &["one"], timed)
            .await
    }

    async fn start_server(&self, bin: &Path, clients: &[&str], timed: bool) -> Result<Process> {
        self.start_with_stderr(bin, clients, timed, Stdio::null())
            .await
    }

    async fn start_with_stderr(
        &self,
        bin: &Path,
        clients: &[&str],
        timed: bool,
        stderr: Stdio,
    ) -> Result<Process> {
        let mut command = Command::new(bin);
        command
            .stderr(stderr)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("ZERONAT_SEED", self.seed.to_hex())
            .args([
                "server",
                "--bind",
                "127.0.0.1",
                "--control",
                &PORT.to_string(),
                "--raw-iface",
                IFACE,
                "--raw-ebtables",
                "--workers",
                "1",
            ]);
        for id in clients {
            command.args(["--client", id]);
        }
        if timed {
            command.args(["--exit-after", "1"]);
        }
        let mut process = Process(command.spawn()?);
        timeout(Duration::from_secs(20), async {
            loop {
                if let Some(status) = process.0.try_wait()? {
                    return Err(zeronat::errf!("server exited during startup: {status}"));
                }
                if self.ports().await.is_ok() {
                    return Ok(process);
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await?
    }

    fn refused(&self, reason: &str) -> Result<()> {
        let mut settings = self.settings(true);
        settings.control_port = PORT + 1;
        let start = Instant::now();
        let error = boot(settings)
            .err()
            .expect("unexpected second server")
            .to_string();
        assert!(error.contains(reason), "{error}");
        assert!(start.elapsed() < NORMAL);
        Ok(())
    }
}

#[test]
#[ignore = "requires root netns"]
fn test_full_and_closed_stderr_allow_ordered_shutdown() -> Result<()> {
    use std::io::Write;
    in_netns(async {
        let lab = Lab::new()?;
        for closed in [false, true] {
            for timed in [false, true] {
                let (reader, mut writer) = io::pipe()?;
                let _reader = if closed {
                    drop(reader);
                    None
                } else {
                    // SAFETY: writer owns an open pipe descriptor.
                    let size = unsafe { libc::fcntl(writer.as_raw_fd(), libc::F_GETPIPE_SZ) };
                    assert!(size > 0);
                    writer.write_all(&vec![0; size as usize])?;
                    Some(reader)
                };
                let mut server = lab
                    .start_with_stderr(
                        Path::new(env!("CARGO_BIN_EXE_zeronat")),
                        &["one"],
                        timed,
                        writer.into(),
                    )
                    .await?;
                installed(&chain_name(IFACE)?)?;
                if !timed {
                    assert_eq!(unsafe { libc::kill(server.0.id() as _, libc::SIGTERM) }, 0);
                }
                assert!(server
                    .wait(if timed { WAIT } else { NORMAL })
                    .await?
                    .success());
                check_cleanup()?;
            }
        }
        Ok(())
    })
}

#[test]
#[ignore = "requires root netns"]
fn test_stopped_file_writer_cannot_hold_firewall_or_sockets() -> Result<()> {
    in_netns(async {
        let lab = Lab::new()?;
        let path = std::env::temp_dir().join(format!("zeronat-log-{}", std::process::id()));
        let file = fs::File::create_new(&path)?;
        fs::remove_file(path)?;
        let mut server = lab
            .start_with_stderr(
                Path::new(env!("CARGO_BIN_EXE_zeronat")),
                &["one"],
                false,
                file.try_clone()?.into(),
            )
            .await?;
        installed(&chain_name(IFACE)?)?;
        let pid = server.0.id();
        let children = fs::read_to_string(format!("/proc/{pid}/task/{pid}/children"))?;
        let writer: libc::pid_t = children.trim().parse()?;
        assert!(writer > 1);
        assert!(file.metadata()?.len() > 0);
        // SAFETY: the only child after firewall installation is the file writer.
        assert_eq!(unsafe { libc::kill(writer, libc::SIGSTOP) }, 0);
        timeout(WAIT, async {
            while !fs::read_to_string(format!("/proc/{writer}/status"))?
                .lines()
                .any(|line| line.starts_with("State:\tT"))
            {
                tokio::task::yield_now().await;
            }
            io::Result::Ok(())
        })
        .await??;
        // SAFETY: server owns this child until wait completes.
        assert_eq!(unsafe { libc::kill(pid as _, libc::SIGTERM) }, 0);
        assert!(server.wait(NORMAL).await?.success());
        assert!(!Path::new(&format!("/proc/{writer}")).exists());
        drop(std::net::TcpListener::bind(("127.0.0.1", PORT))?);
        drop(std::net::UdpSocket::bind(("127.0.0.1", PORT))?);
        check_cleanup()
    })
}

#[test]
#[ignore = "requires root netns"]
fn test_stalled_regular_stderr_allows_ordered_shutdown() -> Result<()> {
    use std::io::{Seek, SeekFrom};
    const LIMIT: u64 = 1 << 20;
    in_netns(async {
        if std::env::var_os("ZERONAT_STALL_STDERR").is_some() {
            // Only this file starts at the size limit. Pipe writes by the
            // firewall commands are unaffected. A write here stops the child.
            extern "C" fn stall(_: libc::c_int) {
                // SAFETY: raise is signal-safe and SIGSTOP cannot be caught.
                unsafe { libc::raise(libc::SIGSTOP) };
            }
            let limit = libc::rlimit {
                rlim_cur: LIMIT as _,
                rlim_max: LIMIT as _,
            };
            // SAFETY: this isolated child owns the limit and signal disposition.
            unsafe {
                assert_ne!(
                    libc::signal(libc::SIGXFSZ, stall as *const () as _),
                    libc::SIG_ERR
                );
                assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &limit), 0);
            }
            let lab = Lab::new()?;
            let _log = if std::env::var_os("ZERONAT_IGNORE_SIGCHLD").is_some() {
                // Firewall commands need waitable children after logger startup.
                // SAFETY: only this subprocess changes its signal disposition.
                unsafe {
                    let old = libc::signal(libc::SIGCHLD, libc::SIG_IGN);
                    assert_ne!(old, libc::SIG_ERR);
                    let log = zeronat::secret::diagnostic::server_log();
                    assert_ne!(libc::signal(libc::SIGCHLD, old), libc::SIG_ERR);
                    Some(log)
                }
            } else {
                None
            };
            let server = lab.serve(true)?;
            let (_client, _) = lab.establish("one").await?;
            installed(&chain_name(IFACE)?)?;
            zeronat::logging::write_stderr(format_args!("stalled log"));
            timeout(NORMAL, server.finish(None)).await??;
            return check_cleanup();
        }

        let path = std::env::temp_dir().join(format!("zeronat-stderr-{}", std::process::id()));
        let mut file = fs::File::create_new(&path)?;
        fs::remove_file(path)?;
        file.seek(SeekFrom::Start(LIMIT))?;
        for ignore in [false, true] {
            let mut command = Command::new(std::env::current_exe()?);
            command
                .args([
                    "--ignored",
                    "--exact",
                    "test_stalled_regular_stderr_allows_ordered_shutdown",
                ])
                .env("ZERONAT_STALL_STDERR", "1")
                .stderr(file.try_clone()?);
            if ignore {
                command.env("ZERONAT_IGNORE_SIGCHLD", "1");
            }
            let mut child = Process(command.spawn()?);
            assert!(child.wait(WAIT).await?.success());
            assert_eq!(file.metadata()?.len(), 0);
            check_cleanup()?;
        }
        Ok(())
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sigterm_interrupts_initial_config_fifo_read() -> Result<()> {
    let path = std::env::temp_dir().join(format!("zeronat-fifo-{}", std::process::id()));
    let (mut server, _writer) = start_config_fifo(&path).await?;
    let pid = server.0.id();
    assert_eq!(fs::read_dir(format!("/proc/{pid}/task"))?.count(), 2);
    assert_eq!(unsafe { libc::kill(pid as _, libc::SIGTERM) }, 0);
    let status = server.wait(NORMAL).await;
    fs::remove_file(zeronat::config::lock_path(&path))?;
    fs::remove_file(path)?;
    assert!(status?.success());
    Ok(())
}

async fn start_config_fifo(path: &Path) -> Result<(Process, fs::File)> {
    use std::os::unix::fs::OpenOptionsExt;
    let name = CString::new(path.as_os_str().as_encoded_bytes())?;
    // SAFETY: name is a NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    let server = Process(
        Command::new(env!("CARGO_BIN_EXE_zeronat"))
            .args(["server", "--workers", "1", "--config"])
            .arg(path)
            .spawn()?,
    );
    let writer = timeout(WAIT, async {
        loop {
            match fs::OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(path)
            {
                Err(e) if e.raw_os_error() == Some(libc::ENXIO) => {
                    sleep(Duration::from_millis(5)).await
                }
                result => return result,
            }
        }
    })
    .await??;
    Ok((server, writer))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sigint_interrupts_initial_config_shared_lock() -> Result<()> {
    let dir = std::env::temp_dir().join(zeronat::secret::generate()?);
    fs::create_dir(&dir)?;
    let path = dir.join("server.toml");
    let sibling = zeronat::config::lock_path(&path);
    let lock = fs::File::create_new(&sibling)?;
    lock.lock()?;
    fs::write(&path, [])?;
    let mut server = Process(
        Command::new(env!("CARGO_BIN_EXE_zeronat"))
            .args(["server", "--workers", "1", "--config"])
            .arg(&path)
            .spawn()?,
    );
    let pid = server.0.id();
    timeout(WAIT, async {
        loop {
            if fs::read_dir(format!("/proc/{pid}/fd"))?
                .flatten()
                .any(|fd| fs::read_link(fd.path()).is_ok_and(|path| path == sibling))
            {
                return io::Result::Ok(());
            }
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await??;
    // SAFETY: the child holds the open sibling descriptor until cancelled.
    assert_eq!(unsafe { libc::kill(pid as _, libc::SIGINT) }, 0);
    assert!(server.wait(NORMAL).await?.success());
    assert_eq!(fs::metadata(&path)?.len(), 0);
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sigterm_interrupts_initial_config_regular_file_read() -> Result<()> {
    interrupt_leased_startup(false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sigterm_interrupts_malformed_config_lock_open() -> Result<()> {
    interrupt_leased_startup(true).await
}

async fn interrupt_leased_startup(malformed: bool) -> Result<()> {
    let dir = std::env::temp_dir().join(zeronat::secret::generate()?);
    fs::create_dir(&dir)?;
    let path = dir.join("server.toml");
    let lease_path = if malformed {
        dir.join("lease")
    } else {
        path.clone()
    };
    let file = fs::File::create_new(&lease_path)?;
    let fd = file.as_raw_fd();
    // SAFETY: file owns fd. Disable SIGIO delivery to the test process.
    unsafe {
        assert_eq!(libc::fcntl(fd, libc::F_SETLEASE, libc::F_WRLCK), 0);
        assert_eq!(libc::fcntl(fd, libc::F_SETOWN, 0), 0);
    }
    let mut server = if malformed {
        use std::io::Write;
        // Pause the initial read after it has opened the shared lock. Only
        // the quarantine pass opens the leased sibling.
        let (server, mut writer) = start_config_fifo(&path).await?;
        fs::rename(&lease_path, zeronat::config::lock_path(&path))?;
        fs::remove_file(&path)?;
        fs::write(&path, "[broken")?;
        writer.write_all(b"[broken")?;
        server
    } else {
        Process(
            Command::new(env!("CARGO_BIN_EXE_zeronat"))
                .args(["server", "--workers", "1", "--config"])
                .arg(&path)
                .spawn()?,
        )
    };
    timeout(WAIT, async {
        // SAFETY: the descriptor remains open until the child exits.
        while unsafe { libc::fcntl(fd, libc::F_GETLEASE) } == libc::F_WRLCK {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    let pid = server.0.id();
    let threads = fs::read_dir(format!("/proc/{pid}/task"))?.count();
    // SAFETY: pid identifies the child waiting for this lease.
    assert_eq!(unsafe { libc::kill(pid as _, libc::SIGTERM) }, 0);
    let status = server.wait(NORMAL).await;
    if malformed {
        assert_eq!(fs::read(&path)?, b"[broken");
    }
    drop(file);
    fs::remove_dir_all(dir)?;
    assert!(status?.success());
    assert_eq!(threads, 2);
    Ok(())
}

fn installed(chain: &str) -> Result<String> {
    let table = ebtables(&["-L"])?;
    assert!(table.contains(&format!(
        "Bridge chain: {chain}, entries: 32, policy: RETURN"
    )));
    assert_eq!(table.matches(&format!("-j {chain}")).count(), 1);
    let forward = table
        .split_once("Bridge chain: FORWARD,")
        .unwrap()
        .1
        .split("\n\n")
        .next()
        .unwrap();
    assert!(forward
        .lines()
        .any(|line| line.trim() == format!("-j {chain}")));
    Ok(table)
}

#[test]
#[ignore = "requires root netns"]
fn test_ebtables_blocks_lan_flood_and_cleans_up() -> Result<()> {
    in_netns(async {
        let lab = Lab::new()?;
        let chain = chain_name(IFACE)?;
        {
            assert!(!ebtables(&["-L"])?.contains(&chain));
            let _guard = ForeignChain(&chain);
            ebtables(&["-N", &chain, "-P", "RETURN"])?;
            ebtables(&["-A", &chain, "-j", "ACCEPT"])?;
            let foreign = ebtables(&["-L"])?;
            lab.refused("foreign rule")?;
            assert_eq!(ebtables(&["-L"])?, foreign);
        }
        check_cleanup()?;

        let mut first = lab.server_process(false).await?;
        let before = installed(&chain)?;
        let (mut client, lease) = lab.establish("one").await?;
        lab.refused("already owned")?;
        assert_eq!(installed(&chain)?, before);
        lab.exchange(&mut client, lease).await?;
        lab.check_lan(lease, true).await?;
        first.kill().await?;
        drop(client);
        assert_eq!(installed(&chain)?, before);

        let mut recovered = lab.server_process(false).await?;
        assert_ne!(installed(&chain)?, before);
        let (mut client, lease) = lab.establish("one").await?;
        lab.exchange(&mut client, lease).await?;
        lab.check_lan(lease, true).await?;
        let start = Instant::now();
        assert_eq!(
            unsafe { libc::kill(recovered.0.id() as libc::pid_t, libc::SIGTERM) },
            0
        );
        assert!(recovered.wait(SHUTDOWN).await?.success());
        assert!(start.elapsed() < NORMAL);
        check_cleanup()?;

        let spawn_at = Instant::now();
        let mut timed = lab.server_process(true).await?;
        let deadline = Instant::now() + Duration::from_secs(1);
        installed(&chain)?;
        assert!(timed.wait(WAIT).await?.success());
        let shutdown = deadline.elapsed();
        assert!(shutdown < NORMAL, "shutdown took {shutdown:?}");
        let elapsed = spawn_at.elapsed();
        assert!(
            (Duration::from_millis(900)..WAIT).contains(&elapsed),
            "server exited after {elapsed:?}"
        );
        check_cleanup()
    })
}

const LCP: u16 = 0xc021;
const PAP: u16 = 0xc023;
const IPCP: u16 = 0x8021;

fn control(proto: u16, code: u8, id: u8, data: &[u8]) -> Vec<u8> {
    let len = u16::try_from(data.len() + 4).unwrap();
    [
        &proto.to_be_bytes()[..],
        &[code, id],
        &len.to_be_bytes(),
        data,
    ]
    .concat()
}

impl Lab {
    async fn ppp(&self, lease: MacAddr, proto: u16, code: u8) -> Result<Vec<u8>> {
        let frame = self.upstream().await?;
        let header = parse_session_frame(&frame)?;
        assert_eq!(header.eth.src, lease);
        assert_eq!(header.eth.dst, AC);
        assert_eq!(header.session_id, SID);
        let packet = &frame[header.ppp_start..header.ppp_end];
        assert_eq!(packet[..2], proto.to_be_bytes());
        assert_eq!(packet[2], code);
        assert_eq!(
            u16::from_be_bytes([packet[4], packet[5]]) as usize,
            packet.len() - 2
        );
        Ok(packet.to_vec())
    }

    async fn authenticate(&self, lease: MacAddr) -> Result<()> {
        let send = |proto, code, id, body: &[u8]| {
            self.wan
                .get_ref()
                .send_frame(&session(lease, AC, &control(proto, code, id, body)))
        };
        let request = self.ppp(lease, LCP, 1).await?;
        assert_eq!(&request[6..12], &[1, 4, 5, 0, 5, 6]); // MRU 1280 and Magic-Number
        let options = [1, 4, 5, 0, 3, 4, 0xc0, 0x23, 5, 6, 1, 2, 3, 4];
        send(LCP, 1, 7, &options)?;
        assert_eq!(self.ppp(lease, LCP, 2).await?, control(LCP, 2, 7, &options));
        send(LCP, 2, request[3], &request[6..])?;

        let auth = self.ppp(lease, PAP, 1).await?;
        assert!(
            &auth[6..] == b"\x04user\x04pass",
            "PAP credentials did not match"
        );
        send(PAP, 2, auth[3], b"\x02OK")?;

        let ip = self.ppp(lease, IPCP, 1).await?;
        let peer = [3, 6, 192, 0, 2, 1];
        let assigned = [
            3, 6, 192, 0, 2, 2, 129, 6, 192, 0, 2, 3, 131, 6, 192, 0, 2, 4,
        ];
        send(IPCP, 1, 8, &peer)?;
        assert_eq!(self.ppp(lease, IPCP, 2).await?, control(IPCP, 2, 8, &peer));
        send(IPCP, 3, ip[3], &assigned)?;
        let retry = self.ppp(lease, IPCP, 1).await?;
        assert_eq!(&retry[6..], &assigned);
        send(IPCP, 2, retry[3], &retry[6..])?;

        // The first tick after IPCP opens sends the client's own Echo-Request.
        let probe = self.ppp(lease, LCP, 9).await?;
        assert_eq!(&probe[6..], &request[12..16]);
        send(LCP, 10, probe[3], &[1, 2, 3, 4])?;

        // A full MRU forces both directions to carry a maximum-sized datagram.
        let mut echo = vec![0x55; 1280 - 4];
        echo[..4].copy_from_slice(&[1, 2, 3, 4]);
        send(LCP, 9, 9, &echo)?;
        echo[..4].copy_from_slice(&request[12..16]);
        assert_eq!(self.ppp(lease, LCP, 10).await?, control(LCP, 10, 9, &echo));
        Ok(())
    }
}

async fn check_outer_packets(capture: &AsyncFd<RawSocket>) -> Result<()> {
    let mut control = [false; 2];
    let mut largest = [0; 2];
    let start = Instant::now();
    while let Some(frame) = recv(capture, QUIET).await? {
        assert!(start.elapsed() < WAIT);
        if frame.get(12..14) != Some(&[8, 0]) || frame[23] != 17 {
            continue;
        }
        let ip = &frame[14..];
        let udp = &ip[usize::from(ip[0] & 15) * 4..];
        let direction = if udp[..2] == PORT.to_be_bytes() {
            0
        } else if udp[2..4] == PORT.to_be_bytes() {
            1
        } else {
            continue;
        };
        let size = u16::from_be_bytes([ip[2], ip[3]]);
        assert_eq!(usize::from(size), ip.len());
        assert!(size <= 1480, "outer IPv4 length {size}");
        match udp[8] {
            CLASS_KCP => control[direction] = true,
            CLASS_DGRAM => largest[direction] = largest[direction].max(size),
            _ => {}
        }
    }
    assert!(admitted(capture.as_raw_fd())? > 0);
    assert_eq!(control, [true; 2]);
    assert_eq!(largest, [1360; 2]);
    Ok(())
}

fn sha256(path: &Path) -> io::Result<String> {
    let mut hash = Sha256::new();
    io::copy(&mut fs::File::open(path)?, &mut hash)?;
    Ok(format!("{:x}", hash.finalize()))
}

fn check_digests(baseline: &str, workspace: &str, expected: Option<&str>) -> Result<()> {
    let pin = expected.ok_or("set ZERONAT_BASELINE_ZNPPPOE_SHA256 to the baseline SHA-256")?;
    if pin.len() != 64 || !pin.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("ZERONAT_BASELINE_ZNPPPOE_SHA256 must contain 64 hex digits".into());
    }
    if baseline.eq_ignore_ascii_case(workspace) {
        return Err("baseline and workspace znpppoe have identical contents".into());
    }
    if !baseline.eq_ignore_ascii_case(pin) {
        return Err("baseline does not match ZERONAT_BASELINE_ZNPPPOE_SHA256".into());
    }
    Ok(())
}

#[test]
fn baseline_requires_a_distinct_pinned_digest() {
    let baseline = "ab".repeat(32);
    let workspace = "cd".repeat(32);
    let same_version_rebuild = "ef".repeat(32);
    assert!(check_digests(&baseline, &workspace, None).is_err());
    assert!(check_digests(&same_version_rebuild, &workspace, None).is_err());
    assert!(check_digests(&baseline, &workspace, Some(&workspace)).is_err());
    assert!(check_digests(&workspace, &workspace, Some(&workspace)).is_err());
    for invalid in ["a".repeat(63), "g".repeat(64)] {
        assert!(check_digests(&invalid, &workspace, Some(&invalid)).is_err());
    }
    check_digests(&baseline, &workspace, Some(&baseline.to_uppercase())).unwrap();
}

fn check_baseline(baseline: &Path, workspace: &Path) -> Result<()> {
    let digest = sha256(baseline)?;
    let current = sha256(workspace)?;
    let expected = std::env::var_os("ZERONAT_BASELINE_ZNPPPOE_SHA256");
    let pin = expected.as_ref().map(|v| v.to_string_lossy());
    check_digests(&digest, &current, pin.as_deref())?;

    let probe = |arg: &str| {
        Command::new("timeout")
            .env_clear()
            .args(["-k", "1s", "5s"])
            .arg(baseline)
            .arg(arg)
            .output()
    };
    let version = probe("--version")?;
    if version.status.success() && version.stdout.starts_with(b"znpppoe ") {
        return Ok(());
    }
    // Older znpppoe builds identify themselves in the usage message on stderr.
    if version.status.code() == Some(1) && version.stderr == b"Error: unknown argument: --version\n"
    {
        let help = probe("--help")?;
        if help.status.code() == Some(2)
            && help
                .stderr
                .starts_with(b"znpppoe (--host IP:PORT | --dht) ")
        {
            return Ok(());
        }
    }
    Err("baseline did not identify itself as znpppoe".into())
}

fn interop_binaries() -> Result<[PathBuf; 2]> {
    let baseline = PathBuf::from(
        std::env::var("ZERONAT_BASELINE_ZNPPPOE")
            .expect("set ZERONAT_BASELINE_ZNPPPOE to a previous znpppoe binary"),
    );
    let workspace = Path::new(env!("CARGO_BIN_EXE_zeronat")).with_file_name("znpppoe");
    assert!(
        baseline.is_file(),
        "ZERONAT_BASELINE_ZNPPPOE must name an existing binary"
    );
    assert!(
        workspace.is_file(),
        "build znpppoe with cargo build -p znpppoe --locked"
    );
    let baseline = baseline.canonicalize()?;
    let workspace = workspace.canonicalize()?;
    check_baseline(&baseline, &workspace)?;
    Ok([baseline, workspace])
}

#[test]
#[ignore = "requires root netns"]
fn test_baseline_and_workspace_znpppoe_interop() -> Result<()> {
    in_netns(async {
        let binaries = tokio::task::spawn_blocking(interop_binaries).await??;
        let lab = Lab::new()?;
        for binary in binaries {
            let server = lab.serve(true)?;
            let capture = packet_socket("lo")?;
            let mut client = Process(
                Command::new(binary)
                    .stderr(Stdio::null())
                    .env_clear()
                    .env("ZN_SECRET", lab.seed.network())
                    .env("ZN_CLIENT_ID", "one")
                    .env("ZN_CLIENT_SECRET", lab.seed.client("one"))
                    .env("ZN_USER", "user")
                    .env("ZN_PASSWORD", "pass")
                    .env("ZN_PROXY_USER", "proxy")
                    .env("ZN_PROXY_PASS", "test")
                    .args([
                        "--host",
                        &format!("127.0.0.1:{PORT}"),
                        "--connections",
                        "1",
                        "--socks-listen",
                        "127.0.0.1:0",
                        "--http-listen",
                        "127.0.0.1:0",
                    ])
                    .spawn()?,
            );
            let (lease, first) = lab.discovery(CODE_PADI).await?;
            let (same, second) = lab.discovery(CODE_PADR).await?;
            assert_eq!(same, lease);
            assert_ne!(first, second);
            lab.host_traffic()?;
            lab.authenticate(lease).await?;
            // Two discovery replies, two LCP packets, one PAP response, three
            // IPCP packets and both echo directions. No host session traffic passes cBPF.
            assert_eq!(admitted(server.fd)?, 10);
            lab.check_lan(lease, true).await?;
            check_outer_packets(&capture).await?;
            client.kill().await?;
            server.finish(None).await?;
            check_cleanup()?;
        }
        Ok(())
    })
}
