// A test crate cannot see the crate-private spawn helper, and its tasks are not
// in the shipped binary.
#![allow(clippy::disallowed_methods)]

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::{sleep, timeout};

use zeronat::client::PairPath;
use zeronat::clientproto::{
    ClientMsg, ClientSnapshotBody, LinkStatus, PppPhase, ServerSecret, SessionMode,
};
use zeronat::proto::{Msg, PathStatus, PeerStatus, Proto, Source, PROVIDES_EXIT, PROVIDES_SEGMENT};
use zeronat::server::{ListenerSpec, ServerSettings};

const SECRET: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
const SECRET_B: &str = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100";
const SECRET_C: &str = "111122223333444455556666777788889999aaaabbbbccccddddeeeeffff0000";
const SECRET_D: &str = "22223333444455556666777788889999aaaabbbbccccddddeeeeffff00001111";
const SECRET_E: &str = "3333444455556666777788889999aaaabbbbccccddddeeeeffff000011112222";
const SECRET_F: &str = "444455556666777788889999aaaabbbbccccddddeeeeffff0000111122223333";
const SECRET_G: &str = "55556666777788889999aaaabbbbccccddddeeeeffff00001111222233334444";
const ADMIN_SECRET: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const DISCOVERY_SECRET: &str = "0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f";

/// Build a `ServerSettings` for a config-less (runtime-only) server: localhost
/// bind, removable runtime-sourced listeners, no routes, no config file. The
/// dedicated CLI-lock test pins its own cli-locked listener; here listeners stay
/// removable so the add/remove path is exercisable. Tests override fields as needed.
fn cli_settings(control: u16, tcp: Vec<u16>, udp: Vec<u16>) -> ServerSettings {
    let mut listeners: Vec<ListenerSpec> = tcp
        .into_iter()
        .map(|port| ListenerSpec {
            bind_ip: Ipv4Addr::LOCALHOST,
            proto: Proto::Tcp,
            port,
            source: Source::Runtime,
            cli_locked: false,
        })
        .collect();
    listeners.extend(udp.into_iter().map(|port| ListenerSpec {
        bind_ip: Ipv4Addr::LOCALHOST,
        proto: Proto::Udp,
        port,
        source: Source::Runtime,
        cli_locked: false,
    }));
    ServerSettings {
        bind: Ipv4Addr::LOCALHOST,
        control_port: control,
        secret: SECRET.into(),
        discovery: None,
        admin_secret: Some(ADMIN_SECRET.into()),
        cli_clients: vec![
            zeronat::config::CfgClient {
                id: "rpi".into(),
                secret: Some(SECRET.into()),
            },
            zeronat::config::CfgClient {
                id: "prov".into(),
                secret: Some(SECRET_B.into()),
            },
            zeronat::config::CfgClient {
                id: "c".into(),
                secret: Some(SECRET_C.into()),
            },
            zeronat::config::CfgClient {
                id: "c1".into(),
                secret: Some(SECRET_D.into()),
            },
            zeronat::config::CfgClient {
                id: "c2".into(),
                secret: Some(SECRET_E.into()),
            },
            zeronat::config::CfgClient {
                id: zeronat::identity::derive_client_id(Some("provider")),
                secret: Some(SECRET_F.into()),
            },
            zeronat::config::CfgClient {
                id: zeronat::identity::derive_client_id(Some("consumer")),
                secret: Some(SECRET_G.into()),
            },
        ],
        seed: None,
        held_window: Duration::ZERO,
        server_id: "0".into(),
        raw: None,
        exit_after: None,
        tap: None,
        tun: None,
        dht: None,
        listeners,
        routes: Vec::new(),
        config_path: None,
        malformed_config: None,
        file_id: None,
        file_control: None,
        file_seed: None,
        file_admin_secret: None,
        file_exit: None,
        file_exit_iface: None,
        file_clients: vec![],
    }
}

/// A plain forward of `port` to a local target port: no proxy header, default
/// idle window.
fn fwd(port: u16, target: u16) -> zeronat::client::Forward {
    zeronat::client::Forward {
        port,
        target: format!("127.0.0.1:{target}"),
        proxy: false,
        idle: None,
        enabled: true,
    }
}

/// Claim a port for the code under test to bind. A claimed number is probed on
/// TCP and UDP: the control port carries both, and one protocol being free says
/// nothing about the other.
///
/// `20000..32768` sits below the Linux default `ip_local_port_range`, so on this
/// platform the kernel does not draw ephemeral source ports from it. Fixed-port
/// daemons do sit in that window, and a host can be configured with a lower
/// range; the probes cover both cases.
///
/// The guarantees are per process: a number goes out at most once, and both
/// binds succeeded moments before it was returned. Another process can still
/// take a claimed port before the caller binds it, so the walk starts at a
/// pid-derived offset to keep concurrent test runs off each other's numbers.
fn free_port() -> u16 {
    use std::sync::atomic::{AtomicU16, Ordering};
    const LO: u16 = 20000;
    const HI: u16 = 32768;
    const SPAN: u16 = HI - LO;
    // Coprime with SPAN, so neighbouring pids start far apart.
    const STRIDE: u64 = 1013;
    static TAKEN: AtomicU16 = AtomicU16::new(0);
    let start = (u64::from(std::process::id()) * STRIDE % u64::from(SPAN)) as u16;
    loop {
        let taken = TAKEN.fetch_add(1, Ordering::Relaxed);
        assert!(taken < SPAN, "test ports exhausted: {LO}..{HI}");
        let port = LO + (start + taken) % SPAN;
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok()
            && std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok()
        {
            return port;
        }
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn boot_exposes_device_before_serving() -> zeronat::Result<()> {
    let mut settings = cli_settings(free_port(), vec![], vec![]);
    settings.exit_after = Some(1);
    let booted = zeronat::server::boot(settings)?;
    assert!(booted.raw_fd().is_none());
    booted.serve().await
}

#[cfg(unix)]
#[test]
fn single_worker_server_exits_on_deadline_and_sigterm_under_udp_load() {
    use std::process::Command;
    let dir = temp_config_dir("single-worker");
    let log = dir.join("stderr");
    for (deadline, forward) in [(true, false), (false, false), (true, true), (false, true)] {
        let control = free_port();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_zeronat"));
        cmd.args([
            "server",
            "--workers",
            "1",
            "--bind",
            "127.0.0.1",
            "--control",
        ])
        .arg(control.to_string())
        .args(["--secret", SECRET])
        .stderr(std::fs::File::create(&log).unwrap());
        let target = if forward {
            let port = free_port();
            cmd.arg("--udp").arg(port.to_string());
            port
        } else {
            control
        };
        if deadline {
            cmd.args(["--exit-after", "1"]);
        }
        let mut child = cmd.spawn().unwrap();
        let start = std::time::Instant::now();
        let socket = std::net::UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        let mut sent = 0;
        let mut terminated = None;
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if start.elapsed() > Duration::from_secs(5) {
                let _ = child.kill();
                child.wait().unwrap();
                panic!("server did not exit");
            }
            for _ in 0..256 {
                socket.send_to(&[0; 64], ("127.0.0.1", target)).unwrap();
                sent += 1;
            }
            if !deadline
                && terminated.is_none()
                && sent >= 8192
                && std::fs::read_to_string(&log)
                    .unwrap()
                    .lines()
                    .any(|line| line.contains("control listening on"))
            {
                assert_eq!(
                    unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) },
                    0
                );
                terminated = Some(std::time::Instant::now());
            }
        };
        if forward {
            assert!(std::fs::read_to_string(&log)
                .unwrap()
                .contains(&format!("listener added: 127.0.0.1 udp {target}")));
        }
        assert!(sent >= 8192);
        assert_eq!(status.code(), Some(0));
        assert_eq!(terminated.is_some(), !deadline);
        if let Some(sent) = terminated {
            assert!(sent.elapsed() < Duration::from_secs(1));
        } else {
            assert!(start.elapsed() < Duration::from_secs(2));
        }
        assert_eq!(
            std::fs::read_to_string(&log)
                .unwrap()
                .contains("server exiting after --exit-after deadline"),
            deadline
        );
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn cli_errors_reach_redirected_stderr() {
    let dir = temp_config_dir("cli-errors");
    let log = dir.join("stderr");
    for args in [
        &[
            "admin",
            "show",
            "--server",
            "127.0.0.1:0",
            "--secret",
            SECRET,
        ][..],
        &["server", "--secret", SECRET, "--admin-secret", "short"],
    ] {
        let status = std::process::Command::new(env!("CARGO_BIN_EXE_zeronat"))
            .args(args)
            .stderr(std::fs::File::create(&log).unwrap())
            .status()
            .unwrap();
        assert!(!status.success());
        assert!(std::fs::read_to_string(&log).unwrap().contains("error: "));
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn server_cli_rejects_malformed_admin_credentials() {
    let exe = env!("CARGO_BIN_EXE_zeronat");
    let run = |args: &[&str], admin_env: Option<&str>| {
        let mut command = std::process::Command::new(exe);
        command.args(args).env_remove("ZERONAT_ADMIN_SECRET");
        if let Some(value) = admin_env {
            command.env("ZERONAT_ADMIN_SECRET", value);
        }
        command.output().unwrap()
    };

    let output = run(
        &["server", "--secret", SECRET, "--admin-secret", "short"],
        None,
    );
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("64 hexadecimal"));

    let output = run(&["server", "--secret", SECRET], Some("short"));
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("64 hexadecimal"));

    let dir = temp_config_dir("admin-secret-cli");
    let path = dir.join("server.toml");
    std::fs::write(&path, "[server]\nadmin_secret = \"short\"\n").unwrap();
    let output = run(
        &[
            "server",
            "--secret",
            SECRET,
            "--config",
            path.to_str().unwrap(),
        ],
        None,
    );
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("64 hexadecimal"));
    std::fs::remove_dir_all(dir).ok();
}

/// Echoes back every chunk it receives on a local TCP port.
async fn tcp_echo(port: u16) {
    let l = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
    loop {
        let (mut c, _) = l.accept().await.unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                match c.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if c.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
    }
}

/// Echoes back every datagram it receives on a local UDP port.
async fn udp_echo(port: u16) {
    let s = UdpSocket::bind(("127.0.0.1", port)).await.unwrap();
    let mut buf = [0u8; 65535];
    loop {
        let (n, src) = s.recv_from(&mut buf).await.unwrap();
        s.send_to(&buf[..n], src).await.unwrap();
    }
}

/// Serves a fixed constant reply to the first chunk of every TCP connection, so a
/// caller can tell which of several services a route resolved to.
async fn tcp_tagged(port: u16, tag: &'static [u8]) {
    let l = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
    loop {
        let (mut c, _) = l.accept().await.unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                match c.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if c.write_all(tag).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
    }
}

/// Replies a fixed constant to every datagram it receives on a local UDP port, so
/// a caller can tell which of several services a route resolved to.
async fn udp_tagged(port: u16, tag: &'static [u8]) {
    let s = UdpSocket::bind(("127.0.0.1", port)).await.unwrap();
    let mut buf = [0u8; 65535];
    loop {
        let (_, src) = s.recv_from(&mut buf).await.unwrap();
        s.send_to(tag, src).await.unwrap();
    }
}

/// Start a server with one public port plus two clients mapping that port to
/// tagged local services (ONE and TWO). Returns both full client ids in that
/// order, once both are registered.
async fn start_tagged_pair(
    control: u16,
    proto: Proto,
    public_port: u16,
    target1: u16,
    target2: u16,
) -> (String, String) {
    let (tcp_ports, udp_ports) = match proto {
        Proto::Tcp => (vec![public_port], vec![]),
        Proto::Udp => (vec![], vec![public_port]),
    };
    let mut settings = cli_settings(control, tcp_ports, udp_ports);
    settings.cli_clients = [("rpi-1", SECRET), ("rpi-2", SECRET_B)]
        .into_iter()
        .map(|(id, secret)| zeronat::config::CfgClient {
            id: id.into(),
            secret: Some(secret.into()),
        })
        .collect();
    tokio::spawn(zeronat::server::run(settings));

    for (name, credential, target) in [("rpi-1", SECRET, target1), ("rpi-2", SECRET_B, target2)] {
        let (tcp_map, udp_map) = match proto {
            Proto::Tcp => (vec![fwd(public_port, target)], vec![]),
            Proto::Udp => (vec![], vec![fwd(public_port, target)]),
        };
        tokio::spawn(zeronat::client::run(
            format!("127.0.0.1:{control}"),
            SECRET.into(),
            credential.into(),
            None,
            tcp_map,
            udp_map,
            zeronat::client::Transport::Tcp,
            None,
            None,
            None,
            zeronat::identity::ClientId::Prefix(Some(name.into())),
            None,
        ));
    }

    let snap = wait_clients(control, 2).await;
    let id_of = |prefix: &str| {
        snap.clients
            .iter()
            .find(|c| c.client_id.starts_with(prefix))
            .unwrap_or_else(|| panic!("{prefix} connected"))
            .client_id
            .clone()
    };
    (id_of("rpi-1"), id_of("rpi-2"))
}

/// Public ports of a started server/client pair, for tests to drive traffic.
struct Tunnel {
    control: u16,
    public_tcp: u16,
    public_udp: u16,
}

/// Start a server and client mapping one public TCP and one public UDP port to
/// local echo services. Returns the ports so a test can drive traffic.
fn start_tunnel(transport: zeronat::client::Transport) -> Tunnel {
    let control = free_port();
    let public_tcp = free_port();
    let public_udp = free_port();
    let local_tcp = free_port();
    let local_udp = free_port();

    // Local services behind the client.
    tokio::spawn(tcp_echo(local_tcp));
    tokio::spawn(udp_echo(local_udp));

    // Server on the "public" side.
    tokio::spawn(zeronat::server::run(cli_settings(
        control,
        vec![public_tcp],
        vec![public_udp],
    )));

    // Client dialing out, mapping public ports to the local echo services.
    tokio::spawn(zeronat::client::run(
        format!("127.0.0.1:{control}"),
        SECRET.into(),
        SECRET.into(),
        None,
        vec![fwd(public_tcp, local_tcp)],
        vec![fwd(public_udp, local_udp)],
        transport,
        None,
        None,
        None,
        zeronat::identity::ClientId::Prefix(Some("rpi".into())),
        None,
    ));

    Tunnel {
        control,
        public_tcp,
        public_udp,
    }
}

/// Connect to the control port and run the admin Noise handshake, retrying until
/// the control listener is accepting. Returns the handshaked reader/writer.
async fn admin_connect(control: u16) -> (zeronat::noise::NoiseReader, zeronat::noise::NoiseWriter) {
    let psk = zeronat::noise::derive_psk(ADMIN_SECRET);
    remote_connect(control, &psk, zeronat::noise::AuthRole::Admin).await
}

async fn remote_connect(
    control: u16,
    psk: &[u8; 32],
    role: zeronat::noise::AuthRole,
) -> (zeronat::noise::NoiseReader, zeronat::noise::NoiseWriter) {
    loop {
        if let Ok(sock) = TcpStream::connect(("127.0.0.1", control)).await {
            sock.set_nodelay(true).ok();
            if let Ok(pair) = zeronat::noise::client_handshake_remote(sock, psk, role).await {
                return pair;
            }
        }
        sleep(Duration::from_millis(50)).await;
    }
}

/// The discovery credential locates a dht server and is handed to parties that
/// must not open sessions. Against a running server configured with both a
/// session secret and a discovery credential, a session-credential handshake on
/// the control port succeeds and a discovery-credential handshake is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn discovery_credential_cannot_open_a_session() {
    let control = free_port();
    let mut settings = cli_settings(control, vec![], vec![]);
    settings.discovery = Some(DISCOVERY_SECRET.into());
    tokio::spawn(zeronat::server::run(settings));

    let body = async {
        // The session credential connects, so the listener is up and admitting
        // (an always-refuse server fails here).
        let session_psk = zeronat::noise::derive_psk(SECRET);
        let _live = remote_connect(control, &session_psk, zeronat::noise::AuthRole::Client).await;

        let discovery_psk = zeronat::noise::derive_psk(DISCOVERY_SECRET);
        let sock = TcpStream::connect(("127.0.0.1", control)).await.unwrap();
        sock.set_nodelay(true).ok();
        let refused = zeronat::noise::client_handshake_remote(
            sock,
            &discovery_psk,
            zeronat::noise::AuthRole::Client,
        )
        .await;
        assert!(
            refused.is_err(),
            "the discovery credential opened a session"
        );
    };
    timeout(Duration::from_secs(20), body)
        .await
        .expect("handshakes did not resolve within 20s");
}

async fn recv_open_claim(r: &mut zeronat::noise::NoiseReader) -> (u64, zeronat::proto::Capability) {
    let frame = timeout(Duration::from_secs(2), r.recv())
        .await
        .expect("client did not receive a routed open")
        .expect("routed open failed");
    match Msg::decode(frame).expect("decode routed open") {
        Msg::Open { id, capability, .. } | Msg::OpenProxy { id, capability, .. } => {
            (id, capability)
        }
        other => panic!("expected routed open, got {other:?}"),
    }
}

/// Open one handshaked KCP control stream and keep its UDP receive pump alive.
async fn udp_control_connect(
    control: u16,
    psk: &[u8; 32],
    role: zeronat::noise::AuthRole,
) -> (
    zeronat::noise::NoiseReader,
    zeronat::noise::NoiseWriter,
    tokio::task::JoinHandle<()>,
) {
    loop {
        let (stream, pump) = udp_control_stream(control).await;
        match timeout(
            Duration::from_secs(2),
            zeronat::noise::client_handshake_remote(stream, psk, role),
        )
        .await
        {
            Ok(Ok((r, w))) => return (r, w, pump),
            _ => {
                pump.abort();
                sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

async fn udp_control_stream(
    control: u16,
) -> (zeronat::kcp::KcpStream, tokio::task::JoinHandle<()>) {
    use zeronat::kcp::{route, session, CLASS_KCP};

    let server: std::net::SocketAddr = format!("127.0.0.1:{control}").parse().unwrap();
    loop {
        let socket = std::sync::Arc::new(UdpSocket::bind("0.0.0.0:0").await.unwrap());
        socket.connect(server).await.unwrap();
        if zeronat::admission::admit(&socket, server).await.is_err() {
            sleep(Duration::from_millis(50)).await;
            continue;
        }
        let sess = session(socket.clone(), server, 1);
        let pump = {
            let sess = sess.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65535];
                while let Ok(n) = socket.recv(&mut buf).await {
                    route(&sess, &buf[..n]);
                }
            })
        };
        let (_conv, stream) = sess.open_conv(CLASS_KCP);
        return (stream, pump);
    }
}

/// Open an admin snapshot session and decode the server's reply.
async fn fetch_snapshot(control: u16) -> zeronat::proto::SnapshotBody {
    let (mut r, mut w) = admin_connect(control).await;
    w.send(
        &Msg::AdminHello {
            version: zeronat::identity::PROTO_VERSION,
            mode: 0,
        }
        .encode(),
    )
    .await
    .unwrap();
    let frame = r.recv().await.unwrap();
    match Msg::decode(frame).unwrap() {
        Msg::Snapshot(snap) => snap,
        other => panic!("expected snapshot, got {other:?}"),
    }
}

/// Run one admin mutation and return the server's `(ok, msg)` result.
async fn admin_mutate(control: u16, req: Msg) -> (bool, String) {
    let (mut r, mut w) = admin_connect(control).await;
    w.send(
        &Msg::AdminHello {
            version: zeronat::identity::PROTO_VERSION,
            mode: 1,
        }
        .encode(),
    )
    .await
    .unwrap();
    w.send(&req.encode()).await.unwrap();
    let frame = r.recv().await.unwrap();
    match Msg::decode(frame).unwrap() {
        Msg::MutationResult { ok, msg } => (ok, msg),
        other => panic!("expected mutation result, got {other:?}"),
    }
}

/// Poll the snapshot until at least `want` clients are connected, or panic on
/// timeout. Returns the snapshot once the condition holds.
async fn wait_clients(control: u16, want: usize) -> zeronat::proto::SnapshotBody {
    loop {
        let snap = fetch_snapshot(control).await;
        if snap.clients.len() >= want {
            return snap;
        }
        sleep(Duration::from_millis(100)).await;
    }
}

/// Connect to the public TCP port and round-trip until the client has registered
/// and the path is live, then prove a second round-trip on the same connection.
/// Returns the live connection so the caller can reuse it.
async fn wait_tcp_path(public_tcp: u16) -> TcpStream {
    let mut conn = loop {
        if let Ok(s) = TcpStream::connect(("127.0.0.1", public_tcp)).await {
            s.set_nodelay(true).ok();
            let mut s = s;
            if s.write_all(b"hello-tcp").await.is_ok() {
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf).await {
                    if &buf[..n] == b"hello-tcp" {
                        break s;
                    }
                }
            }
        }
        sleep(Duration::from_millis(100)).await;
    };
    // Second round-trip on the same connection.
    conn.write_all(b"again").await.unwrap();
    let mut buf = [0u8; 64];
    let n = conn.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"again");
    conn
}

/// Open a fresh public TCP connection, send a probe, and return the first reply.
/// `None` if the connection or round-trip fails (path not live yet).
async fn probe_tcp(public_tcp: u16) -> Option<Vec<u8>> {
    let mut s = TcpStream::connect(("127.0.0.1", public_tcp)).await.ok()?;
    s.set_nodelay(true).ok();
    s.write_all(b"probe").await.ok()?;
    let mut buf = [0u8; 64];
    let n = s.read(&mut buf).await.ok()?;
    if n == 0 {
        return None;
    }
    Some(buf[..n].to_vec())
}

/// Connect to the public TCP port, retrying until a round-trip returns exactly
/// `want`, and hand back the established connection.
async fn hold_tcp_conn(public_tcp: u16, want: &[u8]) -> TcpStream {
    loop {
        if let Ok(mut s) = TcpStream::connect(("127.0.0.1", public_tcp)).await {
            s.set_nodelay(true).ok();
            if s.write_all(b"probe").await.is_ok() {
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf).await {
                    if &buf[..n] == want {
                        return s;
                    }
                }
            }
        }
        sleep(Duration::from_millis(100)).await;
    }
}

/// Drive an established connection until the server cuts it (EOF or error);
/// the caller's timeout bounds the wait, so a connection that idles out
/// instead of being cut fails the test.
async fn wait_tcp_cut(conn: &mut TcpStream) {
    let mut buf = [0u8; 64];
    loop {
        if conn.write_all(b"still-there").await.is_err() {
            return;
        }
        match timeout(Duration::from_millis(300), conn.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) => return,
            // A reply raced in from the old bridge before the abort landed.
            Ok(Ok(_)) => {}
            Err(_) => {}
        }
    }
}

/// Poll fresh public TCP connections until one returns exactly `want`, or panic.
async fn wait_tcp_reply(public_tcp: u16, want: &[u8]) {
    loop {
        if let Some(reply) = probe_tcp(public_tcp).await {
            if reply == want {
                return;
            }
        }
        sleep(Duration::from_millis(100)).await;
    }
}

async fn run_tunnel_test(transport: zeronat::client::Transport) {
    let tunnel = start_tunnel(transport);

    let body = async {
        let _conn = wait_tcp_path(tunnel.public_tcp).await;

        // UDP: retry until a datagram echoes back.
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sock.connect(("127.0.0.1", tunnel.public_udp))
            .await
            .unwrap();
        loop {
            sock.send(b"hello-udp").await.unwrap();
            let mut buf = [0u8; 64];
            match timeout(Duration::from_millis(300), sock.recv(&mut buf)).await {
                Ok(Ok(n)) if &buf[..n] == b"hello-udp" => break,
                _ => sleep(Duration::from_millis(100)).await,
            }
        }
    };

    body.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tunnel_over_tcp_transport() {
    timeout(
        Duration::from_secs(20),
        run_tunnel_test(zeronat::client::Transport::Tcp),
    )
    .await
    .expect("tcp transport did not pass traffic within 20s");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tunnel_over_udp_transport() {
    timeout(
        Duration::from_secs(20),
        run_tunnel_test(zeronat::client::Transport::Udp),
    )
    .await
    .expect("udp transport did not pass traffic within 20s");
}

/// A server bound to every local address answers each client on the address that
/// client dialed. The route back to the client here selects 127.0.0.1, so a
/// client that dialed 127.0.0.2 and connected its socket to it sees no reply at
/// all unless the server pins its reply source, and its UDP handshake times out.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_control_answers_on_the_dialed_address() {
    let control = free_port();
    let public_tcp = free_port();
    let local_tcp = free_port();
    tokio::spawn(tcp_echo(local_tcp));

    // Only the control port takes the wildcard bind; the public listener stays
    // on the loopback address every other test drives.
    let mut settings = cli_settings(control, vec![public_tcp], vec![]);
    settings.bind = Ipv4Addr::UNSPECIFIED;
    tokio::spawn(zeronat::server::run(settings));
    tokio::spawn(zeronat::client::run(
        format!("127.0.0.2:{control}"),
        SECRET.into(),
        SECRET.into(),
        None,
        vec![fwd(public_tcp, local_tcp)],
        vec![],
        zeronat::client::Transport::Udp,
        None,
        None,
        None,
        zeronat::identity::ClientId::Prefix(Some("alias".into())),
        None,
    ));

    timeout(Duration::from_secs(20), wait_clients(control, 1))
        .await
        .expect("a client dialing a secondary local address did not register within 20s");
    timeout(Duration::from_secs(20), wait_tcp_path(public_tcp))
        .await
        .expect("the tunnel did not pass traffic within 20s");
}

/// A forwarded UDP port bound to every local address answers each source on the
/// address that source sent to. The route back here selects 127.0.0.1, so a
/// caller whose socket is connected to 127.0.0.2 sees nothing at all unless the
/// reply's source is pinned; UDP has no second path to fall back to.
#[cfg(target_os = "linux")]
async fn run_udp_forward_source_test(transport: zeronat::client::Transport) {
    let control = free_port();
    let public_udp = free_port();
    let local_udp = free_port();
    tokio::spawn(udp_echo(local_udp));

    let mut settings = cli_settings(control, vec![], vec![public_udp]);
    for listener in &mut settings.listeners {
        listener.bind_ip = Ipv4Addr::UNSPECIFIED;
    }
    tokio::spawn(zeronat::server::run(settings));
    tokio::spawn(zeronat::client::run(
        format!("127.0.0.1:{control}"),
        SECRET.into(),
        SECRET.into(),
        None,
        vec![],
        vec![fwd(public_udp, local_udp)],
        transport,
        None,
        None,
        None,
        zeronat::identity::ClientId::Prefix(Some("rpi".into())),
        None,
    ));
    wait_clients(control, 1).await;

    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.connect(("127.0.0.2", public_udp)).await.unwrap();
    loop {
        sock.send(b"hello-udp").await.unwrap();
        let mut buf = [0u8; 64];
        match timeout(Duration::from_millis(300), sock.recv(&mut buf)).await {
            Ok(Ok(n)) if &buf[..n] == b"hello-udp" => break,
            _ => sleep(Duration::from_millis(100)).await,
        }
    }
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_forward_answers_on_the_dialed_address_over_tcp_transport() {
    timeout(
        Duration::from_secs(20),
        run_udp_forward_source_test(zeronat::client::Transport::Tcp),
    )
    .await
    .expect("a source that dialed a secondary local address got no reply within 20s");
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_forward_answers_on_the_dialed_address_over_udp_transport() {
    timeout(
        Duration::from_secs(20),
        run_udp_forward_source_test(zeronat::client::Transport::Udp),
    )
    .await
    .expect("a source that dialed a secondary local address got no reply within 20s");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_snapshot_over_tcp() {
    let body = async {
        let tunnel = start_tunnel(zeronat::client::Transport::Tcp);

        // Drive the TCP path first so the ClientHello has registered the client.
        let mut conn = wait_tcp_path(tunnel.public_tcp).await;

        let snap = fetch_snapshot(tunnel.control).await;
        assert_eq!(snap.server_id, "0");
        assert!(snap
            .listeners
            .iter()
            .any(|l| l.proto == Proto::Tcp && l.port == tunnel.public_tcp));
        assert!(snap
            .listeners
            .iter()
            .any(|l| l.proto == Proto::Udp && l.port == tunnel.public_udp));
        assert_eq!(snap.clients.len(), 1);
        assert_eq!(snap.clients[0].client_id, "rpi");

        // The read-only admin path must not have evicted the live client: one more
        // echo round-trip on the original tunnel connection still works.
        conn.write_all(b"after-admin").await.unwrap();
        let mut buf = [0u8; 64];
        let n = conn.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"after-admin");
    };

    timeout(Duration::from_secs(20), body)
        .await
        .expect("admin snapshot did not complete within 20s");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_credential_cannot_read_admin_over_tcp_or_udp() {
    let control = free_port();
    tokio::spawn(zeronat::server::run(cli_settings(control, vec![], vec![])));
    let psk = zeronat::noise::derive_psk(SECRET);

    let (mut tcp_r, mut tcp_w) =
        remote_connect(control, &psk, zeronat::noise::AuthRole::Client).await;
    tcp_w
        .send(
            &Msg::AdminHello {
                version: zeronat::identity::PROTO_VERSION,
                mode: 0,
            }
            .encode(),
        )
        .await
        .unwrap();
    assert!(
        !matches!(
            timeout(Duration::from_secs(2), tcp_r.recv()).await,
            Ok(Ok(frame)) if matches!(Msg::decode(frame), Ok(Msg::Snapshot(_)))
        ),
        "the client credential read an admin snapshot over tcp"
    );

    let (mut udp_r, mut udp_w, _pump) =
        udp_control_connect(control, &psk, zeronat::noise::AuthRole::Client).await;
    udp_w
        .send(
            &Msg::AdminHello {
                version: zeronat::identity::PROTO_VERSION,
                mode: 0,
            }
            .encode(),
        )
        .await
        .unwrap();
    assert!(
        !matches!(
            timeout(Duration::from_secs(2), udp_r.recv()).await,
            Ok(Ok(frame)) if matches!(Msg::decode(frame), Ok(Msg::Snapshot(_)))
        ),
        "the client credential read an admin snapshot over udp"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_credential_cannot_register_clients_over_tcp_or_udp() {
    let control = free_port();
    tokio::spawn(zeronat::server::run(cli_settings(control, vec![], vec![])));
    let admin_psk = zeronat::noise::derive_psk(ADMIN_SECRET);

    let (mut tcp_r, mut tcp_w) = admin_connect(control).await;
    tcp_w
        .send(
            &Msg::ClientHello {
                version: zeronat::identity::PROTO_VERSION,
                client_id: "tcp-admin-impostor".into(),
            }
            .encode(),
        )
        .await
        .unwrap();
    tcp_w.send(&Msg::Ping.encode()).await.ok();
    assert!(
        !matches!(
            timeout(Duration::from_secs(2), tcp_r.recv()).await,
            Ok(Ok(frame)) if matches!(Msg::decode(frame), Ok(Msg::Pong))
        ),
        "the admin credential registered a client over tcp"
    );

    let (mut udp_r, mut udp_w, _pump) =
        udp_control_connect(control, &admin_psk, zeronat::noise::AuthRole::Admin).await;
    udp_w
        .send(
            &Msg::ClientHello {
                version: zeronat::identity::PROTO_VERSION,
                client_id: "udp-admin-impostor".into(),
            }
            .encode(),
        )
        .await
        .unwrap();
    udp_w.send(&Msg::Ping.encode()).await.ok();
    assert!(
        !matches!(
            timeout(Duration::from_secs(2), udp_r.recv()).await,
            Ok(Ok(frame)) if matches!(Msg::decode(frame), Ok(Msg::Pong))
        ),
        "the admin credential registered a client over udp"
    );

    let snap = fetch_snapshot(control).await;
    assert!(snap.clients.iter().all(|client| {
        client.client_id != "tcp-admin-impostor" && client.client_id != "udp-admin-impostor"
    }));
}

#[tokio::test]
async fn client_credential_cannot_register_an_unassigned_identity() {
    let control = free_port();
    tokio::spawn(zeronat::server::run(cli_settings(control, vec![], vec![])));

    let psk = zeronat::noise::derive_psk(SECRET);
    let (mut r, mut w) = remote_connect(control, &psk, zeronat::noise::AuthRole::Client).await;
    w.send(
        &Msg::ClientHello {
            version: zeronat::identity::PROTO_VERSION,
            client_id: "unassigned-client".into(),
        }
        .encode(),
    )
    .await
    .unwrap();

    let ack = timeout(Duration::from_secs(2), r.recv())
        .await
        .expect("client hello acknowledgement timed out")
        .expect("client hello acknowledgement failed");
    assert!(matches!(
        Msg::decode(ack),
        Ok(Msg::ClientHelloAck { client_id, .. }) if client_id == "rpi"
    ));

    let snap = fetch_snapshot(control).await;
    assert!(
        snap.clients
            .iter()
            .all(|client| client.client_id != "unassigned-client"),
        "a client credential registered a caller-selected identity"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_credential_cannot_impersonate_supersede_or_route_as_another_client() {
    let control = free_port();
    let public = free_port();
    let mut settings = cli_settings(control, vec![public], vec![]);
    settings.cli_clients = [("victim", SECRET), ("attacker", SECRET_B)]
        .into_iter()
        .map(|(id, secret)| zeronat::config::CfgClient {
            id: id.into(),
            secret: Some(secret.into()),
        })
        .collect();
    settings.routes = vec![zeronat::server::RouteSpec {
        bind_ip: Ipv4Addr::LOCALHOST,
        proto: Proto::Tcp,
        port: public,
        client_id: "victim".into(),
        source: Source::Runtime,
    }];
    tokio::spawn(zeronat::server::run(settings));

    let victim_psk = zeronat::noise::derive_psk(SECRET);
    let (mut victim_r, mut victim_w) =
        remote_connect(control, &victim_psk, zeronat::noise::AuthRole::Client).await;
    victim_w
        .send(
            &Msg::ClientHello {
                version: zeronat::identity::PROTO_VERSION,
                client_id: "victim".into(),
            }
            .encode(),
        )
        .await
        .unwrap();
    assert!(matches!(
        Msg::decode(victim_r.recv().await.unwrap()),
        Ok(Msg::ClientHelloAck { client_id, .. }) if client_id == "victim"
    ));

    let attacker_psk = zeronat::noise::derive_psk(SECRET_B);
    let (mut attacker_r, mut attacker_w) =
        remote_connect(control, &attacker_psk, zeronat::noise::AuthRole::Client).await;
    attacker_w
        .send(
            &Msg::ClientHello {
                version: zeronat::identity::PROTO_VERSION,
                client_id: "victim".into(),
            }
            .encode(),
        )
        .await
        .unwrap();
    assert!(matches!(
        Msg::decode(attacker_r.recv().await.unwrap()),
        Ok(Msg::ClientHelloAck { client_id, .. }) if client_id == "attacker"
    ));

    let snapshot = wait_clients(control, 2).await;
    assert!(snapshot
        .clients
        .iter()
        .any(|client| client.client_id == "victim"));
    assert!(snapshot
        .clients
        .iter()
        .any(|client| client.client_id == "attacker"));

    let _public = TcpStream::connect((Ipv4Addr::LOCALHOST, public))
        .await
        .unwrap();
    let frame = timeout(Duration::from_secs(2), victim_r.recv())
        .await
        .expect("the victim did not receive its routed open")
        .unwrap();
    assert!(matches!(Msg::decode(frame), Ok(Msg::Open { .. })));
    assert!(
        timeout(Duration::from_millis(200), attacker_r.recv())
            .await
            .is_err(),
        "the impersonating client received the victim's routed open"
    );

    victim_w.send(&Msg::Ping.encode()).await.unwrap();
    let frame = timeout(Duration::from_secs(2), victim_r.recv())
        .await
        .expect("the impersonating connection superseded the victim")
        .unwrap();
    assert!(matches!(Msg::decode(frame), Ok(Msg::Pong)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconnect_revokes_the_superseded_session_and_its_data_paths() {
    let control = free_port();
    let public = free_port();
    let mut settings = cli_settings(control, vec![public], vec![]);
    settings.cli_clients = vec![zeronat::config::CfgClient {
        id: "client".into(),
        secret: Some(SECRET.into()),
    }];
    settings.routes = vec![zeronat::server::RouteSpec {
        bind_ip: Ipv4Addr::LOCALHOST,
        proto: Proto::Tcp,
        port: public,
        client_id: "client".into(),
        source: Source::Runtime,
    }];
    tokio::spawn(zeronat::server::run(settings));

    let psk = zeronat::noise::derive_psk(SECRET);
    let (mut old_r, mut old_w) =
        remote_connect(control, &psk, zeronat::noise::AuthRole::Client).await;
    old_w
        .send(
            &Msg::ClientHello {
                version: zeronat::identity::PROTO_VERSION,
                client_id: "ignored".into(),
            }
            .encode(),
        )
        .await
        .unwrap();
    let old_bridge_capability = match Msg::decode(old_r.recv().await.unwrap()).unwrap() {
        Msg::ClientHelloAck {
            client_id,
            bridge_capability,
        } if client_id == "client" => bridge_capability,
        other => panic!("expected client hello acknowledgement, got {other:?}"),
    };

    let mut active_public = TcpStream::connect((Ipv4Addr::LOCALHOST, public))
        .await
        .unwrap();
    let active_claim = recv_open_claim(&mut old_r).await;
    let (mut active_data_r, mut active_data_w) =
        remote_connect(control, &psk, zeronat::noise::AuthRole::Client).await;
    active_data_w
        .send(
            &Msg::Data {
                version: zeronat::identity::PROTO_VERSION,
                id: active_claim.0,
                capability: active_claim.1,
            }
            .encode(),
        )
        .await
        .unwrap();
    active_public.write_all(b"old").await.unwrap();
    assert_eq!(active_data_r.recv().await.unwrap(), b"old");

    let mut pending_public = TcpStream::connect((Ipv4Addr::LOCALHOST, public))
        .await
        .unwrap();
    let stale_claim = recv_open_claim(&mut old_r).await;

    let (mut current_r, mut current_w) =
        remote_connect(control, &psk, zeronat::noise::AuthRole::Client).await;
    current_w
        .send(
            &Msg::ClientHello {
                version: zeronat::identity::PROTO_VERSION,
                client_id: "also-ignored".into(),
            }
            .encode(),
        )
        .await
        .unwrap();
    assert!(matches!(
        Msg::decode(current_r.recv().await.unwrap()),
        Ok(Msg::ClientHelloAck { client_id, .. }) if client_id == "client"
    ));

    assert!(matches!(
        timeout(Duration::from_secs(2), old_r.recv()).await,
        Ok(Err(_))
    ));
    assert!(matches!(
        timeout(Duration::from_secs(2), active_data_r.recv()).await,
        Ok(Err(_))
    ));
    let mut byte = [0; 1];
    assert!(matches!(
        timeout(Duration::from_secs(2), pending_public.read(&mut byte)).await,
        Ok(Ok(0))
    ));

    let (mut stale_r, mut stale_w) =
        remote_connect(control, &psk, zeronat::noise::AuthRole::Client).await;
    stale_w
        .send(
            &Msg::Data {
                version: zeronat::identity::PROTO_VERSION,
                id: stale_claim.0,
                capability: stale_claim.1,
            }
            .encode(),
        )
        .await
        .unwrap();
    assert!(matches!(
        timeout(Duration::from_secs(2), stale_r.recv()).await,
        Ok(Err(_))
    ));

    let (mut stale_bridge_r, mut stale_bridge_w) =
        remote_connect(control, &psk, zeronat::noise::AuthRole::Client).await;
    stale_bridge_w
        .send(
            &Msg::Data {
                version: zeronat::identity::PROTO_VERSION,
                id: zeronat::kcp::BRIDGE_ID,
                capability: old_bridge_capability,
            }
            .encode(),
        )
        .await
        .unwrap();
    assert!(matches!(
        timeout(Duration::from_secs(2), stale_bridge_r.recv()).await,
        Ok(Err(_))
    ));

    let mut current_public = TcpStream::connect((Ipv4Addr::LOCALHOST, public))
        .await
        .unwrap();
    let current_claim = recv_open_claim(&mut current_r).await;
    let (mut current_data_r, mut current_data_w) =
        remote_connect(control, &psk, zeronat::noise::AuthRole::Client).await;
    current_data_w
        .send(
            &Msg::Data {
                version: zeronat::identity::PROTO_VERSION,
                id: current_claim.0,
                capability: current_claim.1,
            }
            .encode(),
        )
        .await
        .unwrap();
    current_public.write_all(b"new").await.unwrap();
    assert_eq!(current_data_r.recv().await.unwrap(), b"new");
    current_data_w.send(b"ok").await.unwrap();
    current_public.read_exact(&mut byte).await.unwrap();
    assert_eq!(&byte, b"o");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_snapshot_over_udp_uses_the_admin_credential() {
    let control = free_port();
    tokio::spawn(zeronat::server::run(cli_settings(control, vec![], vec![])));
    let admin_psk = zeronat::noise::derive_psk(ADMIN_SECRET);
    let (mut r, mut w, _pump) =
        udp_control_connect(control, &admin_psk, zeronat::noise::AuthRole::Admin).await;
    w.send(
        &Msg::AdminHello {
            version: zeronat::identity::PROTO_VERSION,
            mode: 0,
        }
        .encode(),
    )
    .await
    .unwrap();
    let frame = timeout(Duration::from_secs(2), r.recv())
        .await
        .expect("admin snapshot timed out")
        .unwrap();
    assert!(matches!(Msg::decode(frame), Ok(Msg::Snapshot(_))));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_admin_credential_disables_admin_without_disabling_clients() {
    let control = free_port();
    let mut settings = cli_settings(control, vec![], vec![]);
    settings.admin_secret = None;
    tokio::spawn(zeronat::server::run(settings));
    let client_psk = zeronat::noise::derive_psk(SECRET);

    let (mut tcp_r, mut tcp_w) =
        remote_connect(control, &client_psk, zeronat::noise::AuthRole::Client).await;
    tcp_w
        .send(
            &Msg::ClientHello {
                version: zeronat::identity::PROTO_VERSION,
                client_id: "tcp-client".into(),
            }
            .encode(),
        )
        .await
        .unwrap();
    tcp_w.send(&Msg::Ping.encode()).await.unwrap();
    let frame = timeout(Duration::from_secs(2), tcp_r.recv())
        .await
        .expect("tcp client received no hello acknowledgement")
        .unwrap();
    assert!(matches!(Msg::decode(frame), Ok(Msg::ClientHelloAck { .. })));
    let frame = timeout(Duration::from_secs(2), tcp_r.recv())
        .await
        .expect("tcp client received no pong")
        .unwrap();
    assert!(matches!(Msg::decode(frame), Ok(Msg::Pong)));

    let (mut udp_r, mut udp_w, _pump) =
        udp_control_connect(control, &client_psk, zeronat::noise::AuthRole::Client).await;
    udp_w
        .send(
            &Msg::ClientHello {
                version: zeronat::identity::PROTO_VERSION,
                client_id: "udp-client".into(),
            }
            .encode(),
        )
        .await
        .unwrap();
    udp_w.send(&Msg::Ping.encode()).await.unwrap();
    let frame = timeout(Duration::from_secs(2), udp_r.recv())
        .await
        .expect("udp client received no hello acknowledgement")
        .unwrap();
    assert!(matches!(Msg::decode(frame), Ok(Msg::ClientHelloAck { .. })));
    let frame = timeout(Duration::from_secs(2), udp_r.recv())
        .await
        .expect("udp client received no pong")
        .unwrap();
    assert!(matches!(Msg::decode(frame), Ok(Msg::Pong)));

    let admin_psk = zeronat::noise::derive_psk(ADMIN_SECRET);
    let sock = TcpStream::connect(("127.0.0.1", control)).await.unwrap();
    let admin = timeout(
        Duration::from_secs(2),
        zeronat::noise::client_handshake_remote(sock, &admin_psk, zeronat::noise::AuthRole::Admin),
    )
    .await;
    assert!(
        !matches!(admin, Ok(Ok(_))),
        "an unconfigured tcp admin credential authenticated"
    );

    let (stream, _pump) = udp_control_stream(control).await;
    let admin = timeout(
        Duration::from_secs(2),
        zeronat::noise::client_handshake_remote(
            stream,
            &admin_psk,
            zeronat::noise::AuthRole::Admin,
        ),
    )
    .await;
    assert!(
        !matches!(admin, Ok(Ok(_))),
        "an unconfigured udp admin credential authenticated"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multi_client_route_switch() {
    let body = async {
        let control = free_port();
        let public_tcp = free_port();
        let target1 = free_port();
        let target2 = free_port();
        tokio::spawn(tcp_tagged(target1, b"ONE"));
        tokio::spawn(tcp_tagged(target2, b"TWO"));
        let (id1, id2) = start_tagged_pair(control, Proto::Tcp, public_tcp, target1, target2).await;

        // Route the public port to rpi-1 and assert a fresh connection reaches ONE.
        let (ok, msg) = admin_mutate(
            control,
            Msg::SetRoute {
                bind_ip: std::net::Ipv4Addr::LOCALHOST,
                proto: Proto::Tcp,
                port: public_tcp,
                client_id: id1,
            },
        )
        .await;
        assert!(ok, "set route to rpi-1 failed: {msg}");
        wait_tcp_reply(public_tcp, b"ONE").await;

        // Switch the route to rpi-2 and assert fresh connections now reach TWO.
        let (ok, msg) = admin_mutate(
            control,
            Msg::SetRoute {
                bind_ip: std::net::Ipv4Addr::LOCALHOST,
                proto: Proto::Tcp,
                port: public_tcp,
                client_id: id2,
            },
        )
        .await;
        assert!(ok, "set route to rpi-2 failed: {msg}");
        wait_tcp_reply(public_tcp, b"TWO").await;
    };

    timeout(Duration::from_secs(30), body)
        .await
        .expect("multi-client route switch did not complete within 30s");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn route_switch_cuts_established_tcp() {
    let body = async {
        let control = free_port();
        let public_tcp = free_port();
        let target1 = free_port();
        let target2 = free_port();
        tokio::spawn(tcp_tagged(target1, b"ONE"));
        tokio::spawn(tcp_tagged(target2, b"TWO"));
        let (id1, id2) = start_tagged_pair(control, Proto::Tcp, public_tcp, target1, target2).await;

        let (ok, msg) = admin_mutate(
            control,
            Msg::SetRoute {
                bind_ip: Ipv4Addr::LOCALHOST,
                proto: Proto::Tcp,
                port: public_tcp,
                client_id: id1,
            },
        )
        .await;
        assert!(ok, "set route to rpi-1 failed: {msg}");

        let mut conn = hold_tcp_conn(public_tcp, b"ONE").await;

        let (ok, msg) = admin_mutate(
            control,
            Msg::SetRoute {
                bind_ip: Ipv4Addr::LOCALHOST,
                proto: Proto::Tcp,
                port: public_tcp,
                client_id: id2,
            },
        )
        .await;
        assert!(ok, "set route to rpi-2 failed: {msg}");

        wait_tcp_cut(&mut conn).await;

        // Fresh connections reach the new client.
        wait_tcp_reply(public_tcp, b"TWO").await;
    };

    timeout(Duration::from_secs(30), body)
        .await
        .expect("tcp route cut did not complete within 30s");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn route_clear_cuts_established_tcp() {
    let body = async {
        let control = free_port();
        let public_tcp = free_port();
        let target1 = free_port();
        let target2 = free_port();
        tokio::spawn(tcp_tagged(target1, b"ONE"));
        tokio::spawn(tcp_tagged(target2, b"TWO"));
        let (id1, _id2) =
            start_tagged_pair(control, Proto::Tcp, public_tcp, target1, target2).await;

        let (ok, msg) = admin_mutate(
            control,
            Msg::SetRoute {
                bind_ip: Ipv4Addr::LOCALHOST,
                proto: Proto::Tcp,
                port: public_tcp,
                client_id: id1,
            },
        )
        .await;
        assert!(ok, "set route to rpi-1 failed: {msg}");

        let mut conn = hold_tcp_conn(public_tcp, b"ONE").await;

        // With two clients connected, clearing the route leaves the key with no
        // resolved target, so the established flow must be cut.
        let (ok, msg) = admin_mutate(
            control,
            Msg::ClearRoute {
                bind_ip: Ipv4Addr::LOCALHOST,
                proto: Proto::Tcp,
                port: public_tcp,
            },
        )
        .await;
        assert!(ok, "clear route failed: {msg}");

        wait_tcp_cut(&mut conn).await;
    };

    timeout(Duration::from_secs(30), body)
        .await
        .expect("tcp route clear cut did not complete within 30s");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn route_switch_cuts_established_udp() {
    let body = async {
        let control = free_port();
        let public_udp = free_port();
        let target1 = free_port();
        let target2 = free_port();
        tokio::spawn(udp_tagged(target1, b"ONE"));
        tokio::spawn(udp_tagged(target2, b"TWO"));
        let (id1, id2) = start_tagged_pair(control, Proto::Udp, public_udp, target1, target2).await;

        let (ok, msg) = admin_mutate(
            control,
            Msg::SetRoute {
                bind_ip: Ipv4Addr::LOCALHOST,
                proto: Proto::Udp,
                port: public_udp,
                client_id: id1,
            },
        )
        .await;
        assert!(ok, "set route to rpi-1 failed: {msg}");

        // Pin this source to rpi-1's session.
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sock.connect(("127.0.0.1", public_udp)).await.unwrap();
        let mut buf = [0u8; 64];
        loop {
            sock.send(b"probe").await.unwrap();
            match timeout(Duration::from_millis(300), sock.recv(&mut buf)).await {
                Ok(Ok(n)) if &buf[..n] == b"ONE" => break,
                _ => sleep(Duration::from_millis(100)).await,
            }
        }

        let (ok, msg) = admin_mutate(
            control,
            Msg::SetRoute {
                bind_ip: Ipv4Addr::LOCALHOST,
                proto: Proto::Udp,
                port: public_udp,
                client_id: id2,
            },
        )
        .await;
        assert!(ok, "set route to rpi-2 failed: {msg}");

        // The same source must be flushed and re-routed well before the session
        // TTL: its datagrams start reaching rpi-2.
        loop {
            sock.send(b"probe").await.unwrap();
            match timeout(Duration::from_millis(300), sock.recv(&mut buf)).await {
                Ok(Ok(n)) if &buf[..n] == b"TWO" => break,
                _ => sleep(Duration::from_millis(100)).await,
            }
        }
    };

    timeout(Duration::from_secs(30), body)
        .await
        .expect("udp route cut did not complete within 30s");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn listener_add_remove() {
    let body = async {
        let tunnel = start_tunnel(zeronat::client::Transport::Tcp);
        // Wait for the single client to register so the no-route fallback resolves.
        wait_clients(tunnel.control, 1).await;

        // The listener for public_tcp already exists from CLI; adding a duplicate
        // must be rejected.
        let (ok, _) = admin_mutate(
            tunnel.control,
            Msg::AddListener {
                bind_ip: std::net::Ipv4Addr::LOCALHOST,
                proto: Proto::Tcp,
                port: tunnel.public_tcp,
            },
        )
        .await;
        assert!(!ok, "duplicate AddListener should fail");

        // Removing a listener that does not exist must be rejected.
        let free = free_port();
        let (ok, _) = admin_mutate(
            tunnel.control,
            Msg::RemoveListener {
                bind_ip: std::net::Ipv4Addr::LOCALHOST,
                proto: Proto::Tcp,
                port: free,
            },
        )
        .await;
        assert!(!ok, "RemoveListener on a missing listener should fail");

        // Remove the CLI listener, prove new connections are refused, then re-add it
        // on the same port and prove it bridges to the single client again.
        let (ok, msg) = admin_mutate(
            tunnel.control,
            Msg::RemoveListener {
                bind_ip: std::net::Ipv4Addr::LOCALHOST,
                proto: Proto::Tcp,
                port: tunnel.public_tcp,
            },
        )
        .await;
        assert!(ok, "RemoveListener on the CLI listener failed: {msg}");

        // After removal, fresh public connections to that port must fail (the
        // socket was released) within a few seconds.
        let refused = async {
            loop {
                match TcpStream::connect(("127.0.0.1", tunnel.public_tcp)).await {
                    Err(_) => break,
                    Ok(_) => sleep(Duration::from_millis(100)).await,
                }
            }
        };
        timeout(Duration::from_secs(5), refused)
            .await
            .expect("removed listener still accepts connections");

        // Re-add the listener on the same port and prove it bridges to the client.
        let (ok, msg) = admin_mutate(
            tunnel.control,
            Msg::AddListener {
                bind_ip: std::net::Ipv4Addr::LOCALHOST,
                proto: Proto::Tcp,
                port: tunnel.public_tcp,
            },
        )
        .await;
        assert!(ok, "AddListener after removal failed: {msg}");
        // The client maps this public port to its echo, so a fresh connection echoes.
        let live = async {
            loop {
                if let Ok(mut s) = TcpStream::connect(("127.0.0.1", tunnel.public_tcp)).await {
                    s.set_nodelay(true).ok();
                    if s.write_all(b"readd").await.is_ok() {
                        let mut buf = [0u8; 64];
                        if let Ok(n) = s.read(&mut buf).await {
                            if &buf[..n] == b"readd" {
                                break;
                            }
                        }
                    }
                }
                sleep(Duration::from_millis(100)).await;
            }
        };
        timeout(Duration::from_secs(10), live)
            .await
            .expect("re-added listener did not bridge to the client");
    };

    timeout(Duration::from_secs(30), body)
        .await
        .expect("listener add/remove did not complete within 30s");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_source_teardown_on_remove() {
    let body = async {
        let tunnel = start_tunnel(zeronat::client::Transport::Udp);
        wait_clients(tunnel.control, 1).await;

        // Bring up an active UDP forward: a source that gets echoes.
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sock.connect(("127.0.0.1", tunnel.public_udp))
            .await
            .unwrap();
        let live = async {
            loop {
                sock.send(b"hello-udp").await.unwrap();
                let mut buf = [0u8; 64];
                match timeout(Duration::from_millis(300), sock.recv(&mut buf)).await {
                    Ok(Ok(n)) if &buf[..n] == b"hello-udp" => break,
                    _ => sleep(Duration::from_millis(100)).await,
                }
            }
        };
        timeout(Duration::from_secs(15), live)
            .await
            .expect("udp forward never became live");

        // Remove the udp listener.
        let (ok, msg) = admin_mutate(
            tunnel.control,
            Msg::RemoveListener {
                bind_ip: std::net::Ipv4Addr::LOCALHOST,
                proto: Proto::Udp,
                port: tunnel.public_udp,
            },
        )
        .await;
        assert!(ok, "RemoveListener on the udp port failed: {msg}");

        // The socket must be released: a fresh bind to the same port now succeeds.
        let released = async {
            loop {
                if UdpSocket::bind(("127.0.0.1", tunnel.public_udp))
                    .await
                    .is_ok()
                {
                    break;
                }
                sleep(Duration::from_millis(100)).await;
            }
        };
        let bound = timeout(Duration::from_secs(5), released).await;
        assert!(bound.is_ok(), "udp listener socket was not released");
    };

    timeout(Duration::from_secs(30), body)
        .await
        .expect("udp source teardown did not complete within 30s");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconnect_same_id_supersede() {
    let body = async {
        let control = free_port();
        let public_tcp = free_port();
        let local_tcp = free_port();

        tokio::spawn(tcp_echo(local_tcp));

        tokio::spawn(zeronat::server::run(cli_settings(
            control,
            vec![public_tcp],
            vec![],
        )));

        // Two clients with the same prefix on the same host resolve to the same
        // full id, so the second supersedes the first in the registry.
        tokio::spawn(zeronat::client::run(
            format!("127.0.0.1:{control}"),
            SECRET.into(),
            SECRET.into(),
            None,
            vec![fwd(public_tcp, local_tcp)],
            vec![],
            zeronat::client::Transport::Tcp,
            None,
            None,
            None,
            zeronat::identity::ClientId::Prefix(Some("dup".into())),
            None,
        ));
        tokio::spawn(zeronat::client::run(
            format!("127.0.0.1:{control}"),
            SECRET.into(),
            SECRET.into(),
            None,
            vec![fwd(public_tcp, local_tcp)],
            vec![],
            zeronat::client::Transport::Tcp,
            None,
            None,
            None,
            zeronat::identity::ClientId::Prefix(Some("dup".into())),
            None,
        ));

        // Wait until at least one client has registered, then prove the map never
        // grows past one entry for this id across a settling window.
        wait_clients(control, 1).await;
        for _ in 0..10 {
            let snap = fetch_snapshot(control).await;
            let dup = snap.clients.iter().filter(|c| c.client_id == "rpi").count();
            assert_eq!(
                dup, 1,
                "exactly one client entry expected for the shared id"
            );
            sleep(Duration::from_millis(100)).await;
        }

        // The surviving session still bridges public traffic.
        let _conn = wait_tcp_path(public_tcp).await;
    };

    timeout(Duration::from_secs(30), body)
        .await
        .expect("reconnect supersede did not complete within 30s");
}

/// Allocate a fresh, process-unique temp directory for a config file.
fn temp_config_dir(tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU32, Ordering};
    static SEQ: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "zeronat-loopback-{tag}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn malformed_config_that_cannot_be_moved_uses_cli_credentials() {
    let dir = temp_config_dir("malformed");
    // The backup suffix exceeds NAME_MAX, but the temporary save name fits.
    let path = dir.join("x".repeat(238));
    std::fs::write(&path, "[broken").unwrap();
    let control = free_port();
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_zeronat"))
        .args([
            "server",
            "--workers",
            "1",
            "--exit-after",
            "2",
            "--bind",
            "127.0.0.1",
            "--control",
        ])
        .arg(control.to_string())
        .args([
            "--secret",
            SECRET,
            "--admin-secret",
            ADMIN_SECRET,
            "--client",
            &format!("a:{SECRET_B}"),
            "--config",
        ])
        .arg(&path)
        .spawn()
        .unwrap();
    let check = timeout(Duration::from_secs(3), async {
        let (_reader, _writer) = client_hello(control, SECRET_B, "a").await;
        assert_eq!(std::fs::read(&path).unwrap(), b"[broken");
        let add = || Msg::AddClient {
            client_id: "b".into(),
            secret: Some(zeronat::secret::decode(SECRET_C).unwrap()),
        };
        assert_eq!(admin_mutate(control, add()).await, (true, String::new()));
        assert!(credential_admitted(control, SECRET_C).await);
        std::fs::write(&path, "[different").unwrap();
        assert!(
            !admin_mutate(
                control,
                Msg::RemoveClient {
                    client_id: "b".into()
                }
            )
            .await
            .0
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"[different");
    })
    .await;
    assert!(child.wait().unwrap().success());
    check.unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn listener_retry_after_failed_malformed_config_quarantine() {
    use std::os::unix::fs::PermissionsExt;
    // SAFETY: geteuid takes no arguments.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let dir = temp_config_dir("listener-retry");
    let path = dir.join("server.toml");
    std::fs::write(&path, "[broken").unwrap();
    let control = free_port();
    let port = free_port();
    let changes = || {
        [
            Msg::AddClient {
                client_id: "c".into(),
                secret: Some(zeronat::secret::decode(SECRET_D).unwrap()),
            },
            Msg::SetClientSecret {
                client_id: "a".into(),
                secret: Some(zeronat::secret::decode(SECRET_E).unwrap()),
            },
            Msg::RemoveClient {
                client_id: "b".into(),
            },
        ]
    };
    let add = || Msg::AddListener {
        bind_ip: Ipv4Addr::LOCALHOST,
        proto: Proto::Tcp,
        port,
    };
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
    for restart in [false, true] {
        let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_zeronat"))
            .args([
                "server",
                "--workers",
                "1",
                "--exit-after",
                "5",
                "--bind",
                "127.0.0.1",
                "--control",
            ])
            .arg(control.to_string())
            .args([
                "--secret",
                SECRET,
                "--admin-secret",
                ADMIN_SECRET,
                "--client",
                &format!("a:{SECRET_B}"),
                "--client",
                &format!("b:{SECRET_C}"),
                "--config",
            ])
            .arg(&path)
            .spawn()
            .unwrap();
        timeout(Duration::from_secs(3), async {
            if !restart {
                for change in changes() {
                    let (ok, reason) = admin_mutate(control, change).await;
                    assert!(!ok && reason.contains("Permission denied"), "{reason}");
                    assert!(credential_admitted(control, SECRET_B).await);
                    assert!(credential_admitted(control, SECRET_C).await);
                    assert!(!credential_admitted(control, SECRET_D).await);
                    assert!(!credential_admitted(control, SECRET_E).await);
                }
                let (ok, reason) = admin_mutate(control, add()).await;
                assert!(!ok && reason.contains("Permission denied"), "{reason}");
                assert_eq!(std::fs::read(&path).unwrap(), b"[broken");
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
                assert_eq!(admin_mutate(control, add()).await, (true, String::new()));
                assert!(zeronat::config::load(&path).unwrap().clients.is_empty());
                for change in changes() {
                    assert_eq!(admin_mutate(control, change).await, (true, String::new()));
                }
            }
            let snap = fetch_snapshot(control).await;
            assert!(snap.listeners.iter().any(|l| l.port == port));
            let saved = zeronat::config::load(&path).unwrap();
            assert_eq!(saved.clients.len(), 2);
            assert!(!credential_admitted(control, SECRET_B).await);
            assert!(!credential_admitted(control, SECRET_C).await);
            assert!(credential_admitted(control, SECRET_D).await);
            assert!(credential_admitted(control, SECRET_E).await);
            assert_eq!(saved.listeners.len(), 1);
            assert_eq!(saved.listeners[0].port, port);
        })
        .await
        .unwrap();
        // SAFETY: child is still owned by this test.
        assert_eq!(unsafe { libc::kill(child.id() as _, libc::SIGTERM) }, 0);
        assert!(child.wait().unwrap().success());
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn slow_config_read_applies_revocation_without_another_event() {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let dir = temp_config_dir("slow-read");
    let path = dir.join("server.toml");
    let control = free_port();
    std::fs::write(
        &path,
        format!("[[clients]]\nid = \"a\"\nsecret = \"{SECRET_B}\"\n"),
    )
    .unwrap();
    let mut settings = cli_settings(control, vec![], vec![]);
    settings.config_path = Some(path.clone());
    settings.file_clients = zeronat::config::load(&path).unwrap().clients;
    let server = zeronat::server::boot(settings).unwrap();
    let check = async {
        let (mut reader, _writer) = client_hello(control, SECRET_B, "a").await;
        let fifo = dir.join("fifo");
        let name = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        std::fs::rename(&fifo, &path).unwrap();
        let mut writer = loop {
            match std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&path)
            {
                Ok(file) => break file,
                Err(e) if e.raw_os_error() == Some(libc::ENXIO) => {
                    sleep(Duration::from_millis(5)).await
                }
                Err(e) => panic!("{e}"),
            }
        };
        sleep(Duration::from_millis(1200)).await;
        // Closing the writer must not send a second event for server.toml.
        std::fs::rename(&path, &fifo).unwrap();
        writeln!(writer, "[[clients]]\nid = \"b\"\nsecret = \"{SECRET_C}\"").unwrap();
        drop(writer);
        assert!(reader.recv().await.is_err());
        assert!(!credential_admitted(control, SECRET_B).await);
        assert!(credential_admitted(control, SECRET_C).await);
    };
    tokio::select! {
        result = server.serve() => panic!("server stopped: {result:?}"),
        result = timeout(Duration::from_secs(5), check) => result.unwrap(),
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn unreadable_config_blocks_startup_and_recovers_after_chmod() {
    use std::os::unix::fs::PermissionsExt;
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let dir = temp_config_dir("unreadable");
    let path = dir.join("server.toml");
    let control = free_port();
    let entry = |secret: &str| format!("[[clients]]\nid = \"a\"\nsecret = \"{secret}\"\n");
    std::fs::write(&path, entry(SECRET_B)).unwrap();
    let load = || {
        let mut settings = cli_settings(control, vec![], vec![]);
        settings.config_path = Some(path.clone());
        settings.file_clients = zeronat::config::load(&path).unwrap().clients;
        zeronat::server::boot(settings).unwrap()
    };
    let chmod = |file: &Path, mode| {
        std::fs::set_permissions(file, std::fs::Permissions::from_mode(mode)).unwrap()
    };
    let startup = load();
    chmod(&path, 0o000);
    let error = timeout(Duration::from_secs(1), startup.serve())
        .await
        .unwrap()
        .unwrap_err();
    assert!(error.to_string().contains("Permission denied"));
    chmod(&path, 0o644);
    let server = load();
    let check = async {
        for (old, new, indirect) in [(SECRET_B, SECRET_C, false), (SECRET_C, SECRET_D, true)] {
            let (mut reader, _writer) = client_hello(control, old, "a").await;
            let replacement = dir.join("replacement");
            std::fs::write(&replacement, entry(new)).unwrap();
            chmod(&replacement, 0o000);
            if indirect {
                // Restoring the target's permissions sends no event for server.toml.
                let link = dir.join("link");
                std::os::unix::fs::symlink(&replacement, &link).unwrap();
                std::fs::rename(link, &path).unwrap();
            } else {
                std::fs::rename(replacement, &path).unwrap();
            }
            sleep(Duration::from_millis(800)).await;
            assert!(credential_admitted(control, old).await);
            chmod(&path, 0o644);
            timeout(Duration::from_secs(3), reader.recv())
                .await
                .unwrap()
                .unwrap_err();
            assert!(!credential_admitted(control, old).await);
            assert!(credential_admitted(control, new).await);
        }
    };
    tokio::select! {
        result = server.serve() => panic!("server stopped: {result:?}"),
        result = timeout(Duration::from_secs(10), check) => result.unwrap(),
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn admin_save_preserves_external_revocation_before_watch_settles() {
    let dir = temp_config_dir("admin-replace");
    let path = dir.join("server.toml");
    let control = free_port();
    let entry =
        |id: &str, secret: &str| format!("[[clients]]\nid = \"{id}\"\nsecret = \"{secret}\"\n");
    let b = entry("b", SECRET_C);
    let header = |secret: &str| format!("[server]\nadmin_secret = \"{secret}\"\n");
    std::fs::write(&path, header(ADMIN_SECRET) + &entry("a", SECRET_B) + &b).unwrap();
    let load = || {
        let mut settings = cli_settings(control, vec![], vec![]);
        settings.config_path = Some(path.clone());
        let file = zeronat::config::load(&path).unwrap();
        settings.file_clients = file.clients;
        settings.admin_secret = file.admin_secret.clone();
        settings.file_admin_secret = file.admin_secret;
        settings.exit_after = Some(2);
        zeronat::server::boot(settings).unwrap()
    };
    let check = async {
        let (mut reader, _writer) = client_hello(control, SECRET_B, "a").await;
        let add = || Msg::AddClient {
            client_id: "c".into(),
            secret: Some(zeronat::secret::decode(SECRET_D).unwrap()),
        };
        let replacement = dir.join("replacement");
        std::fs::write(&replacement, header(SECRET_E) + &b).unwrap();
        std::fs::rename(&replacement, &path).unwrap();
        assert_eq!(admin_mutate(control, add()).await, (true, String::new()));
        assert!(!credential_admitted(control, SECRET_B).await);
        assert!(reader.recv().await.is_err());
        let saved = std::fs::read(&path).unwrap();
        std::fs::write(&path, "[broken").unwrap();
        assert!(
            !admin_mutate(
                control,
                Msg::RemoveClient {
                    client_id: "c".into()
                }
            )
            .await
            .0
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"[broken");
        std::fs::write(&path, saved).unwrap();
    };
    let (result, ()) = tokio::join!(load().serve(), async {
        timeout(Duration::from_secs(4), check).await.unwrap()
    });
    result.unwrap();
    let restart = load();
    let check = async {
        assert!(!credential_admitted(control, SECRET_B).await);
        assert!(credential_admitted(control, SECRET_C).await);
        assert!(credential_admitted(control, SECRET_D).await);
        let sock = TcpStream::connect(("127.0.0.1", control)).await.unwrap();
        zeronat::noise::client_handshake_remote(
            sock,
            &zeronat::noise::derive_psk(SECRET_E),
            zeronat::noise::AuthRole::Admin,
        )
        .await
        .expect("rotated admin credential rejected after restart");
    };
    let (result, ()) = tokio::join!(restart.serve(), check);
    result.unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn replaced_config_controls_first_handshake_and_invalid_edits_do_not_persist() {
    let dir = temp_config_dir("replace-before-serve");
    let path = dir.join("server.toml");
    let entry = |secret: &str| format!("[[clients]]\nid = \"station\"\nsecret = \"{secret}\"\n");
    std::fs::write(&path, entry(SECRET_B)).unwrap();
    let control = free_port();
    let load = || {
        let mut settings = cli_settings(control, vec![], vec![]);
        settings.config_path = Some(path.clone());
        settings.file_clients = zeronat::config::load(&path).unwrap().clients;
        settings.exit_after = Some(1);
        zeronat::server::boot(settings).unwrap()
    };
    let server = load();
    let replacement = dir.join("new.toml");
    let expected = entry(SECRET_C);
    std::fs::write(&replacement, &expected).unwrap();
    std::fs::rename(replacement, &path).unwrap();
    let check = async {
        assert!(!credential_admitted(control, SECRET_B).await);
        assert!(credential_admitted(control, SECRET_C).await);
        for mutation in [
            Msg::AddClient {
                client_id: "bad\tid".into(),
                secret: Some(zeronat::secret::decode(SECRET_D).unwrap()),
            },
            Msg::SetRoute {
                bind_ip: Ipv4Addr::LOCALHOST,
                proto: Proto::Tcp,
                port: 80,
                client_id: "bad\r\nid".into(),
            },
        ] {
            let (ok, reason) = admin_mutate(control, mutation).await;
            assert!(!ok && reason.contains("control character"), "{reason}");
            assert_eq!(std::fs::read(&path).unwrap(), expected.as_bytes());
        }
        assert!(!credential_admitted(control, SECRET_D).await);
        assert!(credential_admitted(control, SECRET_C).await);
        assert!(fetch_snapshot(control).await.routes.is_empty());
    };
    let (result, ()) = timeout(Duration::from_secs(4), async {
        tokio::join!(server.serve(), check)
    })
    .await
    .unwrap();
    result.unwrap();
    let restart = load();
    let (result, admitted) = tokio::join!(restart.serve(), credential_admitted(control, SECRET_C));
    result.unwrap();
    assert!(admitted);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn server_cli_refuses_invalid_client_ids_before_saving() {
    let dir = temp_config_dir("invalid-cli-id");
    let path = dir.join("server.toml");
    std::fs::write(&path, "[server]\n").unwrap();
    let result = std::process::Command::new(env!("CARGO_BIN_EXE_zeronat"))
        .args([
            "server",
            "--secret",
            SECRET,
            "--client",
            &format!("bad\tid:{SECRET_B}"),
            "--config",
        ])
        .arg(&path)
        .args(["--workers", "1", "--exit-after", "1"])
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("control character"));
    assert_eq!(std::fs::read(&path).unwrap(), b"[server]\n");
    std::fs::remove_dir_all(dir).unwrap();
}

/// Edits to the config file's `[[clients]]` apply to the running server: an
/// added client can connect, and a removed one loses its live session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn config_clients_reload_without_restart() {
    let body = async {
        let control = free_port();
        let dir = temp_config_dir("reload-clients");
        let path = dir.join("server.toml");
        let entry =
            |id: &str, secret: &str| format!("[[clients]]\nid = \"{id}\"\nsecret = \"{secret}\"\n");
        std::fs::write(&path, entry("a", SECRET_B)).unwrap();
        let mut settings = cli_settings(control, vec![], vec![]);
        settings.file_clients = vec![zeronat::config::CfgClient {
            id: "a".into(),
            secret: Some(SECRET_B.into()),
        }];
        settings.config_path = Some(path.clone());
        tokio::spawn(zeronat::server::run(settings));

        let (mut a_r, _a_w) = client_hello(control, SECRET_B, "a").await;
        assert!(
            !credential_admitted(control, SECRET_C).await,
            "b connected before the config named it"
        );

        std::fs::write(
            &path,
            format!("{}\n{}", entry("a", SECRET_B), entry("b", SECRET_C)),
        )
        .unwrap();
        let (_b_r, _b_w) = timeout(
            Duration::from_secs(15),
            client_hello(control, SECRET_C, "b"),
        )
        .await
        .expect("b was not admitted after it was added to the config");

        std::fs::write(&path, entry("b", SECRET_C)).unwrap();
        assert!(matches!(
            timeout(Duration::from_secs(15), a_r.recv()).await,
            Ok(Err(_))
        ));
        let snap = wait_clients(control, 1).await;
        assert_eq!(snap.clients[0].client_id, "b");
    };

    timeout(Duration::from_secs(40), body)
        .await
        .expect("client reload did not complete within 40s");
}

/// Open a control session with `secret`, retrying until the server admits the
/// credential, and expect the hello to be acked under `id`.
async fn client_hello(
    control: u16,
    secret: &str,
    id: &str,
) -> (zeronat::noise::NoiseReader, zeronat::noise::NoiseWriter) {
    let psk = zeronat::noise::derive_psk(secret);
    let (mut r, mut w) = remote_connect(control, &psk, zeronat::noise::AuthRole::Client).await;
    w.send(
        &Msg::ClientHello {
            version: zeronat::identity::PROTO_VERSION,
            client_id: id.into(),
        }
        .encode(),
    )
    .await
    .unwrap();
    let reply = Msg::decode(r.recv().await.unwrap()).unwrap();
    assert!(
        matches!(&reply, Msg::ClientHelloAck { client_id, .. } if client_id == id),
        "expected an ack for {id}, got {reply:?}"
    );
    (r, w)
}

/// Whether one handshake with `secret` completes.
async fn credential_admitted(control: u16, secret: &str) -> bool {
    let sock = TcpStream::connect(("127.0.0.1", control)).await.unwrap();
    zeronat::noise::client_handshake_remote(
        sock,
        &zeronat::noise::derive_psk(secret),
        zeronat::noise::AuthRole::Client,
    )
    .await
    .is_ok()
}

/// Admin commands add, re-key, disconnect and remove clients on a running
/// server, and each change lands in its config file.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_manages_clients_and_saves_them() {
    let body = async {
        let control = free_port();
        let path = temp_config_dir("admin-clients").join("server.toml");
        let mut settings = cli_settings(control, vec![], vec![]);
        settings.cli_clients = vec![zeronat::config::CfgClient {
            id: "a".into(),
            secret: Some(SECRET_B.into()),
        }];
        settings.config_path = Some(path.clone());
        tokio::spawn(zeronat::server::run(settings));
        let (mut a_r, _a_w) = client_hello(control, SECRET_B, "a").await;

        let key = |secret: &str| Some(zeronat::secret::decode(secret).unwrap());
        let add = |secret| Msg::AddClient {
            client_id: "b".into(),
            secret,
        };
        let (ok, msg) = admin_mutate(control, add(None)).await;
        assert!(!ok && msg.contains("no seed"), "{msg}");
        assert_eq!(
            admin_mutate(control, add(key(SECRET_C))).await,
            (true, String::new())
        );
        let (ok, msg) = admin_mutate(control, add(key(SECRET_D))).await;
        assert!(!ok && msg.contains("already exists"), "{msg}");
        // The first client change copies the --client entry into the file.
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(
            saved.contains("id = \"a\"") && saved.contains("id = \"b\""),
            "{saved}"
        );
        let (mut b_r, _b_w) = client_hello(control, SECRET_C, "b").await;

        // A disconnect drops the session and keeps the credential.
        let disconnect = |id: &str| Msg::DisconnectClient {
            client_id: id.into(),
        };
        assert_eq!(
            admin_mutate(control, disconnect("b")).await,
            (true, String::new())
        );
        assert!(matches!(
            timeout(Duration::from_secs(5), b_r.recv()).await,
            Ok(Err(_))
        ));
        let (mut b_r, _b_w) = client_hello(control, SECRET_C, "b").await;

        // A new credential drops the session and retires the old credential.
        let rekey = Msg::SetClientSecret {
            client_id: "b".into(),
            secret: key(SECRET_D),
        };
        assert_eq!(admin_mutate(control, rekey).await, (true, String::new()));
        assert!(matches!(
            timeout(Duration::from_secs(5), b_r.recv()).await,
            Ok(Err(_))
        ));
        assert!(!credential_admitted(control, SECRET_C).await);
        let (_b_r, _b_w) = client_hello(control, SECRET_D, "b").await;

        let remove = || Msg::RemoveClient {
            client_id: "a".into(),
        };
        assert_eq!(admin_mutate(control, remove()).await, (true, String::new()));
        assert!(matches!(
            timeout(Duration::from_secs(5), a_r.recv()).await,
            Ok(Err(_))
        ));
        assert!(!std::fs::read_to_string(&path)
            .unwrap()
            .contains("id = \"a\""));
        let (ok, msg) = admin_mutate(control, remove()).await;
        assert!(!ok && msg.contains("no client"), "{msg}");
        let (ok, msg) = admin_mutate(control, disconnect("a")).await;
        assert!(!ok && msg.contains("not connected"), "{msg}");
    };

    timeout(Duration::from_secs(30), body)
        .await
        .expect("admin client management did not complete within 30s");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn config_autosave_persists_route() {
    let body = async {
        let control = free_port();
        let public_tcp = free_port();
        let local_tcp = free_port();

        tokio::spawn(tcp_echo(local_tcp));

        // Config-backed server: a CLI listener so the client can connect, and a
        // config_path so mutations auto-save. The file starts absent; save_atomic
        // creates it on the first persisted mutation.
        let dir = temp_config_dir("autosave");
        let path = dir.join("server.toml");
        let mut settings = cli_settings(control, vec![public_tcp], vec![]);
        settings.config_path = Some(path.clone());
        tokio::spawn(zeronat::server::run(settings));

        // One client maps the public port to its echo, so it serves the route.
        tokio::spawn(zeronat::client::run(
            format!("127.0.0.1:{control}"),
            SECRET.into(),
            SECRET.into(),
            None,
            vec![fwd(public_tcp, local_tcp)],
            vec![],
            zeronat::client::Transport::Tcp,
            None,
            None,
            None,
            zeronat::identity::ClientId::Prefix(Some("rpi".into())),
            None,
        ));

        let snap = wait_clients(control, 1).await;
        let client_id = snap.clients[0].client_id.clone();

        // SetRoute over the mutate protocol; the server must persist it.
        let (ok, msg) = admin_mutate(
            control,
            Msg::SetRoute {
                bind_ip: Ipv4Addr::LOCALHOST,
                proto: Proto::Tcp,
                port: public_tcp,
                client_id: client_id.clone(),
            },
        )
        .await;
        assert!(ok, "SetRoute on a config-backed server failed: {msg}");

        // The on-disk config now carries the route.
        let cfg = zeronat::config::load(&path).expect("config file written");
        assert!(
            cfg.routes
                .iter()
                .any(|r| r.proto == Proto::Tcp && r.port == public_tcp && r.client == client_id),
            "persisted config missing the route: {:?}",
            cfg.routes
        );

        // ClearRoute persists the removal: the file no longer contains the route.
        let (ok, msg) = admin_mutate(
            control,
            Msg::ClearRoute {
                bind_ip: Ipv4Addr::LOCALHOST,
                proto: Proto::Tcp,
                port: public_tcp,
            },
        )
        .await;
        assert!(ok, "ClearRoute on a config-backed server failed: {msg}");
        let cfg = zeronat::config::load(&path).expect("config file still present");
        assert!(
            !cfg.routes
                .iter()
                .any(|r| r.proto == Proto::Tcp && r.port == public_tcp),
            "cleared route still present in config: {:?}",
            cfg.routes
        );

        std::fs::remove_dir_all(&dir).ok();
    };

    timeout(Duration::from_secs(30), body)
        .await
        .expect("config autosave did not complete within 30s");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_listener_remove_refused() {
    let body = async {
        let control = free_port();
        let public_tcp = free_port();
        let local_tcp = free_port();

        tokio::spawn(tcp_echo(local_tcp));

        // A CLI-locked listener that admin must refuse to remove.
        let mut settings = cli_settings(control, vec![], vec![]);
        settings.listeners = vec![ListenerSpec {
            bind_ip: Ipv4Addr::LOCALHOST,
            proto: Proto::Tcp,
            port: public_tcp,
            source: Source::Cli,
            cli_locked: true,
        }];
        tokio::spawn(zeronat::server::run(settings));

        tokio::spawn(zeronat::client::run(
            format!("127.0.0.1:{control}"),
            SECRET.into(),
            SECRET.into(),
            None,
            vec![fwd(public_tcp, local_tcp)],
            vec![],
            zeronat::client::Transport::Tcp,
            None,
            None,
            None,
            zeronat::identity::ClientId::Prefix(Some("rpi".into())),
            None,
        ));
        wait_clients(control, 1).await;

        let (ok, msg) = admin_mutate(
            control,
            Msg::RemoveListener {
                bind_ip: Ipv4Addr::LOCALHOST,
                proto: Proto::Tcp,
                port: public_tcp,
            },
        )
        .await;
        assert!(!ok, "CLI-locked listener removal must be refused");
        assert!(
            msg.contains("controlled by CLI args"),
            "unexpected refusal message: {msg}"
        );

        // The listener is still live: a fresh public connection still bridges.
        let _conn = wait_tcp_path(public_tcp).await;
    };

    timeout(Duration::from_secs(30), body)
        .await
        .expect("cli listener remove refusal did not complete within 30s");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_node_does_not_persist() {
    let body = async {
        let control = free_port();
        let public_tcp = free_port();
        let local_tcp = free_port();

        tokio::spawn(tcp_echo(local_tcp));

        // No config_path: a runtime-only node. Mutations apply in memory but are
        // marked `runtime` and never written.
        tokio::spawn(zeronat::server::run(cli_settings(
            control,
            vec![public_tcp],
            vec![],
        )));

        tokio::spawn(zeronat::client::run(
            format!("127.0.0.1:{control}"),
            SECRET.into(),
            SECRET.into(),
            None,
            vec![fwd(public_tcp, local_tcp)],
            vec![],
            zeronat::client::Transport::Tcp,
            None,
            None,
            None,
            zeronat::identity::ClientId::Prefix(Some("rpi".into())),
            None,
        ));

        let snap = wait_clients(control, 1).await;
        let client_id = snap.clients[0].client_id.clone();

        let (ok, msg) = admin_mutate(
            control,
            Msg::SetRoute {
                bind_ip: Ipv4Addr::LOCALHOST,
                proto: Proto::Tcp,
                port: public_tcp,
                client_id: client_id.clone(),
            },
        )
        .await;
        assert!(ok, "SetRoute on a runtime node failed: {msg}");

        // The route is live but marked runtime in the snapshot (nothing is written
        // because there is no config path).
        let snap = fetch_snapshot(control).await;
        let route = snap
            .routes
            .iter()
            .find(|r| r.proto == Proto::Tcp && r.port == public_tcp)
            .expect("route present in snapshot");
        assert_eq!(route.source, Source::Runtime, "route must be runtime-owned");
        assert_eq!(route.client_id, client_id);
    };

    timeout(Duration::from_secs(30), body)
        .await
        .expect("runtime node persistence check did not complete within 30s");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn failed_temp_file_creation_reports_error_and_keeps_live_route() {
    let dir = temp_config_dir("save-failure");
    let control = free_port();
    let port = free_port();
    let mut settings = cli_settings(control, vec![port], vec![]);
    // The sibling lock fits NAME_MAX, but the temporary filename exceeds it.
    let path = dir.join("x".repeat(249));
    std::fs::write(&path, "[server]\n").unwrap();
    settings.config_path = Some(path.clone());
    let server = zeronat::server::boot(settings).unwrap();
    let check = async {
        let (ok, reason) = admin_mutate(
            control,
            Msg::SetRoute {
                bind_ip: Ipv4Addr::LOCALHOST,
                proto: Proto::Tcp,
                port,
                client_id: "rpi-x".into(),
            },
        )
        .await;
        assert!(!ok && reason.contains("rejected config save"), "{reason}");
        assert!(fetch_snapshot(control)
            .await
            .routes
            .iter()
            .any(|r| r.port == port));
        assert_eq!(std::fs::read(&path).unwrap(), b"[server]\n");
    };
    tokio::select! {
        result = server.serve() => panic!("server stopped: {result:?}"),
        result = timeout(Duration::from_secs(5), check) => result.unwrap(),
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unreadable_config_rejects_edits_before_mutation() {
    use std::sync::atomic::{AtomicU32, Ordering};
    static SEQ: AtomicU32 = AtomicU32::new(0);

    let body = async {
        let control = free_port();
        let public_tcp = free_port();

        // Replacing the parent with a regular file makes the config unreadable.
        let blocker = std::env::temp_dir().join(format!(
            "zeronat-blocker-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&blocker).unwrap();
        let mut settings = cli_settings(control, vec![public_tcp], vec![]);
        settings.config_path = Some(blocker.join("server.toml"));
        tokio::spawn(zeronat::server::run(settings));
        fetch_snapshot(control).await;
        std::fs::remove_file(zeronat::config::lock_path(&blocker.join("server.toml"))).unwrap();
        std::fs::remove_dir(&blocker).unwrap();
        std::fs::write(&blocker, b"x").unwrap();

        let (ok, msg) = admin_mutate(
            control,
            Msg::SetRoute {
                bind_ip: Ipv4Addr::LOCALHOST,
                proto: Proto::Tcp,
                port: public_tcp,
                client_id: "rpi-x".into(),
            },
        )
        .await;
        assert!(!ok, "a save to an unwritable path must report failure");
        assert!(msg.contains("rejected config save"), "msg was: {msg}");

        assert!(fetch_snapshot(control).await.routes.is_empty());

        std::fs::remove_file(&blocker).ok();
    };

    timeout(Duration::from_secs(20), body)
        .await
        .expect("save-failure check did not complete within 20s");
}

/// Drive a `+proxy` TCP forward and assert the local service's byte stream
/// starts with an exact PROXY v2 header followed immediately by the payload.
/// The local service is `tcp_echo`, which reflects every byte it receives in
/// order, so the echoed stream is a faithful capture of what reached it:
/// header first, then payload, and the round-trip itself proves the relay still
/// works after the header.
async fn run_proxy_header_test(transport: zeronat::client::Transport) {
    let control = free_port();
    let public_tcp = free_port();
    let local_tcp = free_port();
    tokio::spawn(tcp_echo(local_tcp));
    tokio::spawn(zeronat::server::run(cli_settings(
        control,
        vec![public_tcp],
        vec![],
    )));
    let mut forward = fwd(public_tcp, local_tcp);
    forward.proxy = true;
    tokio::spawn(zeronat::client::run(
        format!("127.0.0.1:{control}"),
        SECRET.into(),
        SECRET.into(),
        None,
        vec![forward],
        vec![],
        transport,
        None,
        None,
        None,
        zeronat::identity::ClientId::Prefix(Some("rpi".into())),
        None,
    ));

    let payload = b"proxied-payload";
    let want = 28 + payload.len();
    // Retry until the tunnel is live: a fresh connection whose echo returns the
    // full header + payload.
    let (bytes, src) = 'outer: loop {
        if let Ok(mut s) = TcpStream::connect(("127.0.0.1", public_tcp)).await {
            s.set_nodelay(true).ok();
            let src = s.local_addr().unwrap();
            if s.write_all(payload).await.is_ok() {
                let mut buf = vec![0u8; want];
                let mut got = 0;
                while got < want {
                    match timeout(Duration::from_secs(2), s.read(&mut buf[got..])).await {
                        Ok(Ok(n)) if n > 0 => got += n,
                        _ => {
                            sleep(Duration::from_millis(100)).await;
                            continue 'outer;
                        }
                    }
                }
                break (buf, src);
            }
        }
        sleep(Duration::from_millis(100)).await;
    };

    // Signature, version/command, family/protocol, and address length.
    assert_eq!(
        &bytes[..12],
        &[0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A]
    );
    assert_eq!(bytes[12], 0x21, "version/command");
    assert_eq!(bytes[13], 0x11, "AF_INET/STREAM");
    assert_eq!(u16::from_be_bytes([bytes[14], bytes[15]]), 12, "length");
    // src is the connecting socket, dst the public listener.
    let src_ip = match src.ip() {
        std::net::IpAddr::V4(v4) => v4.octets(),
        other => panic!("loopback test connected from {other}"),
    };
    assert_eq!(&bytes[16..20], &src_ip, "src ip");
    assert_eq!(&bytes[20..24], &[127, 0, 0, 1], "dst ip");
    assert_eq!(
        u16::from_be_bytes([bytes[24], bytes[25]]),
        src.port(),
        "src port"
    );
    assert_eq!(
        u16::from_be_bytes([bytes[26], bytes[27]]),
        public_tcp,
        "dst port"
    );
    // The payload follows immediately after the 28-byte header.
    assert_eq!(&bytes[28..], payload);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_forward_delivers_v2_header_tcp_transport() {
    timeout(
        Duration::from_secs(30),
        run_proxy_header_test(zeronat::client::Transport::Tcp),
    )
    .await
    .expect("proxy header over tcp transport did not complete within 30s");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_forward_delivers_v2_header_udp_transport() {
    timeout(
        Duration::from_secs(30),
        run_proxy_header_test(zeronat::client::Transport::Udp),
    )
    .await
    .expect("proxy header over udp transport did not complete within 30s");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plain_forward_has_zero_extra_bytes() {
    let body = async {
        let tunnel = start_tunnel(zeronat::client::Transport::Tcp);

        let payload = b"plain-forward-payload";
        // Retry fresh connections until the tunnel round-trips the payload; the
        // echo reflects exactly what the local service received, so the first
        // bytes must be the payload itself with no injected prefix.
        let bytes = 'outer: loop {
            if let Ok(mut s) = TcpStream::connect(("127.0.0.1", tunnel.public_tcp)).await {
                s.set_nodelay(true).ok();
                if s.write_all(payload).await.is_ok() {
                    let mut buf = vec![0u8; payload.len()];
                    let mut got = 0;
                    while got < buf.len() {
                        match timeout(Duration::from_secs(2), s.read(&mut buf[got..])).await {
                            Ok(Ok(n)) if n > 0 => got += n,
                            _ => {
                                sleep(Duration::from_millis(100)).await;
                                continue 'outer;
                            }
                        }
                    }
                    // Nothing else may be in flight: the service saw only the
                    // payload, so only the payload comes back.
                    let mut extra = [0u8; 1];
                    assert!(
                        timeout(Duration::from_millis(500), s.read(&mut extra))
                            .await
                            .is_err(),
                        "unexpected extra bytes after the echoed payload"
                    );
                    break buf;
                }
            }
            sleep(Duration::from_millis(100)).await;
        };
        assert_eq!(&bytes, payload, "prefix bytes were injected into the relay");
    };

    timeout(Duration::from_secs(30), body)
        .await
        .expect("plain forward byte check did not complete within 30s");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_forward_refuses_headerless_open() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;

    let body = async {
        let control = free_port();
        let public_tcp = free_port();
        let local_tcp = free_port();
        let local = TcpListener::bind(("127.0.0.1", local_tcp)).await.unwrap();

        // A hand-rolled server modeling an old release: it answers Ping with
        // Pong, ignores every other control frame (so FwdOptions is never
        // acked), and sends a plain Open for the proxy-flagged port. It fires
        // `open_sent` only after validating ClientHello and sending the Open;
        // a bad first frame drops the sender so the test fails loudly.
        let extra_conns = Arc::new(AtomicUsize::new(0));
        let control_dead = Arc::new(AtomicBool::new(false));
        let (open_sent_tx, open_sent_rx) = tokio::sync::oneshot::channel::<()>();
        {
            let extra_conns = extra_conns.clone();
            let control_dead = control_dead.clone();
            let l = TcpListener::bind(("127.0.0.1", control)).await.unwrap();
            tokio::spawn(async move {
                let psk = zeronat::noise::derive_psk(SECRET);
                let mut credentials = zeronat::noise::ClientCredentials::new();
                credentials.insert(zeronat::noise::client_selector(&psk), ("rpi".into(), psk));
                // The first connection is the control channel.
                let (sock, _) = l.accept().await.unwrap();
                tokio::spawn(async move {
                    let (identity, (mut r, mut w)) =
                        zeronat::noise::server_handshake_remote(sock, &credentials, None)
                            .await
                            .expect("control handshake");
                    assert_eq!(
                        identity,
                        zeronat::noise::AuthIdentity::Client(zeronat::noise::ClientAuth::new(
                            "rpi", &psk
                        ))
                    );
                    let first = r.recv().await.expect("client hello");
                    if !matches!(Msg::decode(first), Ok(Msg::ClientHello { .. })) {
                        return; // drops open_sent_tx
                    }
                    w.send(
                        &Msg::Open {
                            proto: Proto::Tcp,
                            port: public_tcp,
                            id: 1,
                            capability: [0; zeronat::proto::CAPABILITY_LEN],
                        }
                        .encode(),
                    )
                    .await
                    .expect("send open");
                    open_sent_tx.send(()).ok();
                    while let Ok(bytes) = r.recv().await {
                        if let Ok(Msg::Ping) = Msg::decode(bytes) {
                            w.send(&Msg::Pong.encode()).await.ok();
                        }
                    }
                    control_dead.store(true, Ordering::Relaxed);
                });
                // Any further connection would be the data connection for the
                // open the client is supposed to refuse.
                loop {
                    if l.accept().await.is_ok() {
                        extra_conns.fetch_add(1, Ordering::Relaxed);
                    }
                }
            });
        }

        let mut forward = fwd(public_tcp, local_tcp);
        forward.proxy = true;
        tokio::spawn(zeronat::client::run(
            format!("127.0.0.1:{control}"),
            SECRET.into(),
            SECRET.into(),
            None,
            vec![forward],
            vec![],
            zeronat::client::Transport::Tcp,
            None,
            None,
            None,
            zeronat::identity::ClientId::Prefix(Some("rpi".into())),
            None,
        ));

        // Wait until the fake server has actually seen the ClientHello and
        // sent the plain Open; only then does the no-dial window prove a
        // refusal rather than a client that never connected.
        timeout(Duration::from_secs(10), open_sent_rx)
            .await
            .expect("fake server never received the client hello")
            .expect("fake server rejected the first control frame");

        // The client must refuse the headerless open outright: no dial back to
        // the server for the stream and no connection to the local target.
        assert!(
            timeout(Duration::from_secs(5), local.accept())
                .await
                .is_err(),
            "client dialed the local target despite the refused open"
        );
        assert_eq!(
            extra_conns.load(Ordering::Relaxed),
            0,
            "client opened a data connection for the refused open"
        );
        assert!(
            !control_dead.load(Ordering::Relaxed),
            "control connection died instead of staying alive"
        );
    };

    timeout(Duration::from_secs(30), body)
        .await
        .expect("headerless-open refusal did not complete within 30s");
}

fn server_target(name: &str, control: u16, secret: &str) -> zeronat::client::ServerTarget {
    zeronat::client::ServerTarget {
        name: name.into(),
        addr: format!("127.0.0.1:{control}"),
        secret: secret.into(),
        credential: SECRET.into(),
        discovery: None,
        transport: zeronat::client::Transport::Tcp,
    }
}

/// `ClientSettings` for a switchable client: the given profiles and TCP
/// forwards, an admin socket when `sock` is set, and nothing else. Tests add
/// pppoe sessions or a persistence target on top.
fn client_settings(
    servers: Vec<zeronat::client::ServerTarget>,
    tcp: Vec<zeronat::client::Forward>,
    id: &str,
    sock: Option<&Path>,
) -> zeronat::client::ClientSettings {
    zeronat::client::ClientSettings {
        servers,
        tcp,
        udp: vec![],
        tap: None,
        tun: None,
        pppoe: vec![],
        autostart: None,
        id: zeronat::identity::ClientId::Prefix(Some(id.into())),
        peer_secret: None,
        control: sock.map(|p| zeronat::clientctl::ControlPath::Explicit(p.to_path_buf())),
        config: None,
        peers: vec![],
        peer_sessions: None,
    }
}

/// One snapshot exchange over a client admin socket, retrying until the
/// socket accepts: it comes up with the client.
async fn client_snapshot(sock: &Path) -> ClientSnapshotBody {
    loop {
        if let Ok(snap) = zeronat::client_admin::snapshot(sock).await {
            return snap;
        }
        sleep(Duration::from_millis(50)).await;
    }
}

/// One mutation exchange over a client admin socket. Mutations are never
/// retried; waiting for a snapshot first keeps the single-shot send from
/// racing the socket coming up.
async fn client_mutate(sock: &Path, req: ClientMsg) -> (bool, String) {
    client_snapshot(sock).await;
    zeronat::client_admin::mutate(sock, req)
        .await
        .expect("mutation exchange")
}

/// Poll client snapshots until `pred` holds; the caller's timeout bounds the
/// wait. Returns the matching snapshot.
async fn wait_client_snapshot(
    sock: &Path,
    pred: impl Fn(&ClientSnapshotBody) -> bool,
) -> ClientSnapshotBody {
    loop {
        let snap = client_snapshot(sock).await;
        if pred(&snap) {
            return snap;
        }
        sleep(Duration::from_millis(100)).await;
    }
}

/// A pppoe session config whose discovery runs over the tunnel but never
/// completes (no access concentrator answers in the harness); the spawn/stop
/// tests exercise the mode machinery, not a full PPP bringup.
#[cfg(target_os = "linux")]
fn test_pppoe_config() -> zeronat::client::PppoeRunConfig {
    zeronat::client::PppoeRunConfig {
        username: b"user".to_vec(),
        password: b"pass".to_vec(),
        service_name: Vec::new(),
        ac_name: None,
        tun_name: "zpppt0".into(),
        effective_mtu: 1400,
        default_route: false,
        clamp_mss: None,
        request_dns: false,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_switch_moves_session() {
    let body = async {
        let control_a = free_port();
        let control_b = free_port();
        let public_a = free_port();
        let public_b = free_port();
        let local_echo = free_port();
        tokio::spawn(tcp_echo(local_echo));

        // Two independent servers with distinct secrets, each exposing its own
        // public port.
        tokio::spawn(zeronat::server::run(cli_settings(
            control_a,
            vec![public_a],
            vec![],
        )));
        let mut settings_b = cli_settings(control_b, vec![public_b], vec![]);
        settings_b.secret = SECRET_B.into();
        tokio::spawn(zeronat::server::run(settings_b));

        // One client dialing A, carrying forwards for both servers' public
        // ports so the same forward set serves whichever server is active.
        let active = zeronat::client::ActiveTarget::new(server_target("a", control_a, SECRET));
        tokio::spawn(zeronat::client::run_switchable(
            active.clone(),
            client_settings(
                vec![],
                vec![fwd(public_a, local_echo), fwd(public_b, local_echo)],
                "sw",
                None,
            ),
        ));

        // Session up against A: traffic round-trips through A's public port.
        let mut conn = wait_tcp_path(public_a).await;

        // Switch to B. The switch must abort the in-flight session, not sit
        // out the 90s control timeout waiting to notice A is gone: the
        // established relay through A is cut and traffic round-trips through
        // B's public port under B's secret within the 15s bound.
        active.switch(server_target("b", control_b, SECRET_B));
        timeout(Duration::from_secs(15), async {
            wait_tcp_cut(&mut conn).await;
            wait_tcp_path(public_b).await;
        })
        .await
        .expect("switch did not move traffic to B within 15s");
    };

    timeout(Duration::from_secs(30), body)
        .await
        .expect("server switch did not complete within 30s");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_client_future_aborts_session() {
    let body = async {
        let control = free_port();
        let public_tcp = free_port();
        let local_tcp = free_port();
        tokio::spawn(tcp_echo(local_tcp));
        tokio::spawn(zeronat::server::run(cli_settings(
            control,
            vec![public_tcp],
            vec![],
        )));
        let client = tokio::spawn(zeronat::client::run(
            format!("127.0.0.1:{control}"),
            SECRET.into(),
            SECRET.into(),
            None,
            vec![fwd(public_tcp, local_tcp)],
            vec![],
            zeronat::client::Transport::Tcp,
            None,
            None,
            None,
            zeronat::identity::ClientId::Prefix(Some("drop".into())),
            None,
        ));

        let mut conn = wait_tcp_path(public_tcp).await;

        // Dropping the client future must take the live session down with it:
        // a detached session would keep relaying and the cut would never come.
        client.abort();
        wait_tcp_cut(&mut conn).await;
    };

    timeout(Duration::from_secs(30), body)
        .await
        .expect("dropped client future did not cut the session within 30s");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_admin_socket_serves_snapshot() {
    let body = async {
        let control = free_port();
        let public_tcp = free_port();
        let local_tcp = free_port();
        tokio::spawn(tcp_echo(local_tcp));
        tokio::spawn(zeronat::server::run(cli_settings(
            control,
            vec![public_tcp],
            vec![],
        )));

        let dir = temp_config_dir("adminsock");
        let sock = dir.join("client.sock");
        tokio::spawn(zeronat::client::run(
            format!("127.0.0.1:{control}"),
            SECRET.into(),
            SECRET.into(),
            None,
            vec![fwd(public_tcp, local_tcp)],
            vec![],
            zeronat::client::Transport::Tcp,
            None,
            None,
            None,
            zeronat::identity::ClientId::Prefix(Some("adm".into())),
            Some(zeronat::clientctl::ControlPath::Explicit(sock.clone())),
        ));

        // The admin socket comes up with the client; retry until the whole
        // snapshot exchange completes.
        let snap = client_snapshot(&sock).await;
        assert_eq!(snap.version, zeronat::identity::PROTO_VERSION);
        assert_eq!(snap.active, format!("127.0.0.1:{control}"));
        assert_eq!(snap.mode, SessionMode::Forwards);
        assert_eq!(snap.phase, PppPhase::None);
        assert_eq!(snap.forwards.len(), 1);
        let f = &snap.forwards[0];
        assert_eq!(f.proto, Proto::Tcp);
        assert_eq!(f.port, public_tcp);
        assert_eq!(f.target, format!("127.0.0.1:{local_tcp}"));
        assert!(!f.proxy);
        assert_eq!(f.idle_secs, 0);
        // A CLI-shaped client's one profile is its server address; there are
        // no pppoe sessions to list and no live one to name.
        assert_eq!(snap.servers.len(), 1);
        assert_eq!(snap.servers[0].name, format!("127.0.0.1:{control}"));
        assert_eq!(snap.servers[0].addr, format!("127.0.0.1:{control}"));
        assert!(snap.pppoe.is_empty());
        assert_eq!(snap.session, "");

        // Mode 1 carries one mutation and gets a result on the same
        // connection; a CLI client's only profile is its server address, so
        // any other name is refused.
        let (ok, msg) = client_mutate(
            &sock,
            ClientMsg::SelectServer {
                name: "other".into(),
            },
        )
        .await;
        assert!(!ok);
        assert!(
            msg.contains("no configured server"),
            "unexpected refusal message: {msg}"
        );

        std::fs::remove_dir_all(&dir).ok();
    };

    timeout(Duration::from_secs(20), body)
        .await
        .expect("client admin socket did not answer within 20s");
}

/// `show` against a live client: the rendered snapshot lists each forward with
/// its modifiers in the forward-list syntax, and the pppoe commands are refused when
/// nothing is configured to spawn and no pppoe body is running.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_admin_show_renders_forward_options() {
    let body = async {
        let control = free_port();
        let public_tcp = free_port();
        let public_udp = free_port();
        let local_tcp = free_port();
        let local_udp = free_port();
        tokio::spawn(zeronat::server::run(cli_settings(
            control,
            vec![public_tcp],
            vec![public_udp],
        )));

        let dir = temp_config_dir("showopts");
        let sock = dir.join("client.sock");
        let mut proxied = fwd(public_tcp, local_tcp);
        proxied.proxy = true;
        proxied.idle = Some(Duration::from_secs(600));
        let mut idled = fwd(public_udp, local_udp);
        idled.idle = Some(Duration::from_secs(300));
        let mut settings = client_settings(
            vec![server_target("home", control, SECRET)],
            vec![proxied],
            "show",
            Some(&sock),
        );
        settings.udp = vec![idled];
        tokio::spawn(zeronat::client::run_switchable(
            zeronat::client::ActiveTarget::new(server_target("home", control, SECRET)),
            settings,
        ));

        let snap = wait_client_snapshot(&sock, |s| s.mode == SessionMode::Forwards).await;
        let s = zeronat::client_admin::render(&snap);
        assert!(s.contains("active  home"), "render:\n{s}");
        assert!(s.contains("mode    forwards"), "render:\n{s}");
        assert!(
            s.contains(&format!(
                "tcp:{public_tcp} -> 127.0.0.1:{local_tcp}  +proxy+idle=600"
            )),
            "render:\n{s}"
        );
        assert!(
            s.contains(&format!(
                "udp:{public_udp} -> 127.0.0.1:{local_udp}  +idle=300"
            )),
            "render:\n{s}"
        );

        zeronat::client_admin::show(Some(&sock))
            .await
            .expect("show command");
        let err = zeronat::client_admin::command(
            Some(&sock),
            ClientMsg::SpawnPppoe { name: "wan".into() },
        )
        .await
        .expect_err("spawn must be refused with no pppoe entries");
        assert!(
            err.to_string().contains("no configured pppoe session"),
            "unexpected refusal: {err}"
        );
        let err = zeronat::client_admin::command(
            Some(&sock),
            ClientMsg::StopSession { name: "wan".into() },
        )
        .await
        .expect_err("stop must be refused on a forwards body");
        assert!(
            err.to_string().contains("no active pppoe session"),
            "unexpected refusal: {err}"
        );

        std::fs::remove_dir_all(&dir).ok();
    };

    timeout(Duration::from_secs(20), body)
        .await
        .expect("show render flow did not complete within 20s");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn select_server_moves_session_and_persists() {
    let body = async {
        let control_a = free_port();
        let control_b = free_port();
        let public_a = free_port();
        let public_b = free_port();
        let local_echo = free_port();
        tokio::spawn(tcp_echo(local_echo));
        tokio::spawn(zeronat::server::run(cli_settings(
            control_a,
            vec![public_a],
            vec![],
        )));
        let mut settings_b = cli_settings(control_b, vec![public_b], vec![]);
        settings_b.secret = SECRET_B.into();
        tokio::spawn(zeronat::server::run(settings_b));

        // A file-backed client: the config on disk is what mutations persist
        // into, and it parses to the same shape the settings carry.
        let dir = temp_config_dir("selectsrv");
        let path = dir.join("client.toml");
        let sock = dir.join("client.sock");
        let text = format!(
            "[client]\nactive = \"a\"\n\
             [[servers]]\nname = \"a\"\naddr = \"127.0.0.1:{control_a}\"\nsecret = \"{SECRET}\"\ntransport = \"tcp\"\n\
             [[servers]]\nname = \"b\"\naddr = \"127.0.0.1:{control_b}\"\nsecret = \"{SECRET_B}\"\ntransport = \"tcp\"\n\
             [[forwards]]\nproto = \"tcp\"\nport = {public_a}\ntarget = \"127.0.0.1:{local_echo}\"\n\
             [[forwards]]\nproto = \"tcp\"\nport = {public_b}\ntarget = \"127.0.0.1:{local_echo}\"\n"
        );
        std::fs::write(&path, &text).unwrap();
        let cfg = zeronat::clientcfg::parse_client(&text).unwrap();
        cfg.validate().unwrap();

        let mut settings = client_settings(
            vec![
                server_target("a", control_a, SECRET),
                server_target("b", control_b, SECRET_B),
            ],
            vec![fwd(public_a, local_echo), fwd(public_b, local_echo)],
            "sel",
            Some(&sock),
        );
        settings.config = Some((path.clone(), cfg));
        tokio::spawn(zeronat::client::run_switchable(
            zeronat::client::ActiveTarget::new(server_target("a", control_a, SECRET)),
            settings,
        ));

        let mut conn = wait_tcp_path(public_a).await;

        // An unknown profile is refused through the admin command (the client's
        // refusal message is the error) and changes nothing, on disk or live.
        let before = std::fs::read_to_string(&path).unwrap();
        let err = zeronat::client_admin::command(
            Some(&sock),
            ClientMsg::SelectServer {
                name: "nope".into(),
            },
        )
        .await
        .expect_err("an unknown server name must be refused");
        assert!(
            err.to_string().contains("no configured server"),
            "unexpected refusal: {err}"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
        let snap = client_snapshot(&sock).await;
        assert_eq!(snap.active, "a");
        assert_eq!(snap.mode, SessionMode::Forwards);
        // The snapshot lists the selectable profiles by their config fields.
        let names: Vec<&str> = snap.servers.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["a", "b"]);

        // Selecting b through the admin command moves the session: the relay
        // through a is cut and traffic round-trips through b's public port
        // under b's secret.
        zeronat::client_admin::command(Some(&sock), ClientMsg::SelectServer { name: "b".into() })
            .await
            .expect("select server b");
        timeout(Duration::from_secs(15), async {
            wait_tcp_cut(&mut conn).await;
            wait_tcp_path(public_b).await;
        })
        .await
        .expect("select-server did not move traffic to b within 15s");

        // The switch preserved the session body.
        let snap = client_snapshot(&sock).await;
        assert_eq!(snap.active, "b");
        assert_eq!(snap.mode, SessionMode::Forwards);

        // The persisted config round-trips through the client parser with the
        // new active profile and the rest of the shape intact.
        let on_disk = zeronat::clientcfg::load(&path).expect("persisted config parses");
        on_disk.validate().unwrap();
        assert_eq!(on_disk.active.as_deref(), Some("b"));
        assert_eq!(on_disk.servers.len(), 2);
        assert_eq!(on_disk.forwards.len(), 2);

        std::fs::remove_dir_all(&dir).ok();
    };

    timeout(Duration::from_secs(60), body)
        .await
        .expect("select-server flow did not complete within 60s");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn set_forward_options_redials_and_persists() {
    let body = async {
        let control = free_port();
        let public_tcp = free_port();
        let public_udp = free_port();
        let local_tcp = free_port();
        let local_udp = free_port();
        tokio::spawn(tcp_echo(local_tcp));
        tokio::spawn(udp_echo(local_udp));
        tokio::spawn(zeronat::server::run(cli_settings(
            control,
            vec![public_tcp],
            vec![public_udp],
        )));

        let dir = temp_config_dir("fwdopts");
        let path = dir.join("client.toml");
        let sock = dir.join("client.sock");
        let text = format!(
            "[[servers]]\nname = \"home\"\naddr = \"127.0.0.1:{control}\"\nsecret = \"{SECRET}\"\ntransport = \"tcp\"\n\
             [[forwards]]\nproto = \"tcp\"\nport = {public_tcp}\ntarget = \"127.0.0.1:{local_tcp}\"\n\
             [[forwards]]\nproto = \"udp\"\nport = {public_udp}\ntarget = \"127.0.0.1:{local_udp}\"\n"
        );
        std::fs::write(&path, &text).unwrap();
        let cfg = zeronat::clientcfg::parse_client(&text).unwrap();
        cfg.validate().unwrap();

        let mut settings = client_settings(
            vec![server_target("home", control, SECRET)],
            vec![fwd(public_tcp, local_tcp)],
            "fwo",
            Some(&sock),
        );
        settings.udp = vec![fwd(public_udp, local_udp)];
        settings.config = Some((path.clone(), cfg));
        tokio::spawn(zeronat::client::run_switchable(
            zeronat::client::ActiveTarget::new(server_target("home", control, SECRET)),
            settings,
        ));

        let mut conn = wait_tcp_path(public_tcp).await;

        // A valid edit is accepted, redials the forwards session (the
        // established relay is cut), and shows up in the next snapshot.
        let (ok, msg) = client_mutate(
            &sock,
            ClientMsg::SetForwardOptions {
                proto: Proto::Tcp,
                port: public_tcp,
                enabled: true,
                proxy: false,
                idle_secs: 600,
            },
        )
        .await;
        assert!(ok, "set forward options failed: {msg}");
        timeout(Duration::from_secs(15), wait_tcp_cut(&mut conn))
            .await
            .expect("option edit did not redial the forwards session");
        let _conn = wait_tcp_path(public_tcp).await;
        let snap = client_snapshot(&sock).await;
        let f = snap
            .forwards
            .iter()
            .find(|f| f.proto == Proto::Tcp && f.port == public_tcp)
            .expect("tcp forward in snapshot");
        assert_eq!(f.idle_secs, 600);

        // The persisted entry round-trips through the client parser.
        let on_disk = zeronat::clientcfg::load(&path).expect("persisted config parses");
        on_disk.validate().unwrap();
        let entry = on_disk
            .forwards
            .iter()
            .find(|f| f.proto == Proto::Tcp && f.port == public_tcp)
            .expect("tcp forward on disk");
        assert_eq!(entry.idle, Some(600));

        // Wire idle 0 clears the override; the file carries no idle key.
        let (ok, msg) = client_mutate(
            &sock,
            ClientMsg::SetForwardOptions {
                proto: Proto::Tcp,
                port: public_tcp,
                enabled: true,
                proxy: false,
                idle_secs: 0,
            },
        )
        .await;
        assert!(ok, "clearing the idle override failed: {msg}");
        let snap = client_snapshot(&sock).await;
        assert_eq!(snap.forwards[0].idle_secs, 0);
        let on_disk = zeronat::clientcfg::load(&path).expect("persisted config parses");
        on_disk.validate().unwrap();
        assert_eq!(on_disk.forwards[0].idle, None);

        // Disabling the tcp forward drops it from the redialed session's maps:
        // the port stops serving while the udp forward keeps echoing.
        let mut conn = wait_tcp_path(public_tcp).await;
        let (ok, msg) = client_mutate(
            &sock,
            ClientMsg::SetForwardOptions {
                proto: Proto::Tcp,
                port: public_tcp,
                enabled: false,
                proxy: false,
                idle_secs: 0,
            },
        )
        .await;
        assert!(ok, "disabling the tcp forward failed: {msg}");
        timeout(Duration::from_secs(15), wait_tcp_cut(&mut conn))
            .await
            .expect("disable did not redial the forwards session");
        // The udp round-trip proves the new session is up before the tcp probe,
        // so a dead probe means a disabled forward, not a client mid-redial.
        let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        udp_sock.connect(("127.0.0.1", public_udp)).await.unwrap();
        let mut buf = [0u8; 64];
        loop {
            udp_sock.send(b"hello-udp").await.unwrap();
            match timeout(Duration::from_millis(300), udp_sock.recv(&mut buf)).await {
                Ok(Ok(n)) if &buf[..n] == b"hello-udp" => break,
                _ => {}
            }
        }
        // The listener still accepts, but the client refuses the open, so the
        // connection is never bridged and no echo comes back.
        if let Ok(Some(reply)) = timeout(Duration::from_secs(2), probe_tcp(public_tcp)).await {
            panic!("disabled forward still echoes: {reply:?}");
        }

        // Re-enabling puts the forward back in the maps and the port serves.
        let (ok, msg) = client_mutate(
            &sock,
            ClientMsg::SetForwardOptions {
                proto: Proto::Tcp,
                port: public_tcp,
                enabled: true,
                proxy: false,
                idle_secs: 0,
            },
        )
        .await;
        assert!(ok, "re-enabling the tcp forward failed: {msg}");
        let _conn = wait_tcp_path(public_tcp).await;

        // A failing validation persists and applies nothing: the file bytes
        // and the snapshot stay exactly as they were.
        let before = std::fs::read_to_string(&path).unwrap();
        let snap_before = client_snapshot(&sock).await;
        let (ok, _) = client_mutate(
            &sock,
            ClientMsg::SetForwardOptions {
                proto: Proto::Udp,
                port: public_udp,
                enabled: true,
                proxy: true,
                idle_secs: 0,
            },
        )
        .await;
        assert!(!ok, "proxy on a udp forward must be refused");
        let (ok, _) = client_mutate(
            &sock,
            ClientMsg::SetForwardOptions {
                proto: Proto::Tcp,
                port: 9,
                enabled: true,
                proxy: false,
                idle_secs: 5,
            },
        )
        .await;
        assert!(!ok, "an unknown forward must be refused");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
        let snap = client_snapshot(&sock).await;
        assert_eq!(snap.forwards, snap_before.forwards);

        std::fs::remove_dir_all(&dir).ok();
    };

    timeout(Duration::from_secs(60), body)
        .await
        .expect("forward-options flow did not complete within 60s");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn add_and_remove_forward_move_live_traffic() {
    let body = async {
        let control = free_port();
        let public_a = free_port();
        let public_b = free_port();
        let public_udp = free_port();
        let local_echo = free_port();
        let local_udp = free_port();
        tokio::spawn(tcp_echo(local_echo));
        tokio::spawn(udp_echo(local_udp));
        // Both tcp listeners exist up front; only public_a has a forward at
        // boot, so public_b serves exactly when the added forward is live.
        tokio::spawn(zeronat::server::run(cli_settings(
            control,
            vec![public_a, public_b],
            vec![public_udp],
        )));

        let dir = temp_config_dir("addfwd");
        let path = dir.join("client.toml");
        let sock = dir.join("client.sock");
        let text = format!(
            "[[servers]]\nname = \"home\"\naddr = \"127.0.0.1:{control}\"\nsecret = \"{SECRET}\"\ntransport = \"tcp\"\n\
             [[forwards]]\nproto = \"tcp\"\nport = {public_a}\ntarget = \"127.0.0.1:{local_echo}\"\n\
             [[forwards]]\nproto = \"udp\"\nport = {public_udp}\ntarget = \"127.0.0.1:{local_udp}\"\n"
        );
        std::fs::write(&path, &text).unwrap();
        let cfg = zeronat::clientcfg::parse_client(&text).unwrap();
        cfg.validate().unwrap();

        let mut settings = client_settings(
            vec![server_target("home", control, SECRET)],
            vec![fwd(public_a, local_echo)],
            "afw",
            Some(&sock),
        );
        settings.udp = vec![fwd(public_udp, local_udp)];
        settings.config = Some((path.clone(), cfg));
        tokio::spawn(zeronat::client::run_switchable(
            zeronat::client::ActiveTarget::new(server_target("home", control, SECRET)),
            settings,
        ));

        let _conn_a = wait_tcp_path(public_a).await;

        // Refusals change nothing, on disk or in memory: a duplicate key,
        // proxy on udp, and a shapeless target.
        let before = std::fs::read_to_string(&path).unwrap();
        let forwards_before = client_snapshot(&sock).await.forwards;
        let refused = [
            ClientMsg::AddForward {
                proto: Proto::Tcp,
                port: public_a,
                target: String::new(),
                proxy: false,
                idle_secs: 0,
                enabled: true,
            },
            ClientMsg::AddForward {
                proto: Proto::Udp,
                port: public_b,
                target: String::new(),
                proxy: true,
                idle_secs: 0,
                enabled: true,
            },
            ClientMsg::AddForward {
                proto: Proto::Tcp,
                port: public_b,
                target: "no-port".into(),
                proxy: false,
                idle_secs: 0,
                enabled: true,
            },
        ];
        for req in refused {
            let desc = format!("{req:?}");
            let (ok, msg) = client_mutate(&sock, req).await;
            assert!(!ok, "expected a refusal for {desc}: {msg}");
        }
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
        assert_eq!(client_snapshot(&sock).await.forwards, forwards_before);

        // add-forward through the admin helper: the new public port starts
        // serving real traffic, and the entry persists with its options.
        zeronat::client_admin::command(
            Some(&sock),
            zeronat::client_admin::add_forward(
                Proto::Tcp,
                zeronat::client::Forward {
                    port: public_b,
                    target: format!("127.0.0.1:{local_echo}"),
                    proxy: false,
                    idle: Some(Duration::from_secs(600)),
                    enabled: true,
                },
            ),
        )
        .await
        .expect("add forward");
        let mut conn_b = wait_tcp_path(public_b).await;
        let snap = client_snapshot(&sock).await;
        let f = snap
            .forwards
            .iter()
            .find(|f| f.proto == Proto::Tcp && f.port == public_b)
            .expect("added forward in snapshot");
        assert_eq!(f.target, format!("127.0.0.1:{local_echo}"));
        assert_eq!(f.idle_secs, 600);
        let on_disk = zeronat::clientcfg::load(&path).expect("persisted config parses");
        on_disk.validate().unwrap();
        let entry = on_disk
            .forwards
            .iter()
            .find(|f| f.proto == Proto::Tcp && f.port == public_b)
            .expect("added forward on disk");
        assert_eq!(entry.target, format!("127.0.0.1:{local_echo}"));
        assert_eq!(entry.idle, Some(600));
        assert!(entry.enabled);

        // remove-forward drops the port: the established relay is cut, fresh
        // probes get no echo, and the other tcp forward keeps serving.
        zeronat::client_admin::command(
            Some(&sock),
            zeronat::client_admin::remove_forward(&format!("tcp:{public_b}")).unwrap(),
        )
        .await
        .expect("remove forward");
        timeout(Duration::from_secs(15), wait_tcp_cut(&mut conn_b))
            .await
            .expect("remove did not cut the established relay");
        let _conn_a = wait_tcp_path(public_a).await;
        if let Ok(Some(reply)) = timeout(Duration::from_secs(2), probe_tcp(public_b)).await {
            panic!("removed forward still echoes: {reply:?}");
        }
        let on_disk = zeronat::clientcfg::load(&path).expect("persisted config parses");
        on_disk.validate().unwrap();
        assert!(!on_disk
            .forwards
            .iter()
            .any(|f| f.proto == Proto::Tcp && f.port == public_b));

        // A second removal of the same key is a no-such-forward refusal.
        let err = zeronat::client_admin::command(
            Some(&sock),
            zeronat::client_admin::remove_forward(&format!("tcp:{public_b}")).unwrap(),
        )
        .await
        .expect_err("removing a removed forward must be refused");
        assert!(err.to_string().contains("no tcp forward"), "{err}");

        // Removing every remaining forward leaves the live body running as a
        // bare control session: the snapshot still answers, the mode stays
        // forwards, and the dial stays connected.
        zeronat::client_admin::command(
            Some(&sock),
            zeronat::client_admin::remove_forward(&format!("tcp:{public_a}")).unwrap(),
        )
        .await
        .expect("remove the tcp forward");
        zeronat::client_admin::command(
            Some(&sock),
            zeronat::client_admin::remove_forward(&format!("udp:{public_udp}")).unwrap(),
        )
        .await
        .expect("remove the udp forward");
        wait_client_snapshot(&sock, |s| {
            s.forwards.is_empty()
                && s.mode == SessionMode::Forwards
                && s.link == LinkStatus::Connected
        })
        .await;
        let on_disk = zeronat::clientcfg::load(&path).expect("persisted config parses");
        on_disk.validate().unwrap();
        assert!(on_disk.forwards.is_empty());

        std::fs::remove_dir_all(&dir).ok();
    };

    timeout(Duration::from_secs(90), body)
        .await
        .expect("add/remove forward flow did not complete within 90s");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn add_first_forward_promotes_an_idle_client() {
    let body = async {
        let control = free_port();
        let public_tcp = free_port();
        let local_echo = free_port();
        tokio::spawn(tcp_echo(local_echo));
        tokio::spawn(zeronat::server::run(cli_settings(
            control,
            vec![public_tcp],
            vec![],
        )));

        // A config declaring servers but no forwards boots idle: nothing is
        // dialed, only the admin socket is up.
        let dir = temp_config_dir("promote");
        let path = dir.join("client.toml");
        let sock = dir.join("client.sock");
        let text = format!(
            "[client]\nactive = \"home\"\n\
             [[servers]]\nname = \"home\"\naddr = \"127.0.0.1:{control}\"\nsecret = \"{SECRET}\"\ntransport = \"tcp\"\n"
        );
        std::fs::write(&path, &text).unwrap();
        let cfg = zeronat::clientcfg::parse_client(&text).unwrap();
        cfg.validate().unwrap();

        let mut settings = client_settings(
            vec![server_target("home", control, SECRET)],
            vec![],
            "pro",
            Some(&sock),
        );
        settings.config = Some((path.clone(), cfg));
        tokio::spawn(zeronat::client::run_switchable(
            zeronat::client::ActiveTarget::new(server_target("home", control, SECRET)),
            settings,
        ));

        let snap = client_snapshot(&sock).await;
        assert_eq!(snap.mode, SessionMode::Idle);
        assert!(snap.forwards.is_empty());

        // The first add promotes the idle client to the forwards body and it
        // starts serving: real traffic round-trips through the new port.
        zeronat::client_admin::command(
            Some(&sock),
            zeronat::client_admin::add_forward(
                Proto::Tcp,
                zeronat::client::Forward {
                    port: public_tcp,
                    target: format!("127.0.0.1:{local_echo}"),
                    proxy: false,
                    idle: None,
                    enabled: true,
                },
            ),
        )
        .await
        .expect("add the first forward");
        wait_client_snapshot(&sock, |s| s.mode == SessionMode::Forwards).await;
        let _conn = wait_tcp_path(public_tcp).await;
        let on_disk = zeronat::clientcfg::load(&path).expect("persisted config parses");
        on_disk.validate().unwrap();
        assert_eq!(on_disk.forwards.len(), 1);
        assert_eq!(on_disk.forwards[0].port, public_tcp);

        std::fs::remove_dir_all(&dir).ok();
    };

    timeout(Duration::from_secs(60), body)
        .await
        .expect("idle promotion did not complete within 60s");
}

/// Attach and detach through the admin commands: a slot set edited at runtime
/// reaches the reconnect loop, which dials for a peer slot an idle client
/// would otherwise park instead of, and persists to a file that parses back to
/// the same slots.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_admin_attaches_and_detaches_peer_slots() {
    let body = async {
        let control = free_port();
        tokio::spawn(zeronat::server::run(cli_settings(control, vec![], vec![])));

        // No forwards and no device: the client boots idle and parks, since
        // nothing it runs needs a control session.
        let dir = temp_config_dir("peerslot");
        let path = dir.join("client.toml");
        let sock = dir.join("client.sock");
        let peer_secret = zeronat::secret::encode([0x42; 32]);
        // The provider's allowlist is operator config; an attach reuses it.
        let office = peer_identity_hex("office");
        let text = format!(
            "[client]\nactive = \"home\"\npeer_secret = \"{peer_secret}\"\n\
             [[servers]]\nname = \"home\"\naddr = \"127.0.0.1:{control}\"\nsecret = \"{SECRET}\"\ntransport = \"tcp\"\n\
             [peer]\nallow = [\"{office}\"]\n"
        );
        std::fs::write(&path, &text).unwrap();
        let cfg = zeronat::clientcfg::parse_client(&text).unwrap();
        cfg.validate().unwrap();

        let mut settings = client_settings(
            vec![server_target("home", control, SECRET)],
            vec![],
            "psl",
            Some(&sock),
        );
        settings.peer_secret = Some(peer_secret);
        settings.config = Some((path.clone(), cfg));
        tokio::spawn(zeronat::client::run_switchable(
            zeronat::client::ActiveTarget::new(server_target("home", control, SECRET)),
            settings,
        ));

        let snap = wait_client_snapshot(&sock, |s| s.link == LinkStatus::Offline).await;
        assert_eq!(snap.mode, SessionMode::Idle);

        // Attaching a provider leaves the park: the body still has nothing to
        // run, while the control session under it is what every pairing goes
        // through.
        zeronat::client_admin::command(
            Some(&sock),
            zeronat::client_admin::attach_provider("exit", Some("wan0".into())).unwrap(),
        )
        .await
        .expect("attach the exit provider");
        let snap = wait_client_snapshot(&sock, |s| s.link == LinkStatus::Connected).await;
        assert_eq!(snap.mode, SessionMode::Idle);
        let on_disk = zeronat::clientcfg::load(&path).expect("persisted config parses");
        on_disk.validate().unwrap();
        assert!(on_disk.peer.is_some(), "the file gained the [peer] table");

        // A consumer names the peer it exits through, which the file records
        // as the `[tun]` table feeding that slot.
        zeronat::client_admin::command(
            Some(&sock),
            zeronat::client_admin::attach_peer(office.clone(), None, false, false).unwrap(),
        )
        .await
        .expect("attach the exit consumer");
        let on_disk = zeronat::clientcfg::load(&path).expect("persisted config parses");
        on_disk.validate().unwrap();
        assert!(on_disk.tun.is_some(), "the file gained the [tun] table");

        // A second consumer is refused, and the refusal reaches the caller as
        // an error naming the consumer this client already runs.
        let err = zeronat::client_admin::command(
            Some(&sock),
            zeronat::client_admin::attach_peer(peer_identity_hex("depot"), None, true, false)
                .unwrap(),
        )
        .await
        .expect_err("a second consumer must be refused");
        assert!(
            err.to_string()
                .contains(&format!("already has the exit consumer for `{office}`")),
            "{err}"
        );

        // Detaching every slot takes the client back to the park, and the file
        // back to the servers it started with.
        zeronat::client_admin::command(
            Some(&sock),
            zeronat::client_admin::detach_peer(office.clone()).unwrap(),
        )
        .await
        .expect("detach the consumer");
        zeronat::client_admin::command(
            Some(&sock),
            zeronat::client_admin::detach_provider("exit").unwrap(),
        )
        .await
        .expect("detach the provider");
        wait_client_snapshot(&sock, |s| s.link == LinkStatus::Offline).await;
        let on_disk = zeronat::clientcfg::load(&path).expect("persisted config parses");
        on_disk.validate().unwrap();
        assert!(on_disk.tun.is_none());
        // The allowlist is operator config, so the table keeps it while the
        // detached provider's keys are gone.
        let peer = on_disk.peer.as_ref().expect("the allowlist stays recorded");
        assert!(!peer.exit && peer.exit_iface.is_none() && peer.segment.is_none());
        assert_eq!(peer.allow, [office]);
        assert_eq!(on_disk.servers.len(), 1);

        let err = zeronat::client_admin::command(
            Some(&sock),
            zeronat::client_admin::detach_provider("exit").unwrap(),
        )
        .await
        .expect_err("detaching a detached slot must be refused");
        assert!(
            err.to_string().contains("no attached exit provider"),
            "{err}"
        );

        std::fs::remove_dir_all(&dir).ok();
    };

    timeout(Duration::from_secs(60), body)
        .await
        .expect("peer attach/detach did not complete within 60s");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn offline_add_forward_lands_after_connect() {
    let body = async {
        let control = free_port();
        let public_tcp = free_port();
        let local_echo = free_port();
        tokio::spawn(tcp_echo(local_echo));
        tokio::spawn(zeronat::server::run(cli_settings(
            control,
            vec![public_tcp],
            vec![],
        )));

        let dir = temp_config_dir("offlineadd");
        let path = dir.join("client.toml");
        let sock = dir.join("client.sock");
        let text = format!(
            "[client]\nactive = \"home\"\n\
             [[servers]]\nname = \"home\"\naddr = \"127.0.0.1:{control}\"\nsecret = \"{SECRET}\"\ntransport = \"tcp\"\n"
        );
        std::fs::write(&path, &text).unwrap();
        let cfg = zeronat::clientcfg::parse_client(&text).unwrap();
        cfg.validate().unwrap();

        let mut settings = client_settings(
            vec![server_target("home", control, SECRET)],
            vec![],
            "ofa",
            Some(&sock),
        );
        settings.config = Some((path.clone(), cfg));
        tokio::spawn(zeronat::client::run_switchable(
            zeronat::client::ActiveTarget::new(server_target("home", control, SECRET)),
            settings,
        ));

        let (ok, msg) = client_mutate(&sock, ClientMsg::Disconnect).await;
        assert!(ok, "disconnect failed: {msg}");
        wait_client_snapshot(&sock, |s| s.mode == SessionMode::Offline).await;

        // While offline, the add edits memory and file only: the park holds.
        zeronat::client_admin::command(
            Some(&sock),
            zeronat::client_admin::add_forward(
                Proto::Tcp,
                zeronat::client::Forward {
                    port: public_tcp,
                    target: format!("127.0.0.1:{local_echo}"),
                    proxy: false,
                    idle: None,
                    enabled: true,
                },
            ),
        )
        .await
        .expect("add a forward while offline");
        let snap = client_snapshot(&sock).await;
        assert_eq!(snap.mode, SessionMode::Offline);
        assert_eq!(snap.forwards.len(), 1);
        let on_disk = zeronat::clientcfg::load(&path).expect("persisted config parses");
        on_disk.validate().unwrap();
        assert_eq!(on_disk.forwards.len(), 1);

        // Connect installs the freshly derived body: the boot derivation now
        // says forwards, and the added port serves.
        let (ok, msg) = client_mutate(
            &sock,
            ClientMsg::Connect {
                name: String::new(),
            },
        )
        .await;
        assert!(ok, "connect failed: {msg}");
        wait_client_snapshot(&sock, |s| s.mode == SessionMode::Forwards).await;
        let _conn = wait_tcp_path(public_tcp).await;

        std::fs::remove_dir_all(&dir).ok();
    };

    timeout(Duration::from_secs(60), body)
        .await
        .expect("offline add did not land after connect within 60s");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disconnect_parks_offline_and_connect_restores() {
    let body = async {
        let control = free_port();
        let public_tcp = free_port();
        let local_tcp = free_port();
        tokio::spawn(tcp_echo(local_tcp));
        tokio::spawn(zeronat::server::run(cli_settings(
            control,
            vec![public_tcp],
            vec![],
        )));

        let dir = temp_config_dir("offline");
        let sock = dir.join("client.sock");
        tokio::spawn(zeronat::client::run_switchable(
            zeronat::client::ActiveTarget::new(server_target("a", control, SECRET)),
            client_settings(
                vec![server_target("a", control, SECRET)],
                vec![fwd(public_tcp, local_tcp)],
                "off",
                Some(&sock),
            ),
        ));

        let mut conn = wait_tcp_path(public_tcp).await;
        // While the forwards body is up the snapshot reports the live dial.
        wait_client_snapshot(&sock, |s| s.link == LinkStatus::Connected).await;

        // Connect is the park's exit only; with a session body up it is
        // refused.
        let (ok, msg) = client_mutate(
            &sock,
            ClientMsg::Connect {
                name: String::new(),
            },
        )
        .await;
        assert!(!ok, "connect must be refused while a session body is up");
        assert!(msg.contains("already up"), "unexpected refusal: {msg}");

        // Disconnect tears the body down and parks: traffic stops, the
        // snapshot reports offline, and the control socket keeps answering.
        let (ok, msg) = client_mutate(&sock, ClientMsg::Disconnect).await;
        assert!(ok, "disconnect failed: {msg}");
        timeout(Duration::from_secs(15), wait_tcp_cut(&mut conn))
            .await
            .expect("disconnect did not cut the established relay");
        let snap = wait_client_snapshot(&sock, |s| {
            s.mode == SessionMode::Offline && s.link == LinkStatus::Offline
        })
        .await;
        assert_eq!(snap.active, "a");
        assert_eq!(snap.phase, PppPhase::None);

        let (ok, msg) = client_mutate(&sock, ClientMsg::Disconnect).await;
        assert!(!ok, "disconnect while offline must be refused");
        assert_eq!(msg, "already offline");

        // Connect restores the boot-derived forwards body: traffic flows and
        // the link leaves offline.
        let (ok, msg) = client_mutate(
            &sock,
            ClientMsg::Connect {
                name: String::new(),
            },
        )
        .await;
        assert!(ok, "connect failed: {msg}");
        let _conn = wait_tcp_path(public_tcp).await;
        wait_client_snapshot(&sock, |s| {
            s.mode == SessionMode::Forwards && s.link == LinkStatus::Connected
        })
        .await;

        std::fs::remove_dir_all(&dir).ok();
    };

    timeout(Duration::from_secs(60), body)
        .await
        .expect("offline cycle did not complete within 60s");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connect_named_retargets_and_persists() {
    let body = async {
        let control_a = free_port();
        let control_b = free_port();
        let public_a = free_port();
        let public_b = free_port();
        let local_echo = free_port();
        tokio::spawn(tcp_echo(local_echo));
        tokio::spawn(zeronat::server::run(cli_settings(
            control_a,
            vec![public_a],
            vec![],
        )));
        let mut settings_b = cli_settings(control_b, vec![public_b], vec![]);
        settings_b.secret = SECRET_B.into();
        tokio::spawn(zeronat::server::run(settings_b));

        let dir = temp_config_dir("connectnamed");
        let path = dir.join("client.toml");
        let sock = dir.join("client.sock");
        let text = format!(
            "[client]\nactive = \"a\"\n\
             [[servers]]\nname = \"a\"\naddr = \"127.0.0.1:{control_a}\"\nsecret = \"{SECRET}\"\ntransport = \"tcp\"\n\
             [[servers]]\nname = \"b\"\naddr = \"127.0.0.1:{control_b}\"\nsecret = \"{SECRET_B}\"\ntransport = \"tcp\"\n\
             [[forwards]]\nproto = \"tcp\"\nport = {public_a}\ntarget = \"127.0.0.1:{local_echo}\"\n\
             [[forwards]]\nproto = \"tcp\"\nport = {public_b}\ntarget = \"127.0.0.1:{local_echo}\"\n"
        );
        std::fs::write(&path, &text).unwrap();
        let cfg = zeronat::clientcfg::parse_client(&text).unwrap();
        cfg.validate().unwrap();

        let mut settings = client_settings(
            vec![
                server_target("a", control_a, SECRET),
                server_target("b", control_b, SECRET_B),
            ],
            vec![fwd(public_a, local_echo), fwd(public_b, local_echo)],
            "cnn",
            Some(&sock),
        );
        settings.config = Some((path.clone(), cfg));
        tokio::spawn(zeronat::client::run_switchable(
            zeronat::client::ActiveTarget::new(server_target("a", control_a, SECRET)),
            settings,
        ));

        let mut conn = wait_tcp_path(public_a).await;

        // Park, then a named connect: unknown names are refused first.
        let (ok, msg) = client_mutate(&sock, ClientMsg::Disconnect).await;
        assert!(ok, "disconnect failed: {msg}");
        timeout(Duration::from_secs(15), wait_tcp_cut(&mut conn))
            .await
            .expect("disconnect did not cut the relay through a");
        wait_client_snapshot(&sock, |s| s.mode == SessionMode::Offline).await;
        let (ok, _) = client_mutate(
            &sock,
            ClientMsg::Connect {
                name: "nope".into(),
            },
        )
        .await;
        assert!(!ok, "an unknown connect target must be refused");

        // Connect b: the boot-derived forwards body comes up against b and
        // the retarget persists like SelectServer.
        let (ok, msg) = client_mutate(&sock, ClientMsg::Connect { name: "b".into() }).await;
        assert!(ok, "connect b failed: {msg}");
        let mut conn_b = wait_tcp_path(public_b).await;
        let snap = client_snapshot(&sock).await;
        assert_eq!(snap.active, "b");
        assert_eq!(snap.mode, SessionMode::Forwards);
        let on_disk = zeronat::clientcfg::load(&path).expect("persisted config parses");
        on_disk.validate().unwrap();
        assert_eq!(on_disk.active.as_deref(), Some("b"));

        // While offline, SelectServer retargets without dialing (the loop
        // re-parks) and persists; connect then dials the retargeted profile.
        let (ok, msg) = client_mutate(&sock, ClientMsg::Disconnect).await;
        assert!(ok, "second disconnect failed: {msg}");
        timeout(Duration::from_secs(15), wait_tcp_cut(&mut conn_b))
            .await
            .expect("disconnect did not cut the relay through b");
        wait_client_snapshot(&sock, |s| {
            s.mode == SessionMode::Offline && s.link == LinkStatus::Offline
        })
        .await;
        let (ok, msg) = client_mutate(&sock, ClientMsg::SelectServer { name: "a".into() }).await;
        assert!(ok, "select-server while offline failed: {msg}");
        let snap = wait_client_snapshot(&sock, |s| s.active == "a").await;
        assert_eq!(
            snap.mode,
            SessionMode::Offline,
            "offline select must not dial"
        );
        let on_disk = zeronat::clientcfg::load(&path).expect("persisted config parses");
        on_disk.validate().unwrap();
        assert_eq!(on_disk.active.as_deref(), Some("a"));
        let (ok, msg) = client_mutate(
            &sock,
            ClientMsg::Connect {
                name: String::new(),
            },
        )
        .await;
        assert!(ok, "connect after the offline retarget failed: {msg}");
        let _conn = wait_tcp_path(public_a).await;

        std::fs::remove_dir_all(&dir).ok();
    };

    timeout(Duration::from_secs(90), body)
        .await
        .expect("named connect flow did not complete within 90s");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn add_server_then_select_moves_traffic() {
    let body = async {
        let control_a = free_port();
        let control_b = free_port();
        let public_a = free_port();
        let public_b = free_port();
        let local_echo = free_port();
        tokio::spawn(tcp_echo(local_echo));
        tokio::spawn(zeronat::server::run(cli_settings(
            control_a,
            vec![public_a],
            vec![],
        )));
        let mut settings_b = cli_settings(control_b, vec![public_b], vec![]);
        settings_b.secret = SECRET_B.into();
        tokio::spawn(zeronat::server::run(settings_b));

        // The file (and the client) starts knowing only server a; b joins at
        // runtime through the admin surface.
        let dir = temp_config_dir("addserver");
        let path = dir.join("client.toml");
        let sock = dir.join("client.sock");
        let text = format!(
            "[client]\nactive = \"a\"\n\
             [[servers]]\nname = \"a\"\naddr = \"127.0.0.1:{control_a}\"\nsecret = \"{SECRET}\"\ntransport = \"tcp\"\n\
             [[forwards]]\nproto = \"tcp\"\nport = {public_a}\ntarget = \"127.0.0.1:{local_echo}\"\n\
             [[forwards]]\nproto = \"tcp\"\nport = {public_b}\ntarget = \"127.0.0.1:{local_echo}\"\n"
        );
        std::fs::write(&path, &text).unwrap();
        let cfg = zeronat::clientcfg::parse_client(&text).unwrap();
        cfg.validate().unwrap();

        let mut settings = client_settings(
            vec![server_target("a", control_a, SECRET)],
            vec![fwd(public_a, local_echo), fwd(public_b, local_echo)],
            "add",
            Some(&sock),
        );
        settings.config = Some((path.clone(), cfg));
        tokio::spawn(zeronat::client::run_switchable(
            zeronat::client::ActiveTarget::new(server_target("a", control_a, SECRET)),
            settings,
        ));

        let mut conn = wait_tcp_path(public_a).await;

        // Refusals change nothing, in memory or on disk: a duplicate name, an
        // empty secret, and a malformed address.
        let before = std::fs::read_to_string(&path).unwrap();
        let servers_before = client_snapshot(&sock).await.servers;
        let refused = [
            ClientMsg::AddServer {
                name: "a".into(),
                addr: format!("127.0.0.1:{control_b}"),
                secret: ServerSecret("x".into()),
                transport: zeronat::client::Transport::Tcp,
            },
            ClientMsg::AddServer {
                name: "b".into(),
                addr: format!("127.0.0.1:{control_b}"),
                secret: ServerSecret(String::new()),
                transport: zeronat::client::Transport::Tcp,
            },
            ClientMsg::AddServer {
                name: "b".into(),
                addr: "not-an-addr".into(),
                secret: ServerSecret("x".into()),
                transport: zeronat::client::Transport::Tcp,
            },
        ];
        for req in refused {
            let desc = format!("{req:?}");
            let (ok, msg) = client_mutate(&sock, req).await;
            assert!(!ok, "expected a refusal for {desc}: {msg}");
        }
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
        assert_eq!(client_snapshot(&sock).await.servers, servers_before);

        // AddServer b: listed by config fields, persisted as a parseable
        // [[servers]] entry, and the active profile stays a.
        let (ok, msg) = client_mutate(
            &sock,
            ClientMsg::AddServer {
                name: "b".into(),
                addr: format!("127.0.0.1:{control_b}"),
                secret: ServerSecret(SECRET_B.into()),
                transport: zeronat::client::Transport::Tcp,
            },
        )
        .await;
        assert!(ok, "add server b failed: {msg}");
        let snap = client_snapshot(&sock).await;
        let names: Vec<&str> = snap.servers.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["a", "b"]);
        assert_eq!(snap.active, "a");
        let on_disk = zeronat::clientcfg::load(&path).expect("persisted config parses");
        on_disk.validate().unwrap();
        assert_eq!(on_disk.servers.len(), 2);
        assert_eq!(on_disk.servers[1].secret.0, SECRET_B);

        // The full operator flow: select the added server and live traffic
        // moves to it under its own secret.
        let (ok, msg) = client_mutate(&sock, ClientMsg::SelectServer { name: "b".into() }).await;
        assert!(ok, "select server b failed: {msg}");
        timeout(Duration::from_secs(15), async {
            wait_tcp_cut(&mut conn).await;
            wait_tcp_path(public_b).await;
        })
        .await
        .expect("select-server did not move traffic to the added server");

        // The now-active b cannot be removed; the inactive a removes and the
        // saved file parses back without it, still passing validation.
        let (ok, msg) = client_mutate(&sock, ClientMsg::RemoveServer { name: "b".into() }).await;
        assert!(!ok, "removing the active server must be refused");
        assert!(msg.contains("active"), "unexpected refusal: {msg}");
        let (ok, msg) = client_mutate(&sock, ClientMsg::RemoveServer { name: "a".into() }).await;
        assert!(ok, "removing the inactive server failed: {msg}");
        let snap = client_snapshot(&sock).await;
        let names: Vec<&str> = snap.servers.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["b"]);
        let on_disk = zeronat::clientcfg::load(&path).expect("persisted config parses");
        on_disk.validate().unwrap();
        assert_eq!(on_disk.servers.len(), 1);
        assert_eq!(on_disk.servers[0].name, "b");
        assert_eq!(on_disk.active.as_deref(), Some("b"));
        // Removing an inactive profile touches nothing live.
        let _conn = wait_tcp_path(public_b).await;

        std::fs::remove_dir_all(&dir).ok();
    };

    timeout(Duration::from_secs(90), body)
        .await
        .expect("add-server flow did not complete within 90s");
}

/// Real PPPoE needs an access concentrator on the far side, so this drives
/// the state machinery as far as the harness allows: the mode swap into and
/// out of a spawned session, the live discovery phase in snapshots, and the
/// no-drop rule for forward edits while the pppoe body runs. LCP/auth/IPCP
/// and zppp0 bringup never happen here.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spawn_and_stop_pppoe_swap_the_session_body() {
    let body = async {
        let control = free_port();
        let public_tcp = free_port();
        let local_tcp = free_port();
        tokio::spawn(tcp_echo(local_tcp));
        tokio::spawn(zeronat::server::run(cli_settings(
            control,
            vec![public_tcp],
            vec![],
        )));

        // Runtime-only client: spawn/stop and the option edit stay in memory.
        let dir = temp_config_dir("pppoeswap");
        let sock = dir.join("client.sock");
        let mut settings = client_settings(
            vec![server_target("a", control, SECRET)],
            vec![fwd(public_tcp, local_tcp)],
            "pps",
            Some(&sock),
        );
        settings.pppoe = vec![zeronat::client::PppoeSession {
            name: "wan".into(),
            config: test_pppoe_config(),
        }];
        tokio::spawn(zeronat::client::run_switchable(
            zeronat::client::ActiveTarget::new(server_target("a", control, SECRET)),
            settings,
        ));

        let _conn = wait_tcp_path(public_tcp).await;
        let snap = client_snapshot(&sock).await;
        assert_eq!(snap.mode, SessionMode::Forwards);
        assert_eq!(snap.phase, PppPhase::None);

        let err = zeronat::client_admin::command(
            Some(&sock),
            ClientMsg::SpawnPppoe { name: "dsl".into() },
        )
        .await
        .expect_err("an unknown pppoe name must be refused");
        assert!(
            err.to_string().contains("no configured pppoe session"),
            "unexpected refusal: {err}"
        );

        // Spawn tears the forwards body down and brings the pppoe up; the
        // live datapath writes its phase into the status cell.
        zeronat::client_admin::command(Some(&sock), ClientMsg::SpawnPppoe { name: "wan".into() })
            .await
            .expect("spawn pppoe");
        let snap = wait_client_snapshot(&sock, |s| {
            s.mode == SessionMode::Pppoe && s.phase != PppPhase::None
        })
        .await;
        assert_eq!(snap.pppoe, ["wan"]);
        assert_eq!(snap.session, "wan");

        // A forward edit while the pppoe body runs lands in memory but must
        // not drop the unrelated session.
        let (ok, msg) = client_mutate(
            &sock,
            ClientMsg::SetForwardOptions {
                proto: Proto::Tcp,
                port: public_tcp,
                enabled: true,
                proxy: false,
                idle_secs: 300,
            },
        )
        .await;
        assert!(ok, "forward edit under a pppoe body failed: {msg}");
        sleep(Duration::from_millis(300)).await;
        let snap = client_snapshot(&sock).await;
        assert_eq!(
            snap.mode,
            SessionMode::Pppoe,
            "forward edit dropped the pppoe body"
        );
        assert_eq!(snap.forwards[0].idle_secs, 300);

        // Stop with the wrong name is refused; the right name returns to the
        // boot-derived base mode and the forwards session (with the edited
        // options) comes back up.
        let err = zeronat::client_admin::command(
            Some(&sock),
            ClientMsg::StopSession { name: "dsl".into() },
        )
        .await
        .expect_err("stopping a session that is not running must be refused");
        assert!(
            err.to_string().contains("no active pppoe session"),
            "unexpected refusal: {err}"
        );
        zeronat::client_admin::command(Some(&sock), ClientMsg::StopSession { name: "wan".into() })
            .await
            .expect("stop pppoe");
        wait_client_snapshot(&sock, |s| s.mode == SessionMode::Forwards).await;
        let _conn = wait_tcp_path(public_tcp).await;

        // With the forwards body running there is no pppoe to stop.
        assert!(
            zeronat::client_admin::command(
                Some(&sock),
                ClientMsg::StopSession { name: "wan".into() },
            )
            .await
            .is_err(),
            "stop must be refused when the body is not that pppoe"
        );

        std::fs::remove_dir_all(&dir).ok();
    };

    timeout(Duration::from_secs(60), body)
        .await
        .expect("pppoe spawn/stop flow did not complete within 60s");
}

/// From the offline park, an explicit spawn outranks the park and brings the
/// client online in pppoe mode, while a forward edit made offline lands in
/// memory without leaving it. Discovery machinery only, as above.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spawn_pppoe_from_offline_brings_the_client_online() {
    let body = async {
        let control = free_port();
        let public_tcp = free_port();
        let local_tcp = free_port();
        tokio::spawn(tcp_echo(local_tcp));
        tokio::spawn(zeronat::server::run(cli_settings(
            control,
            vec![public_tcp],
            vec![],
        )));

        let dir = temp_config_dir("pppoeoffline");
        let sock = dir.join("client.sock");
        let mut settings = client_settings(
            vec![server_target("a", control, SECRET)],
            vec![fwd(public_tcp, local_tcp)],
            "ppo",
            Some(&sock),
        );
        settings.pppoe = vec![zeronat::client::PppoeSession {
            name: "wan".into(),
            config: test_pppoe_config(),
        }];
        tokio::spawn(zeronat::client::run_switchable(
            zeronat::client::ActiveTarget::new(server_target("a", control, SECRET)),
            settings,
        ));

        let mut conn = wait_tcp_path(public_tcp).await;
        let (ok, msg) = client_mutate(&sock, ClientMsg::Disconnect).await;
        assert!(ok, "disconnect failed: {msg}");
        timeout(Duration::from_secs(15), wait_tcp_cut(&mut conn))
            .await
            .expect("disconnect did not cut the established relay");
        wait_client_snapshot(&sock, |s| {
            s.mode == SessionMode::Offline && s.link == LinkStatus::Offline
        })
        .await;

        // A forward edit while offline edits memory only: no mode change.
        let (ok, msg) = client_mutate(
            &sock,
            ClientMsg::SetForwardOptions {
                proto: Proto::Tcp,
                port: public_tcp,
                enabled: true,
                proxy: false,
                idle_secs: 300,
            },
        )
        .await;
        assert!(ok, "forward edit while offline failed: {msg}");
        let snap = client_snapshot(&sock).await;
        assert_eq!(snap.mode, SessionMode::Offline);
        assert_eq!(snap.forwards[0].idle_secs, 300);

        // SpawnPppoe is an explicit run-this-session order: the client leaves
        // the park, dials, and the live datapath reports its phase.
        let (ok, msg) = client_mutate(&sock, ClientMsg::SpawnPppoe { name: "wan".into() }).await;
        assert!(ok, "spawn pppoe from offline failed: {msg}");
        let snap = wait_client_snapshot(&sock, |s| {
            s.mode == SessionMode::Pppoe && s.phase != PppPhase::None
        })
        .await;
        assert_eq!(snap.session, "wan");
        wait_client_snapshot(&sock, |s| s.link != LinkStatus::Offline).await;

        std::fs::remove_dir_all(&dir).ok();
    };

    timeout(Duration::from_secs(60), body)
        .await
        .expect("pppoe-from-offline flow did not complete within 60s");
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn autostart_pppoe_boots_and_stops_to_idle() {
    let body = async {
        let control = free_port();
        tokio::spawn(zeronat::server::run(cli_settings(control, vec![], vec![])));

        let dir = temp_config_dir("autostart");
        let sock = dir.join("client.sock");
        let mut settings = client_settings(
            vec![server_target("a", control, SECRET)],
            vec![],
            "auto",
            Some(&sock),
        );
        settings.pppoe = vec![zeronat::client::PppoeSession {
            name: "wan".into(),
            config: test_pppoe_config(),
        }];
        settings.autostart = Some("wan".into());
        tokio::spawn(zeronat::client::run_switchable(
            zeronat::client::ActiveTarget::new(server_target("a", control, SECRET)),
            settings,
        ));

        // Boot derives the pppoe body from the autostart entry; the live
        // datapath reports its phase.
        wait_client_snapshot(&sock, |s| {
            s.mode == SessionMode::Pppoe && s.phase != PppPhase::None
        })
        .await;

        // No concentrator answers, so discovery exhausts its retries and the
        // session task exits; snapshots must report the link dead through the
        // redial backoff instead of the last live phase.
        wait_client_snapshot(&sock, |s| {
            s.mode == SessionMode::Pppoe && s.phase == PppPhase::Dead
        })
        .await;

        // Stopping it falls back to idle (no forwards are declared), from
        // which the same session can be spawned again.
        let (ok, msg) = client_mutate(&sock, ClientMsg::StopSession { name: "wan".into() }).await;
        assert!(ok, "stop autostart pppoe failed: {msg}");
        wait_client_snapshot(&sock, |s| s.mode == SessionMode::Idle).await;
        let (ok, msg) = client_mutate(&sock, ClientMsg::SpawnPppoe { name: "wan".into() }).await;
        assert!(ok, "respawn after stop failed: {msg}");
        wait_client_snapshot(&sock, |s| s.mode == SessionMode::Pppoe).await;

        std::fs::remove_dir_all(&dir).ok();
    };

    timeout(Duration::from_secs(60), body)
        .await
        .expect("autostart pppoe flow did not complete within 60s");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn config_client_with_no_session_body_idles() {
    let body = async {
        // Servers are declared but never dialed: an idle client runs no
        // session body, so no server process is needed at all.
        let dir = temp_config_dir("idleboot");
        let path = dir.join("client.toml");
        let sock = dir.join("client.sock");
        let text = format!(
            "[client]\nactive = \"a\"\n\
             [[servers]]\nname = \"a\"\naddr = \"127.0.0.1:1\"\nsecret = \"{SECRET}\"\n\
             [[servers]]\nname = \"b\"\naddr = \"127.0.0.1:2\"\nsecret = \"{SECRET_B}\"\n"
        );
        std::fs::write(&path, &text).unwrap();
        let cfg = zeronat::clientcfg::parse_client(&text).unwrap();
        cfg.validate().unwrap();

        let a = server_target("a", 1, SECRET);
        let b = server_target("b", 2, SECRET_B);
        let mut settings = client_settings(vec![a.clone(), b], vec![], "idle", Some(&sock));
        settings.config = Some((path.clone(), cfg));
        tokio::spawn(zeronat::client::run_switchable(
            zeronat::client::ActiveTarget::new(a),
            settings,
        ));

        // The client boots into idle with only the admin socket up.
        let snap = client_snapshot(&sock).await;
        assert_eq!(snap.mode, SessionMode::Idle);
        assert_eq!(snap.active, "a");
        assert_eq!(snap.phase, PppPhase::None);
        assert!(snap.forwards.is_empty());

        // Idle has no pppoe to stop and nothing configured to spawn.
        let (ok, _) = client_mutate(&sock, ClientMsg::StopSession { name: "a".into() }).await;
        assert!(!ok, "stop must be refused on an idle body");
        let (ok, _) = client_mutate(&sock, ClientMsg::SpawnPppoe { name: "wan".into() }).await;
        assert!(!ok, "spawn must be refused with no pppoe entries");

        // Selecting another profile keeps the idle body and persists.
        let (ok, msg) = client_mutate(&sock, ClientMsg::SelectServer { name: "b".into() }).await;
        assert!(ok, "select server on an idle client failed: {msg}");
        let snap = client_snapshot(&sock).await;
        assert_eq!(snap.active, "b");
        assert_eq!(snap.mode, SessionMode::Idle);
        let on_disk = zeronat::clientcfg::load(&path).expect("persisted config parses");
        on_disk.validate().unwrap();
        assert_eq!(on_disk.active.as_deref(), Some("b"));

        std::fs::remove_dir_all(&dir).ok();
    };

    timeout(Duration::from_secs(20), body)
        .await
        .expect("idle-mode client flow did not complete within 20s");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idle_healthy_stream_outlives_reap_tcp_transport() {
    let body = async {
        let tunnel = start_tunnel(zeronat::client::Transport::Tcp);
        let mut conn = wait_tcp_path(tunnel.public_tcp).await;
        // Fully quiet for longer than TCP_IDLE (120s): the relay's liveness
        // probes must keep the healthy stream alive, not reap it.
        sleep(Duration::from_secs(150)).await;
        conn.write_all(b"after-quiet").await.unwrap();
        let mut buf = [0u8; 64];
        let n = conn.read(&mut buf).await.unwrap();
        assert_eq!(
            &buf[..n],
            b"after-quiet",
            "stream did not survive the quiet window"
        );
    };

    timeout(Duration::from_secs(240), body)
        .await
        .expect("tcp idle survival did not complete within 240s");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idle_healthy_stream_outlives_reap_udp_transport() {
    let body = async {
        let tunnel = start_tunnel(zeronat::client::Transport::Udp);
        let mut conn = wait_tcp_path(tunnel.public_tcp).await;
        // Fully quiet past both the relay idle window (120s) and the KCP conv
        // idle (180s): the probes must keep the whole path warm.
        sleep(Duration::from_secs(200)).await;
        conn.write_all(b"after-quiet").await.unwrap();
        let mut buf = [0u8; 64];
        let n = conn.read(&mut buf).await.unwrap();
        assert_eq!(
            &buf[..n],
            b"after-quiet",
            "stream did not survive the quiet window"
        );
    };

    timeout(Duration::from_secs(320), body)
        .await
        .expect("udp idle survival did not complete within 320s");
}

/// The static x25519 key a test peer authenticates with, derived from the
/// name the test knows it by.
fn peer_static_of(id: &str) -> [u8; 32] {
    zeronat::noise::derive_psk(&format!("peer-static-{id}"))
}

/// The public identity `peer_static_of` derives.
fn peer_identity_of(id: &str) -> zeronat::proto::PeerIdentity {
    zeronat::noise::public_identity(&peer_static_of(id))
}

/// The same identity as config and log lines carry it.
fn peer_identity_hex(id: &str) -> String {
    zeronat::secret::encode(peer_identity_of(id))
}

/// One party's inner-handshake identity for a pair between two test peers.
fn pair_identity(
    local: &str,
    peer: &str,
    challenge: [u8; 32],
    provides: u8,
) -> zeronat::peer::PairIdentity {
    zeronat::peer::PairIdentity::new(
        peer_static_of(local),
        peer_identity_of(peer),
        challenge,
        provides,
    )
}

/// Connect a hand-rolled peer-speaking control client: Noise handshake,
/// `ClientHello`, `PeerAnnounce`, and the ack, asserting the ack echoes this
/// socket's own address. Retries until the control listener is accepting.
async fn peer_control_connect(
    control: u16,
    client_id: &str,
    provides: u8,
) -> (zeronat::noise::NoiseReader, zeronat::noise::NoiseWriter) {
    let expected_id = client_id.to_string();
    let credential = match client_id {
        "prov" => SECRET_B,
        "c" => SECRET_C,
        "c1" => SECRET_D,
        "c2" => SECRET_E,
        id if id == zeronat::identity::derive_client_id(Some("provider")) => SECRET_F,
        id if id == zeronat::identity::derive_client_id(Some("consumer")) => SECRET_G,
        other => panic!("no test credential for {other}"),
    };
    let psk = zeronat::noise::derive_psk(credential);
    let (mut r, mut w, local) = loop {
        if let Ok(sock) = TcpStream::connect(("127.0.0.1", control)).await {
            sock.set_nodelay(true).ok();
            let local = sock.local_addr().unwrap();
            if let Ok((r, w)) = zeronat::noise::client_handshake_remote(
                sock,
                &psk,
                zeronat::noise::AuthRole::Client,
            )
            .await
            {
                break (r, w, local);
            }
        }
        sleep(Duration::from_millis(50)).await;
    };
    w.send(
        &Msg::ClientHello {
            version: zeronat::identity::PROTO_VERSION,
            client_id: client_id.into(),
        }
        .encode(),
    )
    .await
    .unwrap();
    w.send(
        &Msg::PeerAnnounce {
            provides,
            identity: peer_identity_of(client_id),
        }
        .encode(),
    )
    .await
    .unwrap();
    let frame = r.recv().await.unwrap();
    match Msg::decode(frame).unwrap() {
        Msg::ClientHelloAck { client_id, .. } => assert_eq!(client_id, expected_id),
        other => panic!("expected client hello ack, got {other:?}"),
    }
    answer_announce_challenge(&mut r, &mut w, client_id, provides).await;
    let frame = r.recv().await.unwrap();
    match Msg::decode(frame).unwrap() {
        Msg::PeerAnnounceAck { observed } => assert_eq!(observed, local),
        other => panic!("expected announce ack, got {other:?}"),
    }
    (r, w)
}

/// Answer the announce's `PeerChallenge` with the proof only this peer's
/// static key can compute.
async fn answer_announce_challenge(
    r: &mut zeronat::noise::NoiseReader,
    w: &mut zeronat::noise::NoiseWriter,
    client_id: &str,
    provides: u8,
) {
    let frame = r.recv().await.unwrap();
    let (eph_pub, nonce) = match Msg::decode(frame).unwrap() {
        Msg::PeerChallenge { eph_pub, nonce } => (eph_pub, nonce),
        other => panic!("expected peer challenge, got {other:?}"),
    };
    w.send(
        &Msg::PeerProof {
            mac: zeronat::noise::announce_proof(
                &peer_static_of(client_id),
                &eph_pub,
                &nonce,
                provides,
                client_id,
            ),
        }
        .encode(),
    )
    .await
    .unwrap();
}

/// One `PeerConnect` round-trip on an announced control session, asserting the
/// result echoes the requested peer and capability.
async fn peer_connect(
    r: &mut zeronat::noise::NoiseReader,
    w: &mut zeronat::noise::NoiseWriter,
    peer_id: &str,
    want: u8,
) -> (u64, PeerStatus) {
    let identity = peer_identity_of(peer_id);
    w.send(
        &Msg::PeerConnect {
            peer_id: identity,
            want,
        }
        .encode(),
    )
    .await
    .unwrap();
    let frame = r.recv().await.unwrap();
    match Msg::decode(frame).unwrap() {
        Msg::PeerResult {
            peer_id: got,
            want: got_want,
            pair_id,
            status,
        } => {
            assert_eq!(got, identity);
            assert_eq!(got_want, want);
            (pair_id, status)
        }
        other => panic!("expected peer result, got {other:?}"),
    }
}

// Rendezvous against a real server: the announce ack carries the observed
// control address, an exit provider serves exactly one consumer, failures name
// their reason, and a pair dies with its consumer's control session - whether
// that session disconnects or is superseded by a reconnect under the same id.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_rendezvous_pairs_and_invalidates() {
    let body = async {
        let control = free_port();
        tokio::spawn(zeronat::server::run(cli_settings(control, vec![], vec![])));

        let (_pr, _pw) = peer_control_connect(control, "prov", PROVIDES_EXIT).await;
        let (mut c1r, mut c1w) = peer_control_connect(control, "c1", 0).await;
        let (mut c2r, mut c2w) = peer_control_connect(control, "c2", 0).await;

        let (pair_id, status) = peer_connect(&mut c1r, &mut c1w, "ghost", PROVIDES_EXIT).await;
        assert_eq!((pair_id, status), (0, PeerStatus::UnknownPeer));
        // A party naming itself reads as unknown: the punch elects roles by
        // comparing the two ids, so a self-pair has no initiator.
        let (pair_id, status) = peer_connect(&mut c1r, &mut c1w, "c1", PROVIDES_EXIT).await;
        assert_eq!((pair_id, status), (0, PeerStatus::UnknownPeer));
        let (pair_id, status) = peer_connect(&mut c1r, &mut c1w, "prov", PROVIDES_SEGMENT).await;
        assert_eq!((pair_id, status), (0, PeerStatus::NotProvided));

        let (pair1, status) = peer_connect(&mut c1r, &mut c1w, "prov", PROVIDES_EXIT).await;
        assert_eq!(status, PeerStatus::Accepted);
        assert_ne!(pair1, 0);
        let (pair_id, status) = peer_connect(&mut c2r, &mut c2w, "prov", PROVIDES_EXIT).await;
        assert_eq!((pair_id, status), (0, PeerStatus::PeerBusy));

        // Ending c1's control session frees the exclusive slot once the server
        // tears it down.
        drop((c1r, c1w));
        let pair2 = loop {
            let (pair, status) = peer_connect(&mut c2r, &mut c2w, "prov", PROVIDES_EXIT).await;
            match status {
                PeerStatus::Accepted => break pair,
                PeerStatus::PeerBusy => sleep(Duration::from_millis(50)).await,
                other => panic!("unexpected status {other:?}"),
            }
        };
        assert_ne!(pair2, pair1);
        // A tcp-transport pair is announced by its PeerProbe and settles
        // relay-only at once; drain both frames so the next connect reads its
        // own result.
        recv_peer_probe(&mut c2r, pair2, "prov", PROVIDES_EXIT).await;
        assert_eq!(recv_peer_info(&mut c2r, pair2).await, Vec::new());

        // c1 registered earlier and its control session is gone (the re-pair
        // above proves the teardown ran), so it reads as offline, not unknown.
        let (pair_id, status) = peer_connect(&mut c2r, &mut c2w, "c1", PROVIDES_EXIT).await;
        assert_eq!((pair_id, status), (0, PeerStatus::PeerOffline));

        // A reconnect under c2's id supersedes the session holding the pair, so
        // the fresh session pairs immediately.
        let (mut c3r, mut c3w) = peer_control_connect(control, "c2", 0).await;
        let (pair3, status) = peer_connect(&mut c3r, &mut c3w, "prov", PROVIDES_EXIT).await;
        assert_eq!(status, PeerStatus::Accepted);
        assert_ne!(pair3, pair2);
    };

    timeout(Duration::from_secs(30), body)
        .await
        .expect("peer rendezvous flow did not complete within 30s");
}

/// Connect a hand-rolled peer-speaking control client over the udp/KCP
/// transport: session, Noise handshake, `ClientHello`, `PeerAnnounce`, ack.
/// The server sends `PeerProbe` only to udp-transport clients, so the probe
/// tests connect this way. The returned pump task keeps routing server
/// datagrams into the session.
async fn peer_control_connect_udp(
    control: u16,
    client_id: &str,
    provides: u8,
) -> (
    zeronat::noise::NoiseReader,
    zeronat::noise::NoiseWriter,
    tokio::task::JoinHandle<()>,
) {
    use zeronat::kcp::{route, session, CLASS_KCP};
    let expected_id = client_id.to_string();
    let credential = match client_id {
        "prov" => SECRET_B,
        "c" => SECRET_C,
        "c1" => SECRET_D,
        "c2" => SECRET_E,
        id if id == zeronat::identity::derive_client_id(Some("provider")) => SECRET_F,
        id if id == zeronat::identity::derive_client_id(Some("consumer")) => SECRET_G,
        other => panic!("no test credential for {other}"),
    };
    let psk = zeronat::noise::derive_psk(credential);
    let server: std::net::SocketAddr = format!("127.0.0.1:{control}").parse().unwrap();
    let (mut r, mut w, pump) = loop {
        let socket = std::sync::Arc::new(UdpSocket::bind("0.0.0.0:0").await.unwrap());
        socket.connect(server).await.unwrap();
        if zeronat::admission::admit(&socket, server).await.is_err() {
            sleep(Duration::from_millis(50)).await;
            continue;
        }
        let sess = session(socket.clone(), server, 1);
        let pump = {
            let sess = sess.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65535];
                while let Ok(n) = socket.recv(&mut buf).await {
                    route(&sess, &buf[..n]);
                }
            })
        };
        let (_conv, stream) = sess.open_conv(CLASS_KCP);
        match timeout(
            Duration::from_secs(2),
            zeronat::noise::client_handshake_remote(stream, &psk, zeronat::noise::AuthRole::Client),
        )
        .await
        {
            Ok(Ok((r, w))) => break (r, w, pump),
            _ => {
                pump.abort();
                sleep(Duration::from_millis(50)).await;
            }
        }
    };
    w.send(
        &Msg::ClientHello {
            version: zeronat::identity::PROTO_VERSION,
            client_id: client_id.into(),
        }
        .encode(),
    )
    .await
    .unwrap();
    w.send(
        &Msg::PeerAnnounce {
            provides,
            identity: peer_identity_of(client_id),
        }
        .encode(),
    )
    .await
    .unwrap();
    let frame = r.recv().await.unwrap();
    match Msg::decode(frame).unwrap() {
        Msg::ClientHelloAck { client_id, .. } => assert_eq!(client_id, expected_id),
        other => panic!("expected client hello ack, got {other:?}"),
    }
    answer_announce_challenge(&mut r, &mut w, client_id, provides).await;
    let frame = r.recv().await.unwrap();
    assert!(
        matches!(Msg::decode(frame).unwrap(), Msg::PeerAnnounceAck { .. }),
        "expected announce ack"
    );
    (r, w, pump)
}

/// Read the next control frame as this party's `PeerProbe` for `pair_id`,
/// asserting it names `peer` and carries `want` as the pair's capability.
async fn recv_peer_probe(
    r: &mut zeronat::noise::NoiseReader,
    pair_id: u64,
    peer: &str,
    want: u8,
) -> ((u64, zeronat::proto::Capability), [u8; 32]) {
    let frame = r.recv().await.unwrap();
    match Msg::decode(frame).unwrap() {
        Msg::PeerProbe {
            pair_id: got,
            peer_id,
            probe_id,
            probe_capability,
            challenge,
            provides,
        } => {
            assert_eq!(got, pair_id);
            assert_eq!(peer_id, peer_identity_of(peer));
            assert_eq!(provides, want);
            ((probe_id, probe_capability), challenge)
        }
        other => panic!("expected peer probe, got {other:?}"),
    }
}

/// Read the next control frame as this party's `PeerInfo` for `pair_id`.
async fn recv_peer_info(
    r: &mut zeronat::noise::NoiseReader,
    pair_id: u64,
) -> Vec<std::net::SocketAddr> {
    let frame = r.recv().await.unwrap();
    match Msg::decode(frame).unwrap() {
        Msg::PeerInfo {
            pair_id: got,
            candidates,
        } => {
            assert_eq!(got, pair_id);
            candidates
        }
        other => panic!("expected peer info, got {other:?}"),
    }
}

// Two-phase rendezvous end to end over the udp transport: pairing hands each
// party its own probe id, the probe handshake returns the server-observed
// mapping in its reply payload, and each party's PeerInfo carries the other's
// public and local candidates.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_probe_discovers_candidates_both_ways() {
    let body = async {
        let control = free_port();
        tokio::spawn(zeronat::server::run(cli_settings(control, vec![], vec![])));

        let (mut pr, _pw, _pp) = peer_control_connect_udp(control, "prov", PROVIDES_EXIT).await;
        let (mut cr, mut cw, _cp) = peer_control_connect_udp(control, "c", 0).await;

        let (pair_id, status) = peer_connect(&mut cr, &mut cw, "prov", PROVIDES_EXIT).await;
        assert_eq!(status, PeerStatus::Accepted);

        let (c_probe, c_challenge) = recv_peer_probe(&mut cr, pair_id, "prov", PROVIDES_EXIT).await;
        let (p_probe, p_challenge) = recv_peer_probe(&mut pr, pair_id, "c", PROVIDES_EXIT).await;
        assert_ne!(c_probe, p_probe);
        // One pair, one challenge: both parties bind the same value.
        assert_eq!(c_challenge, p_challenge);

        let server = format!("127.0.0.1:{control}").parse().unwrap();
        let mut c_sess = zeronat::client::probe_candidates(
            server,
            &zeronat::noise::derive_psk(SECRET_C),
            c_probe,
        )
        .await
        .expect("consumer probe");
        let mut p_sess = zeronat::client::probe_candidates(
            server,
            &zeronat::noise::derive_psk(SECRET_B),
            p_probe,
        )
        .await
        .expect("provider probe");
        // The public candidate is the probe socket's mapping as the server
        // observed it: over loopback, the socket's own port unchanged.
        assert_eq!(
            c_sess.public.port(),
            c_sess.socket.local_addr().unwrap().port()
        );
        assert_eq!(c_sess.local.port(), c_sess.public.port());

        let c_info = recv_peer_info(&mut cr, pair_id).await;
        let p_info = recv_peer_info(&mut pr, pair_id).await;
        assert_eq!(c_info, vec![p_sess.public, p_sess.local]);
        assert_eq!(p_info, vec![c_sess.public, c_sess.local]);
        c_sess.stop_candidate_resend();
        p_sess.stop_candidate_resend();
        // The probe sockets stay open and unconnected for the punch.
        assert!(c_sess.socket.peer_addr().is_err());
        assert!(p_sess.socket.peer_addr().is_err());
    };

    timeout(Duration::from_secs(30), body)
        .await
        .expect("peer probe flow did not complete within 30s");
}

// A datagram from a non-server source lands in the probe session's peer
// queue instead of being lost to the rx pump, so the punch reads it from the
// same socket the probe learned its mapping on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_probe_socket_queues_peer_datagrams() {
    let body = async {
        let control = free_port();
        tokio::spawn(zeronat::server::run(cli_settings(control, vec![], vec![])));

        let (mut pr, _pw, _pp) = peer_control_connect_udp(control, "prov", PROVIDES_EXIT).await;
        let (mut cr, mut cw, _cp) = peer_control_connect_udp(control, "c", 0).await;

        let (pair_id, status) = peer_connect(&mut cr, &mut cw, "prov", PROVIDES_EXIT).await;
        assert_eq!(status, PeerStatus::Accepted);
        let (c_probe, _) = recv_peer_probe(&mut cr, pair_id, "prov", PROVIDES_EXIT).await;
        let (p_probe, _) = recv_peer_probe(&mut pr, pair_id, "c", PROVIDES_EXIT).await;

        let server = format!("127.0.0.1:{control}").parse().unwrap();
        let mut c_sess = zeronat::client::probe_candidates(
            server,
            &zeronat::noise::derive_psk(SECRET_C),
            c_probe,
        )
        .await
        .expect("consumer probe");
        let p_sess = zeronat::client::probe_candidates(
            server,
            &zeronat::noise::derive_psk(SECRET_B),
            p_probe,
        )
        .await
        .expect("provider probe");

        p_sess
            .socket
            .send_to(b"punch", c_sess.public)
            .await
            .unwrap();
        let (src, payload) = timeout(Duration::from_secs(5), c_sess.recv_peer())
            .await
            .expect("peer datagram not queued")
            .unwrap();
        assert_eq!(payload, b"punch");
        assert_eq!(src, p_sess.public);
    };

    timeout(Duration::from_secs(30), body)
        .await
        .expect("peer datagram queue flow did not complete within 30s");
}

// A party that ignores its PeerProbe is reported relay-only: its peer's
// PeerInfo arrives with an empty candidate list once the pairing deadline
// lapses, while the silent party still learns the probing peer's candidates.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_probe_deadline_marks_silent_party_relay_only() {
    let body = async {
        let control = free_port();
        tokio::spawn(zeronat::server::run(cli_settings(control, vec![], vec![])));

        let (mut pr, _pw, _pp) = peer_control_connect_udp(control, "prov", PROVIDES_EXIT).await;
        let (mut cr, mut cw, _cp) = peer_control_connect_udp(control, "c", 0).await;

        let (pair_id, status) = peer_connect(&mut cr, &mut cw, "prov", PROVIDES_EXIT).await;
        assert_eq!(status, PeerStatus::Accepted);

        let (c_probe, _) = recv_peer_probe(&mut cr, pair_id, "prov", PROVIDES_EXIT).await;
        let (_p_probe, _) = recv_peer_probe(&mut pr, pair_id, "c", PROVIDES_EXIT).await;

        let server = format!("127.0.0.1:{control}").parse().unwrap();
        let c_sess = zeronat::client::probe_candidates(
            server,
            &zeronat::noise::derive_psk(SECRET_C),
            c_probe,
        )
        .await
        .expect("consumer probe");

        assert_eq!(recv_peer_info(&mut cr, pair_id).await, Vec::new());
        assert_eq!(
            recv_peer_info(&mut pr, pair_id).await,
            vec![c_sess.public, c_sess.local]
        );
    };

    timeout(Duration::from_secs(30), body)
        .await
        .expect("probe deadline flow did not complete within 30s");
}

// TCP-transport clients never probe, but they are still told about the pair:
// each party gets a PeerProbe naming the peer and the capability, which is
// what lets a node announcing both bits place the pair, followed at once by a
// PeerInfo with an empty (relay-only) candidate list.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_probe_attributes_a_pair_on_the_tcp_transport() {
    let body = async {
        let control = free_port();
        tokio::spawn(zeronat::server::run(cli_settings(control, vec![], vec![])));

        let (mut pr, _pw) = peer_control_connect(control, "prov", PROVIDES_EXIT).await;
        let (mut cr, mut cw) = peer_control_connect(control, "c", 0).await;

        let (pair_id, status) = peer_connect(&mut cr, &mut cw, "prov", PROVIDES_EXIT).await;
        assert_eq!(status, PeerStatus::Accepted);

        let (c_probe, _) = recv_peer_probe(&mut cr, pair_id, "prov", PROVIDES_EXIT).await;
        let (p_probe, _) = recv_peer_probe(&mut pr, pair_id, "c", PROVIDES_EXIT).await;
        assert_ne!(c_probe, p_probe);
        assert_eq!(recv_peer_info(&mut cr, pair_id).await, Vec::new());
        assert_eq!(recv_peer_info(&mut pr, pair_id).await, Vec::new());
    };

    timeout(Duration::from_secs(30), body)
        .await
        .expect("tcp relay-only flow did not complete within 30s");
}

/// Both parties of a live pair, each with a probe session and the candidate
/// list its `PeerInfo` carried. The pump handles keep routing server
/// datagrams into each control session.
struct PunchParties {
    pair_id: u64,
    cr: zeronat::noise::NoiseReader,
    cw: zeronat::noise::NoiseWriter,
    c_sess: zeronat::client::ProbeSession,
    c_cands: Vec<std::net::SocketAddr>,
    pr: zeronat::noise::NoiseReader,
    pw: zeronat::noise::NoiseWriter,
    p_sess: zeronat::client::ProbeSession,
    p_cands: Vec<std::net::SocketAddr>,
    _pumps: (tokio::task::JoinHandle<()>, tokio::task::JoinHandle<()>),
}

/// Pair a consumer "c" and a provider "prov" over the udp control transport
/// and run both candidate probes to completion.
async fn punch_parties(control: u16) -> PunchParties {
    let (mut pr, pw, p_pump) = peer_control_connect_udp(control, "prov", PROVIDES_EXIT).await;
    let (mut cr, mut cw, c_pump) = peer_control_connect_udp(control, "c", 0).await;

    let (pair_id, status) = peer_connect(&mut cr, &mut cw, "prov", PROVIDES_EXIT).await;
    assert_eq!(status, PeerStatus::Accepted);
    let (c_probe, _) = recv_peer_probe(&mut cr, pair_id, "prov", PROVIDES_EXIT).await;
    let (p_probe, _) = recv_peer_probe(&mut pr, pair_id, "c", PROVIDES_EXIT).await;

    let server = format!("127.0.0.1:{control}").parse().unwrap();
    let c_sess =
        zeronat::client::probe_candidates(server, &zeronat::noise::derive_psk(SECRET_C), c_probe)
            .await
            .expect("consumer probe");
    let p_sess =
        zeronat::client::probe_candidates(server, &zeronat::noise::derive_psk(SECRET_B), p_probe)
            .await
            .expect("provider probe");
    let c_cands = recv_peer_info(&mut cr, pair_id).await;
    let p_cands = recv_peer_info(&mut pr, pair_id).await;

    PunchParties {
        pair_id,
        cr,
        cw,
        c_sess,
        c_cands,
        pr,
        pw,
        p_sess,
        p_cands,
        _pumps: (c_pump, p_pump),
    }
}

/// Forward the frames a punch reports onto `w`, echoing each one back to the
/// caller so the test can assert what the party sent. The returned sender
/// also carries the test's own control frames.
fn punch_control(
    mut w: zeronat::noise::NoiseWriter,
) -> (
    tokio::sync::mpsc::Sender<Vec<u8>>,
    tokio::sync::mpsc::Receiver<Vec<u8>>,
) {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
    let (seen_tx, seen_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
    tokio::spawn(async move {
        while let Some(frame) = rx.recv().await {
            seen_tx.send(frame.clone()).await.ok();
            if w.send(&frame).await.is_err() {
                break;
            }
        }
    });
    (tx, seen_rx)
}

/// Read the next frame a party reported through `punch_control` as its
/// `PeerPath` for `pair_id`, asserting the settled path.
async fn expect_peer_path(
    seen: &mut tokio::sync::mpsc::Receiver<Vec<u8>>,
    pair_id: u64,
    want: PathStatus,
) {
    let frame = timeout(Duration::from_secs(5), seen.recv())
        .await
        .expect("no peer path report")
        .expect("control channel closed");
    match Msg::decode(&frame).unwrap() {
        Msg::PeerPath {
            pair_id: got,
            status,
        } => {
            assert_eq!(got, pair_id);
            assert_eq!(status, want);
        }
        other => panic!("expected peer path, got {other:?}"),
    }
}

/// Read one data frame off a datagram channel, skipping keepalives.
async fn recv_dgram_frame(rx: &mut zeronat::dgram::DgramRx) -> Vec<u8> {
    loop {
        match timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("no frame on the datagram channel")
        {
            Some(zeronat::dgram::Frame::Data(body)) => return body.to_vec(),
            Some(_) => continue,
            None => panic!("datagram channel closed"),
        }
    }
}

/// Send a Ping through `tx` and assert the server answers, proving the
/// control session survived the `PeerPath` report.
async fn assert_control_alive(
    tx: &tokio::sync::mpsc::Sender<Vec<u8>>,
    r: &mut zeronat::noise::NoiseReader,
) {
    tx.send(Msg::Ping.encode()).await.unwrap();
    let frame = timeout(Duration::from_secs(5), r.recv())
        .await
        .expect("no pong after the peer path report")
        .unwrap();
    assert!(
        matches!(Msg::decode(frame), Ok(Msg::Pong)),
        "control session must survive the peer path report"
    );
}

/// Both parties' punched links, each with the control channel its punch
/// reported on, the frames it sent there, and the reader for the rest of the
/// control session.
struct PunchedPair {
    pair_id: u64,
    c_link: zeronat::punch::PeerLink,
    c_ctl: tokio::sync::mpsc::Sender<Vec<u8>>,
    c_seen: tokio::sync::mpsc::Receiver<Vec<u8>>,
    cr: zeronat::noise::NoiseReader,
    p_link: zeronat::punch::PeerLink,
    p_ctl: tokio::sync::mpsc::Sender<Vec<u8>>,
    p_seen: tokio::sync::mpsc::Receiver<Vec<u8>>,
    pr: zeronat::noise::NoiseReader,
    _pumps: (tokio::task::JoinHandle<()>, tokio::task::JoinHandle<()>),
}

/// Punch both parties to a direct session and take the two links, failing the
/// test if either side settles on the relay. `c_cands` replaces the candidates
/// the consumer's `PeerInfo` carried, for a test that stands its own paths in
/// front of the peer.
async fn punched_links(
    parties: PunchParties,
    psk: &[u8; 32],
    c_cands: Option<Vec<std::net::SocketAddr>>,
) -> PunchedPair {
    let pair_id = parties.pair_id;
    let c_cands = c_cands.unwrap_or(parties.c_cands);
    let (c_ctl, c_seen) = punch_control(parties.cw);
    let (p_ctl, p_seen) = punch_control(parties.pw);
    let (c_out, p_out) = tokio::join!(
        zeronat::punch::punch(parties.c_sess, &c_cands, pair_id, "c", "prov", psk, &c_ctl),
        zeronat::punch::punch(
            parties.p_sess,
            &parties.p_cands,
            pair_id,
            "prov",
            "c",
            psk,
            &p_ctl
        ),
    );
    let (c_link, p_link) = match (c_out, p_out) {
        (zeronat::punch::PunchOutcome::Direct(c), zeronat::punch::PunchOutcome::Direct(p)) => {
            (c, p)
        }
        _ => panic!("both parties must settle on the direct path"),
    };
    PunchedPair {
        pair_id,
        c_link,
        c_ctl,
        c_seen,
        cr: parties.cr,
        p_link,
        p_ctl,
        p_seen,
        pr: parties.pr,
        _pumps: parties._pumps,
    }
}

// A punch over the loopback candidates brings up an authenticated direct
// session between two clients: the lower client id runs the Noise initiator,
// frames ride the punched dgram channel both ways, and both parties report
// PeerPath direct without disturbing their control sessions.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_punch_establishes_direct_session() {
    let body = async {
        let control = free_port();
        tokio::spawn(zeronat::server::run(cli_settings(control, vec![], vec![])));
        let psk = zeronat::noise::derive_psk(SECRET);
        let parties = punch_parties(control).await;
        let mut punched = punched_links(parties, &psk, None).await;

        expect_peer_path(&mut punched.c_seen, punched.pair_id, PathStatus::Direct).await;
        expect_peer_path(&mut punched.p_seen, punched.pair_id, PathStatus::Direct).await;

        // The punched session carries frames both ways.
        punched.c_link.tx.send(b"c-to-prov").await.unwrap();
        assert_eq!(recv_dgram_frame(&mut punched.p_link.rx).await, b"c-to-prov");
        punched.p_link.tx.send(b"prov-to-c").await.unwrap();
        assert_eq!(recv_dgram_frame(&mut punched.c_link.rx).await, b"prov-to-c");

        assert_control_alive(&punched.c_ctl, &mut punched.cr).await;
        assert_control_alive(&punched.p_ctl, &mut punched.pr).await;
    };

    timeout(Duration::from_secs(60), body)
        .await
        .expect("punch flow did not complete within 60s");
}

// A punch whose only candidate black-holes every datagram settles on the
// relay when the deadline lapses, far short of the transport idle windows.
// Both roles are covered: the responder opens its mapping with punch probes
// and the initiator's handshake goes unanswered, and each party reports
// PeerPath relay on a control channel that survives the report. The report
// hands each party its relay leg id.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_punch_deadline_reports_relay() {
    let body = async {
        let control = free_port();
        tokio::spawn(zeronat::server::run(cli_settings(control, vec![], vec![])));
        let psk = zeronat::noise::derive_psk(SECRET);
        let mut parties = punch_parties(control).await;

        // A bound socket nothing ever answers on: every punch datagram is
        // accepted by the kernel and replied to by no one.
        let sink = std::sync::Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let dead = vec![sink.local_addr().unwrap()];

        // "prov" sorts above "c", so it runs the responder half and is the
        // only party sending the one-byte mapping opener; the initiator's
        // handshake rides KCP.
        let saw_probe = {
            let sink = sink.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 1500];
                loop {
                    let (n, _) = sink.recv_from(&mut buf).await.unwrap();
                    if buf[..n] == [zeronat::kcp::CLASS_PUNCH] {
                        return;
                    }
                }
            })
        };

        let (c_ctl, mut c_seen) = punch_control(parties.cw);
        let (p_ctl, mut p_seen) = punch_control(parties.pw);
        let started = std::time::Instant::now();
        let (c_out, p_out) = tokio::join!(
            zeronat::punch::punch(
                parties.c_sess,
                &dead,
                parties.pair_id,
                "c",
                "prov",
                &psk,
                &c_ctl
            ),
            zeronat::punch::punch(
                parties.p_sess,
                &dead,
                parties.pair_id,
                "prov",
                "c",
                &psk,
                &p_ctl
            ),
        );
        let elapsed = started.elapsed();
        assert!(
            matches!(c_out, zeronat::punch::PunchOutcome::Relay)
                && matches!(p_out, zeronat::punch::PunchOutcome::Relay),
            "a black-holed candidate must fall back to the relay"
        );
        assert!(
            elapsed >= zeronat::punch::PUNCH_DEADLINE,
            "the punch gave up after {elapsed:?}, before its deadline"
        );
        assert!(
            elapsed < zeronat::punch::PUNCH_DEADLINE * 3,
            "the punch took {elapsed:?}, so the deadline did not bound it"
        );
        timeout(Duration::from_secs(1), saw_probe)
            .await
            .expect("the responder never sent a punch probe")
            .unwrap();

        expect_peer_path(&mut c_seen, parties.pair_id, PathStatus::Relay).await;
        expect_peer_path(&mut p_seen, parties.pair_id, PathStatus::Relay).await;
        let c_leg = recv_relay_open(&mut parties.cr, parties.pair_id, "c").await;
        let p_leg = recv_relay_open(&mut parties.pr, parties.pair_id, "prov").await;
        assert_ne!(c_leg, p_leg, "each party gets its own leg id");
        assert_control_alive(&c_ctl, &mut parties.cr).await;
        assert_control_alive(&p_ctl, &mut parties.pr).await;
    };

    timeout(Duration::from_secs(60), body)
        .await
        .expect("punch fallback flow did not complete within 60s");
}

// The local-candidate frame rides the unreliable dgram channel, so it repeats
// until PeerInfo arrives: a responder that misses the first copy still learns
// the candidate from a later one, and recording the peer's candidates stops
// the repeats.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn probe_resends_local_candidate_until_peer_info() {
    let body = async {
        let psk = zeronat::noise::derive_psk(SECRET);
        let credentials: zeronat::noise::ClientCredentials = [(
            zeronat::noise::client_selector(&psk),
            ("probe-client".to_string(), psk),
        )]
        .into_iter()
        .collect();
        let socket = std::sync::Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = socket.local_addr().unwrap();
        let (frames_tx, mut frames_rx) = tokio::sync::mpsc::channel::<std::net::SocketAddr>(16);

        // A stand-in for the server's probe path: admit the setup conv, seal
        // the observed address into message two, then report every candidate
        // frame that arrives instead of settling on the first.
        let responder = tokio::spawn(async move {
            let cookies = zeronat::admission::CookieJar::new().unwrap();
            let mut admitted = std::collections::HashSet::new();
            let mut sessions: std::collections::HashMap<
                std::net::SocketAddr,
                std::sync::Arc<zeronat::kcp::Session>,
            > = std::collections::HashMap::new();
            let mut buf = vec![0u8; 65535];
            loop {
                let (n, src) = socket.recv_from(&mut buf).await.unwrap();
                match buf[..n].split_first() {
                    Some((&zeronat::admission::CLASS_HELLO, _))
                        if n >= zeronat::admission::HELLO_LEN =>
                    {
                        socket.send_to(&cookies.challenge(src), src).await.unwrap();
                        continue;
                    }
                    Some((&zeronat::admission::CLASS_ADMIT, body)) => {
                        if cookies.verify(src, body).is_some() {
                            admitted.insert(src);
                        }
                        continue;
                    }
                    _ => {}
                }
                if !sessions.contains_key(&src) && !admitted.remove(&src) {
                    continue;
                }
                let sess = sessions
                    .entry(src)
                    .or_insert_with(|| zeronat::kcp::session(socket.clone(), src, 0))
                    .clone();
                if let Some(zeronat::kcp::Accepted::Setup { conv, stream, .. }) =
                    zeronat::kcp::route(&sess, &buf[..n])
                {
                    let frames_tx = frames_tx.clone();
                    let credentials = credentials.clone();
                    tokio::spawn(async move {
                        let reply = zeronat::proto::encode_sockaddr(src);
                        let (auth, _id, _capability, noise) =
                            zeronat::noise::server_handshake_stateless_claim(
                                stream,
                                &credentials,
                                &reply,
                            )
                            .await
                            .unwrap();
                        assert_eq!(auth, zeronat::noise::ClientAuth::new("probe-client", &psk));
                        let (inbound, _guard) = sess.register_dgram(conv);
                        let mut rx =
                            zeronat::dgram::DgramRx::new(inbound, std::sync::Arc::new(noise));
                        while let Some(frame) = rx.recv().await {
                            if let zeronat::dgram::Frame::Data(body) = frame {
                                let a = zeronat::proto::decode_sockaddr(body).unwrap();
                                if frames_tx.send(a).await.is_err() {
                                    return;
                                }
                            }
                        }
                    });
                }
            }
        });

        let mut probe =
            zeronat::client::probe_candidates(addr, &psk, (7, [0; zeronat::proto::CAPABILITY_LEN]))
                .await
                .expect("probe");
        for nth in 0..2 {
            let got = timeout(Duration::from_secs(10), frames_rx.recv())
                .await
                .unwrap_or_else(|_| panic!("no local candidate frame {nth}"))
                .unwrap();
            assert_eq!(got, probe.local);
        }

        probe.stop_candidate_resend();
        sleep(Duration::from_millis(200)).await;
        while frames_rx.try_recv().is_ok() {}
        sleep(Duration::from_secs(5)).await;
        assert!(
            frames_rx.try_recv().is_err(),
            "the resend must stop once the peer's candidates are known"
        );
        responder.abort();
    };

    timeout(Duration::from_secs(60), body)
        .await
        .expect("candidate resend flow did not complete within 60s");
}

/// A bidirectional UDP forwarder to `target` with a per-direction delay and
/// a loss count: the first `drop_dgrams` datagram-channel frames heading to
/// `target` are discarded, which is how a nomination goes missing. Two of
/// these give a pair two reachable candidates whose source addresses at the
/// peer differ, and whose timing decides which one each side would pick on
/// its own. Returns the address to advertise as that candidate.
async fn punch_forwarder(
    target: std::net::SocketAddr,
    to_target: Duration,
    to_origin: Duration,
    drop_dgrams: usize,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let sock = std::sync::Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    zeronat::kcp::fit_datagrams(&sock);
    let addr = sock.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        let mut origin: Option<std::net::SocketAddr> = None;
        let mut dropped = 0usize;
        loop {
            let Ok((n, src)) = sock.recv_from(&mut buf).await else {
                return;
            };
            let (dst, delay) = if src == target {
                match origin {
                    Some(origin) => (origin, to_origin),
                    None => continue,
                }
            } else {
                origin = Some(src);
                if buf[..n].first() == Some(&zeronat::kcp::CLASS_DGRAM) && dropped < drop_dgrams {
                    dropped += 1;
                    continue;
                }
                (target, to_target)
            };
            let relay = sock.clone();
            let datagram = buf[..n].to_vec();
            tokio::spawn(async move {
                sleep(delay).await;
                relay.send_to(&datagram, dst).await.ok();
            });
        }
    });
    (addr, handle)
}

// Two candidates both reach the responder's socket, from two source
// addresses, with delays that would hand each party a different winner if it
// chose alone: the responder's first message one arrives over "fast-out"
// while the initiator's first message two comes back over "fast-back". The
// initiator nominates with its keepalive and the responder settles on that
// source, so both ends bind one path and frames cross. Picking independently
// leaves two half-open sessions carrying nothing while both report direct.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_punch_binds_one_path_across_two_candidates() {
    let body = async {
        let control = free_port();
        tokio::spawn(zeronat::server::run(cli_settings(control, vec![], vec![])));
        let psk = zeronat::noise::derive_psk(SECRET);
        let parties = punch_parties(control).await;

        // Both candidates forward to the responder's probe socket. "fast-out"
        // delivers message one first but returns message two last, so each
        // party's own first-completed handshake names a different candidate.
        let target = parties.p_sess.public;
        let (fast_out, _f1) =
            punch_forwarder(target, Duration::ZERO, Duration::from_millis(800), 0).await;
        let (fast_back, _f2) =
            punch_forwarder(target, Duration::from_millis(100), Duration::ZERO, 0).await;
        assert_ne!(fast_out, fast_back);
        let mut punched = punched_links(parties, &psk, Some(vec![fast_out, fast_back])).await;

        // Each forwarder carries both directions on one socket, so a pair
        // bound to one path sees that forwarder's address from both ends.
        assert_eq!(
            punched.c_link.peer, fast_back,
            "the initiator must nominate the candidate its message two came back on"
        );
        assert_eq!(
            punched.p_link.peer, punched.c_link.peer,
            "the responder bound a different path than the initiator nominated"
        );

        punched.c_link.tx.send(b"c-to-prov").await.unwrap();
        assert_eq!(recv_dgram_frame(&mut punched.p_link.rx).await, b"c-to-prov");
        punched.p_link.tx.send(b"prov-to-c").await.unwrap();
        assert_eq!(recv_dgram_frame(&mut punched.c_link.rx).await, b"prov-to-c");

        expect_peer_path(&mut punched.c_seen, punched.pair_id, PathStatus::Direct).await;
        expect_peer_path(&mut punched.p_seen, punched.pair_id, PathStatus::Direct).await;
    };

    timeout(Duration::from_secs(60), body)
        .await
        .expect("multi-candidate punch flow did not complete within 60s");
}

// A responder handshake completes by writing message two, which says nothing
// about the reverse path. With no keepalive from the initiator the responder
// has no evidence the peer can hear it, so it must fall back to the relay
// instead of reporting a direct path the peer never confirmed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_punch_responder_needs_inbound_evidence() {
    let body = async {
        let control = free_port();
        tokio::spawn(zeronat::server::run(cli_settings(control, vec![], vec![])));
        let psk = zeronat::noise::derive_psk(SECRET);
        let parties = punch_parties(control).await;
        let target = parties.p_sess.public;
        let conv = (parties.pair_id as u32) | zeronat::kcp::SETUP_CONV_BIT;

        // A hand-rolled initiator that completes the punch handshake against
        // the responder and then sends nothing at all.
        let socket = std::sync::Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sess = zeronat::kcp::session(socket.clone(), target, 1);
        let pump = {
            let sess = sess.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65535];
                while let Ok((n, _)) = socket.recv_from(&mut buf).await {
                    zeronat::kcp::route(&sess, &buf[..n]);
                }
            })
        };
        let stream = sess.open_conv_with(zeronat::kcp::CLASS_SETUP, conv);

        let (p_ctl, mut p_seen) = punch_control(parties.pw);
        let (handshake, outcome) = tokio::join!(
            zeronat::noise::client_handshake_stateless(stream, &psk, parties.pair_id),
            zeronat::punch::punch(
                parties.p_sess,
                &parties.p_cands,
                parties.pair_id,
                "prov",
                "c",
                &psk,
                &p_ctl
            ),
        );
        handshake.expect("punch handshake");
        assert!(
            matches!(outcome, zeronat::punch::PunchOutcome::Relay),
            "a completed handshake with no inbound frame is not a direct path"
        );
        expect_peer_path(&mut p_seen, parties.pair_id, PathStatus::Relay).await;
        pump.abort();
    };

    timeout(Duration::from_secs(60), body)
        .await
        .expect("responder evidence flow did not complete within 60s");
}

// The nomination rides the unreliable datagram channel while every other
// punch message is a retransmitted KCP segment, so it repeats inside the
// deadline: a path that swallows the first copy still settles direct on a
// later one rather than relaying a pair whose direct path works both ways.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_punch_survives_a_lost_nomination() {
    let body = async {
        let control = free_port();
        tokio::spawn(zeronat::server::run(cli_settings(control, vec![], vec![])));
        let psk = zeronat::noise::derive_psk(SECRET);
        let parties = punch_parties(control).await;

        // The only candidate reaches the responder through a forwarder that
        // eats the first datagram-channel frame, which is the nomination.
        let target = parties.p_sess.public;
        let (lossy, _fwd) = punch_forwarder(target, Duration::ZERO, Duration::ZERO, 1).await;
        let mut punched = punched_links(parties, &psk, Some(vec![lossy])).await;
        assert_eq!(punched.c_link.peer, lossy);
        assert_eq!(punched.p_link.peer, lossy);

        punched.c_link.tx.send(b"c-to-prov").await.unwrap();
        assert_eq!(recv_dgram_frame(&mut punched.p_link.rx).await, b"c-to-prov");
        punched.p_link.tx.send(b"prov-to-c").await.unwrap();
        assert_eq!(recv_dgram_frame(&mut punched.c_link.rx).await, b"prov-to-c");

        expect_peer_path(&mut punched.c_seen, punched.pair_id, PathStatus::Direct).await;
        expect_peer_path(&mut punched.p_seen, punched.pair_id, PathStatus::Direct).await;
    };

    timeout(Duration::from_secs(60), body)
        .await
        .expect("lost-nomination punch flow did not complete within 60s");
}

/// Read the next control frame as this party's `PeerRelayOpen` for `pair_id`,
/// returning the leg id it carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RelayClaim {
    id: u64,
    capability: zeronat::proto::Capability,
    credential: &'static str,
}

async fn recv_relay_open(
    r: &mut zeronat::noise::NoiseReader,
    pair_id: u64,
    client_id: &str,
) -> RelayClaim {
    let frame = timeout(Duration::from_secs(10), r.recv())
        .await
        .expect("no relay open")
        .unwrap();
    match Msg::decode(frame).unwrap() {
        Msg::PeerRelayOpen {
            pair_id: got,
            id,
            capability,
        } => {
            assert_eq!(got, pair_id);
            let credential = match client_id {
                "prov" => SECRET_B,
                "c" => SECRET_C,
                "c1" => SECRET_D,
                "c2" => SECRET_E,
                other => panic!("no test credential for {other}"),
            };
            RelayClaim {
                id,
                capability,
                credential,
            }
        }
        other => panic!("expected peer relay open, got {other:?}"),
    }
}

/// Report a settled path on a party's control channel.
async fn report_path(w: &mut zeronat::noise::NoiseWriter, pair_id: u64, status: PathStatus) {
    w.send(&Msg::PeerPath { pair_id, status }.encode())
        .await
        .unwrap();
}

/// Ping a party and assert the answer is the very next control frame, so
/// nothing the server queued after the previous read sits ahead of it.
async fn assert_next_frame_is_pong(
    w: &mut zeronat::noise::NoiseWriter,
    r: &mut zeronat::noise::NoiseReader,
) {
    w.send(&Msg::Ping.encode()).await.unwrap();
    let frame = timeout(Duration::from_secs(5), r.recv())
        .await
        .expect("no pong")
        .unwrap();
    assert!(
        matches!(Msg::decode(frame), Ok(Msg::Pong)),
        "an unexpected frame arrived ahead of the pong"
    );
}

/// A pair of tcp-transport parties whose consumer has reported the relay,
/// with the leg id each party was handed.
struct RelayPair {
    pair_id: u64,
    cr: zeronat::noise::NoiseReader,
    cw: zeronat::noise::NoiseWriter,
    c_leg: RelayClaim,
    pr: zeronat::noise::NoiseReader,
    pw: zeronat::noise::NoiseWriter,
    p_leg: RelayClaim,
}

/// Pair a consumer "c" with a provider "prov" over the tcp control transport,
/// where both parties are relay-only, and report the relay from the consumer.
async fn relay_pair(control: u16) -> RelayPair {
    let (mut pr, pw) = peer_control_connect(control, "prov", PROVIDES_EXIT).await;
    let (mut cr, mut cw) = peer_control_connect(control, "c", 0).await;

    let (pair_id, status) = peer_connect(&mut cr, &mut cw, "prov", PROVIDES_EXIT).await;
    assert_eq!(status, PeerStatus::Accepted);
    // Both parties hear of the pair through a PeerProbe; on the tcp transport
    // neither probes, so the PeerInfo follows with no candidates.
    recv_peer_probe(&mut cr, pair_id, "prov", PROVIDES_EXIT).await;
    recv_peer_probe(&mut pr, pair_id, "c", PROVIDES_EXIT).await;
    assert_eq!(recv_peer_info(&mut cr, pair_id).await, Vec::new());
    assert_eq!(recv_peer_info(&mut pr, pair_id).await, Vec::new());

    report_path(&mut cw, pair_id, PathStatus::Relay).await;
    let c_leg = recv_relay_open(&mut cr, pair_id, "c").await;
    let p_leg = recv_relay_open(&mut pr, pair_id, "prov").await;
    assert_ne!(c_leg, p_leg, "each party gets its own leg id");

    RelayPair {
        pair_id,
        cr,
        cw,
        c_leg,
        pr,
        pw,
        p_leg,
    }
}

/// Open a relay leg on the datagram channel over a fresh udp session to the
/// control port. The returned pump keeps routing the server's datagrams into
/// that session.
async fn dgram_leg(
    control: u16,
    claim: RelayClaim,
) -> (zeronat::client::RelayDgramLeg, tokio::task::JoinHandle<()>) {
    dgram_leg_via(format!("127.0.0.1:{control}").parse().unwrap(), claim).await
}

/// Open a relay leg on the datagram channel through `server`, which may be a
/// forwarder standing in front of the control port.
async fn dgram_leg_via(
    server: std::net::SocketAddr,
    claim: RelayClaim,
) -> (zeronat::client::RelayDgramLeg, tokio::task::JoinHandle<()>) {
    use zeronat::kcp::{route, session};
    let psk = zeronat::noise::derive_psk(claim.credential);
    let socket = std::sync::Arc::new(UdpSocket::bind("0.0.0.0:0").await.unwrap());
    zeronat::kcp::fit_datagrams(&socket);
    socket.connect(server).await.unwrap();
    zeronat::admission::admit(&socket, server).await.unwrap();
    let sess = session(socket.clone(), server, 1);
    let pump = {
        let sess = sess.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            while let Ok(n) = socket.recv(&mut buf).await {
                route(&sess, &buf[..n]);
            }
        })
    };
    let leg = zeronat::client::relay_leg_dgram(&sess, &psk, claim.id, claim.capability)
        .await
        .expect("relay leg");
    (leg, pump)
}

/// Open a relay leg over a fresh tcp connection to the control port.
async fn stream_leg(control: u16, claim: RelayClaim) -> zeronat::noise::Noise {
    let psk = zeronat::noise::derive_psk(claim.credential);
    zeronat::client::relay_leg_stream(
        &format!("127.0.0.1:{control}"),
        &psk,
        claim.id,
        claim.capability,
    )
    .await
    .expect("relay leg")
}

/// Read one frame off a stream leg.
async fn recv_stream_leg(r: &mut zeronat::noise::NoiseReader) -> Vec<u8> {
    timeout(Duration::from_secs(5), r.recv())
        .await
        .expect("no frame on the stream leg")
        .expect("stream leg closed")
        .to_vec()
}

// A relayed pair carries frames both ways: the first relay report opens a leg
// for each party, both claim theirs with the ordinary data-channel rendezvous,
// and the server splices the two into one opaque pipe.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_relay_splices_two_stream_legs() {
    let body = async {
        let control = free_port();
        tokio::spawn(zeronat::server::run(cli_settings(control, vec![], vec![])));
        let pair = relay_pair(control).await;

        let (mut c_lr, mut c_lw) = stream_leg(control, pair.c_leg).await;
        let (mut p_lr, mut p_lw) = stream_leg(control, pair.p_leg).await;

        c_lw.send(b"c-to-prov").await.unwrap();
        assert_eq!(recv_stream_leg(&mut p_lr).await, b"c-to-prov");
        p_lw.send(b"prov-to-c").await.unwrap();
        assert_eq!(recv_stream_leg(&mut c_lr).await, b"prov-to-c");
    };

    timeout(Duration::from_secs(30), body)
        .await
        .expect("relay splice flow did not complete within 30s");
}

// A stream leg spliced to a dgram leg keeps frame boundaries: two records
// written back to back arrive as two datagrams, and a datagram comes back as
// one record. Invalidating the pair then takes both legs down.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_relay_splices_a_stream_leg_to_a_dgram_leg() {
    let body = async {
        let control = free_port();
        tokio::spawn(zeronat::server::run(cli_settings(control, vec![], vec![])));
        let pair = relay_pair(control).await;

        let (mut c_lr, mut c_lw) = stream_leg(control, pair.c_leg).await;
        let (mut p_leg, _pump) = dgram_leg(control, pair.p_leg).await;

        c_lw.send(b"one").await.unwrap();
        c_lw.send(b"two").await.unwrap();
        assert_eq!(recv_dgram_frame(&mut p_leg.rx).await, b"one");
        assert_eq!(recv_dgram_frame(&mut p_leg.rx).await, b"two");
        p_leg.tx.send(b"prov-to-c").await.unwrap();
        assert_eq!(recv_stream_leg(&mut c_lr).await, b"prov-to-c");

        // The provider's control session owns the pair, so ending it
        // invalidates the pair and closes the legs with it.
        drop((pair.pr, pair.pw));
        assert!(
            timeout(Duration::from_secs(10), c_lr.recv())
                .await
                .expect("the stream leg outlived its pair")
                .is_err(),
            "invalidating the pair must close both legs"
        );
    };

    timeout(Duration::from_secs(30), body)
        .await
        .expect("mixed relay splice flow did not complete within 30s");
}

// A dgram leg carries no EOF of its own, so the server closes both legs when
// either dies: dropping one party's leg closes the other party's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_relay_leg_death_closes_both_legs() {
    let body = async {
        let control = free_port();
        tokio::spawn(zeronat::server::run(cli_settings(control, vec![], vec![])));
        let pair = relay_pair(control).await;

        let (c_lr, mut c_lw) = stream_leg(control, pair.c_leg).await;
        let (mut p_lr, _p_lw) = stream_leg(control, pair.p_leg).await;

        c_lw.send(b"spliced").await.unwrap();
        assert_eq!(recv_stream_leg(&mut p_lr).await, b"spliced");

        drop((c_lr, c_lw));
        assert!(
            timeout(Duration::from_secs(10), p_lr.recv())
                .await
                .expect("the surviving leg was never closed")
                .is_err(),
            "one leg dying must take the other down"
        );
    };

    timeout(Duration::from_secs(30), body)
        .await
        .expect("relay teardown flow did not complete within 30s");
}

// A relayed pair dies with its splice, on control sessions that both stay up:
// a dead relay carries nothing, so holding the pair would keep an exclusive
// provider busy for as long as the consumer stays connected. A fresh connect
// pairs again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_relay_death_frees_an_exclusive_provider() {
    let body = async {
        let control = free_port();
        tokio::spawn(zeronat::server::run(cli_settings(control, vec![], vec![])));
        let mut pair = relay_pair(control).await;

        let (c_lr, mut c_lw) = stream_leg(control, pair.c_leg).await;
        let (mut p_lr, _p_lw) = stream_leg(control, pair.p_leg).await;
        c_lw.send(b"spliced").await.unwrap();
        assert_eq!(recv_stream_leg(&mut p_lr).await, b"spliced");

        drop((c_lr, c_lw));
        assert!(
            timeout(Duration::from_secs(10), p_lr.recv())
                .await
                .expect("the surviving leg was never closed")
                .is_err(),
            "one leg dying must take the other down"
        );
        assert_next_frame_is_pong(&mut pair.cw, &mut pair.cr).await;
        assert_next_frame_is_pong(&mut pair.pw, &mut pair.pr).await;

        let (mut c2r, mut c2w) = peer_control_connect(control, "c2", 0).await;
        let next = loop {
            let (next, status) = peer_connect(&mut c2r, &mut c2w, "prov", PROVIDES_EXIT).await;
            match status {
                PeerStatus::Accepted => break next,
                PeerStatus::PeerBusy => sleep(Duration::from_millis(50)).await,
                other => panic!("unexpected status {other:?}"),
            }
        };
        assert_ne!(next, pair.pair_id);
    };

    timeout(Duration::from_secs(30), body)
        .await
        .expect("relay death flow did not complete within 30s");
}

// A consumer's fresh connect for the same peer and capability replaces the
// pair it already holds and takes that pair's relay down with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_relay_dies_with_the_replaced_pair() {
    let body = async {
        let control = free_port();
        tokio::spawn(zeronat::server::run(cli_settings(control, vec![], vec![])));
        let mut pair = relay_pair(control).await;

        let (mut c_lr, mut c_lw) = stream_leg(control, pair.c_leg).await;
        let (mut p_lr, _p_lw) = stream_leg(control, pair.p_leg).await;
        c_lw.send(b"spliced").await.unwrap();
        assert_eq!(recv_stream_leg(&mut p_lr).await, b"spliced");

        // Nothing on the wire says the consumer abandoned the pair; it just
        // asks again on the same control session.
        let (second, status) =
            peer_connect(&mut pair.cr, &mut pair.cw, "prov", PROVIDES_EXIT).await;
        assert_eq!(status, PeerStatus::Accepted);
        assert_ne!(second, pair.pair_id);
        assert!(
            timeout(Duration::from_secs(10), c_lr.recv())
                .await
                .expect("the replaced pair's leg was never closed")
                .is_err(),
            "replacing a pair must close the relay it carried"
        );
    };

    timeout(Duration::from_secs(30), body)
        .await
        .expect("pair replacement flow did not complete within 30s");
}

// A relay whose second leg never arrives frees the exclusive provider it
// pinned. Both control sessions stay up and healthy, so nothing else would
// ever clear the pair, and the consumer's own retry would read peer_busy off
// its own dead pair for as long as it stayed connected.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_unclaimed_relay_legs_free_an_exclusive_provider() {
    let body = async {
        let control = free_port();
        tokio::spawn(zeronat::server::run(cli_settings(control, vec![], vec![])));
        let mut pair = relay_pair(control).await;

        // Only the consumer claims its leg; the provider's is never opened, so
        // the splice never starts.
        let (_c_lr, _c_lw) = stream_leg(control, pair.c_leg).await;

        let (mut c2r, mut c2w) = peer_control_connect(control, "c2", 0).await;
        let (id, status) = peer_connect(&mut c2r, &mut c2w, "prov", PROVIDES_EXIT).await;
        assert_eq!(
            (id, status),
            (0, PeerStatus::PeerBusy),
            "the pair holds the slot until its claim deadline"
        );

        let next = loop {
            let (next, status) = peer_connect(&mut c2r, &mut c2w, "prov", PROVIDES_EXIT).await;
            match status {
                PeerStatus::Accepted => break next,
                PeerStatus::PeerBusy => sleep(Duration::from_millis(200)).await,
                other => panic!("unexpected status {other:?}"),
            }
        };
        assert_ne!(next, pair.pair_id);
        // Neither original control session bounced, so the deadline is what
        // freed the slot: the consumer's is still answering, and the
        // provider's is the one carrying the fresh pair.
        assert_next_frame_is_pong(&mut pair.cw, &mut pair.cr).await;
        recv_peer_probe(&mut pair.pr, next, "c2", PROVIDES_EXIT).await;
    };

    timeout(Duration::from_secs(60), body)
        .await
        .expect("unclaimed relay flow did not complete within 60s");
}

// One party's relay report opens the relay while the other party is still
// punching, and both parties' legs splice. A peer client races its punch
// against the control channel and drops it when the open arrives, which is
// what the select! below stands in for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_relay_opens_while_the_peer_is_still_punching() {
    let body = async {
        let control = free_port();
        tokio::spawn(zeronat::server::run(cli_settings(control, vec![], vec![])));
        let psk = zeronat::noise::derive_psk(SECRET);
        let mut parties = punch_parties(control).await;

        // "prov" holds its probe socket open but never punches, so "c" keeps
        // handshaking into it for the whole deadline while the relay opens.
        let (c_ctl, _c_seen) = punch_control(parties.cw);
        let mut punching = Box::pin(zeronat::punch::punch(
            parties.c_sess,
            &parties.c_cands,
            parties.pair_id,
            "c",
            "prov",
            &psk,
            &c_ctl,
        ));
        report_path(&mut parties.pw, parties.pair_id, PathStatus::Relay).await;

        let c_leg = tokio::select! {
            _ = &mut punching => panic!("the punch settled before the relay opened"),
            id = recv_relay_open(&mut parties.cr, parties.pair_id, "c") => id,
        };
        drop(punching);
        let p_leg = recv_relay_open(&mut parties.pr, parties.pair_id, "prov").await;

        let (mut c_leg, _c_pump) = dgram_leg(control, c_leg).await;
        let (mut p_leg, _p_pump) = dgram_leg(control, p_leg).await;
        c_leg.tx.send(b"c-to-prov").await.unwrap();
        assert_eq!(recv_dgram_frame(&mut p_leg.rx).await, b"c-to-prov");
        p_leg.tx.send(b"prov-to-c").await.unwrap();
        assert_eq!(recv_dgram_frame(&mut c_leg.rx).await, b"prov-to-c");
    };

    timeout(Duration::from_secs(60), body)
        .await
        .expect("relay open flow did not complete within 60s");
}

// Both parties report the relay, which is the ordinary outcome of a punch
// neither side wins. The second report opens nothing: the pair keeps the one
// pair of legs the first report handed out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_relay_opens_once_for_both_reports() {
    let body = async {
        let control = free_port();
        tokio::spawn(zeronat::server::run(cli_settings(control, vec![], vec![])));
        let mut pair = relay_pair(control).await;

        report_path(&mut pair.pw, pair.pair_id, PathStatus::Relay).await;
        sleep(Duration::from_millis(500)).await;
        assert_next_frame_is_pong(&mut pair.cw, &mut pair.cr).await;
        assert_next_frame_is_pong(&mut pair.pw, &mut pair.pr).await;

        // The legs from the one open still splice, so the second report left
        // the relay alone rather than replacing it.
        let (_c_lr, mut c_lw) = stream_leg(control, pair.c_leg).await;
        let (mut p_lr, _p_lw) = stream_leg(control, pair.p_leg).await;
        c_lw.send(b"c-to-prov").await.unwrap();
        assert_eq!(recv_stream_leg(&mut p_lr).await, b"c-to-prov");
    };

    timeout(Duration::from_secs(30), body)
        .await
        .expect("relay dedupe flow did not complete within 30s");
}

/// Run one frame through a provider that mirrors whatever it receives, and
/// assert it comes back to the consumer unchanged.
async fn assert_inner_echo(
    consumer: &mut zeronat::peer::PeerSession,
    provider: &mut zeronat::peer::PeerSession,
    payload: &[u8],
) {
    consumer.send(payload).await.expect("consumer send");
    let got = timeout(Duration::from_secs(10), provider.recv())
        .await
        .expect("the provider never saw the frame")
        .expect("the provider's session is dead");
    assert_eq!(got, payload);
    provider.send(&got).await.expect("provider echo");
    let back = timeout(Duration::from_secs(10), consumer.recv())
        .await
        .expect("the echo never came back")
        .expect("the consumer's session is dead");
    assert_eq!(back, payload);
}

/// Bring up both ends of an inner session and echo a few frames through it,
/// including one at the largest size a frame can carry.
async fn assert_inner_session(
    consumer: zeronat::peer::PeerPath,
    provider: zeronat::peer::PeerPath,
    pair_id: u64,
) {
    let challenge = [7u8; 32];
    let consumer_identity = pair_identity("c", "prov", challenge, PROVIDES_EXIT);
    let provider_identity = pair_identity("prov", "c", challenge, PROVIDES_EXIT);
    let allow = [peer_identity_of("c")];
    let (mut consumer, mut provider) = tokio::try_join!(
        zeronat::peer::PeerSession::consumer(consumer, &consumer_identity, pair_id),
        zeronat::peer::PeerSession::provider(provider, &provider_identity, pair_id, &[], &allow),
    )
    .expect("the inner handshake must complete on both sides");
    for payload in [
        b"one".as_slice(),
        b"two",
        &[0u8; 1200],
        &[7u8; zeronat::peer::MAX_FRAME],
    ] {
        assert_inner_echo(&mut consumer, &mut provider, payload).await;
    }
    let oversized = vec![0u8; zeronat::peer::MAX_FRAME + 1];
    assert!(
        consumer.send(&oversized).await.is_err(),
        "a frame past the limit crosses neither leg whole, so it must be refused"
    );
}

// The inner session over a punched path: the two clients handshake their own
// XX on top of the direct session and echo frames both ways, with nothing
// but the pair's own keys between them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_inner_session_echoes_over_a_punched_path() {
    let body = async {
        let control = free_port();
        tokio::spawn(zeronat::server::run(cli_settings(control, vec![], vec![])));
        let psk = zeronat::noise::derive_psk(SECRET);
        let parties = punch_parties(control).await;
        let punched = punched_links(parties, &psk, None).await;

        assert_inner_session(
            zeronat::peer::PeerPath::direct(punched.c_link),
            zeronat::peer::PeerPath::direct(punched.p_link),
            punched.pair_id,
        )
        .await;
    };

    timeout(Duration::from_secs(60), body)
        .await
        .expect("direct inner session flow did not complete within 60s");
}

// The same inner session over the relay, with a dgram leg on both sides: the
// weakest pipe a pair can get, since neither leg promises delivery or order.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_inner_session_echoes_over_two_dgram_relay_legs() {
    let body = async {
        let control = free_port();
        tokio::spawn(zeronat::server::run(cli_settings(control, vec![], vec![])));
        let pair = relay_pair(control).await;

        let (c_leg, _c_pump) = dgram_leg(control, pair.c_leg).await;
        let (p_leg, _p_pump) = dgram_leg(control, pair.p_leg).await;
        assert_inner_session(
            zeronat::peer::PeerPath::relay_dgram(c_leg),
            zeronat::peer::PeerPath::relay_dgram(p_leg),
            pair.pair_id,
        )
        .await;
    };

    timeout(Duration::from_secs(60), body)
        .await
        .expect("relayed inner session flow did not complete within 60s");
}

// A pair whose parties arrived on different control transports gets one leg of
// each kind, so the inner session runs with a stream leg under one end and a
// dgram leg under the other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_inner_session_echoes_over_a_stream_leg_and_a_dgram_leg() {
    let body = async {
        let control = free_port();
        tokio::spawn(zeronat::server::run(cli_settings(control, vec![], vec![])));
        let pair = relay_pair(control).await;

        let c_leg = stream_leg(control, pair.c_leg).await;
        let (p_leg, _p_pump) = dgram_leg(control, pair.p_leg).await;
        assert_inner_session(
            zeronat::peer::PeerPath::relay_stream(c_leg),
            zeronat::peer::PeerPath::relay_dgram(p_leg),
            pair.pair_id,
        )
        .await;
    };

    timeout(Duration::from_secs(60), body)
        .await
        .expect("mixed-leg inner session flow did not complete within 60s");
}

// Either handshake message can be lost on a dgram leg, so each side repeats
// its last message: with the first copy of message one and the first copy of
// message two both eaten, the session still comes up inside its deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_inner_handshake_survives_a_lossy_path() {
    let body = async {
        let control = free_port();
        tokio::spawn(zeronat::server::run(cli_settings(control, vec![], vec![])));
        let pair = relay_pair(control).await;

        // Each leg reaches the server through a forwarder that eats its first
        // datagram-channel frame: message one on the way out of the consumer,
        // message two on the way out of the provider.
        let server = format!("127.0.0.1:{control}").parse().unwrap();
        let (c_via, _f1) = punch_forwarder(server, Duration::ZERO, Duration::ZERO, 1).await;
        let (p_via, _f2) = punch_forwarder(server, Duration::ZERO, Duration::ZERO, 1).await;
        let (c_leg, _c_pump) = dgram_leg_via(c_via, pair.c_leg).await;
        let (p_leg, _p_pump) = dgram_leg_via(p_via, pair.p_leg).await;

        assert_inner_session(
            zeronat::peer::PeerPath::relay_dgram(c_leg),
            zeronat::peer::PeerPath::relay_dgram(p_leg),
            pair.pair_id,
        )
        .await;
    };

    timeout(Duration::from_secs(60), body)
        .await
        .expect("lossy inner handshake flow did not complete within 60s");
}

// The provider's refusal rides its sealed verdict: the provider completes the
// handshake, and the consumer surfaces the reason as its cycle error instead
// of a session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_inner_handshake_carries_the_providers_refusal() {
    let body = async {
        let control = free_port();
        tokio::spawn(zeronat::server::run(cli_settings(control, vec![], vec![])));
        let pair = relay_pair(control).await;
        let challenge = [7u8; 32];
        let consumer_identity = pair_identity("c", "prov", challenge, PROVIDES_EXIT);
        let provider_identity = pair_identity("prov", "c", challenge, PROVIDES_EXIT);
        let allow = [peer_identity_of("c")];

        let (c_leg, _c_pump) = dgram_leg(control, pair.c_leg).await;
        let (p_leg, _p_pump) = dgram_leg(control, pair.p_leg).await;
        let (consumer, provider) = tokio::join!(
            zeronat::peer::PeerSession::consumer(
                zeronat::peer::PeerPath::relay_dgram(c_leg),
                &consumer_identity,
                pair.pair_id,
            ),
            zeronat::peer::PeerSession::provider(
                zeronat::peer::PeerPath::relay_dgram(p_leg),
                &provider_identity,
                pair.pair_id,
                b"peer_busy",
                &allow,
            ),
        );
        provider.expect("the refusing provider still completes the handshake");
        let error = consumer
            .err()
            .expect("a refusal fails the consumer")
            .to_string();
        assert!(
            error.contains("the provider refused the pair: peer_busy"),
            "{error}"
        );
    };

    timeout(Duration::from_secs(60), body)
        .await
        .expect("provider refusal flow did not complete within 60s");
}

// A frame that is not a handshake message can reach a party still shaking
// hands: the peer's adapter speaks the moment its own side completes, and the
// message two this side waits for was the copy that got lost. The Noise state
// machine consumes its transcript on whatever it reads first and cannot start
// over, so the frame byte keeps that traffic away from it and both sides still
// land inside their deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_inner_handshake_ignores_frames_ahead_of_it() {
    let body = async {
        let control = free_port();
        tokio::spawn(zeronat::server::run(cli_settings(control, vec![], vec![])));
        let pair = relay_pair(control).await;

        let (mut c_leg, _c_pump) = dgram_leg(control, pair.c_leg).await;
        let (mut p_leg, _p_pump) = dgram_leg(control, pair.p_leg).await;

        // Each party's first inbound frame is a session frame from the far
        // side, under keys neither of them holds yet.
        let junk = {
            let mut frame = vec![zeronat::peer::FRAME_SESSION];
            frame.extend_from_slice(&[0x5a; 64]);
            frame
        };
        c_leg.tx.send(&junk).await.unwrap();
        p_leg.tx.send(&junk).await.unwrap();
        // Both copies cross the splice while neither session exists.
        sleep(Duration::from_millis(300)).await;

        assert_inner_session(
            zeronat::peer::PeerPath::relay_dgram(c_leg),
            zeronat::peer::PeerPath::relay_dgram(p_leg),
            pair.pair_id,
        )
        .await;
    };

    timeout(Duration::from_secs(60), body)
        .await
        .expect("junk-ahead handshake flow did not complete within 60s");
}

/// Answer an inner handshake by hand on a raw relay leg, holding the keys the
/// server never gets: the provider's three XX messages and a ready verdict.
/// Each frame leads with the byte naming what follows.
async fn raw_inner_responder(
    leg: &mut zeronat::client::RelayDgramLeg,
    pair_id: u64,
) -> zeronat::noise::StatelessNoise {
    let prologue = zeronat::peer::pair_prologue(
        pair_id,
        PROVIDES_EXIT,
        &peer_identity_of("c"),
        &peer_identity_of("prov"),
        &[7u8; 32],
    );
    let mut state =
        zeronat::noise::XxHandshake::responder(&peer_static_of("prov"), &prologue).unwrap();

    let msg1 = loop {
        let frame = recv_dgram_frame(&mut leg.rx).await;
        if let Some((&zeronat::peer::FRAME_HANDSHAKE, msg)) = frame.split_first() {
            break msg.to_vec();
        }
    };
    state.read_message_one(&msg1).unwrap();
    let mut msg2 = vec![zeronat::peer::FRAME_HANDSHAKE];
    msg2.extend_from_slice(&state.write_message_two(&[]));
    leg.tx.send(&msg2).await.unwrap();
    let msg3 = loop {
        let frame = recv_dgram_frame(&mut leg.rx).await;
        match frame.split_first() {
            Some((&zeronat::peer::FRAME_HANDSHAKE, msg)) if msg != msg1 => break msg.to_vec(),
            _ => continue,
        }
    };
    state.read_message_three(&msg3).unwrap();
    assert_eq!(
        state.remote_static(),
        Some(peer_identity_of("c")),
        "the initiator must authenticate as the consumer"
    );
    let noise = state.into_transport();
    let mut verdict = vec![zeronat::peer::FRAME_HANDSHAKE];
    verdict.extend_from_slice(&noise.seal(&[zeronat::peer::VERDICT_READY]).unwrap());
    leg.tx.send(&verdict).await.unwrap();
    noise
}

/// The next session frame on a raw leg, with the ciphertext it arrived as and
/// what it opens to under the inner keys. Every frame it passes carries bytes:
/// an empty one vanishes on a stream leg, so the layer must never emit one.
async fn next_inner_frame(
    leg: &mut zeronat::client::RelayDgramLeg,
    noise: &zeronat::noise::StatelessNoise,
) -> (Vec<u8>, Vec<u8>) {
    loop {
        let wire = recv_dgram_frame(&mut leg.rx).await;
        assert!(!wire.is_empty(), "the inner layer emitted an empty frame");
        if let Some((&zeronat::peer::FRAME_SESSION, sealed)) = wire.split_first() {
            let plaintext = noise.open(sealed).expect("a session frame must open");
            return (wire, plaintext);
        }
    }
}

// The relay moves inner ciphertext: what crosses a leg is sealed under keys
// the pair made between themselves, so the plaintext is not on the wire the
// server splices, and no frame the layer emits is empty.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_inner_frames_cross_the_relay_sealed() {
    let body = async {
        let control = free_port();
        tokio::spawn(zeronat::server::run(cli_settings(control, vec![], vec![])));
        let pair = relay_pair(control).await;
        let consumer_identity = pair_identity("c", "prov", [7u8; 32], PROVIDES_EXIT);

        let (c_leg, _c_pump) = dgram_leg(control, pair.c_leg).await;
        let (mut p_leg, _p_pump) = dgram_leg(control, pair.p_leg).await;
        let (consumer, noise) = tokio::join!(
            zeronat::peer::PeerSession::consumer(
                zeronat::peer::PeerPath::relay_dgram(c_leg),
                &consumer_identity,
                pair.pair_id,
            ),
            raw_inner_responder(&mut p_leg, pair.pair_id),
        );
        let consumer = consumer.expect("the inner handshake must complete");

        const NEEDLE: &[u8] = b"inner-plaintext-needle";
        consumer.send(NEEDLE).await.unwrap();
        let (wire, plaintext) = next_inner_frame(&mut p_leg, &noise).await;
        assert!(
            !wire.windows(NEEDLE.len()).any(|w| w == NEEDLE),
            "the leg carried the inner plaintext"
        );
        assert!(
            plaintext.len() == NEEDLE.len() + 1 && plaintext.ends_with(NEEDLE),
            "the sealed frame must be the kind-tagged inner frame"
        );
    };

    timeout(Duration::from_secs(30), body)
        .await
        .expect("inner opacity flow did not complete within 30s");
}

// The pair owns detecting a dead peer. With the provider's keepalives gone the
// consumer's session reports itself dead on its own deadline, while both legs
// and both transports are still up, so the death comes from the pair and not
// from the idle reap underneath it. Death reaches a write-only owner too: the
// session stops its writer, so sending fails from then on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_inner_session_dies_on_missed_keepalives() {
    let body = async {
        let control = free_port();
        tokio::spawn(zeronat::server::run(cli_settings(control, vec![], vec![])));
        let pair = relay_pair(control).await;
        let consumer_identity = pair_identity("c", "prov", [7u8; 32], PROVIDES_EXIT);

        let (c_leg, _c_pump) = dgram_leg(control, pair.c_leg).await;
        let (mut p_leg, _p_pump) = dgram_leg(control, pair.p_leg).await;
        // The provider answers the handshake by hand and then says nothing at
        // all, holding its leg open the whole time. The clock starts before
        // the handshake, since the consumer's deadline starts inside it.
        let started = std::time::Instant::now();
        let (consumer, _noise) = tokio::join!(
            zeronat::peer::PeerSession::consumer(
                zeronat::peer::PeerPath::relay_dgram(c_leg),
                &consumer_identity,
                pair.pair_id,
            ),
            raw_inner_responder(&mut p_leg, pair.pair_id),
        );
        let mut consumer = consumer.expect("the inner handshake must complete");

        let dead = timeout(
            zeronat::peer::PEER_DEADLINE + zeronat::peer::PEER_KEEPALIVE / 2,
            consumer.recv(),
        )
        .await
        .expect("the session outlived its own deadline");
        assert!(dead.is_none(), "a dead session delivers no frame");
        let elapsed = started.elapsed();
        assert!(
            elapsed >= zeronat::peer::PEER_DEADLINE,
            "the session died after {elapsed:?}, before its deadline"
        );
        assert!(
            elapsed < zeronat::bridge::UDP_IDLE,
            "the session died after {elapsed:?}, so the transport reaped it first"
        );
        assert!(
            consumer.send(b"after the wake").await.is_err(),
            "a dead session must refuse to write into the path"
        );
    };

    timeout(Duration::from_secs(240), body)
        .await
        .expect("inner liveness flow did not complete within 240s");
}

/// The next live peer session a client's slot hands out.
async fn next_slot_session(
    rx: &mut tokio::sync::mpsc::Receiver<zeronat::client::PeerSlotSession>,
) -> zeronat::client::PeerSlotSession {
    timeout(Duration::from_secs(90), rx.recv())
        .await
        .expect("no peer slot came up")
        .expect("the slot sink closed")
}

/// One frame across a live peer session, asserting it arrives whole.
async fn cross_peer_frame(
    from: &zeronat::client::PeerSlotSession,
    to: &mut zeronat::client::PeerSlotSession,
    frame: &[u8],
) {
    from.outbound.send(frame.to_vec()).await.unwrap();
    let got = timeout(Duration::from_secs(20), to.inbound.recv())
        .await
        .expect("the frame never crossed the peer session")
        .expect("the peer session closed");
    assert_eq!(got, frame);
}

/// Two clients running concurrent slots against one server: a consumer serving
/// its forwards on the server slot plus a peer slot asking a second client for
/// the exit bit, that second client announcing it with no session body of its
/// own. Drives a frame each way over the peer session while a forwarded
/// connection stays open, and checks the path both ends settle on against
/// `punched`.
async fn run_two_slot_test(transport: zeronat::client::Transport, punched: bool) {
    let body = async {
        let control = free_port();
        let public_tcp = free_port();
        let local_tcp = free_port();
        tokio::spawn(tcp_echo(local_tcp));

        let consumer_id = zeronat::identity::derive_client_id(Some("consumer"));
        let provider_id = zeronat::identity::derive_client_id(Some("provider"));

        // Two clients are connected, so the forward needs an explicit route.
        let mut settings = cli_settings(control, vec![public_tcp], vec![]);
        settings.routes = vec![zeronat::server::RouteSpec {
            bind_ip: Ipv4Addr::LOCALHOST,
            proto: Proto::Tcp,
            port: public_tcp,
            client_id: consumer_id.clone(),
            source: Source::Runtime,
        }];
        tokio::spawn(zeronat::server::run(settings));

        let target = |credential: &str| zeronat::client::ServerTarget {
            name: "home".into(),
            addr: format!("127.0.0.1:{control}"),
            secret: SECRET.into(),
            credential: credential.into(),
            discovery: None,
            transport,
        };

        let (prov_tx, mut prov_rx) = tokio::sync::mpsc::channel(4);
        let mut provider = client_settings(vec![target(SECRET_F)], vec![], "provider", None);
        provider.peer_secret = Some(zeronat::secret::encode(peer_static_of(&provider_id)));
        provider.peers = vec![zeronat::client::PeerSlotSpec::Provider {
            provides: PROVIDES_EXIT,
            adapter: None,
            allow: vec![peer_identity_of(&consumer_id)],
        }];
        provider.peer_sessions = Some(prov_tx);
        tokio::spawn(zeronat::client::run_switchable(
            zeronat::client::ActiveTarget::new(target(SECRET_F)),
            provider,
        ));

        let (cons_tx, mut cons_rx) = tokio::sync::mpsc::channel(4);
        let mut consumer = client_settings(
            vec![target(SECRET_G)],
            vec![fwd(public_tcp, local_tcp)],
            "consumer",
            None,
        );
        consumer.peer_secret = Some(zeronat::secret::encode(peer_static_of(&consumer_id)));
        consumer.peers = vec![zeronat::client::PeerSlotSpec::Consumer {
            peer_id: peer_identity_hex(&provider_id),
            want: PROVIDES_EXIT,
            adapter: None,
        }];
        consumer.peer_sessions = Some(cons_tx);
        tokio::spawn(zeronat::client::run_switchable(
            zeronat::client::ActiveTarget::new(target(SECRET_G)),
            consumer,
        ));

        wait_clients(control, 2).await;
        // The server slot carries traffic first; the connection stays open
        // for the rest of the test.
        let mut forwarded = wait_tcp_path(public_tcp).await;

        let mut consumer_slot = next_slot_session(&mut cons_rx).await;
        let mut provider_slot = next_slot_session(&mut prov_rx).await;
        assert_eq!(consumer_slot.peer_id, peer_identity_hex(&provider_id));
        assert_eq!(provider_slot.peer_id, peer_identity_hex(&consumer_id));
        assert_eq!(consumer_slot.want, PROVIDES_EXIT);
        assert_eq!(provider_slot.want, PROVIDES_EXIT);

        cross_peer_frame(&consumer_slot, &mut provider_slot, b"consumer-to-provider").await;
        cross_peer_frame(&provider_slot, &mut consumer_slot, b"provider-to-consumer").await;

        // The transport decides the path, and both ends settle on the same one.
        let direct = matches!(consumer_slot.path, PairPath::Direct(_));
        assert_eq!(
            direct, punched,
            "the pair settled on {:?}",
            consumer_slot.path
        );
        assert_eq!(
            matches!(provider_slot.path, PairPath::Direct(_)),
            direct,
            "the two ends disagree on the path"
        );

        // The forward is untouched by the peer session running beside it.
        forwarded.write_all(b"still-forwarding").await.unwrap();
        let mut buf = [0u8; 64];
        let n = forwarded.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"still-forwarding");
    };

    timeout(Duration::from_secs(180), body)
        .await
        .expect("two-slot flow did not complete within 180s");
}

// The udp control transport lets both parties probe, so the pair punches and
// the peer session runs over the direct path while the forwards keep flowing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_slot_runs_beside_the_server_slot() {
    run_two_slot_test(zeronat::client::Transport::Udp, true).await;
}

// The same two slots over the tcp control transport, where neither party
// probes: both settle relay-only and the peer session runs over the legs the
// server splices.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_slot_pairs_over_the_relay() {
    run_two_slot_test(zeronat::client::Transport::Tcp, false).await;
}

// The provider is authoritative for a pair the server has forgotten. A punched
// pair survives the supersession that clears the server's pair state, so the
// fast-fail has nothing left to refuse with and a second consumer is accepted;
// the refusal then has to ride the provider's own handshake answer, for as long
// as the running pair stays inside its keepalive deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_exit_provider_refuses_a_pair_the_server_forgot() {
    let body = async {
        let control = free_port();
        tokio::spawn(zeronat::server::run(cli_settings(control, vec![], vec![])));

        let consumer_id = zeronat::identity::derive_client_id(Some("consumer"));
        let provider_id = zeronat::identity::derive_client_id(Some("provider"));
        let target = |credential: &str| zeronat::client::ServerTarget {
            name: "home".into(),
            addr: format!("127.0.0.1:{control}"),
            secret: SECRET.into(),
            credential: credential.into(),
            discovery: None,
            transport: zeronat::client::Transport::Udp,
        };

        let (prov_tx, mut prov_rx) = tokio::sync::mpsc::channel(4);
        let mut provider = client_settings(vec![target(SECRET_F)], vec![], "provider", None);
        provider.peer_secret = Some(zeronat::secret::encode(peer_static_of(&provider_id)));
        provider.peers = vec![zeronat::client::PeerSlotSpec::Provider {
            provides: PROVIDES_EXIT,
            adapter: None,
            // The second consumer is allowlisted too, so the refusal it reads
            // is the busy slot, not its own identity.
            allow: vec![peer_identity_of(&consumer_id), peer_identity_of("c2")],
        }];
        provider.peer_sessions = Some(prov_tx);
        tokio::spawn(zeronat::client::run_switchable(
            zeronat::client::ActiveTarget::new(target(SECRET_F)),
            provider,
        ));

        let (cons_tx, mut cons_rx) = tokio::sync::mpsc::channel(4);
        let mut consumer = client_settings(vec![target(SECRET_G)], vec![], "consumer", None);
        consumer.peer_secret = Some(zeronat::secret::encode(peer_static_of(&consumer_id)));
        consumer.peers = vec![zeronat::client::PeerSlotSpec::Consumer {
            peer_id: peer_identity_hex(&provider_id),
            want: PROVIDES_EXIT,
            adapter: None,
        }];
        consumer.peer_sessions = Some(cons_tx);
        tokio::spawn(zeronat::client::run_switchable(
            zeronat::client::ActiveTarget::new(target(SECRET_G)),
            consumer,
        ));

        let mut consumer_slot = next_slot_session(&mut cons_rx).await;
        let mut provider_slot = next_slot_session(&mut prov_rx).await;
        cross_peer_frame(&consumer_slot, &mut provider_slot, b"first-pair").await;

        // A reconnect under the consumer's id supersedes its control session,
        // which is what drops the server's copy of the pair. The punched pair
        // carries on: nothing about it touches the server.
        let (_sr, _sw, _pump) = peer_control_connect_udp(control, &consumer_id, 0).await;
        cross_peer_frame(
            &consumer_slot,
            &mut provider_slot,
            b"outlived-the-pair-state",
        )
        .await;

        // With the pair forgotten, the server accepts a second consumer.
        let (mut c2r, mut c2w) = peer_control_connect(control, "c2", 0).await;
        let pair_id = loop {
            let (pair_id, status) =
                peer_connect(&mut c2r, &mut c2w, &provider_id, PROVIDES_EXIT).await;
            match status {
                PeerStatus::Accepted => break pair_id,
                PeerStatus::PeerBusy => sleep(Duration::from_millis(100)).await,
                other => panic!("unexpected status {other:?}"),
            }
        };
        let (_probe, challenge) =
            recv_peer_probe(&mut c2r, pair_id, &provider_id, PROVIDES_EXIT).await;
        // c2 arrived on tcp and never probes, so it reports the relay as soon
        // as the pair's info lands, whatever candidates the provider offered.
        recv_peer_info(&mut c2r, pair_id).await;
        report_path(&mut c2w, pair_id, PathStatus::Relay).await;
        let leg = recv_relay_open(&mut c2r, pair_id, "c2").await;

        let identity = pair_identity("c2", &provider_id, challenge, PROVIDES_EXIT);
        let error = zeronat::peer::PeerSession::consumer(
            zeronat::peer::PeerPath::relay_stream(stream_leg(control, leg).await),
            &identity,
            pair_id,
        )
        .await
        .err()
        .expect("the provider must refuse the second pair in its verdict")
        .to_string();
        assert!(
            error.contains("the provider refused the pair: already serving a pair"),
            "{error}"
        );

        // The pair holding the slot is still the one carrying traffic.
        cross_peer_frame(&provider_slot, &mut consumer_slot, b"still-serving").await;
    };

    timeout(Duration::from_secs(180), body)
        .await
        .expect("provider-authoritative refusal did not complete within 180s");
}

/// Pair with `provider` for `want` as a relay-only consumer "c" and return
/// the refusal the provider's verdict carried.
#[cfg(target_os = "linux")]
async fn pair_refusal(
    control: u16,
    r: &mut zeronat::noise::NoiseReader,
    w: &mut zeronat::noise::NoiseWriter,
    provider: &str,
    want: u8,
) -> String {
    let pair_id = loop {
        let (pair_id, status) = peer_connect(r, w, provider, want).await;
        match status {
            PeerStatus::Accepted => break pair_id,
            // The provider is still holding the pair before it, or its
            // announce has not reached the server yet.
            PeerStatus::PeerBusy | PeerStatus::NotProvided => {
                sleep(Duration::from_millis(100)).await
            }
            other => panic!("unexpected status {other:?}"),
        }
    };
    let (_probe, challenge) = recv_peer_probe(r, pair_id, provider, want).await;
    recv_peer_info(r, pair_id).await;
    report_path(w, pair_id, PathStatus::Relay).await;
    let leg = recv_relay_open(r, pair_id, "c").await;
    let identity = pair_identity("c", provider, challenge, want);
    zeronat::peer::PeerSession::consumer(
        zeronat::peer::PeerPath::relay_stream(stream_leg(control, leg).await),
        &identity,
        pair_id,
    )
    .await
    .err()
    .expect("the provider must refuse the pair in its verdict")
    .to_string()
}

// A provider whose exit adapter cannot come up refuses the pair in message
// two instead of accepting it and serving nothing. An accepted handshake is a
// served session to the consumer, which resets its backoff and re-pairs on
// every cycle for as long as the misconfiguration lasts; a refusal makes it
// back off. The state outlives the pair, so the pair after it is refused too.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_exit_provider_refuses_a_pair_it_cannot_serve() {
    let body = async {
        let control = free_port();
        tokio::spawn(zeronat::server::run(cli_settings(control, vec![], vec![])));
        let provider_id = zeronat::identity::derive_client_id(Some("provider"));
        let target = || zeronat::client::ServerTarget {
            name: "home".into(),
            addr: format!("127.0.0.1:{control}"),
            secret: SECRET.into(),
            credential: SECRET_F.into(),
            discovery: None,
            transport: zeronat::client::Transport::Tcp,
        };

        let mut provider = client_settings(vec![target()], vec![], "provider", None);
        provider.peer_secret = Some(zeronat::secret::encode(peer_static_of(&provider_id)));
        provider.peers = vec![zeronat::client::PeerSlotSpec::Provider {
            provides: PROVIDES_EXIT,
            // The egress names the tun the pair itself rides, which is a
            // bringup no pair can make work.
            adapter: Some(zeronat::client::ProviderAdapter::Exit(
                zeronat::client::PeerExit {
                    device: "znx0".into(),
                    mtu: 1400,
                    iface: Some("znx0".into()),
                },
            )),
            allow: vec![peer_identity_of("c")],
        }];
        tokio::spawn(zeronat::client::run_switchable(
            zeronat::client::ActiveTarget::new(target()),
            provider,
        ));

        let (mut cr, mut cw) = peer_control_connect(control, "c", 0).await;
        wait_clients(control, 2).await;
        for _ in 0..2 {
            let reason = pair_refusal(control, &mut cr, &mut cw, &provider_id, PROVIDES_EXIT).await;
            assert!(
                reason.contains("znx0"),
                "the refusal must name the bringup, got {reason:?}"
            );
        }
    };

    timeout(Duration::from_secs(180), body)
        .await
        .expect("failed-bringup refusal did not complete within 180s");
}

// A segment provider names the bridge its tap joins, and a name no interface
// answers to is a bringup no pair can fix. It refuses in message two rather
// than attaching consumers to a device it never opened, and the refusal
// outlives the pair that read it.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_segment_provider_refuses_a_pair_it_cannot_serve() {
    let body = async {
        let control = free_port();
        tokio::spawn(zeronat::server::run(cli_settings(control, vec![], vec![])));
        let provider_id = zeronat::identity::derive_client_id(Some("provider"));
        let target = || zeronat::client::ServerTarget {
            name: "home".into(),
            addr: format!("127.0.0.1:{control}"),
            secret: SECRET.into(),
            credential: SECRET_F.into(),
            discovery: None,
            transport: zeronat::client::Transport::Tcp,
        };

        let mut provider = client_settings(vec![target()], vec![], "provider", None);
        provider.peer_secret = Some(zeronat::secret::encode(peer_static_of(&provider_id)));
        provider.peers = vec![zeronat::client::PeerSlotSpec::Provider {
            provides: PROVIDES_SEGMENT,
            adapter: Some(zeronat::client::ProviderAdapter::Segment(
                zeronat::client::PeerSegment {
                    device: "zns0".into(),
                    mtu: 1400,
                    bridge: "zeronat-no-such-bridge".into(),
                },
            )),
            allow: vec![peer_identity_of("c")],
        }];
        tokio::spawn(zeronat::client::run_switchable(
            zeronat::client::ActiveTarget::new(target()),
            provider,
        ));

        let (mut cr, mut cw) = peer_control_connect(control, "c", 0).await;
        wait_clients(control, 2).await;
        for _ in 0..2 {
            let reason =
                pair_refusal(control, &mut cr, &mut cw, &provider_id, PROVIDES_SEGMENT).await;
            assert!(
                reason.contains("zeronat-no-such-bridge"),
                "the refusal must name the bringup, got {reason:?}"
            );
        }
    };

    timeout(Duration::from_secs(180), body)
        .await
        .expect("segment refusal did not complete within 180s");
}

/// The pair and probe ids of the next `PeerProbe` on a control channel, for a
/// party that learns its pair id from the frame rather than from a result.
async fn recv_pair_probe(
    r: &mut zeronat::noise::NoiseReader,
    peer: &str,
) -> (u64, (u64, zeronat::proto::Capability), [u8; 32]) {
    let frame = timeout(Duration::from_secs(30), r.recv())
        .await
        .expect("no peer probe")
        .unwrap();
    match Msg::decode(frame).unwrap() {
        Msg::PeerProbe {
            pair_id,
            peer_id,
            probe_id,
            probe_capability,
            challenge,
            provides,
        } => {
            assert_eq!(peer_id, peer_identity_of(peer));
            assert_eq!(provides, PROVIDES_EXIT);
            (pair_id, (probe_id, probe_capability), challenge)
        }
        other => panic!("expected peer probe, got {other:?}"),
    }
}

// The relay open outlives the punch. Both parties punch and authenticate, but
// the counterpart reports the relay anyway, which is what a party whose punch
// landed in the last milliseconds before its peer's deadline does. The server
// opens the relay off that one report, and the slot must drop the direct path
// it already holds and finish its inner handshake over the leg instead.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_slot_takes_a_relay_open_after_its_punch_won() {
    let body = async {
        let control = free_port();
        tokio::spawn(zeronat::server::run(cli_settings(control, vec![], vec![])));

        let psk = zeronat::noise::derive_psk(SECRET);
        let server: std::net::SocketAddr = format!("127.0.0.1:{control}").parse().unwrap();
        let consumer_id = zeronat::identity::derive_client_id(Some("consumer"));

        // The counterpart is driven by hand so its punch outcome and its
        // report to the server can disagree.
        let (mut pr, mut pw, _pump) =
            peer_control_connect_udp(control, "prov", PROVIDES_EXIT).await;

        let (cons_tx, mut cons_rx) = tokio::sync::mpsc::channel(4);
        let mut consumer = client_settings(
            vec![zeronat::client::ServerTarget {
                name: "home".into(),
                addr: format!("127.0.0.1:{control}"),
                secret: SECRET.into(),
                credential: SECRET_G.into(),
                discovery: None,
                transport: zeronat::client::Transport::Udp,
            }],
            vec![],
            "consumer",
            None,
        );
        consumer.peer_secret = Some(zeronat::secret::encode(peer_static_of(&consumer_id)));
        consumer.peers = vec![zeronat::client::PeerSlotSpec::Consumer {
            peer_id: peer_identity_hex("prov"),
            want: PROVIDES_EXIT,
            adapter: None,
        }];
        consumer.peer_sessions = Some(cons_tx);
        let target = zeronat::client::ServerTarget {
            name: "home".into(),
            addr: format!("127.0.0.1:{control}"),
            secret: SECRET.into(),
            credential: SECRET_G.into(),
            discovery: None,
            transport: zeronat::client::Transport::Udp,
        };
        tokio::spawn(zeronat::client::run_switchable(
            zeronat::client::ActiveTarget::new(target),
            consumer,
        ));

        let (pair_id, probe_id, challenge) = recv_pair_probe(&mut pr, &consumer_id).await;
        let probe = zeronat::client::probe_candidates(
            server,
            &zeronat::noise::derive_psk(SECRET_B),
            probe_id,
        )
        .await
        .expect("counterpart probe");
        let candidates = recv_peer_info(&mut pr, pair_id).await;

        // The punch settles direct on both ends: the responder only finishes
        // once the initiator's nomination arrives, so the slot is already
        // holding its own direct path here. The punch elects roles off the
        // identities, matching what the slot's own punch compares.
        let (swallow, _swallowed) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let outcome = zeronat::punch::punch(
            probe,
            &candidates,
            pair_id,
            &peer_identity_hex("prov"),
            &peer_identity_hex(&consumer_id),
            &psk,
            &swallow,
        )
        .await;
        assert!(
            matches!(outcome, zeronat::punch::PunchOutcome::Direct(_)),
            "the punch must win before the relay is reported"
        );
        drop(outcome);

        // Report the relay instead, and serve the pair over the leg.
        report_path(&mut pw, pair_id, PathStatus::Relay).await;
        let leg_id = recv_relay_open(&mut pr, pair_id, "prov").await;
        let (leg, _leg_pump) = dgram_leg(control, leg_id).await;
        let identity = pair_identity("prov", &consumer_id, challenge, PROVIDES_EXIT);
        let allow = [peer_identity_of(&consumer_id)];
        let mut provider = zeronat::peer::PeerSession::provider(
            zeronat::peer::PeerPath::relay_dgram(leg),
            &identity,
            pair_id,
            &[],
            &allow,
        )
        .await
        .expect("the slot never opened its relay leg");

        // The slot abandoned the direct path and handshaked over the relay,
        // inside its own cycle rather than after a failed one.
        let mut slot = next_slot_session(&mut cons_rx).await;
        slot.outbound
            .send(b"over-the-relay".to_vec())
            .await
            .unwrap();
        let got = timeout(Duration::from_secs(20), provider.recv())
            .await
            .expect("no frame reached the counterpart")
            .expect("the peer session closed");
        assert_eq!(got, b"over-the-relay");
        provider.send(b"and-back").await.unwrap();
        let back = timeout(Duration::from_secs(20), slot.inbound.recv())
            .await
            .expect("no frame reached the slot")
            .expect("the peer session closed");
        assert_eq!(back, b"and-back");
    };

    timeout(Duration::from_secs(120), body)
        .await
        .expect("split-report race did not complete within 120s");
}

/// The server's inflight-handshake budget; keep in sync with
/// `MAX_INFLIGHT_HANDSHAKES` in `src/server.rs`.
const HANDSHAKE_BUDGET: usize = 256;

/// Retry a full control-port Noise handshake until it succeeds or `deadline`
/// passes.
async fn handshake_within(
    control: u16,
    psk: &[u8; 32],
    deadline: Duration,
) -> (zeronat::noise::NoiseReader, zeronat::noise::NoiseWriter) {
    timeout(deadline, async {
        loop {
            if let Ok(sock) = TcpStream::connect(("127.0.0.1", control)).await {
                sock.set_nodelay(true).ok();
                if let Ok(Ok(pair)) = timeout(
                    Duration::from_secs(2),
                    zeronat::noise::client_handshake_remote(
                        sock,
                        psk,
                        zeronat::noise::AuthRole::Client,
                    ),
                )
                .await
                {
                    return pair;
                }
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("no handshake slot became available before the deadline")
}

/// Fill the control port's handshake budget with peers that connect and never
/// send a byte, returning the held sockets.
async fn stall_handshake_budget(control: u16) -> Vec<TcpStream> {
    let mut stalled = Vec::with_capacity(HANDSHAKE_BUDGET);
    for _ in 0..HANDSHAKE_BUDGET {
        stalled.push(TcpStream::connect(("127.0.0.1", control)).await.unwrap());
    }
    stalled
}

/// Assert the server sheds `conn` promptly instead of retaining it behind the
/// exhausted handshake budget.
async fn assert_conn_shed(mut conn: TcpStream) {
    let mut buf = [0u8; 1];
    match timeout(Duration::from_secs(3), conn.read(&mut buf)).await {
        Ok(Ok(0)) | Ok(Err(_)) => {}
        Ok(Ok(n)) => panic!("over-budget connection received {n} bytes"),
        Err(_) => panic!("over-budget connection was retained past the shed window"),
    }
}

/// With the handshake budget exhausted by stalled peers, excess control
/// connections are dropped at the accept boundary, and a slot freed by a
/// failed or completed handshake admits the next connection.
#[tokio::test]
async fn control_accept_drops_excess_preauth_sockets() {
    let control = free_port();
    tokio::spawn(zeronat::server::run(cli_settings(control, vec![], vec![])));

    // Server is up once one full handshake completes; success releases its
    // slot, leaving the budget whole.
    let psk = zeronat::noise::derive_psk(SECRET);
    drop(handshake_within(control, &psk, Duration::from_secs(10)).await);

    let mut stalled = stall_handshake_budget(control).await;

    // Every connection past the budget must be shed, not queued.
    for _ in 0..8 {
        let conn = TcpStream::connect(("127.0.0.1", control)).await.unwrap();
        assert_conn_shed(conn).await;
    }

    // The stalled peers still hold their sockets: the shed connections above
    // prove the retained pre-authentication set is capped at the budget.
    let mut buf = [0u8; 1];
    assert!(
        matches!(stalled[0].try_read(&mut buf), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "a stalled in-budget connection was dropped during the fast phase"
    );

    // A peer abandoning its stalled handshake frees exactly one slot.
    drop(stalled.pop());
    drop(handshake_within(control, &psk, Duration::from_secs(5)).await);

    // That handshake's completion returned its slot for the next connection.
    drop(handshake_within(control, &psk, Duration::from_secs(5)).await);
}

/// Stalled peers that sit on handshake slots past the handshake timeout are
/// evicted by the server and their slots become reusable.
#[tokio::test]
async fn handshake_timeout_frees_stalled_slots() {
    let control = free_port();
    tokio::spawn(zeronat::server::run(cli_settings(control, vec![], vec![])));

    let psk = zeronat::noise::derive_psk(SECRET);
    drop(handshake_within(control, &psk, Duration::from_secs(10)).await);

    let _stalled = stall_handshake_budget(control).await;
    let conn = TcpStream::connect(("127.0.0.1", control)).await.unwrap();
    assert_conn_shed(conn).await;

    // The server's 10s handshake timeout reaps every stalled slot without the
    // peers ever closing their sockets.
    drop(handshake_within(control, &psk, Duration::from_secs(15)).await);
}

const UDP_SOURCE_BUDGET: usize = 64;
const UDP_FLOOD_SOURCES: usize = UDP_SOURCE_BUDGET + 8;
const UDP_FLOOD_CONVS_PER_SOURCE: u32 = 8;

async fn challenge_cookie(socket: &UdpSocket, server: std::net::SocketAddr) -> Vec<u8> {
    let mut hello = [0u8; zeronat::admission::HELLO_LEN];
    hello[0] = zeronat::admission::CLASS_HELLO;
    timeout(Duration::from_secs(5), async {
        let mut buf = [0u8; 128];
        loop {
            socket.send_to(&hello, server).await.unwrap();
            match timeout(Duration::from_millis(200), socket.recv_from(&mut buf)).await {
                Ok(Ok((n, src)))
                    if src == server
                        && n == 1 + zeronat::admission::COOKIE_LEN
                        && buf[0] == zeronat::admission::CLASS_CHALLENGE =>
                {
                    return buf[..n].to_vec();
                }
                _ => {}
            }
        }
    })
    .await
    .expect("server did not return an admission challenge")
}

async fn send_partial_noise_frame(
    socket: std::sync::Arc<UdpSocket>,
    server: std::net::SocketAddr,
    conv: u32,
) -> (
    std::sync::Arc<zeronat::kcp::Session>,
    zeronat::kcp::KcpStream,
) {
    let sess = zeronat::kcp::session(socket, server, 1);
    let mut stream = sess.open_conv_with(zeronat::kcp::CLASS_KCP, conv);
    stream.write_all(&[0, 32]).await.unwrap();
    (sess, stream)
}

async fn assert_no_udp_control_reply(socket: &UdpSocket) {
    let mut buf = [0u8; 1500];
    assert!(
        timeout(Duration::from_millis(500), socket.recv_from(&mut buf))
            .await
            .is_err(),
        "unadmitted KCP traffic received a server reply"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn udp_preauth_flood_stays_within_global_budgets() {
    let control = free_port();
    tokio::spawn(zeronat::server::run(cli_settings(control, vec![], vec![])));
    let server = std::net::SocketAddr::from(([127, 0, 0, 1], control));

    let mut sockets = Vec::with_capacity(UDP_FLOOD_SOURCES);
    for _ in 0..UDP_FLOOD_SOURCES {
        let socket = std::sync::Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        zeronat::admission::admit(&socket, server).await.unwrap();
        sockets.push(socket);
    }

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut receivers = Vec::with_capacity(sockets.len());
    for (source, socket) in sockets.iter().enumerate() {
        let socket = socket.clone();
        receivers.push(tokio::spawn(async move {
            let mut accepted = std::collections::HashSet::new();
            let mut buf = [0u8; 1500];
            loop {
                let packet = tokio::time::timeout_at(deadline, socket.recv_from(&mut buf)).await;
                let Ok(Ok((n, src))) = packet else {
                    break;
                };
                if src == server
                    && n > zeronat::kcp::KCP_OVERHEAD
                    && buf[0] == zeronat::kcp::CLASS_KCP
                {
                    accepted.insert((source, zeronat::kcp::get_conv(&buf[1..n])));
                }
            }
            accepted
        }));
    }

    let mut sessions = Vec::with_capacity(sockets.len());
    let mut streams = Vec::new();
    for socket in &sockets {
        sessions.push(zeronat::kcp::session(socket.clone(), server, 1));
    }
    for conv in 1..=UDP_FLOOD_CONVS_PER_SOURCE {
        for sess in &sessions {
            let mut stream = sess.open_conv_with(zeronat::kcp::CLASS_KCP, conv);
            stream.write_all(&[0, 32]).await.unwrap();
            streams.push(stream);
        }
    }

    let mut accepted = std::collections::HashSet::new();
    for receiver in receivers {
        accepted.extend(receiver.await.unwrap());
    }
    let accepted_sources = accepted
        .iter()
        .map(|(source, _)| *source)
        .collect::<std::collections::HashSet<_>>();
    assert_eq!(accepted_sources.len(), UDP_SOURCE_BUDGET);
    assert_eq!(accepted.len(), HANDSHAKE_BUDGET);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_and_expired_udp_cookies_allocate_no_kcp_state() {
    let control = free_port();
    tokio::spawn(zeronat::server::run(cli_settings(control, vec![], vec![])));
    let server = std::net::SocketAddr::from(([127, 0, 0, 1], control));

    let expired_socket = std::sync::Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let challenge = challenge_cookie(&expired_socket, server).await;
    let mut admitted = challenge.clone();
    admitted[0] = zeronat::admission::CLASS_ADMIT;

    let invalid_socket = std::sync::Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let mut invalid = vec![0u8; 1 + zeronat::admission::COOKIE_LEN];
    invalid[0] = zeronat::admission::CLASS_ADMIT;
    invalid_socket.send_to(&invalid, server).await.unwrap();
    let (invalid_sess, invalid_stream) =
        send_partial_noise_frame(invalid_socket.clone(), server, 1).await;
    assert_no_udp_control_reply(&invalid_socket).await;
    invalid_sess.close();
    drop(invalid_stream);

    sleep(Duration::from_secs(4)).await;
    expired_socket.send_to(&admitted, server).await.unwrap();
    sleep(Duration::from_secs(1)).await;
    let (expired_sess, expired_stream) =
        send_partial_noise_frame(expired_socket.clone(), server, 1).await;
    assert_no_udp_control_reply(&expired_socket).await;
    expired_sess.close();
    drop(expired_stream);

    expired_socket.send_to(&admitted, server).await.unwrap();
    let (replayed_sess, replayed_stream) =
        send_partial_noise_frame(expired_socket.clone(), server, 2).await;
    assert_no_udp_control_reply(&expired_socket).await;
    replayed_sess.close();
    drop(replayed_stream);

    sleep(Duration::from_secs(25)).await;
    expired_socket.send_to(&admitted, server).await.unwrap();
    let (stale_sess, stale_stream) =
        send_partial_noise_frame(expired_socket.clone(), server, 3).await;
    assert_no_udp_control_reply(&expired_socket).await;
    stale_sess.close();
    drop(stale_stream);

    zeronat::admission::admit(&expired_socket, server)
        .await
        .unwrap();
    let (_live_sess, _live_stream) =
        send_partial_noise_frame(expired_socket.clone(), server, 4).await;
    let mut buf = [0u8; 1500];
    let (n, src) = timeout(Duration::from_secs(2), expired_socket.recv_from(&mut buf))
        .await
        .expect("valid admission received no KCP reply")
        .unwrap();
    assert_eq!(src, server);
    assert!(n > zeronat::kcp::KCP_OVERHEAD);
    assert_eq!(buf[0], zeronat::kcp::CLASS_KCP);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prior_role_frames_are_rejected_by_current_server() {
    let control = free_port();
    let public = free_port();
    tokio::spawn(zeronat::server::run(cli_settings(
        control,
        vec![public],
        vec![],
    )));

    let client_psk = zeronat::noise::derive_psk(SECRET);
    let (mut r, mut w) =
        remote_connect(control, &client_psk, zeronat::noise::AuthRole::Client).await;
    let prior_version = zeronat::identity::PROTO_VERSION - 1;
    w.send(
        &Msg::ClientHello {
            version: prior_version,
            client_id: "prior-client".into(),
        }
        .encode(),
    )
    .await
    .unwrap();
    assert!(
        matches!(timeout(Duration::from_secs(2), r.recv()).await, Ok(Err(_))),
        "prior-version hello did not fail closed"
    );

    let snap = fetch_snapshot(control).await;
    assert!(snap.clients.iter().all(|c| c.client_id != "prior-client"));

    let (mut control_r, mut control_w) =
        remote_connect(control, &client_psk, zeronat::noise::AuthRole::Client).await;
    control_w
        .send(
            &Msg::ClientHello {
                version: zeronat::identity::PROTO_VERSION,
                client_id: "current-client".into(),
            }
            .encode(),
        )
        .await
        .unwrap();
    control_w.send(&Msg::Ping.encode()).await.unwrap();
    assert!(matches!(
        Msg::decode(
            timeout(Duration::from_secs(2), control_r.recv())
                .await
                .expect("server did not authorize the current client")
                .unwrap()
        ),
        Ok(Msg::ClientHelloAck { .. })
    ));
    assert!(matches!(
        Msg::decode(
            timeout(Duration::from_secs(2), control_r.recv())
                .await
                .expect("server did not register the current client")
                .unwrap()
        ),
        Ok(Msg::Pong)
    ));
    let _public_conn = TcpStream::connect(("127.0.0.1", public)).await.unwrap();
    let id = match Msg::decode(
        timeout(Duration::from_secs(2), control_r.recv())
            .await
            .expect("server did not open the data stream")
            .unwrap(),
    )
    .unwrap()
    {
        Msg::Open { id, .. } => id,
        other => panic!("expected open, got {other:?}"),
    };

    let (mut data_r, mut data_w) =
        remote_connect(control, &client_psk, zeronat::noise::AuthRole::Client).await;
    data_w
        .send(
            &Msg::Data {
                version: prior_version,
                id,
                capability: [0; zeronat::proto::CAPABILITY_LEN],
            }
            .encode(),
        )
        .await
        .unwrap();
    assert!(
        matches!(
            timeout(Duration::from_secs(2), data_r.recv()).await,
            Ok(Err(_))
        ),
        "prior-version data role did not fail closed"
    );

    let (mut legacy_r, mut legacy_w) =
        remote_connect(control, &client_psk, zeronat::noise::AuthRole::Client).await;
    let mut legacy_data = vec![3];
    legacy_data.extend_from_slice(&id.to_be_bytes());
    legacy_w.send(&legacy_data).await.unwrap();
    assert!(
        matches!(
            timeout(Duration::from_secs(2), legacy_r.recv()).await,
            Ok(Err(_))
        ),
        "legacy versionless data role did not fail closed"
    );
}
