use crate::map::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::Result;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::sync::Notify;
use tokio::time::sleep;
use tokio::time::timeout as tokio_timeout;

use crate::bridge;
use crate::clientcfg::{CfgPeer, CfgTun, ClientConfig};
use crate::clientctl::{ControlPath, ControlState, Persist};
use crate::clientproto::{
    ClientForwardEntry, ClientPeerSlotEntry, ClientServerEntry, LinkCell, LinkStatus, PppPhase,
    PppStatus, SessionMode,
};
use crate::dgram::{DgramRx, DgramTx};
#[cfg(target_os = "linux")]
use crate::exitroute::ExitRoutes;
use crate::identity::ClientId;
use crate::kcp::{
    route, session as kcp_session, ConvGuard, Session, CLASS_KCP, CLASS_SETUP, SETUP_CONV_BIT,
};
#[cfg(target_os = "linux")]
use crate::kcp::{BRIDGE_CONV, BRIDGE_ID};
use crate::noise::{
    client_handshake_remote, client_handshake_stateless_claim,
    client_handshake_stateless_claim_reply, AuthRole,
};
use crate::peerslot;
use crate::peerslot::PeerControl;
pub use crate::peerslot::{
    ConsumerAdapter, ExitVia, PairPath, PeerExit, PeerSegment, PeerSlot, PeerSlotSession,
    PeerSlotSpec, ProviderAdapter, SessionSink,
};
use crate::proto::{decode_sockaddr, encode_sockaddr, FwdOptionEntry, Msg, Proto};
use crate::tap::TapConfig;
#[cfg(target_os = "linux")]
use crate::tap::TapDevice;

/// MTU of the tunnel devices a client opens.
pub const DEFAULT_TAP_MTU: usize = 1400;
/// Tun device an L3 tunnel opens when no name is configured, for the server
/// slot and for a peer-exit consumer alike.
pub const DEFAULT_TUN_NAME: &str = "zn0";
/// Tun an exit provider opens for the pair it serves. Distinct from the
/// `[tun]` and `[tap]` defaults, since a node can run one of those on the
/// server slot while providing exit on a peer slot.
pub const DEFAULT_PEER_EXIT_NAME: &str = "znx0";
/// TAP a segment provider opens on the bridge it serves consumers from.
pub const DEFAULT_PEER_SEGMENT_NAME: &str = "zns0";

pub(crate) const PING_INTERVAL: Duration = Duration::from_secs(25);
/// Liveness window for the control channel. The server replies Pong to every
/// Ping, so no inbound frame for a few ping intervals means the link is a black
/// hole (no FIN/RST on a NAT rebind, WAN re-dial, or silent firewall drop).
const CONTROL_TIMEOUT: Duration = Duration::from_secs(90);
/// How long a Ping may go unanswered before the client probes again.
const PONG_WAIT: Duration = Duration::from_secs(5);
/// Gap between probes once a Ping has gone unanswered.
const PROBE_INTERVAL: Duration = Duration::from_secs(3);
/// Consecutive unanswered probes after which the server counts as gone.
const PROBE_STRIKES: u32 = 3;
const RETRY_DELAY: Duration = Duration::from_secs(3);
/// Cap for the reconnect backoff. A server that stays down (especially in DHT
/// mode, where each cycle runs a full lookup) must not redial every RETRY_DELAY
/// forever; the delay doubles per failed cycle up to this ceiling.
const RETRY_DELAY_MAX: Duration = Duration::from_secs(60);
const UDP_HANDSHAKE_TIMEOUT: Duration = Duration::from_millis(1500);
/// Pause after a transient recv error on the RX pump so a persistent ready-error
/// (e.g. HostUnreachable/NetworkUnreachable on a connected UDP socket) does not
/// spin the loop at 100% CPU or flood logs.
const RECV_ERROR_BACKOFF: Duration = Duration::from_millis(100);
/// Bound for a per-forward connect plus Noise handshake back to the server. The
/// server abandons a half-open forward at its own OPEN_TIMEOUT, so a black-holed
/// TCP handshake (kernel retransmits for ~15 min) or stalled KCP conv must not
/// keep the fd and task alive long after the server has moved on.
const OPEN_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// A control session over UDP that lives at least this long is treated as a
/// healthy path; a shorter one counts as a flap (handshake succeeds but the KCP
/// link cannot be sustained over a lossy/MTU-broken UDP route).
const UDP_MIN_HEALTHY: Duration = Duration::from_secs(30);
/// Consecutive flapping/failed UDP attempts before Auto stops probing UDP.
const UDP_QUICK_FAILS: u32 = 2;
/// How long Auto prefers TCP after UDP flaps, before it re-probes UDP again.
const UDP_COOLDOWN: Duration = Duration::from_secs(120);
/// How long after sending `FwdOptions` to wait for the server's ack before
/// warning that proxy-enabled forwards will refuse connections. Sized well past
/// a control round-trip; an old server never acks (it ignores the frame), so
/// this fires exactly once per control session against such a server.
const FWD_OPTIONS_ACK_TIMEOUT: Duration = Duration::from_secs(15);

/// UDP-health memory carried across reconnects in Auto mode. Owned by the
/// reconnect loop (not the Arc<Client>, not global) so each running client keeps
/// its own monotonic view of whether the UDP path is currently usable.
#[derive(Default)]
struct UdpHealth {
    fails: u32,
    cooldown_until: Option<Instant>,
}

/// Auto-mode transport decision: probe UDP unless a flap cooldown is still active.
/// Forced Udp/Tcp callers never consult this (their path is fixed upstream).
fn choose_udp(state: &UdpHealth, now: Instant) -> bool {
    match state.cooldown_until {
        Some(until) => now >= until,
        None => true,
    }
}

/// Fold one UDP attempt's outcome into the cooldown memory. A healthy session
/// clears the cooldown; UDP_QUICK_FAILS flaps in a row arms it for UDP_COOLDOWN.
fn record(state: &mut UdpHealth, healthy: bool, now: Instant) {
    if healthy {
        state.fails = 0;
        state.cooldown_until = None;
    } else {
        state.fails += 1;
        if state.fails >= UDP_QUICK_FAILS {
            state.cooldown_until = Some(now + UDP_COOLDOWN);
            state.fails = 0;
        }
    }
}

/// Exponential backoff for one slot's cycle. Owned by the slot (like
/// `UdpHealth` is owned by the server slot) so each keeps its own cadence.
/// Starts at RETRY_DELAY, doubles after every failed cycle, and is capped at
/// RETRY_DELAY_MAX; a cycle that established resets it.
pub(crate) struct Backoff(Duration);

impl Default for Backoff {
    fn default() -> Self {
        Backoff(RETRY_DELAY)
    }
}

impl Backoff {
    pub(crate) fn delay(&self) -> Duration {
        self.0
    }

    pub(crate) fn fail(&mut self) {
        self.0 = (self.0 * 2).min(RETRY_DELAY_MAX);
    }

    pub(crate) fn reset(&mut self) {
        self.0 = RETRY_DELAY;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    Auto,
    Udp,
    Tcp,
}

/// Resolved `--pppoe` configuration. Owns the credential bytes for the whole
/// reconnect-loop lifetime; the per-attempt `PppoeDatapath` borrows them.
#[derive(Clone)]
pub struct PppoeRunConfig {
    pub username: Vec<u8>,
    pub password: Vec<u8>,
    /// PPPoE Service-Name selector (empty = any).
    pub service_name: Vec<u8>,
    /// Preferred AC name. Stored and logged; PADO filtering is not yet active.
    pub ac_name: Option<Vec<u8>>,
    pub tun_name: String,
    /// Effective MTU/MRU (`min(--pppoe-mtu, tunnel MTU - 8)`, floored).
    pub effective_mtu: u16,
    /// Replace the host default route with zppp0 and pin the tunnel to the WAN.
    pub default_route: bool,
    /// MSS to clamp forwarded SYNs to, or `None` to leave forwarded packets alone.
    pub clamp_mss: Option<u16>,
    /// Request the IPCP DNS servers and apply them to `/etc/resolv.conf`.
    pub request_dns: bool,
}

/// What an Auto-mode connection attempt did with UDP, so the reconnect loop can
/// update its cooldown memory. `Skipped` means the attempt never touched UDP
/// (forced TCP, or cooldown active), so it leaves the memory unchanged.
#[derive(Clone, Copy, PartialEq)]
enum UdpOutcome {
    Skipped,
    Healthy,
    Unhealthy,
}

/// One parsed `--tcp`/`--udp` forward: the public port, the local target it
/// dials, and the per-forward options. `proxy` (TCP only) prefixes every local
/// connection with a PROXY protocol v2 header carrying the real public peer;
/// `idle` overrides the proto-default relay idle window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Forward {
    pub port: u16,
    pub target: String,
    pub proxy: bool,
    pub idle: Option<Duration>,
    /// Whether the forward is served; a disabled entry keeps its
    /// configuration but stays out of the per-attempt maps.
    pub enabled: bool,
}

/// A forward as the control loop consults it on each open, keyed by port.
#[derive(Clone)]
struct ForwardTarget {
    target: String,
    proxy: bool,
    idle: Option<Duration>,
    enabled: bool,
}

/// The live forward set, shared between the reconnect loop (each connection
/// attempt snapshots it) and the admin dispatcher (option edits and snapshot
/// views). Lock-only: no holder ever awaits with the lock taken.
#[derive(Clone)]
pub struct SharedForwards {
    inner: Arc<std::sync::Mutex<ForwardMaps>>,
}

struct ForwardMaps {
    tcp: HashMap<u16, ForwardTarget>,
    udp: HashMap<u16, ForwardTarget>,
}

impl SharedForwards {
    pub(crate) fn new(tcp: Vec<Forward>, udp: Vec<Forward>) -> Self {
        let by_port = |fwds: Vec<Forward>| -> HashMap<u16, ForwardTarget> {
            fwds.into_iter()
                .map(|f| {
                    (
                        f.port,
                        ForwardTarget {
                            target: f.target,
                            proxy: f.proxy,
                            idle: f.idle,
                            enabled: f.enabled,
                        },
                    )
                })
                .collect()
        };
        SharedForwards {
            inner: Arc::new(std::sync::Mutex::new(ForwardMaps {
                tcp: by_port(tcp),
                udp: by_port(udp),
            })),
        }
    }

    /// Whether any forward is declared, enabled or not: disabled entries
    /// still shape the session mode, exactly as they shape a boot.
    pub(crate) fn any_declared(&self) -> bool {
        let m = self.inner.lock().unwrap();
        !m.tcp.is_empty() || !m.udp.is_empty()
    }

    /// Append the `(proto, port)` forward. The duplicate check and the insert
    /// are one locked step; `false` (and no change) when the key is taken.
    pub(crate) fn add(&self, proto: Proto, fwd: Forward) -> bool {
        let mut m = self.inner.lock().unwrap();
        let map = match proto {
            Proto::Tcp => &mut m.tcp,
            Proto::Udp => &mut m.udp,
        };
        match map.entry(fwd.port) {
            crate::map::Entry::Occupied(_) => false,
            crate::map::Entry::Vacant(e) => {
                e.insert(ForwardTarget {
                    target: fwd.target,
                    proxy: fwd.proxy,
                    idle: fwd.idle,
                    enabled: fwd.enabled,
                });
                true
            }
        }
    }

    /// Remove the `(proto, port)` forward; `false` when no such forward
    /// exists.
    pub(crate) fn remove(&self, proto: Proto, port: u16) -> bool {
        let mut m = self.inner.lock().unwrap();
        let map = match proto {
            Proto::Tcp => &mut m.tcp,
            Proto::Udp => &mut m.udp,
        };
        map.remove(&port).is_some()
    }

    /// Per-attempt copy for a `Client`, disabled forwards left out; an edit
    /// after this lands on the next connection attempt.
    fn maps(&self) -> (HashMap<u16, ForwardTarget>, HashMap<u16, ForwardTarget>) {
        let serving = |map: &HashMap<u16, ForwardTarget>| -> HashMap<u16, ForwardTarget> {
            map.iter()
                .filter(|(_, f)| f.enabled)
                .map(|(&port, f)| (port, f.clone()))
                .collect()
        };
        let m = self.inner.lock().unwrap();
        (serving(&m.tcp), serving(&m.udp))
    }

    /// Replace the full option state of the `(proto, port)` forward. `false`
    /// (and no change at all) when no such forward exists.
    pub(crate) fn set_options(
        &self,
        proto: Proto,
        port: u16,
        enabled: bool,
        proxy: bool,
        idle: Option<Duration>,
    ) -> bool {
        let mut m = self.inner.lock().unwrap();
        let map = match proto {
            Proto::Tcp => &mut m.tcp,
            Proto::Udp => &mut m.udp,
        };
        match map.get_mut(&port) {
            Some(f) => {
                f.enabled = enabled;
                f.proxy = proxy;
                f.idle = idle;
                true
            }
            None => false,
        }
    }

    /// Snapshot view of every forward: tcp before udp, sorted by port.
    pub(crate) fn entries(&self) -> Vec<ClientForwardEntry> {
        let m = self.inner.lock().unwrap();
        let mut out = Vec::new();
        for (proto, map) in [(Proto::Tcp, &m.tcp), (Proto::Udp, &m.udp)] {
            for (&port, f) in map {
                out.push(ClientForwardEntry {
                    proto,
                    port,
                    target: f.target.clone(),
                    proxy: f.proxy,
                    idle_secs: f.idle.map(|d| d.as_secs() as u32).unwrap_or(0),
                    enabled: f.enabled,
                });
            }
        }
        let key = |e: &ClientForwardEntry| (e.proto == Proto::Udp, e.port);
        let idx = crate::admin::order(out.len(), &mut |a, b| key(&out[a]) < key(&out[b]));
        crate::admin::permute(&idx, &mut |i, j| out.swap(i, j));
        out
    }
}

struct Client {
    server: String,
    psk: [u8; 32],
    credential_psk: [u8; 32],
    client_id: String,
    tcp: HashMap<u16, ForwardTarget>,
    udp: HashMap<u16, ForwardTarget>,
    transport: Transport,
    /// The capability bits to announce once this control session is up, or
    /// `None` when no peer slot is configured and nothing is announced.
    peer_announce: Option<u8>,
    /// The static x25519 private key peer sessions authenticate with, or
    /// `None` when no `peer_secret` is configured.
    peer_static: Option<[u8; 32]>,
}

/// Box a future behind a type-erased pointer. The caller's state machine
/// holds one pointer instead of the future's whole state, and the future is
/// polled through its vtable.
#[inline(never)]
pub(crate) fn boxed<'a, T>(
    f: impl std::future::Future<Output = T> + Send + 'a,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>> {
    Box::pin(f)
}

/// Aborts its task when dropped. Ties a spawned task's lifetime to the scope
/// that owns this guard, so the task cannot outlive the connection it serves.
pub(crate) struct AbortOnDrop<T = ()>(pub(crate) tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The server refused the session: another live session holds this
/// client's credential.
#[derive(Debug)]
pub struct CredentialInUse;

impl std::fmt::Display for CredentialInUse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "the server refused the session: another client is connected with this credential",
        )
    }
}

impl std::error::Error for CredentialInUse {}

/// Tracks whether the server answers a control channel's Pings. A restarted
/// server re-binds its UDP port and drops datagrams for sessions it never saw,
/// so the client gets neither an ICMP error nor a reply: an unanswered Ping is
/// the only sign before CONTROL_TIMEOUT.
pub struct PingWatch {
    interval: Duration,
    /// A Ping is out and no frame has arrived since.
    waiting: bool,
    /// Probes sent since that Ping went unanswered.
    probes: u32,
}

impl PingWatch {
    /// `interval` is the gap between Pings while the server answers them.
    pub fn new(interval: Duration) -> Self {
        PingWatch {
            interval,
            waiting: false,
            probes: 0,
        }
    }

    /// The ping timer ran out. `Some(wait)`: send a Ping and run the timer for
    /// `wait`. `None`: PROBE_STRIKES probes in a row went unanswered.
    pub fn lapse(&mut self) -> Option<Duration> {
        if !self.waiting {
            self.waiting = true;
            return Some(PONG_WAIT);
        }
        if self.probes == PROBE_STRIKES {
            return None;
        }
        self.probes += 1;
        Some(PROBE_INTERVAL)
    }

    /// A frame arrived. `Some(wait)`: it answers the outstanding Ping, so run
    /// the ping timer for `wait`. `None`: no Ping was out and the timer stands.
    pub fn heard(&mut self) -> Option<Duration> {
        if !self.waiting {
            return None;
        }
        self.waiting = false;
        self.probes = 0;
        Some(self.interval)
    }
}

/// Ping the server over a control channel that carries nothing else, every
/// `interval` while it answers. Returns once the channel closes or the server
/// stops answering.
pub async fn hold_control(
    mut r: crate::noise::NoiseReader,
    mut w: crate::noise::NoiseWriter,
    interval: Duration,
) {
    let mut pings = PingWatch::new(interval);
    let mut ping_at = tokio::time::Instant::now() + interval;
    loop {
        match tokio::time::timeout_at(ping_at, r.recv()).await {
            Ok(Ok(_)) => {
                if let Some(wait) = pings.heard() {
                    ping_at = tokio::time::Instant::now() + wait;
                }
            }
            Ok(Err(_)) => return,
            Err(_) => {
                let Some(wait) = pings.lapse() else {
                    return;
                };
                if w.send(&Msg::Ping.encode()).await.is_err() {
                    return;
                }
                ping_at = tokio::time::Instant::now() + wait;
            }
        }
    }
}

/// How the control loop opens data connections back to the server.
enum Link {
    Tcp, // data conns dial new TcpStreams
    // data conns open KCP convs on the shared UDP session; the guard aborts the
    // session's RX pump when this Link drops at control teardown (held for Drop).
    // The Notify fires when that pump sees the peer vanish, so the control loop can
    // tear down at once instead of waiting out CONTROL_TIMEOUT.
    Udp(Arc<Session>, #[allow(dead_code)] AbortOnDrop, Arc<Notify>),
}

/// How the server's control address is found: a fixed `host:port`, or looked up
/// on the DHT by a key derived from the discovery credential.
enum Discovery {
    Static(String),
    #[cfg(feature = "dht")]
    Dht(Arc<crate::dht::Identity>),
}

impl Discovery {
    fn new(server: &str, discovery: Option<&str>) -> Result<Self> {
        if server == "dht" {
            #[cfg(feature = "dht")]
            {
                let discovery =
                    discovery.ok_or("a dht server profile needs a `discovery` credential")?;
                return Ok(Discovery::Dht(Arc::new(crate::dht::Identity::derive(
                    discovery,
                )?)));
            }
            #[cfg(not(feature = "dht"))]
            {
                let _ = discovery;
                return Err("this build has no dht support; pass --server host:port".into());
            }
        }
        Ok(Discovery::Static(server.to_string()))
    }

    /// Resolve to a concrete `host:port`. The DHT path serves the cached address
    /// first so a reconnect stays off the network.
    async fn resolve(&self) -> Result<String> {
        match self {
            Discovery::Static(s) => Ok(s.clone()),
            #[cfg(feature = "dht")]
            Discovery::Dht(id) => {
                if let Some(addr) = cached_addr(id) {
                    return Ok(addr);
                }
                crate::elog!("resolving server address via dht...");
                let addr = crate::dht::resolve(id).await?;
                Ok(remember_addr(id, addr))
            }
        }
    }

    /// Drop a cached address after it failed to connect, so the next resolve
    /// consults the DHT (the server's IP may have changed).
    fn invalidate(&self) {
        #[cfg(feature = "dht")]
        if let Discovery::Dht(id) = self {
            crate::dht::clear_cache(id);
        }
    }
}

/// The cached address of a dht profile, as a dial target.
#[cfg(feature = "dht")]
#[inline(never)]
fn cached_addr(id: &crate::dht::Identity) -> Option<String> {
    crate::dht::read_cache(id).map(|addr| addr.to_string())
}

/// Cache a resolved dht address and return it as a dial target.
#[cfg(feature = "dht")]
#[inline(never)]
fn remember_addr(id: &crate::dht::Identity, addr: SocketAddr) -> String {
    crate::elog!("dht: resolved server to {addr}");
    crate::dht::write_cache(id, addr);
    addr.to_string()
}

/// One dialable server profile: address (`"dht"` or `host:port`), the secrets
/// that authenticate it, the discovery credential a `"dht"` address resolves
/// under, and the transport policy.
#[derive(Clone)]
pub struct ServerTarget {
    pub name: String,
    pub addr: String,
    pub secret: String,
    pub credential: String,
    /// The credential the server's DHT record is keyed by; required when
    /// `addr` is `"dht"`, unused otherwise.
    pub discovery: Option<String>,
    pub transport: Transport,
}

/// The selectable server profiles, shared between the admin dispatcher (which
/// resolves, appends, and removes them) and snapshot views. Lock-only, like
/// [`SharedForwards`]: no holder ever awaits with the lock taken.
#[derive(Clone)]
pub struct SharedServers {
    inner: Arc<std::sync::Mutex<Vec<ServerTarget>>>,
}

impl SharedServers {
    pub(crate) fn new(servers: Vec<ServerTarget>) -> Self {
        SharedServers {
            inner: Arc::new(std::sync::Mutex::new(servers)),
        }
    }

    /// The named profile, cloned out so the caller holds no lock.
    pub(crate) fn get(&self, name: &str) -> Option<ServerTarget> {
        self.inner
            .lock()
            .unwrap()
            .iter()
            .find(|s| s.name == name)
            .cloned()
    }

    /// Append a profile; `false` (and no change) when the name is taken.
    pub(crate) fn add(&self, target: ServerTarget) -> bool {
        let mut list = self.inner.lock().unwrap();
        if list.iter().any(|s| s.name == target.name) {
            return false;
        }
        list.push(target);
        true
    }

    /// Remove the named profile; `false` when no such profile exists.
    pub(crate) fn remove(&self, name: &str) -> bool {
        let mut list = self.inner.lock().unwrap();
        let before = list.len();
        list.retain(|s| s.name != name);
        list.len() != before
    }

    /// The name of the profile whose discovery credential decodes to `secret`,
    /// if any. Decoded comparison, so case differences in the stored hex do
    /// not hide a match.
    pub(crate) fn discovery_owner(&self, secret: &[u8; 32]) -> Option<String> {
        self.inner.lock().unwrap().iter().find_map(|s| {
            let discovery = crate::secret::decode(s.discovery.as_deref()?).ok()?;
            (discovery == *secret).then(|| s.name.clone())
        })
    }

    /// Whether a profile with exactly these fields is configured.
    fn contains(
        &self,
        name: &str,
        addr: &str,
        secret: &str,
        credential: &str,
        discovery: Option<&str>,
    ) -> bool {
        self.inner.lock().unwrap().iter().any(|s| {
            s.name == name
                && s.addr == addr
                && s.secret == secret
                && s.credential == credential
                && s.discovery.as_deref() == discovery
        })
    }

    /// Snapshot view: config fields only, the per-server secret stays behind.
    pub(crate) fn entries(&self) -> Vec<ClientServerEntry> {
        self.inner
            .lock()
            .unwrap()
            .iter()
            .map(|s| ClientServerEntry {
                name: s.name.clone(),
                addr: s.addr.clone(),
                transport: s.transport,
            })
            .collect()
    }
}

/// Per-server dial state: the derived PSK and the discovery, whose DHT
/// identity carries the resolver cache.
struct DialState {
    psk: [u8; 32],
    credential_psk: [u8; 32],
    discovery: Discovery,
}

/// Dial state kept across switches, keyed by the whole profile, including its
/// network and client credentials. Returning to an unchanged profile reuses its
/// PSK and discovery, while a remove-then-add under the same name with a new
/// secret or address derives fresh state instead of hitting a stale memo.
/// `prune` drops entries for removed profiles, so the memo stays bounded by the
/// configured set.
#[derive(Default)]
struct DialMemo(HashMap<(String, String, String, String, Option<String>), DialState>);

impl DialMemo {
    /// Drop entries whose profile is gone, keeping the active target's, so
    /// remove/add cycles cannot grow the memo past the configured set.
    #[inline(never)]
    fn prune(&mut self, servers: &SharedServers, active: &ServerTarget) {
        self.0
            .retain(|(name, addr, secret, credential, discovery), _| {
                (*name == active.name
                    && *addr == active.addr
                    && *secret == active.secret
                    && *credential == active.credential
                    && *discovery == active.discovery)
                    || servers.contains(name, addr, secret, credential, discovery.as_deref())
            });
    }

    #[inline(never)]
    fn state(&mut self, target: &ServerTarget) -> Result<&mut DialState> {
        let key = (
            target.name.clone(),
            target.addr.clone(),
            target.secret.clone(),
            target.credential.clone(),
            target.discovery.clone(),
        );
        match self.0.entry(key) {
            crate::map::Entry::Occupied(e) => Ok(e.into_mut()),
            crate::map::Entry::Vacant(e) => Ok(e.insert(DialState {
                psk: crate::noise::derive_psk(&target.secret),
                credential_psk: crate::noise::derive_psk(&target.credential),
                discovery: Discovery::new(&target.addr, target.discovery.as_deref())?,
            })),
        }
    }
}

/// L3 tunnel shape as the client carries it between bringups. The address is
/// resolved against the active server's secret each time the device opens, so
/// a server switch moves the device onto the new server's subnet unless the
/// operator pinned an explicit address.
#[derive(Clone)]
pub struct ClientTun {
    pub name: String,
    pub mtu: usize,
    /// Explicitly configured `addr/prefix`, or `None` to derive the client
    /// `.2` on the active secret's `/24` at bringup.
    pub address: Option<(Ipv4Addr, u8)>,
    /// Route the host's IPv4 traffic through the tunnel: pin the server over
    /// the uplink and point `0.0.0.0/1`/`128.0.0.0/1` at the device while
    /// the tun profile is active.
    pub exit: bool,
    /// Exit with no fallback: every original default route is deleted and
    /// IPv6 goes to loopback while the routes are up, both undone on clean
    /// teardown.
    pub exit_strict: bool,
}

impl ClientTun {
    /// The concrete device config for a bringup against `secret`'s server.
    #[cfg(any(test, target_os = "linux"))]
    #[inline(never)]
    fn resolve(&self, secret: &str) -> crate::tap::TunConfig {
        let (addr, prefix_len) = self.address.unwrap_or_else(|| {
            let base = crate::identity::derive_tun_subnet(secret);
            (Ipv4Addr::new(base[0], base[1], base[2], 2), 24)
        });
        crate::tap::TunConfig {
            name: self.name.clone(),
            mtu: self.mtu,
            addr,
            prefix_len,
        }
    }
}

/// Which OS device a `RunMode::Device` body opens.
#[derive(Clone)]
pub enum DeviceConfig {
    Tap(TapConfig),
    Tun(ClientTun),
}

/// The session body the reconnect loop runs for the active profile: exactly
/// one at any instant, or none in `Idle`, where only the admin socket is up.
#[derive(Clone)]
pub enum RunMode {
    Idle,
    Forwards,
    Device(DeviceConfig),
    /// One named pppoe session; carries its resolved config so bringup needs
    /// no lookup.
    Pppoe {
        name: String,
        config: Arc<PppoeRunConfig>,
    },
    /// Parked by `Disconnect`: nothing is dialed until `Connect`. Runtime-only;
    /// boot never derives it and it is never persisted.
    Offline,
}

/// The session body the declared forward set selects: `Forwards` when any
/// forward is declared (enabled or not), else `fallback`. Boot, `Connect`,
/// and `StopSession` all derive through here at use, so the body each
/// installs tracks runtime forward edits.
#[inline(never)]
pub(crate) fn derive_mode(forwards: &SharedForwards, fallback: &RunMode) -> RunMode {
    if forwards.any_declared() {
        RunMode::Forwards
    } else {
        fallback.clone()
    }
}

/// The peer slots a `[tun]` and a `[peer]` record declare: one consumer for a
/// `[tun]` naming the peer to exit through, and one provider per bit `[peer]`
/// sets. Boot derives the whole set from the config file and the admin socket
/// derives an attaching slot from the record it is about to save, so a
/// persisted mutation parses back to the slot it attached.
pub fn peer_slots(tun: Option<&CfgTun>, peer: Option<&CfgPeer>) -> Result<Vec<PeerSlotSpec>> {
    let mut slots = Vec::new();
    if let Some(tun) = tun {
        if let Some(peer_id) = &tun.exit_via {
            slots.push(PeerSlotSpec::Consumer {
                peer_id: peer_id.clone(),
                want: crate::proto::PROVIDES_EXIT,
                adapter: Some(ConsumerAdapter::Exit(ExitVia {
                    device: tun
                        .dev
                        .clone()
                        .unwrap_or_else(|| DEFAULT_TUN_NAME.to_string()),
                    mtu: DEFAULT_TAP_MTU,
                    exit: tun.exit,
                    exit_strict: tun.exit_strict,
                })),
            });
        }
    }
    if let Some(peer) = peer {
        let allow = peer.allow_identities()?;
        if peer.exit {
            // Masquerading onto the tun the pair rides would send the
            // consumer's traffic back into the tunnel carrying it.
            if peer.exit_iface.as_deref() == Some(DEFAULT_PEER_EXIT_NAME) {
                return Err(format!(
                    "[peer] exit_iface cannot be the exit provider's own tun {DEFAULT_PEER_EXIT_NAME}"
                )
                .into());
            }
            slots.push(PeerSlotSpec::Provider {
                provides: crate::proto::PROVIDES_EXIT,
                adapter: Some(ProviderAdapter::Exit(PeerExit {
                    device: DEFAULT_PEER_EXIT_NAME.to_string(),
                    mtu: DEFAULT_TAP_MTU,
                    iface: peer.exit_iface.clone(),
                })),
                allow: allow.clone(),
            });
        }
        if let Some(bridge) = &peer.segment {
            // The tap joins the named bridge, and a device cannot join itself.
            if bridge == DEFAULT_PEER_SEGMENT_NAME {
                return Err(format!(
                    "[peer] segment cannot be the segment provider's own tap {DEFAULT_PEER_SEGMENT_NAME}"
                )
                .into());
            }
            slots.push(PeerSlotSpec::Provider {
                provides: crate::proto::PROVIDES_SEGMENT,
                adapter: Some(ProviderAdapter::Segment(PeerSegment {
                    device: DEFAULT_PEER_SEGMENT_NAME.to_string(),
                    mtu: DEFAULT_TAP_MTU,
                    bridge: bridge.clone(),
                })),
                allow,
            });
        }
    }
    Ok(slots)
}

/// An exclusive resource a slot holds while it runs: one OS network device by
/// name, or the host's default routing. Two slots naming one interface is the
/// conflict whichever slots they are, and at most one slot programs the host's
/// defaults.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Claim {
    Device(String),
    DefaultRoute,
}

impl Claim {
    /// How a refusal names the contended resource.
    fn describe(&self) -> String {
        match self {
            Claim::Device(name) => format!("device `{name}`"),
            Claim::DefaultRoute => "the default route".to_string(),
        }
    }
}

/// What the peer slots hold and which slot holds each. One server-slot body
/// runs at a time, so an incoming body is admitted against these alone.
#[derive(Default, Debug)]
struct SlotClaims(Vec<(Claim, String)>);

impl SlotClaims {
    /// The claims of a configured peer slot set, refusing a set that contends
    /// with itself.
    fn new(peers: Vec<(Claim, String)>) -> std::result::Result<Self, String> {
        for (i, (claim, holder)) in peers.iter().enumerate() {
            if let Some((_, first)) = peers[..i].iter().find(|(c, _)| c == claim) {
                return Err(format!(
                    "{} is claimed by both {first} and {holder}",
                    claim.describe()
                ));
            }
        }
        Ok(SlotClaims(peers))
    }

    /// Admit incoming claims against the ones held here, refusing a contended
    /// resource and naming both holders. A session body is admitted against
    /// the peer slots' claims and an attaching slot against the body's, and
    /// either way what is already running is left alone.
    fn admit(&self, incoming: &[(Claim, String)]) -> std::result::Result<(), String> {
        for (claim, holder) in incoming {
            if let Some((_, first)) = self.0.iter().find(|(c, _)| c == claim) {
                return Err(format!(
                    "{} is claimed by {first}, so {holder} cannot open it",
                    claim.describe()
                ));
            }
        }
        Ok(())
    }
}

/// The claims a configured peer slot set holds, in declaration order.
fn peer_claims(slots: &[PeerSlot]) -> Vec<(Claim, String)> {
    let mut out = Vec::new();
    for spec in slots.iter().map(|slot| &slot.spec) {
        let holder = spec.label();
        for dev in spec.devices() {
            out.push((Claim::Device(dev.to_string()), holder.clone()));
        }
        if spec.default_route() {
            out.push((Claim::DefaultRoute, holder));
        }
    }
    out
}

/// Refuse a slot set whose identities collide or that no snapshot can name. A
/// consumer is identified by the peer and capability its `PeerConnect` carries
/// and a provider by its capability alone, and those are the keys inbound
/// frames fan out by, so a duplicate is unroutable rather than merely
/// redundant. A capability is one bit: a provider announcing any other number
/// of them encodes a want byte the client snapshot cannot decode, which costs
/// the admin socket every view rather than this one slot.
fn check_slot_identities(slots: &[PeerSlot]) -> std::result::Result<(), String> {
    for (i, slot) in slots.iter().enumerate() {
        let spec = &slot.spec;
        if spec.consumer_key().is_none() && spec.provides().count_ones() != 1 {
            return Err(format!(
                "a peer provider serves one capability; this one announces {}",
                spec.provides().count_ones()
            ));
        }
        let clash = slots[..i].iter().map(|held| &held.spec).any(|other| {
            match (spec.consumer_key(), other.consumer_key()) {
                (Some(a), Some(b)) => a == b,
                (None, None) => spec.provides() == other.provides(),
                _ => false,
            }
        });
        if clash {
            return Err(format!("{} is configured twice", spec.label()));
        }
    }
    Ok(())
}

impl RunMode {
    /// What the server slot claims while this body runs. Forwards claim
    /// nothing; a device body claims its interface, and the bodies that
    /// program the host's defaults claim the route as well.
    fn claims(&self) -> Vec<(Claim, String)> {
        let holder = "the server session body".to_string();
        match self {
            RunMode::Idle | RunMode::Forwards | RunMode::Offline => Vec::new(),
            RunMode::Device(DeviceConfig::Tun(cfg)) => {
                let mut out = vec![(Claim::Device(cfg.name.clone()), holder.clone())];
                if cfg.exit {
                    out.push((Claim::DefaultRoute, holder));
                }
                out
            }
            RunMode::Device(DeviceConfig::Tap(cfg)) => {
                let mut out = vec![(Claim::Device(cfg.name.clone()), holder.clone())];
                if let Some(nic) = &cfg.bridge {
                    out.push((Claim::Device(nic.clone()), holder));
                }
                out
            }
            RunMode::Pppoe { config, .. } => {
                let mut out = vec![(Claim::Device(config.tun_name.clone()), holder.clone())];
                if config.default_route {
                    out.push((Claim::DefaultRoute, holder));
                }
                out
            }
        }
    }

    pub fn session_mode(&self) -> SessionMode {
        match self {
            RunMode::Idle => SessionMode::Idle,
            RunMode::Forwards => SessionMode::Forwards,
            RunMode::Device(_) => SessionMode::Device,
            RunMode::Pppoe { .. } => SessionMode::Pppoe,
            RunMode::Offline => SessionMode::Offline,
        }
    }
}

/// The server and session body the reconnect loop should be running, shared
/// between the loop and whoever drives a switch. Also holds the cancel scoped
/// to the profile currently up: every mutator fires that cancel; the loop
/// installs a fresh one each time it brings a profile up.
#[derive(Clone)]
pub struct ActiveTarget {
    state: Arc<std::sync::Mutex<ActiveState>>,
}

struct ActiveState {
    target: ServerTarget,
    mode: RunMode,
    // Fired with notify_one, which hands out exactly one permit. The
    // run_switchable loop must stay the sole waiter on this Notify: a second
    // waiter could consume the permit, the loop would never see the cancel,
    // and it would redial the old target, silently dropping the switch.
    cancel: Arc<Notify>,
    // The peer slots the loop runs beside the session body, each with the cell
    // its loop reports through. Held here because attaching one is admitted
    // against the body under this lock and started by the same cancel a body
    // swap fires.
    peers: Vec<PeerSlot>,
    // Read under the same lock that swaps the body, so a mutation installing a
    // device body is answered as a refusal before anything is torn down.
    claims: SlotClaims,
}

impl ActiveTarget {
    #[inline(never)]
    pub fn new(target: ServerTarget) -> Self {
        ActiveTarget {
            state: Arc::new(std::sync::Mutex::new(ActiveState {
                target,
                mode: RunMode::Idle,
                cancel: Arc::new(Notify::new()),
                peers: Vec::new(),
                claims: SlotClaims::default(),
            })),
        }
    }

    fn normalize_secret(&self) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        state.target.secret = crate::secret::normalize(&state.target.secret)?;
        state.target.credential = crate::secret::normalize(&state.target.credential)?;
        if let Some(discovery) = &state.target.discovery {
            state.target.discovery = Some(crate::secret::normalize(discovery)?);
        }
        Ok(())
    }

    /// Install a session body with no peer slots to admit it against.
    #[cfg(test)]
    fn init_mode(&self, mode: RunMode) {
        self.state.lock().unwrap().mode = mode;
    }

    /// Install the configured peer slots and the boot-derived session body.
    /// Every slot's interface is named in config, so the whole set is decidable
    /// before anything opens and a conflicting file is refused here.
    fn init_slots(
        &self,
        peers: Vec<PeerSlotSpec>,
        mode: RunMode,
    ) -> std::result::Result<(), String> {
        let peers: Vec<PeerSlot> = peers.into_iter().map(PeerSlot::new).collect();
        let mut s = self.state.lock().unwrap();
        check_slot_identities(&peers)?;
        s.claims = SlotClaims::new(peer_claims(&peers))?;
        s.claims.admit(&mode.claims())?;
        s.peers = peers;
        s.mode = mode;
        Ok(())
    }

    /// Add a peer slot at runtime, admitted against the slots already running,
    /// the session body in place, and the body `boot` derives, and started by
    /// the cancel this fires: the provider bits ride `ClientHello`, so a slot
    /// set that changed needs the control session to come back under it. The
    /// boot body is admitted against as well because a parked, idle, or
    /// forwards body claims nothing while the boot one still opens its device
    /// at the next start, and an accepted attach is persisted. A refused attach
    /// changes nothing.
    #[inline(never)]
    pub fn attach_peer(
        &self,
        spec: PeerSlotSpec,
        boot: &RunMode,
    ) -> std::result::Result<(), String> {
        let slot = PeerSlot::new(spec);
        let incoming = peer_claims(std::slice::from_ref(&slot));
        let mut s = self.state.lock().unwrap();
        // One slot per identity: a provider by the capability it announces, a
        // consumer by the client's one `[tun]` table, whose device, exit, and
        // strict keys a second consumer would overwrite whatever peer it names.
        let held = s.peers.iter().map(|held| &held.spec).find(|held| {
            match (held.consumer_key(), slot.spec.consumer_key()) {
                (Some(_), Some(_)) => true,
                (None, None) => held.provides() == slot.spec.provides(),
                _ => false,
            }
        });
        if let Some(held) = held {
            return Err(format!(
                "this client already has {}; detach it first",
                held.label()
            ));
        }
        let mut peers = s.peers.clone();
        peers.push(slot);
        let claims = SlotClaims::new(peer_claims(&peers))?;
        SlotClaims(s.mode.claims()).admit(&incoming)?;
        let at_boot: Vec<_> = boot
            .claims()
            .into_iter()
            .map(|(claim, _)| (claim, "the server session body at boot".to_string()))
            .collect();
        SlotClaims(at_boot).admit(&incoming)?;
        s.claims = claims;
        s.peers = peers;
        s.cancel.notify_one();
        Ok(())
    }

    /// Remove the peer slot `peer_id` and `want` name, firing the cancel that
    /// tears it down; `false` (and no cancel) when no slot answers to them.
    #[inline(never)]
    pub fn detach_peer(&self, peer_id: &str, want: u8) -> bool {
        let mut s = self.state.lock().unwrap();
        let before = s.peers.len();
        s.peers.retain(|slot| !slot.spec.is_named_by(peer_id, want));
        if s.peers.len() == before {
            return false;
        }
        // What is left is a subset of an admitted set, so it cannot contend.
        s.claims = SlotClaims(peer_claims(&s.peers));
        s.cancel.notify_one();
        true
    }

    /// Retarget the client: replace the shared target and fire the current
    /// profile's cancel, preserving the session body. The loop aborts the
    /// in-flight session task, awaits its teardown, and brings the same body up
    /// against the new target; the brief link drop is inherent to the
    /// teardown-then-bringup.
    #[inline(never)]
    pub fn switch(&self, target: ServerTarget) {
        let mut s = self.state.lock().unwrap();
        s.target = target;
        s.cancel.notify_one();
    }

    /// Replace the session body and fire the cancel: the loop tears the
    /// running body down and brings the new one up against the same target. A
    /// body whose device or default route a peer slot holds is refused and
    /// nothing is torn down.
    #[inline(never)]
    pub fn set_mode(&self, mode: RunMode) -> std::result::Result<(), String> {
        let mut s = self.state.lock().unwrap();
        s.claims.admit(&mode.claims())?;
        s.mode = mode;
        s.cancel.notify_one();
        Ok(())
    }

    /// Park the client offline: replace the session body with the offline
    /// park and fire the cancel so the loop tears the running body down.
    /// `false` (and no cancel) when already offline.
    #[inline(never)]
    pub fn disconnect(&self) -> bool {
        let mut s = self.state.lock().unwrap();
        if matches!(s.mode, RunMode::Offline) {
            return false;
        }
        s.mode = RunMode::Offline;
        s.cancel.notify_one();
        true
    }

    /// Leave the park and install `boot`, retargeting first when `target` is
    /// set. `Ok(false)` (and no change) while a session body is up: connecting
    /// is the park's exit, never a retarget of a live session.
    #[inline(never)]
    pub fn connect(
        &self,
        target: Option<ServerTarget>,
        boot: RunMode,
    ) -> std::result::Result<bool, String> {
        let mut s = self.state.lock().unwrap();
        if !matches!(s.mode, RunMode::Idle | RunMode::Offline) {
            return Ok(false);
        }
        s.claims.admit(&boot.claims())?;
        if let Some(t) = target {
            s.target = t;
        }
        s.mode = boot;
        s.cancel.notify_one();
        Ok(true)
    }

    /// Stop the named pppoe session, falling back to `base`. Fires the cancel
    /// only when that session is the active body; returns whether it did.
    #[inline(never)]
    pub fn stop_pppoe(&self, name: &str, base: RunMode) -> bool {
        let mut s = self.state.lock().unwrap();
        match &s.mode {
            RunMode::Pppoe { name: active, .. } if active == name => {
                s.mode = base;
                s.cancel.notify_one();
                true
            }
            _ => false,
        }
    }

    /// Apply an added forward to the running body. An idle client promotes to
    /// the forwards body and fires the cancel: its boot derivation now says
    /// `Forwards`, and a client that accepted the add must serve it rather
    /// than sit silent until a reconnect. A live forwards body is kicked so
    /// the redial re-announces the new entry. Any other body, the offline
    /// park included, is left untouched; the forward lands at the next
    /// forwards bringup.
    #[inline(never)]
    pub fn serve_forwards(&self) {
        let mut s = self.state.lock().unwrap();
        match s.mode {
            RunMode::Idle => {
                s.mode = RunMode::Forwards;
                s.cancel.notify_one();
            }
            RunMode::Forwards => s.cancel.notify_one(),
            _ => {}
        }
    }

    /// Redial the forwards session so the reconnect re-announces per-forward
    /// options. A no-op in any other mode: an option edit must not drop an
    /// unrelated pppoe or device body, and the next forwards bringup reads the
    /// updated set anyway.
    #[inline(never)]
    pub fn kick_if_forwards(&self) {
        let s = self.state.lock().unwrap();
        if matches!(s.mode, RunMode::Forwards) {
            s.cancel.notify_one();
        }
    }

    /// Snapshot the target, body, and peer slots to bring up and install a
    /// fresh cancel scoped to them. A mutation racing this call lands its
    /// permit on the fresh cancel, so a switch is never lost between profiles.
    #[inline(never)]
    fn begin(&self) -> (ServerTarget, RunMode, Arc<Notify>, Vec<PeerSlot>) {
        let mut s = self.state.lock().unwrap();
        s.cancel = Arc::new(Notify::new());
        (
            s.target.clone(),
            s.mode.clone(),
            s.cancel.clone(),
            s.peers.clone(),
        )
    }

    /// Name of the profile the reconnect loop is running (or about to bring
    /// up), its session mode, and the live pppoe session's name (empty in any
    /// other mode). Read-only: takes the lock briefly and never touches the
    /// cancel.
    #[inline(never)]
    pub fn admin_view(&self) -> (String, SessionMode, String) {
        let s = self.state.lock().unwrap();
        let session = match &s.mode {
            RunMode::Pppoe { name, .. } => name.clone(),
            _ => String::new(),
        };
        (s.target.name.clone(), s.mode.session_mode(), session)
    }

    /// The configured peer slots as the admin snapshot reports them, each with
    /// what its own loop last wrote. Read-only, like `admin_view`.
    #[inline(never)]
    pub fn peer_view(&self) -> Vec<ClientPeerSlotEntry> {
        let s = self.state.lock().unwrap();
        s.peers.iter().map(PeerSlot::entry).collect()
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn run(
    server: String,
    secret: String,
    credential: String,
    discovery: Option<String>,
    tcp: Vec<Forward>,
    udp: Vec<Forward>,
    transport: Transport,
    tap: Option<TapConfig>,
    tun: Option<ClientTun>,
    pppoe: Option<PppoeRunConfig>,
    id: ClientId,
    control: Option<ControlPath>,
) -> Result<()> {
    let (active, settings) = direct(
        server, secret, credential, discovery, tcp, udp, transport, tap, tun, pppoe, id, control,
    );
    run_switchable(active, settings).await
}

/// The active target and settings a command-line client runs from.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub fn direct(
    server: String,
    secret: String,
    credential: String,
    discovery: Option<String>,
    tcp: Vec<Forward>,
    udp: Vec<Forward>,
    transport: Transport,
    tap: Option<TapConfig>,
    tun: Option<ClientTun>,
    pppoe: Option<PppoeRunConfig>,
    id: ClientId,
    control: Option<ControlPath>,
) -> (ActiveTarget, ClientSettings) {
    let target = ServerTarget {
        name: server.clone(),
        addr: server,
        secret,
        credential,
        discovery,
        transport,
    };
    // A CLI-declared pppoe session gets a fixed handle so admin can name it.
    let autostart = pppoe.as_ref().map(|_| "cli".to_string());
    let settings = ClientSettings {
        servers: vec![target.clone()],
        tcp,
        udp,
        tap,
        tun,
        pppoe: pppoe
            .map(|config| PppoeSession {
                name: "cli".into(),
                config,
            })
            .into_iter()
            .collect(),
        autostart,
        id,
        peer_secret: None,
        control,
        config: None,
        peers: Vec::new(),
        peer_sessions: None,
    };
    (ActiveTarget::new(target), settings)
}

/// One named pppoe session the admin can spawn at runtime.
pub struct PppoeSession {
    pub name: String,
    pub config: PppoeRunConfig,
}

/// Everything `run_switchable` runs from besides the active target: the
/// selectable server profiles, the session bodies the client can run, and the
/// persistence target for admin mutations.
pub struct ClientSettings {
    /// Profiles `SelectServer` may switch to. The boot profile is the one the
    /// caller put into the `ActiveTarget`.
    pub servers: Vec<ServerTarget>,
    pub tcp: Vec<Forward>,
    pub udp: Vec<Forward>,
    pub tap: Option<TapConfig>,
    pub tun: Option<ClientTun>,
    /// Spawnable pppoe sessions, keyed by name.
    pub pppoe: Vec<PppoeSession>,
    /// Name of the pppoe session to boot when no forwards are declared.
    pub autostart: Option<String>,
    pub id: ClientId,
    /// The 64-hex static x25519 private key peer sessions authenticate with;
    /// required when `peers` is non-empty.
    pub peer_secret: Option<String>,
    pub control: Option<ControlPath>,
    /// Admin-mutation persistence: the config file and its parsed contents.
    /// `None` on a runtime-only client, whose mutations stay in memory.
    pub config: Option<(PathBuf, ClientConfig)>,
    /// The peer slots this client runs beside the server slot.
    pub peers: Vec<PeerSlotSpec>,
    /// Where a live peer slot hands its frames, or `None` while nothing rides
    /// a peer session.
    pub peer_sessions: SessionSink,
}

/// The concrete session body brought up for the active profile, holding what
/// the per-attempt task needs: the opened device for `Device`, the credentials
/// for `Pppoe`.
#[cfg(target_os = "linux")]
#[derive(Clone)]
enum Body {
    Forwards,
    Device(Arc<TapDevice>),
    Pppoe(Arc<PppoeRunConfig>),
}

/// Like `run`, but dialing whatever `active` currently points at and running
/// whatever session body it names. A switch or mode change tears the in-flight
/// session down and brings the next body up against the (possibly new) target,
/// with per-server backoff and UDP-health state starting fresh. When
/// `settings.control` is set and its path binds (see [`ControlPath::bind`] for
/// the failure policy), an admin socket serves snapshots and mutations for as
/// long as this future runs.
/// The reconnect loop, boxed: the caller holds one pointer instead of the
/// loop's whole state.
#[inline(never)]
pub fn run_switchable(
    active: ActiveTarget,
    settings: ClientSettings,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>> {
    boxed(switchable(active, settings))
}

/// What the reconnect loop runs from, resolved before the first dial.
struct Loop {
    client_id: String,
    peer_static: Option<[u8; 32]>,
    forwards: SharedForwards,
    peer_control: PeerControl,
    ppp: PppStatus,
    link: LinkCell,
    servers: SharedServers,
    peer_sessions: SessionSink,
    /// The admin socket's accept loop, aborted when the reconnect loop ends.
    _control: Option<AbortOnDrop>,
}

#[inline(never)]
fn prepare(active: &ActiveTarget, mut settings: ClientSettings) -> Result<Loop> {
    active.normalize_secret()?;
    for target in &mut settings.servers {
        target.secret = crate::secret::normalize(&target.secret)?;
        target.credential = crate::secret::normalize(&target.credential)?;
        if let Some(discovery) = &target.discovery {
            target.discovery = Some(crate::secret::normalize(discovery)?);
        }
    }
    let client_id = settings.id.resolve();
    let peer_static = settings
        .peer_secret
        .as_deref()
        .map(crate::secret::decode)
        .transpose()
        .map_err(|_| -> crate::Error {
            "client peer_secret must be 64 hexadecimal characters".into()
        })?;
    if !settings.peers.is_empty() && peer_static.is_none() {
        return Err("[client] peer_secret is required when peer sessions are configured".into());
    }
    if let Some(peer_static) = &peer_static {
        let known = |target: &ServerTarget| {
            crate::secret::decode(&target.secret).is_ok_and(|v| v == *peer_static)
                || crate::secret::decode(&target.credential).is_ok_and(|v| v == *peer_static)
                || target
                    .discovery
                    .as_deref()
                    .is_some_and(|d| crate::secret::decode(d).is_ok_and(|v| v == *peer_static))
        };
        if known(&active.state.lock().unwrap().target) || settings.servers.iter().any(known) {
            return Err(
                "client peer_secret must differ from every server secret and credential".into(),
            );
        }
        crate::elog!(
            "peer identity {}",
            crate::secret::encode(crate::noise::public_identity(peer_static))
        );
    }
    #[cfg(not(target_os = "linux"))]
    if settings.tap.is_some() || settings.tun.is_some() {
        return Err("L2/L3 tunnel modes (--tap/--tun) are only supported on Linux".into());
    }
    #[cfg(not(target_os = "linux"))]
    if !settings.pppoe.is_empty() {
        return Err("pppoe is only supported on Linux".into());
    }
    #[cfg(not(target_os = "linux"))]
    if let Some(spec) = settings.peers.iter().find(|s| !s.devices().is_empty()) {
        return Err(format!(
            "{} opens a network device, which is only supported on Linux",
            spec.label()
        )
        .into());
    }

    let ClientSettings {
        servers,
        tcp,
        udp,
        tap,
        tun,
        pppoe,
        autostart,
        control,
        config,
        peers,
        peer_sessions,
        ..
    } = settings;
    let forwards = SharedForwards::new(tcp, udp);
    // Held for the loop's lifetime: a pppoe attempt's datapath borrows the
    // credential bytes across the await, so every session's config must
    // outlive every attempt.
    let pppoe: Vec<(String, Arc<PppoeRunConfig>)> = pppoe
        .into_iter()
        .map(|p| (p.name, Arc::new(p.config)))
        .collect();
    let device = match (tun, tap) {
        (Some(cfg), _) => Some(DeviceConfig::Tun(cfg)),
        (None, Some(cfg)) => Some(DeviceConfig::Tap(cfg)),
        (None, None) => None,
    };

    // The boot chain minus its forwards arm, fixed for the loop's lifetime:
    // the autostart pppoe, else the device, else idle with only the admin
    // socket up. The boot body itself is derived from this plus the declared
    // forward set, through the same helper `Connect` and `StopSession` use.
    let fallback_mode = if let Some(name) = autostart {
        let config = pppoe
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, c)| c.clone())
            .ok_or_else(|| -> crate::Error {
                errf!("autostart pppoe `{name}` is not a configured session")
            })?;
        RunMode::Pppoe { name, config }
    } else if let Some(device) = device {
        RunMode::Device(device)
    } else {
        RunMode::Idle
    };
    active.init_slots(peers, derive_mode(&forwards, &fallback_mode))?;
    let peer_control = PeerControl::default();

    let ppp = PppStatus::default();
    // Written by this loop (park, dial, backoff) and by the session bodies
    // (connected); snapshots report it verbatim.
    let link = LinkCell::default();
    let servers = SharedServers::new(servers);

    // The admin socket lives exactly as long as this future: the guard aborts
    // the accept loop when the future is dropped, and dropping the listener
    // inside it removes the socket file.
    let listener = match control {
        Some(ctl) => ctl.bind()?,
        None => None,
    };
    let control = match listener {
        Some(listener) => {
            crate::elog!("admin socket at {}", listener.path().display());
            let state = ControlState {
                active: active.clone(),
                forwards: forwards.clone(),
                ppp: ppp.clone(),
                link: link.clone(),
                servers: servers.clone(),
                pppoe,
                fallback_mode,
                has_peer_secret: peer_static.is_some(),
                persist: config.map(|(path, cfg)| Persist::new(path, cfg)),
            };
            Some(AbortOnDrop(crate::spawn(listener.serve(state))))
        }
        None => None,
    };
    Ok(Loop {
        client_id,
        peer_static,
        forwards,
        peer_control,
        ppp,
        link,
        servers,
        peer_sessions,
        _control: control,
    })
}

async fn switchable(active: ActiveTarget, settings: ClientSettings) -> Result<()> {
    let Loop {
        client_id,
        peer_static,
        forwards,
        peer_control,
        ppp,
        link,
        servers,
        peer_sessions,
        _control,
    } = prepare(&active, settings)?;
    let mut dial = DialMemo::default();

    // One iteration per active profile/body; only a mutation moves to the
    // next one.
    loop {
        // Attaching or detaching a slot fires the same cancel a body swap
        // does, so each iteration runs the set the mutators left behind.
        let (target, mode, cancel, peers) = active.begin();
        // The union of the provider bits, or none at all when this client runs
        // no peer slot and announces nothing.
        let announce =
            (!peers.is_empty()).then(|| peers.iter().fold(0u8, |bits, s| bits | s.spec.provides()));
        if !matches!(mode, RunMode::Pppoe { .. }) {
            // Only a live pppoe body reports a phase.
            ppp.set(PppPhase::None);
        }
        // Idle and offline profiles run no session body; the admin socket
        // stays up and a mutation fires the cancel to bring the next body up.
        // An idle client with peer slots still dials: the body is what has
        // nothing to run, while the control session under it is what every
        // pairing goes through. The offline park keeps its whole-client
        // meaning, punched pairs included.
        let park = match mode {
            RunMode::Offline => true,
            RunMode::Idle => peers.is_empty(),
            _ => false,
        };
        if park {
            link.set(LinkStatus::Offline);
            cancel.notified().await;
            continue;
        }
        dial.prune(&servers, &target);
        let state = dial.state(&target)?;
        // TAP and TUN share the same device I/O and tunnel datapath; only the
        // open (L2 bridge vs L3 address) differs. Either becomes the single
        // bridge device. Opened per profile: the binding is iteration-local
        // and device release is synchronous in Drop, so the previous profile's
        // device is closed before this open runs.
        #[cfg(target_os = "linux")]
        let body = match &mode {
            RunMode::Device(DeviceConfig::Tun(cfg)) => {
                Body::Device(Arc::new(TapDevice::open_tun(&cfg.resolve(&target.secret))?))
            }
            RunMode::Device(DeviceConfig::Tap(cfg)) => {
                Body::Device(Arc::new(TapDevice::open(cfg)?))
            }
            RunMode::Pppoe { config, .. } => Body::Pppoe(config.clone()),
            RunMode::Forwards | RunMode::Idle | RunMode::Offline => Body::Forwards,
        };
        // Exit routes for a tun body that asked for them. The guard is filled
        // on the first successful dial preparation and held across redials, so
        // its lifetime matches the device: both drop when a switch or teardown
        // ends this iteration, routes first.
        #[cfg(target_os = "linux")]
        let exit_tun: Option<(String, bool)> = match &mode {
            RunMode::Device(DeviceConfig::Tun(cfg)) if cfg.exit => {
                Some((cfg.name.clone(), cfg.exit_strict))
            }
            _ => None,
        };
        #[cfg(target_os = "linux")]
        let mut exit_routes: Option<ExitRoutes> = None;

        // A slot's probe, relay leg, and punch all authenticate with the
        // active profile's credentials, so the slots live exactly as long as
        // this profile does and the switch below awaits them.
        // Pairing rides the control session the forwards body opens; a device
        // or pppoe body opens none, so the slots wait for a body that does.
        if !peers.is_empty() && !matches!(mode, RunMode::Forwards | RunMode::Idle) {
            crate::elog!(
                "the active tap/tun/pppoe session opens no control channel, so no peer session \
                 can pair; peer slots pair while this client runs forwards or sits idle"
            );
        }
        let peer_slots = peerslot::spawn(&peers, &target.secret, &peer_control, &peer_sessions);

        let mut udp_health = UdpHealth::default();
        let mut backoff = Backoff::default();
        // Last address we successfully resolved to. A transient DHT gap (the server
        // republishes on an interval) must not knock a working client offline, so an
        // empty or failed lookup falls back to this until the DHT yields a new value.
        let mut last_addr: Option<String> = None;

        loop {
            link.set(LinkStatus::Dialing);
            let resolved = tokio::select! {
                _ = cancel.notified() => break,
                r = boxed(state.discovery.resolve()) => r,
            };
            let addr = match resolved {
                Ok(a) => {
                    last_addr = Some(a.clone());
                    a
                }
                Err(e) => match &last_addr {
                    Some(a) => {
                        crate::elog!("server discovery failed: {e}; keeping last known server {a}");
                        a.clone()
                    }
                    None => {
                        crate::elog!("server discovery failed: {e}");
                        link.set(LinkStatus::Backoff);
                        if pause(&cancel, backoff.delay()).await {
                            break;
                        }
                        backoff.fail();
                        continue;
                    }
                },
            };
            // A failed exit-route bringup or pin assert keeps the dial from
            // running (traffic must not fall onto a half-programmed route
            // set) and backs off like a failed connect.
            #[cfg(target_os = "linux")]
            let addr = match &exit_tun {
                Some((tun_name, strict)) => {
                    match boxed(ensure_exit_routes(
                        &mut exit_routes,
                        &addr,
                        tun_name,
                        *strict,
                    ))
                    .await
                    {
                        Ok(target) => target,
                        Err(e) => {
                            crate::elog!("exit routes for {addr}: {e}");
                            link.set(LinkStatus::Backoff);
                            if pause(&cancel, backoff.delay()).await {
                                break;
                            }
                            backoff.fail();
                            continue;
                        }
                    }
                }
                None => addr,
            };
            // The forward maps are re-read per attempt, so an option edit made
            // while another body ran is live on the next forwards bringup.
            let (tcp, udp) = forwards.maps();
            let client = Arc::new(Client {
                server: addr,
                psk: state.psk,
                credential_psk: state.credential_psk,
                client_id: client_id.clone(),
                tcp,
                udp,
                transport: target.transport,
                peer_announce: announce,
                peer_static,
            });
            // Auto only: skip the UDP probe while a flap cooldown is active. Forced
            // Udp/Tcp ignore `try_udp` and keep their fixed path.
            let try_udp =
                target.transport != Transport::Auto || choose_udp(&udp_health, Instant::now());
            // The session body runs in its own task so a switch can abort it
            // mid-flight. The guard covers the other direction: a caller
            // dropping this future takes the session down with it instead of
            // detaching it (a detached pppoe session would keep the hijacked
            // default route and rewritten resolv.conf applied).
            let (result_tx, result_rx) = crate::sync::oneshot_channel();
            #[cfg(target_os = "linux")]
            let mut session_task = {
                let link = link.clone();
                let body = body.clone();
                let ppp = ppp.clone();
                let peer_control = peer_control.clone();
                AbortOnDrop(crate::spawn(async move {
                    let res = match body {
                        Body::Device(tap) => {
                            l2_session(client, L2::Device(tap), try_udp, link).await
                        }
                        Body::Pppoe(pp) => {
                            l2_session(client, L2::Pppoe(pp, ppp), try_udp, link).await
                        }
                        Body::Forwards => session(client, try_udp, link, peer_control).await,
                    };
                    let _ = result_tx.send(res);
                }))
            };
            #[cfg(not(target_os = "linux"))]
            let mut session_task = {
                let link = link.clone();
                let peer_control = peer_control.clone();
                AbortOnDrop(crate::spawn(async move {
                    let res = session(client, try_udp, link, peer_control).await;
                    let _ = result_tx.send(res);
                }))
            };
            let joined = tokio::select! {
                _ = cancel.notified() => None,
                r = &mut session_task.0 => Some(r),
            };
            let (result, outcome, established) = match joined {
                None => {
                    // Teardown half of the switch: abort the session and await its
                    // exit so every handle it holds (the device included) is gone
                    // before the next profile's bringup opens its own.
                    session_task.0.abort();
                    let _ = (&mut session_task.0).await;
                    break;
                }
                Some(Ok(())) => result_rx
                    .await
                    .expect("completed session task sent its outcome"),
                // The only aborts are the switch arm above (which takes the
                // None branch) and the guard's drop (which means this future is
                // gone), so a join error here is a panic in the session body;
                // surface it exactly as the inline await it replaced would have.
                Some(Err(e)) => std::panic::resume_unwind(e.into_panic()),
            };
            // The pppoe datapath stops writing its phase once the session task
            // exits; mark the link dead so snapshots during the redial backoff
            // do not keep serving the last live phase.
            if matches!(mode, RunMode::Pppoe { .. }) {
                ppp.set(PppPhase::Dead);
            }
            if target.transport == Transport::Auto && outcome != UdpOutcome::Skipped {
                record(
                    &mut udp_health,
                    outcome == UdpOutcome::Healthy,
                    Instant::now(),
                );
            }
            if let Err(e) = result {
                crate::elog!("connection lost: {e}");
                // Only a failure to establish against the cached address invalidates
                // it; a long-lived session dying from a transient blip keeps the cache
                // so the redial stays off the DHT. If the IP truly moved, the next
                // redial fails to establish and that clears it.
                if !established {
                    state.discovery.invalidate();
                }
            }
            // A cycle that brought the control channel up is a fresh start; one that
            // never established (down server, failed handshake) widens the redial gap.
            if established {
                backoff.reset();
            } else {
                backoff.fail();
            }
            link.set(LinkStatus::Backoff);
            if pause(&cancel, backoff.delay()).await {
                break;
            }
        }
        // A profile switch is a barrier: the incoming set claims what the
        // outgoing one holds, so every slot's teardown completes before the
        // next iteration admits anything.
        for mut slot in peer_slots {
            slot.0.abort();
            let _ = (&mut slot.0).await;
        }
    }
}

/// Sleep for `delay` unless `cancel` fires first; true when it did.
async fn pause(cancel: &Notify, delay: Duration) -> bool {
    tokio::select! {
        _ = cancel.notified() => true,
        _ = sleep(delay) => false,
    }
}

/// What rides an L2 channel once it is up: the bridge device, or the
/// in-process PPPoE client with the phase cell its datapath reports to.
#[cfg(target_os = "linux")]
enum L2 {
    Device(Arc<TapDevice>),
    Pppoe(Arc<PppoeRunConfig>, PppStatus),
}

#[cfg(target_os = "linux")]
impl L2 {
    fn label(&self) -> &'static str {
        match self {
            L2::Device(_) => "bridge",
            L2::Pppoe(..) => "pppoe",
        }
    }
}

/// Bring up an L2 body: UDP first for Auto/Udp, TCP otherwise or as fallback.
/// Mirrors `session`: returns the UDP verdict so the reconnect loop can damp
/// flapping in Auto mode. `l2_udp` runs the data loop inline, so its return
/// timing is the session lifetime used to judge health. The bridge body always
/// ends `Ok(())`; the pppoe body returns the datapath's result (a TUN open
/// failure or discovery death).
#[cfg(target_os = "linux")]
async fn l2_session(
    client: Arc<Client>,
    l2: L2,
    try_udp: bool,
    link: LinkCell,
) -> (Result<()>, UdpOutcome, bool) {
    let mode = client.transport;
    if mode == Transport::Tcp || (mode == Transport::Auto && !try_udp) {
        let (result, established) = l2_tcp(&client, &l2, &link).await;
        return (result, UdpOutcome::Skipped, established);
    }
    let started = Instant::now();
    match l2_udp(&client, &l2, &link).await {
        (Ok(()), established) => {
            let healthy = started.elapsed() >= UDP_MIN_HEALTHY;
            let outcome = if healthy {
                UdpOutcome::Healthy
            } else {
                UdpOutcome::Unhealthy
            };
            (Ok(()), outcome, established)
        }
        (Err(e), established) => {
            if mode == Transport::Udp {
                return (Err(e), UdpOutcome::Skipped, established);
            }
            // A short-lived l2_udp returns Err with the handshake never even
            // reached on some paths; treat any UDP failure here as a flap signal.
            crate::elog!("udp transport unavailable ({e}); falling back to tcp");
            let (result, tcp_established) = l2_tcp(&client, &l2, &link).await;
            (
                result,
                UdpOutcome::Unhealthy,
                established || tcp_established,
            )
        }
    }
}

/// Bind a local UDP socket, connect it to the server, start the KCP session, and
/// spawn the inbound RX pump. Shared by the control and bridge UDP paths.
async fn udp_connect(client: &Client) -> Result<(Arc<Session>, AbortOnDrop, Arc<Notify>)> {
    let socket = Arc::new(UdpSocket::bind(crate::sync::UNSPECIFIED_V4).await?);
    crate::kcp::fit_datagrams(&socket);
    let server: SocketAddr = client
        .server
        .parse()
        .map_err(|_| -> crate::Error { "server must be host:port for UDP".into() })?;
    socket.connect(server).await?;
    crate::admission::admit(&socket, server).await?;
    let sess = kcp_session(socket.clone(), server, 1);
    // A connected UDP socket whose peer black-holes never errors on recv, so this
    // pump must be aborted on teardown; the returned guard ties it to the caller's
    // connection scope and fires on both handshake-failure and control-death paths.
    // A peer that vanishes without closing (server restart) does surface an ICMP
    // port-unreachable as ConnectionRefused/ConnectionReset; firing `cancel` then
    // makes the owner tear down in seconds instead of waiting out CONTROL_TIMEOUT.
    let cancel = Arc::new(Notify::new());
    let pump = {
        let sess = sess.clone();
        let cancel = cancel.clone();
        crate::spawn(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                match socket.recv(&mut buf).await {
                    Ok(n) => {
                        route(&sess, &buf[..n]);
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::ConnectionRefused
                                | std::io::ErrorKind::ConnectionReset
                        ) =>
                    {
                        cancel.notify_one();
                        return;
                    }
                    Err(e) => {
                        crate::elog!("udp recv error: {e}");
                        sleep(RECV_ERROR_BACKOFF).await;
                    }
                }
            }
        })
    };
    Ok((sess, AbortOnDrop(pump), cancel))
}

/// Bound on datagrams queued from non-server sources on a probe socket. The
/// queue carries the punch handshake and, once the punch lands, the direct
/// session's own traffic, so it is sized to the KCP window. When it is full,
/// new datagrams are dropped so a flood cannot grow it.
const PROBE_PEER_QUEUE: usize = 256;

/// Resend cadence for the local-candidate frame. It rides the unreliable
/// dgram channel, where one lost copy would leave this party relay-only for
/// the pair's whole life, so it repeats until `PeerInfo` arrives; the server
/// ignores every copy after the first.
const LOCAL_CANDIDATE_RESEND: Duration = Duration::from_secs(2);

/// A live punch-probe socket and the candidates learned through it. The
/// socket stays wildcard-bound and unconnected, and the rx pump owns every
/// read on it: server datagrams feed the probe session, and datagrams from
/// any other source are queued for [`recv_peer`](Self::recv_peer), so a punch
/// consumer never races the pump. Dropping the value aborts the pump and
/// releases the socket, so it must outlive the punch that uses it.
pub struct ProbeSession {
    /// The socket to punch from.
    pub socket: Arc<UdpSocket>,
    /// This socket's public mapping as the server observed it.
    pub public: SocketAddr,
    /// The local candidate: the route-source address toward the server,
    /// paired with the socket's bound port.
    pub local: SocketAddr,
    peer_rx: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    resend: Option<AbortOnDrop>,
    _sess: Arc<Session>,
    _pump: AbortOnDrop,
}

impl ProbeSession {
    /// The next datagram the probe socket received from a non-server source,
    /// with the address it came from.
    pub async fn recv_peer(&mut self) -> Option<(SocketAddr, Vec<u8>)> {
        self.peer_rx.recv().await
    }

    /// Stop repeating this party's local candidate to the server. The repeats
    /// wait on the pair's `PeerInfo`; a punch stops them itself, so this is
    /// for a caller that abandons the pair without punching.
    pub fn stop_candidate_resend(&mut self) {
        self.resend = None;
    }
}

/// Run one candidate-discovery probe against the server's udp control port:
/// bind a fresh wildcard socket, handshake a setup conv carrying the
/// server-assigned `probe_id`, read this socket's public mapping from the
/// handshake reply, and report the local candidate as the first frame on the
/// authenticated session.
pub async fn probe_candidates(
    server: SocketAddr,
    credential_psk: &[u8; 32],
    (probe_id, probe_capability): (u64, crate::proto::Capability),
) -> Result<ProbeSession> {
    let socket = Arc::new(UdpSocket::bind(crate::sync::UNSPECIFIED_V4).await?);
    crate::kcp::fit_datagrams(&socket);
    // The route-source address toward the server: the wildcard-bound probe
    // socket reports 0.0.0.0 as its own address, so a throwaway connected
    // socket learns the ip the kernel picks for that route.
    let local = {
        let throwaway = UdpSocket::bind(crate::sync::UNSPECIFIED_V4).await?;
        throwaway.connect(server).await?;
        SocketAddr::new(throwaway.local_addr()?.ip(), socket.local_addr()?.port())
    };
    crate::admission::admit(&socket, server).await?;
    let sess = kcp_session(socket.clone(), server, 1);
    // The probe socket is never connected, so it can receive from the peer as
    // well as the server; the pump routes server datagrams into the session
    // and queues everything else for the punch.
    let (peer_tx, peer_rx) = mpsc::channel(PROBE_PEER_QUEUE);
    let pump = {
        let sess = sess.clone();
        let socket = socket.clone();
        AbortOnDrop(crate::spawn(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                match socket.recv_from(&mut buf).await {
                    Ok((n, src)) if src == server => {
                        route(&sess, &buf[..n]);
                    }
                    Ok((n, src)) => {
                        peer_tx.try_send((src, buf[..n].to_vec())).ok();
                    }
                    Err(e) => {
                        crate::elog!("probe recv error: {e}");
                        sleep(RECV_ERROR_BACKOFF).await;
                    }
                }
            }
        }))
    };
    let conv = (probe_id as u32) | SETUP_CONV_BIT;
    let stream = sess.open_conv_with(CLASS_SETUP, conv);
    let (noise, reply) = tokio_timeout(
        UDP_HANDSHAKE_TIMEOUT,
        client_handshake_stateless_claim_reply(stream, credential_psk, probe_id, &probe_capability),
    )
    .await
    .map_err(|_| -> crate::Error { "probe handshake timed out".into() })??;
    let public = decode_sockaddr(&reply)?;
    let mut tx = DgramTx::new(sess.send_tx(), conv, Arc::new(noise));
    let body = encode_sockaddr(local);
    tx.send(&body).await?;
    let resend = AbortOnDrop(crate::spawn(async move {
        loop {
            sleep(LOCAL_CANDIDATE_RESEND).await;
            if tx.send(&body).await.is_err() {
                break;
            }
        }
    }));
    Ok(ProbeSession {
        socket,
        public,
        local,
        peer_rx,
        resend: Some(resend),
        _sess: sess,
        _pump: pump,
    })
}

/// A relay leg on the datagram channel: the framed pipe the server splices to
/// the other party's leg, one inner frame per datagram. The guard holds the
/// session's tag registered for the leg's life.
pub struct RelayDgramLeg {
    pub rx: DgramRx,
    pub tx: DgramTx,
    guard: ConvGuard,
}

struct BridgeLease {
    client_id: String,
    capability: crate::proto::Capability,
    _task: AbortOnDrop,
}

/// Authorize the bridge client on its control channel and hold the channel
/// open. `cancel` fires when the server stops answering on it.
async fn bridge_lease(
    client_id: &str,
    mut r: crate::noise::NoiseReader,
    mut w: crate::noise::NoiseWriter,
    cancel: &Arc<Notify>,
) -> Result<BridgeLease> {
    w.send(
        &Msg::ClientHello {
            version: crate::identity::PROTO_VERSION,
            client_id: client_id.to_string(),
        }
        .encode(),
    )
    .await?;
    let frame = tokio_timeout(CONTROL_TIMEOUT, r.recv())
        .await
        .map_err(|_| -> crate::Error { "client authorization timed out".into() })??;
    let (client_id, bridge_capability) = match Msg::decode(frame)? {
        Msg::ClientHelloAck {
            client_id,
            bridge_capability,
        } => (client_id, bridge_capability),
        Msg::ClientHelloRefuse => return Err(CredentialInUse.into()),
        _ => return Err("server did not authorize the client session".into()),
    };
    let cancel = cancel.clone();
    let task = AbortOnDrop(crate::spawn(async move {
        hold_control(r, w, PING_INTERVAL).await;
        crate::elog!("control channel lost (link dead)");
        cancel.notify_one();
    }));
    Ok(BridgeLease {
        client_id,
        capability: bridge_capability,
        _task: task,
    })
}

impl RelayDgramLeg {
    /// Split into the two frame halves and the tag registration they need held
    /// for the leg's life.
    pub fn split(self) -> (DgramTx, DgramRx, ConvGuard) {
        (self.tx, self.rx, self.guard)
    }
}

/// Open this party's relay leg over the tcp transport: a fresh data connection
/// claiming the leg `id` a `PeerRelayOpen` carried, the same claim a forward
/// data channel makes. The server parks the leg until the other party's
/// arrives, then splices the two; each Noise record carries one inner frame.
pub async fn relay_leg_stream(
    server: &str,
    psk: &[u8; 32],
    id: u64,
    capability: crate::proto::Capability,
) -> Result<crate::noise::Noise> {
    claim_stream(
        server,
        None,
        psk,
        id,
        capability,
        "relay leg connect+handshake timed out",
    )
    .await
}

/// A data channel to the server claiming `id`: a fresh tcp connection, or a
/// kcp conv on `sess` when the control session runs over udp. The handshake
/// is bounded by `OPEN_HANDSHAKE_TIMEOUT` and `timed_out` names the failure.
async fn claim_stream(
    server: &str,
    sess: Option<&Session>,
    psk: &[u8; 32],
    id: u64,
    capability: crate::proto::Capability,
    timed_out: &'static str,
) -> Result<crate::noise::Noise> {
    let (nr, mut nw) = tokio_timeout(OPEN_HANDSHAKE_TIMEOUT, async {
        match sess {
            Some(sess) => {
                let (_conv, stream) = sess.open_conv(CLASS_KCP);
                client_handshake_remote(stream, psk, AuthRole::Client).await
            }
            None => {
                let sock = TcpStream::connect(server).await?;
                sock.set_nodelay(true).ok();
                client_handshake_remote(sock, psk, AuthRole::Client).await
            }
        }
    })
    .await
    .map_err(|_| -> crate::Error { timed_out.into() })??;
    nw.send(
        &Msg::Data {
            version: crate::identity::PROTO_VERSION,
            id,
            capability,
        }
        .encode(),
    )
    .await?;
    Ok((nr, nw))
}

/// Open this party's relay leg over the udp transport: a setup conv carrying
/// the leg `id`, then the datagram channel under the matching tag, following
/// the UDP-forward rule for both. One datagram carries one inner frame, so the
/// server's splice keeps frame boundaries against a stream leg.
pub async fn relay_leg_dgram(
    sess: &Session,
    credential_psk: &[u8; 32],
    id: u64,
    capability: crate::proto::Capability,
) -> Result<RelayDgramLeg> {
    claim_dgram(
        sess,
        credential_psk,
        id,
        capability,
        "relay leg handshake timed out",
    )
    .await
}

/// The datagram channel on `sess` claiming `id`: a setup conv carrying the
/// claim, then the channel under the matching tag. `timed_out` names a
/// handshake past `OPEN_HANDSHAKE_TIMEOUT`.
async fn claim_dgram(
    sess: &Session,
    credential_psk: &[u8; 32],
    id: u64,
    capability: crate::proto::Capability,
    timed_out: &'static str,
) -> Result<RelayDgramLeg> {
    let conv = (id as u32) | SETUP_CONV_BIT;
    let stream = sess.open_conv_with(CLASS_SETUP, conv);
    let noise = Arc::new(
        tokio_timeout(
            OPEN_HANDSHAKE_TIMEOUT,
            client_handshake_stateless_claim(stream, credential_psk, id, &capability),
        )
        .await
        .map_err(|_| -> crate::Error { timed_out.into() })??,
    );
    let (inbound, guard) = sess.register_dgram(conv);
    let tx = DgramTx::new(sess.send_tx(), conv, noise.clone());
    let rx = DgramRx::new(inbound, noise);
    Ok(RelayDgramLeg { rx, tx, guard })
}

/// An L2 channel up over the UDP transport, everything but the data loop.
#[cfg(target_os = "linux")]
struct UdpL2 {
    rx: DgramRx,
    tx: DgramTx,
    cancel: Arc<Notify>,
    lease: BridgeLease,
    _guard: ConvGuard,
    _pump: AbortOnDrop,
    _sess: Arc<Session>,
}

/// Connect the UDP transport, authorize the control channel, and claim the
/// bridge datagram channel. `cancel` fires when the RX pump sees the peer
/// vanish or the lease's control channel goes unanswered (server restart), so
/// the data loop tears down at once instead of stalling until the next
/// reconnect. The pump is aborted when the value drops (handshake failure or
/// teardown), so a reconnect cannot leave the old pump running.
#[cfg(target_os = "linux")]
async fn udp_l2(client: &Client, label: &str, link: &LinkCell) -> Result<UdpL2> {
    let (sess, pump, cancel) = udp_connect(client).await?;
    let (_control_conv, control_stream) = sess.open_conv(CLASS_KCP);
    let (control_r, control_w) = tokio_timeout(
        UDP_HANDSHAKE_TIMEOUT,
        client_handshake_remote(control_stream, &client.credential_psk, AuthRole::Client),
    )
    .await
    .map_err(|_| -> crate::Error { "udp control handshake timed out".into() })??;
    let lease = bridge_lease(&client.client_id, control_r, control_w, &cancel).await?;
    let stream = sess.open_conv_with(CLASS_SETUP, BRIDGE_CONV);
    let noise = tokio_timeout(
        UDP_HANDSHAKE_TIMEOUT,
        client_handshake_stateless_claim(
            stream,
            &client.credential_psk,
            BRIDGE_ID,
            &lease.capability,
        ),
    )
    .await
    .map_err(|_| -> crate::Error { "udp handshake timed out".into() })??;
    crate::elog!("{label} connected to {} over udp", client.server);
    link.set(LinkStatus::Connected);

    let noise = Arc::new(noise);
    let (inbound, guard) = sess.register_dgram(BRIDGE_CONV);
    let mut tx = DgramTx::new(sess.send_tx(), BRIDGE_CONV, noise.clone());
    let rx = DgramRx::new(inbound, noise);
    // Announce this client's label so the server's fleet view names the port.
    let _ = tx.send_name(&lease.client_id).await;
    Ok(UdpL2 {
        rx,
        tx,
        cancel,
        lease,
        _guard: guard,
        _pump: pump,
        _sess: sess,
    })
}

/// An L2 body over the UDP transport: frames ride the unreliable datagram
/// channel. The bool is whether the handshake established before the data loop
/// ran or failed, so the reconnect loop can tell a failed connect from an
/// established-then-dead session.
#[cfg(target_os = "linux")]
async fn l2_udp(client: &Client, l2: &L2, link: &LinkCell) -> (Result<()>, bool) {
    match l2 {
        L2::Device(tap) => {
            let up = match udp_l2(client, l2.label(), link).await {
                Ok(up) => up,
                Err(e) => return (Err(e), false),
            };
            boxed(bridge::tap_dgram(
                tap.clone(),
                up.rx,
                up.tx,
                up.cancel,
                &up.lease.client_id,
            ))
            .await;
            (Ok(()), true)
        }
        L2::Pppoe(pp, status) => {
            let dp = match build_datapath(pp) {
                Ok(dp) => dp,
                Err(e) => return (Err(e), false),
            };
            let up = match udp_l2(client, l2.label(), link).await {
                Ok(up) => up,
                Err(e) => return (Err(e), false),
            };
            // UDP requires a literal ip:port, so the configured server is the real peer.
            let server_ip = server_v4(&client.server);
            let result = crate::pppoe::tunnel::run(
                dp,
                bringup(server_ip, pp, status.clone()),
                crate::pppoe::tunnel::Wire::Dgram {
                    rx: up.rx,
                    tx: up.tx,
                    name: &up.lease.client_id,
                },
                up.cancel,
            )
            .await;
            (result, true)
        }
    }
}

/// An L2 channel up over the TCP fallback, everything but the data loop.
#[cfg(target_os = "linux")]
struct TcpL2 {
    nr: crate::noise::NoiseReader,
    nw: crate::noise::NoiseWriter,
    cancel: Arc<Notify>,
    /// The address the data connection reached.
    peer: Option<SocketAddr>,
    _lease: BridgeLease,
}

/// Connect the control and data connections over TCP and authorize the
/// client. The bool of the error is whether the data connection was up before
/// it failed.
#[cfg(target_os = "linux")]
async fn tcp_l2(
    client: &Client,
    label: &str,
    link: &LinkCell,
) -> std::result::Result<TcpL2, (crate::Error, bool)> {
    let cancel = Arc::new(Notify::new());
    let ((control_r, control_w), _peer) = connect_and_handshake(
        &client.server,
        &client.credential_psk,
        OPEN_HANDSHAKE_TIMEOUT,
    )
    .await
    .map_err(|e| (e, false))?;
    let lease = bridge_lease(&client.client_id, control_r, control_w, &cancel)
        .await
        .map_err(|e| (e, false))?;
    let ((nr, mut nw), peer) = connect_and_handshake(
        &client.server,
        &client.credential_psk,
        OPEN_HANDSHAKE_TIMEOUT,
    )
    .await
    .map_err(|e| (e, false))?;
    nw.send(
        &Msg::Data {
            version: crate::identity::PROTO_VERSION,
            id: BRIDGE_ID,
            capability: lease.capability,
        }
        .encode(),
    )
    .await
    .map_err(|e| (e, true))?;
    crate::elog!("{label} connected to {} over tcp", client.server);
    link.set(LinkStatus::Connected);
    Ok(TcpL2 {
        nr,
        nw,
        cancel,
        peer,
        _lease: lease,
    })
}

/// An L2 body over the TCP fallback: frames ride a reliable Noise stream. The
/// bool is whether the handshake established before the data loop ran.
#[cfg(target_os = "linux")]
async fn l2_tcp(client: &Client, l2: &L2, link: &LinkCell) -> (Result<()>, bool) {
    match l2 {
        L2::Device(tap) => {
            let up = match tcp_l2(client, l2.label(), link).await {
                Ok(up) => up,
                Err((e, established)) => return (Err(e), established),
            };
            boxed(bridge::tap_stream(tap.clone(), up.nr, up.nw, up.cancel)).await;
            (Ok(()), true)
        }
        L2::Pppoe(pp, status) => {
            let dp = match build_datapath(pp) {
                Ok(dp) => dp,
                Err(e) => return (Err(e), false),
            };
            let up = match tcp_l2(client, l2.label(), link).await {
                Ok(up) => up,
                Err((e, established)) => return (Err(e), established),
            };
            // Pin the IP the tunnel actually connected to (handles a hostname --server).
            let server_ip = up.peer.and_then(peer_v4);
            let result = crate::pppoe::tunnel::run(
                dp,
                bringup(server_ip, pp, status.clone()),
                crate::pppoe::tunnel::Wire::Stream {
                    nr: up.nr,
                    nw: up.nw,
                },
                up.cancel,
            )
            .await;
            (result, true)
        }
    }
}

/// Discovery resend budget for the in-process PPPoE client, expressed in
/// `NEGO_TICK` (1s) units: resend PADI/PADR after 3s of no progress, up to 5
/// attempts before declaring the line dead.
#[cfg(target_os = "linux")]
const PPPOE_RETRANSMIT_TICKS: u32 = 3;
#[cfg(target_os = "linux")]
const PPPOE_MAX_ATTEMPTS: u32 = 5;

/// Build a `PppoeDatapath` borrowing `pp`'s credential bytes. The caller holds
/// `pp` (an `Arc`) across the whole datapath run, so the borrow stays valid.
#[cfg(target_os = "linux")]
fn build_datapath(pp: &PppoeRunConfig) -> Result<crate::pppoe::datapath::PppoeDatapath<'_>> {
    let mut dp = crate::pppoe::datapath::PppoeDatapath::new(
        &pp.username,
        &pp.password,
        pp.service_name.clone(),
        pp.effective_mtu,
        PPPOE_RETRANSMIT_TICKS,
        PPPOE_MAX_ATTEMPTS,
    )
    .map_err(|e| -> crate::Error { e.into() })?;
    if let Some(c) = pp.clamp_mss {
        dp.set_clamp_mss(c);
    }
    dp.set_request_dns(pp.request_dns);
    Ok(dp)
}

/// The IPv4 half of a socket address, or `None` for IPv6. Used to target the
/// PPPoE WAN pin; an IPv6-reached control link cannot be stranded by a v4
/// default-route swap, so `None` correctly skips the pin there.
#[cfg(target_os = "linux")]
fn peer_v4(addr: SocketAddr) -> Option<std::net::Ipv4Addr> {
    match addr.ip() {
        std::net::IpAddr::V4(v4) => Some(v4),
        std::net::IpAddr::V6(_) => None,
    }
}

/// The server's IPv4 address parsed from a literal `host:port`. Valid for the UDP
/// path, where `--server` is already a resolved `ip:port`; the TCP path uses the
/// connected `peer_addr` instead so a hostname `--server` is still pinned.
#[cfg(target_os = "linux")]
fn server_v4(server: &str) -> Option<std::net::Ipv4Addr> {
    server.parse::<SocketAddr>().ok().and_then(peer_v4)
}

/// The server's IPv4 address for the exit pin: a literal `ip:port` parses
/// directly, a hostname is resolved and its first IPv4 answer taken. Exit
/// mode is IPv4-only, so a server with no IPv4 address is refused.
#[cfg(target_os = "linux")]
pub(crate) async fn exit_server_v4(addr: &str) -> Result<Ipv4Addr> {
    if let Some(ip) = server_v4(addr) {
        return Ok(ip);
    }
    let mut addrs = tokio::net::lookup_host(addr)
        .await
        .map_err(|e| -> crate::Error { errf!("resolving {addr}: {e}") })?;
    addrs
        .find_map(peer_v4)
        .ok_or_else(|| errf!("exit mode needs an IPv4 server address; {addr} has none"))
}

/// Program or refresh the exit routes ahead of a dial against `addr`, and
/// return the literal target the dial must use. The first call pins the
/// resolved server over the uplink and installs the half-defaults via
/// `tun_name` (in strict mode also the v6 halves and the deletion of
/// every default route, captured from the same table read as the pin); every
/// later call re-asserts the /32 pin, moving it when the resolved address
/// changed.
#[cfg(target_os = "linux")]
async fn ensure_exit_routes(
    guard: &mut Option<ExitRoutes>,
    addr: &str,
    tun_name: &str,
    strict: bool,
) -> Result<String> {
    let server = exit_server_v4(addr).await?;
    match guard {
        Some(g) => g.assert_pin(server)?,
        None => {
            let table = std::fs::read_to_string("/proc/net/route")
                .map_err(|e| -> crate::Error { errf!("reading /proc/net/route: {e}") })?;
            *guard = Some(ExitRoutes::bring_up_from_table(
                &table, tun_name, server, strict,
            )?);
        }
    }
    exit_dial_target(server, addr)
}

/// The exit-mode dial target: the pinned server address plus `addr`'s port.
/// One resolution feeds both the pin and the dial, so a round-robin or
/// dual-stack DNS answer cannot put the dial on an address the pin does not
/// cover.
#[cfg(target_os = "linux")]
fn exit_dial_target(server: Ipv4Addr, addr: &str) -> Result<String> {
    let (_, port) = addr
        .rsplit_once(':')
        .ok_or_else(|| -> crate::Error { errf!("no port in server address {addr}") })?;
    Ok(format!("{server}:{port}"))
}

#[cfg(target_os = "linux")]
fn bringup<'a>(
    server_ip: Option<std::net::Ipv4Addr>,
    pp: &'a PppoeRunConfig,
    status: PppStatus,
) -> crate::pppoe::tunnel::ZpppBringup<'a> {
    crate::pppoe::tunnel::ZpppBringup {
        tun_name: &pp.tun_name,
        mtu: pp.effective_mtu,
        ac_name: pp.ac_name.as_deref(),
        netcfg: crate::pppoe::netcfg::NetCfgOpts {
            default_route: pp.default_route,
            dns: pp.request_dns,
        },
        server_ip,
        status,
    }
}

/// Establish the control channel over UDP/KCP. Returns the session and the
/// handshaked control reader/writer, or an error to trigger TCP fallback.
async fn udp_session(
    client: Arc<Client>,
) -> Result<(Arc<Session>, AbortOnDrop, Arc<Notify>, crate::noise::Noise)> {
    // On handshake failure the `?` below drops `pump`, aborting the RX pump before
    // this scope returns Err; on success it is handed to the Link for the control
    // session's lifetime so control death aborts it too.
    let (sess, pump, cancel) = udp_connect(&client).await?;
    let (_conv, stream) = sess.open_conv(CLASS_KCP);
    let noise = tokio_timeout(
        UDP_HANDSHAKE_TIMEOUT,
        client_handshake_remote(stream, &client.credential_psk, AuthRole::Client),
    )
    .await
    .map_err(|_| -> crate::Error { "udp handshake timed out".into() })??;
    Ok((sess, pump, cancel, noise))
}

/// Establish the control connection and dispatch `Open` requests until it drops.
/// Returns the loop result, how UDP behaved this attempt (so the reconnect loop
/// can damp UDP flapping; Auto only, see `UdpHealth`), and whether the control
/// channel ever established (reaching `control_loop` means connect and handshake
/// both succeeded; a later death is not a failure to establish).
async fn session(
    client: Arc<Client>,
    try_udp: bool,
    link: LinkCell,
    peer: PeerControl,
) -> (Result<()>, UdpOutcome, bool) {
    let mode = client.transport;

    // Try UDP first for Auto/Udp (unless cooldown skipped it); fall back to TCP
    // for Auto/Tcp.
    let probe_udp = mode != Transport::Tcp && (mode == Transport::Udp || try_udp);
    let mut udp = UdpOutcome::Skipped;
    if probe_udp {
        match boxed(udp_session(client.clone())).await {
            Ok((sess, pump, cancel, (r, w))) => {
                crate::elog!("connected to {} over udp", client.server);
                link.set(LinkStatus::Connected);
                let started = Instant::now();
                let result = control_loop(client, Link::Udp(sess, pump, cancel), r, w, peer).await;
                if refused(&result) {
                    return (result, UdpOutcome::Skipped, false);
                }
                // Health is measured from when the UDP control channel came up
                // to when it returned; a short-lived UDP session is a flap.
                let outcome = if started.elapsed() >= UDP_MIN_HEALTHY {
                    UdpOutcome::Healthy
                } else {
                    UdpOutcome::Unhealthy
                };
                return (result, outcome, true);
            }
            Err(e) => {
                if mode == Transport::Udp {
                    // Forced UDP never falls back; a failed connect is just an error.
                    return (Err(e), UdpOutcome::Skipped, false);
                }
                // A failed UDP connect is itself a flap signal for the cooldown,
                // independent of how the TCP fallback session fares afterwards.
                crate::elog!("udp transport unavailable ({e}); falling back to tcp");
                udp = UdpOutcome::Unhealthy;
            }
        }
    }
    match tcp_control(client.clone()).await {
        Ok((r, w)) => {
            link.set(LinkStatus::Connected);
            let result = control_loop(client, Link::Tcp, r, w, peer).await;
            let established = !refused(&result);
            (result, udp, established)
        }
        Err(e) => (Err(e), udp, false),
    }
}

/// Whether the server refused the session because another client holds the
/// credential. The reconnect loop counts that as a failed connect.
fn refused(result: &Result<()>) -> bool {
    result.as_ref().is_err_and(|e| e.is::<CredentialInUse>())
}

/// Dial `addr`, disable Nagle, run the Noise handshake, and report the connected
/// peer address, bounding the whole connect-plus-handshake under `timeout`.
///
/// A path that black-holes mid-handshake (msg1 ACKed but msg2 never arrives on a
/// NAT remap, WAN re-dial, or silent firewall drop) would otherwise park on the
/// kernel read for the retransmit window (~15 min, or forever with keepalive off);
/// the timeout turns that into an Err so the caller can back off and redial in
/// seconds. The peer is the IP the socket actually reached (after DNS resolution of
/// a hostname `--server`), which is what the PPPoE WAN pin must target; a re-parse
/// of the config string misses the hostname case.
async fn connect_and_handshake(
    addr: &str,
    psk: &[u8; 32],
    timeout: Duration,
) -> Result<(crate::noise::Noise, Option<SocketAddr>)> {
    tokio_timeout(timeout, async {
        let sock = TcpStream::connect(addr)
            .await
            .map_err(|e| -> crate::Error { errf!("connecting to {addr}: {e}") })?;
        sock.set_nodelay(true).ok();
        let peer = sock.peer_addr().ok();
        let noise = client_handshake_remote(sock, psk, AuthRole::Client).await?;
        Ok((noise, peer))
    })
    .await
    .map_err(|_| -> crate::Error { errf!("tcp handshake to {addr} timed out") })?
}

/// Dial the TCP control connection and run the Noise handshake.
async fn tcp_control(client: Arc<Client>) -> Result<crate::noise::Noise> {
    let (noise, _peer) = connect_and_handshake(
        &client.server,
        &client.credential_psk,
        OPEN_HANDSHAKE_TIMEOUT,
    )
    .await?;
    crate::elog!("connected to {}", client.server);
    Ok(noise)
}

/// A control session's outbound side: the frame queue with the hello and
/// announces already on it, the ack flags, and the tasks that drain the
/// queue and report a missing ack.
struct ControlSetup {
    tx: mpsc::Sender<Vec<u8>>,
    ack: Arc<AtomicBool>,
    peer_ack: Arc<AtomicBool>,
    _writer: AbortOnDrop,
    _watchdog: Option<AbortOnDrop>,
    _peer_watchdog: Option<AbortOnDrop>,
}

#[inline(never)]
fn control_setup(client: &Client, mut w: crate::noise::NoiseWriter) -> ControlSetup {
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);
    tx.try_send(
        Msg::ClientHello {
            version: crate::identity::PROTO_VERSION,
            client_id: client.client_id.clone(),
        }
        .encode(),
    )
    .ok();
    // Announce per-forward options right after the hello, but only when at
    // least one forward carries a non-default option: an all-default client
    // stays byte-identical on the wire to older releases.
    let options = fwd_options(client);
    let ack = Arc::new(AtomicBool::new(false));
    if !options.is_empty() {
        tx.try_send(Msg::FwdOptions { entries: options }.encode())
            .ok();
    }
    // Peer support is announced once per control session, alongside the
    // forward options, carrying the union of the provider bits. The slots pair
    // through the session only once the ack comes back.
    let peer_ack = Arc::new(AtomicBool::new(false));
    if let (Some(provides), Some(peer_static)) = (client.peer_announce, &client.peer_static) {
        tx.try_send(
            Msg::PeerAnnounce {
                provides,
                identity: crate::noise::public_identity(peer_static),
            }
            .encode(),
        )
        .ok();
    }
    // Every task this session spawns is held through an AbortOnDrop guard, so
    // both a normal teardown and a server switch aborting the whole session
    // task reap them instead of leaving them running against a dead server.
    let writer = AbortOnDrop(crate::spawn(async move {
        while let Some(bytes) = rx.recv().await {
            if w.send(&bytes).await.is_err() {
                break;
            }
        }
    }));

    // Fail loud at setup for proxy-enabled forwards: they never fall back to a
    // headerless relay, so a server that does not ack the options (an older
    // release ignores the frame) leaves those ports refusing every connection.
    // Say so once, loudly, instead of letting each open fail quietly.
    let watchdog = {
        let mut proxied: Vec<u16> = client
            .tcp
            .iter()
            .filter(|(_, f)| f.proxy)
            .map(|(&p, _)| p)
            .collect();
        if proxied.is_empty() {
            None
        } else {
            proxied.sort_unstable();
            let ports = proxied
                .iter()
                .map(|p| format!(":{p}"))
                .collect::<Vec<_>>()
                .join(", ");
            Some(ack_watchdog(
                ack.clone(),
                format!(
                    "server did not acknowledge PROXY protocol support; tcp forward(s) {ports} \
                     will refuse connections rather than relay without the header; upgrade the \
                     server to a release that supports +proxy"
                ),
            ))
        }
    };

    // A server that does not answer the announce has no peer support, which
    // fails every peer slot for this control session. The next one announces
    // again and re-decides, so the verdict never outlives a server upgrade.
    let peer_watchdog = client.peer_announce.map(|_| {
        ack_watchdog(
            peer_ack.clone(),
            "server did not acknowledge peer support; no peer session can pair over \
             this control session; upgrade the server to a release that supports peers"
                .into(),
        )
    });

    ControlSetup {
        tx,
        ack,
        peer_ack,
        _writer: writer,
        _watchdog: watchdog,
        _peer_watchdog: peer_watchdog,
    }
}

/// Run the control loop over an established Noise control channel, dispatching
/// `Open` requests via `link` until the channel drops.
async fn control_loop(
    client: Arc<Client>,
    link: Link,
    mut r: crate::noise::NoiseReader,
    w: crate::noise::NoiseWriter,
    peer: PeerControl,
) -> Result<()> {
    let link = Arc::new(link);
    let cancel = match link.as_ref() {
        Link::Udp(_, _, cancel) => Some(cancel.clone()),
        Link::Tcp => None,
    };
    let ControlSetup {
        tx,
        ack,
        peer_ack,
        _writer,
        _watchdog,
        _peer_watchdog,
    } = control_setup(&client, w);
    // Filled when the ack arrives; dropping it at teardown bumps the
    // generation, which fails every peer cycle that has not settled on a
    // punched path.
    let mut peer_live: Option<crate::peerslot::ControlGuard> = None;
    let mut authorized_client_id: Option<String> = None;

    // Guards for in-flight forward tasks spawned for this control session, so a
    // teardown aborts black-holed forwards instead of leaking them.
    let mut forwards: Vec<AbortOnDrop> = Vec::new();

    let mut pings = PingWatch::new(PING_INTERVAL);
    let mut ping_at = tokio::time::Instant::now() + PING_INTERVAL;
    let mut deadline = tokio::time::Instant::now() + CONTROL_TIMEOUT;

    loop {
        // Any inbound frame (Pong from our ping, or an Open) resets the deadline.
        // No frame for the whole window means the link is a black hole with no
        // FIN/RST; return Err so the outer reconnect loop re-resolves and redials.
        let recv = tokio::time::timeout_at(deadline, r.recv());
        let died = async {
            match &cancel {
                Some(c) => c.notified().await,
                None => std::future::pending().await,
            }
        };
        let msg = tokio::select! {
            // The RX pump saw the peer vanish (ICMP unreachable on UDP); tear down
            // now rather than waiting out CONTROL_TIMEOUT for the deadline to lapse.
            _ = died => break Err("udp peer unreachable (link dead)".into()),
            _ = tokio::time::sleep_until(ping_at) => {
                let Some(wait) = pings.lapse() else {
                    break Err("server stopped answering pings (link dead)".into());
                };
                tx.try_send(Msg::Ping.encode()).ok();
                ping_at = tokio::time::Instant::now() + wait;
                continue;
            }
            res = recv => match res {
                Ok(Ok(m)) => m,
                Ok(Err(e)) => break Err(e),
                Err(_) => break Err("control channel timed out (link dead)".into()),
            },
        };
        deadline = tokio::time::Instant::now() + CONTROL_TIMEOUT;
        if let Some(wait) = pings.heard() {
            ping_at = tokio::time::Instant::now() + wait;
        }
        let open = match Msg::decode(msg) {
            Ok(Msg::Open {
                proto,
                port,
                id,
                capability,
            }) => Some((proto, port, id, capability, None)),
            // TCP-only by construction: the server sends OpenProxy exclusively
            // for TCP ports this client flagged proxy.
            Ok(Msg::OpenProxy {
                port,
                id,
                capability,
                peer,
                local,
            }) => Some((Proto::Tcp, port, id, capability, Some((peer, local)))),
            Ok(Msg::FwdOptionsAck) => {
                ack.store(true, Ordering::Relaxed);
                None
            }
            Ok(Msg::ClientHelloAck { client_id, .. }) => {
                if authorized_client_id.replace(client_id).is_some() {
                    break Err("server repeated the client authorization".into());
                }
                None
            }
            Ok(Msg::ClientHelloRefuse) => break Err(CredentialInUse.into()),
            Ok(Msg::PeerChallenge { eph_pub, nonce }) => {
                // The challenge answers this session's announce; the proof
                // binds the server-authorized client id, which the ordered
                // control stream delivers before any challenge.
                if let (Some(provides), Some(peer_static)) =
                    (client.peer_announce, &client.peer_static)
                {
                    let Some(client_id) = authorized_client_id.as_deref() else {
                        break Err(
                            "server challenged the peer announce before client authorization"
                                .into(),
                        );
                    };
                    tx.try_send(
                        Msg::PeerProof {
                            mac: crate::noise::announce_proof(
                                peer_static,
                                &eph_pub,
                                &nonce,
                                provides,
                                client_id,
                            ),
                        }
                        .encode(),
                    )
                    .ok();
                }
                None
            }
            Ok(Msg::PeerAnnounceRefuse { reason }) => {
                // The server answered, so the missing-support watchdog stays
                // quiet; dropping the guard fails every peer slot for this
                // control session with the server's reason.
                peer_ack.store(true, Ordering::Relaxed);
                peer_live = None;
                crate::elog!(
                    "server refused the peer announce: {reason}; no peer session can pair \
                     over this control session"
                );
                None
            }
            Ok(Msg::PeerAnnounceAck { observed }) => {
                peer_ack.store(true, Ordering::Relaxed);
                if peer_live.is_none() {
                    let Some(client_id) = authorized_client_id.clone() else {
                        break Err(
                            "server acknowledged peer support before client authorization".into(),
                        );
                    };
                    let Some(peer_static) = client.peer_static else {
                        break Err("server acknowledged peer support without a peer secret".into());
                    };
                    crate::elog!("peer support acknowledged; control address {observed}");
                    peer_live = Some(peer.install(crate::peerslot::ControlSession {
                        tx: tx.clone(),
                        server: client.server.clone(),
                        client_id,
                        psk: client.psk,
                        credential_psk: client.credential_psk,
                        peer_id: crate::secret::encode(crate::noise::public_identity(&peer_static)),
                        peer_static,
                        sess: match link.as_ref() {
                            Link::Udp(sess, _, _) => Some(sess.clone()),
                            Link::Tcp => None,
                        },
                    }));
                }
                None
            }
            Ok(
                m @ (Msg::PeerResult { .. }
                | Msg::PeerProbe { .. }
                | Msg::PeerInfo { .. }
                | Msg::PeerRelayOpen { .. }),
            ) => {
                peer.route(m);
                None
            }
            Ok(_) => None,
            Err(e) => break Err(e),
        };
        if let Some((proto, port, id, capability, proxy_addrs)) = open {
            let client = client.clone();
            let link = link.clone();
            // Drop guards of forwards that already finished so the tracking
            // vector stays bounded over a long healthy session.
            forwards.retain(|h| !h.0.is_finished());
            forwards.push(AbortOnDrop(crate::spawn(async move {
                if let Err(e) =
                    handle_open(client, link, proto, port, id, capability, proxy_addrs).await
                {
                    crate::elog!("stream {id} ({proto:?} :{port}) failed: {e}");
                }
            })));
        }
    }
}

/// Log `message` once `FWD_OPTIONS_ACK_TIMEOUT` passes without `acked` set.
fn ack_watchdog(acked: Arc<AtomicBool>, message: String) -> AbortOnDrop {
    AbortOnDrop(crate::spawn(async move {
        sleep(FWD_OPTIONS_ACK_TIMEOUT).await;
        if !acked.load(Ordering::Relaxed) {
            crate::elog!("{message}");
        }
    }))
}

/// Wire entries for every forward carrying a non-default option; empty when the
/// whole config is default, in which case no `FwdOptions` frame is sent.
fn fwd_options(client: &Client) -> Vec<FwdOptionEntry> {
    let mut entries = Vec::new();
    for (proto, map) in [(Proto::Tcp, &client.tcp), (Proto::Udp, &client.udp)] {
        for (&port, f) in map {
            if f.proxy || f.idle.is_some() {
                entries.push(FwdOptionEntry {
                    proto,
                    port,
                    proxy: f.proxy,
                    idle_secs: f.idle.map(|d| d.as_secs() as u32).unwrap_or(0),
                });
            }
        }
    }
    entries
}

/// Connect the local TCP target and, on a proxy-enabled open, write the PROXY
/// v2 header ahead of any tunneled payload so it is the very first bytes the
/// target sees.
async fn connect_local_tcp(
    target: &str,
    proxy_addrs: Option<(SocketAddr, SocketAddr)>,
) -> Result<TcpStream> {
    let mut local = crate::sync::connect_tcp_str(target)
        .await
        .map_err(|e| -> crate::Error { errf!("connecting to local {target}: {e}") })?;
    if let Some((peer, listener)) = proxy_addrs {
        local.write_all(&proxy_header(peer, listener)).await?;
    }
    Ok(local)
}

/// The PROXY v2 header for a proxied open.
#[inline(never)]
fn proxy_header(peer: SocketAddr, listener: SocketAddr) -> Vec<u8> {
    crate::proxyproto::encode_v2(peer, listener)
}

/// A local udp socket connected to `target`.
async fn connect_local_udp(target: &str) -> Result<UdpSocket> {
    let local = UdpSocket::bind(crate::sync::UNSPECIFIED_V4).await?;
    crate::kcp::fit_datagrams(&local);
    crate::sync::connect_udp_str(&local, target)
        .await
        .map_err(|e| -> crate::Error { errf!("connecting to local {target}: {e}") })?;
    Ok(local)
}

/// Open a data connection back to the server and bridge it to the local target.
/// `proxy_addrs` is the public `(peer, listener)` pair from an `OpenProxy`. A
/// proxy-enabled forward has no headerless mode: a plain `Open` for it is
/// refused before anything is dialed, and an `OpenProxy` for a forward that
/// never asked for one is refused the same way.
async fn handle_open(
    client: Arc<Client>,
    link: Arc<Link>,
    proto: Proto,
    port: u16,
    id: u64,
    capability: crate::proto::Capability,
    proxy_addrs: Option<(SocketAddr, SocketAddr)>,
) -> Result<()> {
    let fwd = match proto {
        Proto::Tcp => client.tcp.get(&port),
        Proto::Udp => client.udp.get(&port),
    }
    .ok_or_else(|| -> crate::Error { errf!("no local target configured for {proto:?} :{port}") })?
    .clone();
    if fwd.proxy && proxy_addrs.is_none() {
        return Err(format!(
            "forward :{port} requires a PROXY header but the server sent no peer addresses \
             (it does not support +proxy); refusing to relay without the header"
        )
        .into());
    }
    if !fwd.proxy && proxy_addrs.is_some() {
        return Err(errf!("unexpected proxy open for {proto:?} :{port}"));
    }
    let target = fwd.target;
    let idle = fwd.idle.unwrap_or(match proto {
        Proto::Tcp => bridge::TCP_IDLE,
        Proto::Udp => bridge::UDP_IDLE,
    });

    const TIMED_OUT: &str = "forward connect+handshake timed out";
    let sess = match link.as_ref() {
        Link::Tcp => None,
        Link::Udp(sess, _, _) => Some(sess.as_ref()),
    };
    match (sess, proto) {
        (sess, Proto::Tcp) => {
            let (nr, nw) = claim_stream(
                &client.server,
                sess,
                &client.credential_psk,
                id,
                capability,
                TIMED_OUT,
            )
            .await?;
            let local = connect_local_tcp(&target, proxy_addrs).await?;
            bridge::tcp(local, nr, nw, idle).await;
        }
        (None, Proto::Udp) => {
            let (nr, nw) = claim_stream(
                &client.server,
                None,
                &client.credential_psk,
                id,
                capability,
                TIMED_OUT,
            )
            .await?;
            let local = connect_local_udp(&target).await?;
            bridge::udp_client(local, nr, nw, idle).await;
        }
        (Some(sess), Proto::Udp) => {
            let leg = claim_dgram(sess, &client.credential_psk, id, capability, TIMED_OUT).await?;
            let local = connect_local_udp(&target).await?;
            let (tx, rx, _guard) = leg.split();
            bridge::udp_client_stateless(local, rx, tx, idle).await;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quick_fails_arm_cooldown_then_tcp_is_chosen() {
        let mut s = UdpHealth::default();
        let t0 = Instant::now();
        // First flap: still probe UDP next time.
        record(&mut s, false, t0);
        assert!(choose_udp(&s, t0));
        // Second consecutive flap reaches UDP_QUICK_FAILS and arms the cooldown.
        record(&mut s, false, t0);
        assert!(!choose_udp(&s, t0));
        // Mid-cooldown still skips UDP; after it expires UDP is re-probed.
        assert!(!choose_udp(&s, t0 + UDP_COOLDOWN - Duration::from_secs(1)));
        assert!(choose_udp(&s, t0 + UDP_COOLDOWN));
    }

    #[test]
    fn healthy_clears_cooldown_and_counter() {
        let mut s = UdpHealth::default();
        let t0 = Instant::now();
        record(&mut s, false, t0);
        record(&mut s, false, t0);
        assert!(s.cooldown_until.is_some());
        record(&mut s, true, t0);
        assert_eq!(s.fails, 0);
        assert!(s.cooldown_until.is_none());
        assert!(choose_udp(&s, t0));
    }

    #[test]
    fn isolated_flaps_never_arm_cooldown() {
        let mut s = UdpHealth::default();
        let t0 = Instant::now();
        // A flap followed by a healthy session must not accumulate toward cooldown.
        record(&mut s, false, t0);
        record(&mut s, true, t0);
        record(&mut s, false, t0);
        assert!(s.cooldown_until.is_none());
        assert!(choose_udp(&s, t0));
    }

    fn target(name: &str) -> ServerTarget {
        ServerTarget {
            name: name.into(),
            addr: "127.0.0.1:1".into(),
            secret: "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff".into(),
            credential: "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff".into(),
            discovery: None,
            transport: Transport::Tcp,
        }
    }

    // A switch must never be lost, wherever it lands relative to a profile
    // bringup: before `begin` the snapshot already carries the new target, and
    // after `begin` the permit sits on that profile's own cancel.
    #[tokio::test]
    async fn switch_is_never_lost_across_begin() {
        let active = ActiveTarget::new(target("a"));
        active.switch(target("b"));
        let (t, _mode, cancel, _) = active.begin();
        assert_eq!(t.name, "b");

        active.switch(target("c"));
        tokio_timeout(Duration::from_secs(1), cancel.notified())
            .await
            .expect("switch did not fire the profile cancel");
        let (t, _mode, _cancel, _) = active.begin();
        assert_eq!(t.name, "c");
    }

    /// A `[tun]` without an explicit address follows the active server's
    /// secret; a pinned address never moves.
    #[test]
    fn tun_address_follows_the_secret_unless_pinned() {
        let derived = ClientTun {
            name: "zn0".into(),
            mtu: 1400,
            address: None,
            exit: false,
            exit_strict: false,
        };
        let a = derived.resolve("secret-a");
        let b = derived.resolve("secret-b");
        assert_eq!(a.prefix_len, 24);
        let base = crate::identity::derive_tun_subnet("secret-a");
        assert_eq!(a.addr, Ipv4Addr::new(base[0], base[1], base[2], 2));
        assert_ne!(a.addr, b.addr, "distinct secrets derive distinct subnets");

        let pinned = ClientTun {
            name: "zn0".into(),
            mtu: 1400,
            address: Some((Ipv4Addr::new(192, 168, 7, 1), 30)),
            exit: false,
            exit_strict: false,
        };
        let p = pinned.resolve("secret-a");
        assert_eq!(p.addr, Ipv4Addr::new(192, 168, 7, 1));
        assert_eq!(p.prefix_len, 30);
        assert_eq!(pinned.resolve("secret-b").addr, p.addr);
    }

    /// Exit mode is IPv4-only: a literal v4 target pins directly, a target
    /// with only an IPv6 address is refused before bringup.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn exit_pin_requires_an_ipv4_server() {
        assert_eq!(
            exit_server_v4("203.0.113.9:7000").await.unwrap(),
            Ipv4Addr::new(203, 0, 113, 9)
        );
        let err = exit_server_v4("[2001:db8::1]:7000").await.unwrap_err();
        assert!(err.to_string().contains("IPv4"), "unexpected error: {err}");
    }

    /// An exit-mode dial goes to the pinned literal with the target's port,
    /// never back through the resolver.
    #[cfg(target_os = "linux")]
    #[test]
    fn exit_dial_targets_the_pinned_literal() {
        let pin = Ipv4Addr::new(203, 0, 113, 9);
        assert_eq!(
            exit_dial_target(pin, "example.com:7000").unwrap(),
            "203.0.113.9:7000"
        );
        assert_eq!(
            exit_dial_target(pin, "198.51.100.4:9000").unwrap(),
            "203.0.113.9:9000"
        );
        assert!(exit_dial_target(pin, "noport").is_err());
    }

    fn pppoe_mode(name: &str) -> RunMode {
        RunMode::Pppoe {
            name: name.into(),
            config: Arc::new(PppoeRunConfig {
                username: b"u".to_vec(),
                password: b"p".to_vec(),
                service_name: Vec::new(),
                ac_name: None,
                tun_name: "zppp0".into(),
                effective_mtu: 1400,
                default_route: false,
                clamp_mss: None,
                request_dns: false,
            }),
        }
    }

    #[test]
    fn stop_pppoe_matches_only_the_active_session() {
        let active = ActiveTarget::new(target("a"));
        active.init_mode(RunMode::Forwards);
        // Not a pppoe body: nothing to stop.
        assert!(!active.stop_pppoe("wan", RunMode::Forwards));
        assert_eq!(active.admin_view().1, SessionMode::Forwards);

        active.set_mode(pppoe_mode("wan")).unwrap();
        assert_eq!(active.admin_view().1, SessionMode::Pppoe);
        // Wrong name: the running session stays.
        assert!(!active.stop_pppoe("dsl", RunMode::Forwards));
        assert_eq!(active.admin_view().1, SessionMode::Pppoe);
        // Right name: back to the base mode.
        assert!(active.stop_pppoe("wan", RunMode::Forwards));
        assert_eq!(active.admin_view().1, SessionMode::Forwards);
    }

    // A stale memo would keep the old PSK and discovery after a
    // remove-then-add under the same name; the triple key must miss instead.
    #[test]
    fn dial_memo_rekeys_on_addr_or_secret_change() {
        let mut memo = DialMemo::default();
        let mut t = target("a");
        let psk = memo.state(&t).unwrap().psk;
        // The same triple hits the memo.
        memo.state(&t).unwrap();
        assert_eq!(memo.0.len(), 1);
        // Same name, new secret: a fresh entry with a fresh PSK.
        t.secret = "s2".into();
        let rekeyed = memo.state(&t).unwrap().psk;
        assert_eq!(memo.0.len(), 2);
        assert_ne!(psk, rekeyed);
        // Same name and secret, new address: its own entry too.
        t.addr = "127.0.0.1:2".into();
        memo.state(&t).unwrap();
        assert_eq!(memo.0.len(), 3);
    }

    // A removed profile must not pin its dial state for the process
    // lifetime; the prune keeps the configured set plus the active target.
    #[test]
    fn dial_memo_prunes_unconfigured_entries() {
        let mut memo = DialMemo::default();
        let a = target("a");
        let mut b = target("b");
        memo.state(&a).unwrap();
        memo.state(&b).unwrap();
        // b removed and re-added with a new secret: the stale entry lingers
        // until the next prune.
        b.secret = "s2".into();
        memo.state(&b).unwrap();
        assert_eq!(memo.0.len(), 3);
        let servers = SharedServers::new(vec![b.clone()]);
        memo.prune(&servers, &a);
        // a survives as the active target, b's stale entry is gone.
        let keys: Vec<&(String, String, String, String, Option<String>)> = memo.0.keys().collect();
        assert_eq!(memo.0.len(), 2, "{keys:?}");
        assert!(memo.0.contains_key(&(
            b.name.clone(),
            b.addr.clone(),
            b.secret.clone(),
            b.credential.clone(),
            b.discovery.clone(),
        )));
        assert!(memo.0.contains_key(&(
            a.name.clone(),
            a.addr.clone(),
            a.secret.clone(),
            a.credential.clone(),
            a.discovery.clone(),
        )));
    }

    // Disconnect parks any body (and only refuses a repeat); connect leaves
    // the park with the caller's boot body and never touches a live one.
    #[test]
    fn disconnect_and_connect_gate_on_the_park() {
        let active = ActiveTarget::new(target("a"));
        active.init_mode(RunMode::Forwards);
        assert!(active.disconnect());
        assert_eq!(active.admin_view().1, SessionMode::Offline);
        assert!(!active.disconnect(), "already offline must be refused");

        // A named connect retargets and installs the boot body.
        assert!(active
            .connect(Some(target("b")), RunMode::Forwards)
            .unwrap());
        let (t, mode, _cancel, _) = active.begin();
        assert_eq!(t.name, "b");
        assert_eq!(mode.session_mode(), SessionMode::Forwards);

        // With a session body up, connect changes nothing.
        assert!(!active
            .connect(Some(target("c")), RunMode::Forwards)
            .unwrap());
        assert_eq!(active.admin_view().0, "b");
        assert_eq!(active.admin_view().1, SessionMode::Forwards);
    }

    #[test]
    fn shared_servers_add_remove_and_resolve() {
        let servers = SharedServers::new(vec![target("a")]);
        assert!(servers.get("a").is_some());
        assert!(servers.get("b").is_none());
        assert!(!servers.add(target("a")), "duplicate names must be refused");
        assert!(servers.add(target("b")));
        let names: Vec<String> = servers.entries().into_iter().map(|e| e.name).collect();
        assert_eq!(names, ["a", "b"]);
        assert!(!servers.remove("c"));
        assert!(servers.remove("a"));
        assert!(servers.get("a").is_none());
        assert_eq!(servers.entries().len(), 1);
    }

    // A switch keeps the session body; only set_mode/stop_pppoe change it.
    #[test]
    fn switch_preserves_the_session_mode() {
        let active = ActiveTarget::new(target("a"));
        active.init_mode(pppoe_mode("wan"));
        active.switch(target("b"));
        let (t, mode, _cancel, _) = active.begin();
        assert_eq!(t.name, "b");
        assert_eq!(mode.session_mode(), SessionMode::Pppoe);
    }

    #[tokio::test(start_paused = true)]
    async fn kick_fires_only_in_forwards_mode() {
        let active = ActiveTarget::new(target("a"));
        active.init_mode(RunMode::Forwards);
        let (_t, _m, cancel, _) = active.begin();
        active.kick_if_forwards();
        tokio_timeout(Duration::from_secs(1), cancel.notified())
            .await
            .expect("kick must fire the cancel in forwards mode");

        active.set_mode(pppoe_mode("wan")).unwrap();
        let (_t, _m, cancel, _) = active.begin();
        active.kick_if_forwards();
        assert!(
            tokio_timeout(Duration::from_secs(1), cancel.notified())
                .await
                .is_err(),
            "kick must not drop a non-forwards body"
        );
    }

    fn one_tcp_forward(enabled: bool) -> SharedForwards {
        SharedForwards::new(
            vec![Forward {
                port: 443,
                target: "127.0.0.1:8443".into(),
                proxy: false,
                idle: None,
                enabled,
            }],
            vec![],
        )
    }

    // The derived body keys on declared forwards, enabled or not; only an
    // empty declared set falls through to the fallback.
    #[test]
    fn derive_mode_keys_on_declared_forwards() {
        let empty = SharedForwards::new(vec![], vec![]);
        for fallback in [RunMode::Idle, pppoe_mode("wan")] {
            assert_eq!(
                derive_mode(&empty, &fallback).session_mode(),
                fallback.session_mode()
            );
            assert_eq!(
                derive_mode(&one_tcp_forward(true), &fallback).session_mode(),
                SessionMode::Forwards
            );
            // A disabled entry still shapes the mode, as it shapes a boot.
            assert_eq!(
                derive_mode(&one_tcp_forward(false), &fallback).session_mode(),
                SessionMode::Forwards
            );
        }
        // Adding then removing the only forward moves the derivation with the
        // declared set: what Connect installs and what StopSession falls back
        // to track the current set, not the boot-time one.
        let fwds = SharedForwards::new(vec![], vec![]);
        let fallback = pppoe_mode("wan");
        assert_eq!(
            derive_mode(&fwds, &fallback).session_mode(),
            SessionMode::Pppoe
        );
        assert!(fwds.add(
            Proto::Udp,
            Forward {
                port: 53,
                target: "127.0.0.1:5353".into(),
                proxy: false,
                idle: None,
                enabled: false,
            }
        ));
        assert_eq!(
            derive_mode(&fwds, &fallback).session_mode(),
            SessionMode::Forwards
        );
        assert_eq!(
            derive_mode(&fwds, &RunMode::Idle).session_mode(),
            SessionMode::Forwards
        );
        assert!(fwds.remove(Proto::Udp, 53));
        assert_eq!(
            derive_mode(&fwds, &fallback).session_mode(),
            SessionMode::Pppoe
        );
        assert_eq!(
            derive_mode(&fwds, &RunMode::Idle).session_mode(),
            SessionMode::Idle
        );
    }

    #[test]
    fn add_and_remove_edit_the_forward_maps() {
        let fwds = one_tcp_forward(true);
        assert!(fwds.any_declared());
        // A duplicate (proto, port) is refused without touching the entry.
        assert!(!fwds.add(
            Proto::Tcp,
            Forward {
                port: 443,
                target: "10.0.0.9:1".into(),
                proxy: true,
                idle: None,
                enabled: true,
            }
        ));
        assert_eq!(fwds.entries()[0].target, "127.0.0.1:8443");
        // The same port on the other proto is its own key.
        assert!(fwds.add(
            Proto::Udp,
            Forward {
                port: 443,
                target: "127.0.0.1:5353".into(),
                proxy: false,
                idle: Some(Duration::from_secs(300)),
                enabled: false,
            }
        ));
        let entries = fwds.entries();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1].proto, Proto::Udp);
        assert_eq!(entries[1].idle_secs, 300);
        assert!(!entries[1].enabled);

        assert!(!fwds.remove(Proto::Tcp, 80));
        assert!(fwds.remove(Proto::Tcp, 443));
        assert!(fwds.remove(Proto::Udp, 443));
        assert!(!fwds.remove(Proto::Udp, 443));
        assert!(!fwds.any_declared());
        assert!(fwds.entries().is_empty());
    }

    // The idle-promotion contract: idle installs the forwards body and fires,
    // a live forwards body is kicked, everything else is left alone.
    #[tokio::test(start_paused = true)]
    async fn serve_forwards_promotes_idle_and_kicks_forwards_only() {
        let active = ActiveTarget::new(target("a"));
        active.init_mode(RunMode::Idle);
        let (_t, _m, cancel, _) = active.begin();
        active.serve_forwards();
        tokio_timeout(Duration::from_secs(1), cancel.notified())
            .await
            .expect("promotion from idle must fire the cancel");
        assert_eq!(active.admin_view().1, SessionMode::Forwards);

        let (_t, _m, cancel, _) = active.begin();
        active.serve_forwards();
        tokio_timeout(Duration::from_secs(1), cancel.notified())
            .await
            .expect("a live forwards body must be kicked");
        assert_eq!(active.admin_view().1, SessionMode::Forwards);

        for parked in [pppoe_mode("wan"), RunMode::Offline] {
            let mode = parked.session_mode();
            active.set_mode(parked).unwrap();
            let (_t, _m, cancel, _) = active.begin();
            active.serve_forwards();
            assert!(
                tokio_timeout(Duration::from_secs(1), cancel.notified())
                    .await
                    .is_err(),
                "serve_forwards must not touch a {mode:?} body"
            );
            assert_eq!(active.admin_view().1, mode);
        }
    }

    #[test]
    fn set_options_edits_existing_forwards_only() {
        let fwds = SharedForwards::new(
            vec![Forward {
                port: 443,
                target: "127.0.0.1:8443".into(),
                proxy: false,
                idle: None,
                enabled: true,
            }],
            vec![Forward {
                port: 53,
                target: "127.0.0.1:5353".into(),
                proxy: false,
                idle: Some(Duration::from_secs(9)),
                enabled: true,
            }],
        );
        assert!(!fwds.set_options(Proto::Tcp, 80, true, true, None));
        assert!(!fwds.set_options(Proto::Udp, 443, true, false, None));

        assert!(fwds.set_options(Proto::Tcp, 443, false, true, Some(Duration::from_secs(600))));
        assert!(fwds.set_options(Proto::Udp, 53, true, false, None)); // clears the idle window

        let entries = fwds.entries();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].proto, Proto::Tcp);
        assert!(entries[0].proxy);
        assert_eq!(entries[0].idle_secs, 600);
        assert!(!entries[0].enabled);
        assert_eq!(entries[1].proto, Proto::Udp);
        assert_eq!(entries[1].idle_secs, 0);
        assert!(entries[1].enabled);
    }

    // A disabled forward is invisible to the per-attempt maps but keeps its
    // slot in the snapshot view, and a toggle moves it on the next read.
    #[test]
    fn maps_leave_out_disabled_forwards() {
        let fwds = SharedForwards::new(
            vec![
                Forward {
                    port: 443,
                    target: "127.0.0.1:8443".into(),
                    proxy: false,
                    idle: None,
                    enabled: true,
                },
                Forward {
                    port: 80,
                    target: "127.0.0.1:8080".into(),
                    proxy: false,
                    idle: None,
                    enabled: false,
                },
            ],
            vec![Forward {
                port: 53,
                target: "127.0.0.1:5353".into(),
                proxy: false,
                idle: None,
                enabled: false,
            }],
        );

        let (tcp, udp) = fwds.maps();
        assert_eq!(tcp.keys().copied().collect::<Vec<_>>(), [443]);
        assert!(udp.is_empty());
        let entries = fwds.entries();
        assert_eq!(entries.len(), 3);
        assert!(!entries.iter().find(|e| e.port == 80).unwrap().enabled);
        assert!(!entries.iter().find(|e| e.port == 53).unwrap().enabled);

        assert!(fwds.set_options(Proto::Tcp, 80, true, false, None));
        assert!(fwds.set_options(Proto::Tcp, 443, false, false, None));
        let (tcp, _) = fwds.maps();
        assert_eq!(tcp.keys().copied().collect::<Vec<_>>(), [80]);
        assert_eq!(fwds.entries().len(), 3);
    }

    /// A provider whose pairs go to the frame seam, opening nothing.
    fn provider_slot(bit: u8) -> PeerSlotSpec {
        PeerSlotSpec::Provider {
            provides: bit,
            adapter: None,
            allow: Vec::new(),
        }
    }

    /// An exit provider, which claims the tun its adapter opens.
    fn exit_provider_slot(device: &str) -> PeerSlotSpec {
        PeerSlotSpec::Provider {
            provides: crate::proto::PROVIDES_EXIT,
            adapter: Some(ProviderAdapter::Exit(PeerExit {
                device: device.into(),
                mtu: 1400,
                iface: None,
            })),
            allow: Vec::new(),
        }
    }

    /// A segment provider, which claims its TAP and the bridge it joins.
    fn segment_provider_slot(device: &str, bridge: &str) -> PeerSlotSpec {
        PeerSlotSpec::Provider {
            provides: crate::proto::PROVIDES_SEGMENT,
            adapter: Some(ProviderAdapter::Segment(PeerSegment {
                device: device.into(),
                mtu: 1400,
                bridge: bridge.into(),
            })),
            allow: Vec::new(),
        }
    }

    /// An exit consumer, which claims the tun it routes through and, when it
    /// exits, the host's default routing.
    fn consumer_slot(peer: &str, device: Option<&str>, exit: bool) -> PeerSlotSpec {
        PeerSlotSpec::Consumer {
            peer_id: peer.into(),
            want: crate::proto::PROVIDES_EXIT,
            adapter: device.map(|device| {
                ConsumerAdapter::Exit(ExitVia {
                    device: device.into(),
                    mtu: 1400,
                    exit,
                    exit_strict: false,
                })
            }),
        }
    }

    fn tap_body(name: &str) -> RunMode {
        RunMode::Device(DeviceConfig::Tap(TapConfig {
            name: name.into(),
            mtu: 1400,
            bridge: None,
        }))
    }

    // A device a peer slot holds refuses the body that would open it, naming
    // both, and leaves the running slots alone.
    #[test]
    fn a_body_cannot_take_a_device_a_peer_slot_holds() {
        let peers = peer_claims(&[PeerSlot::new(segment_provider_slot("zns0", "eth1"))]);
        let claims = SlotClaims::new(peers).unwrap();
        let err = claims.admit(&tap_body("eth1").claims()).unwrap_err();
        assert!(err.contains("eth1"), "{err}");
        assert!(err.contains("segment provider"), "{err}");
        // The tap the provider creates is the other half of its claim.
        let err = claims.admit(&tap_body("zns0").claims()).unwrap_err();
        assert!(err.contains("zns0"), "{err}");
        // An unrelated device is admitted.
        claims.admit(&tap_body("ztap0").claims()).unwrap();
    }

    // Default-route programming is its own claim: a consumer installing the
    // half-defaults and a pppoe session swapping the default cannot both own
    // the host's routing, whatever devices they open.
    #[test]
    fn the_default_route_takes_one_holder() {
        let peers = peer_claims(&[PeerSlot::new(consumer_slot("office", Some("zn0"), true))]);
        let claims = SlotClaims::new(peers).unwrap();
        let RunMode::Pppoe { name, config } = pppoe_mode("wan") else {
            unreachable!("pppoe_mode builds a pppoe body")
        };
        let mut swapping = (*config).clone();
        swapping.default_route = true;
        let err = claims
            .admit(
                &RunMode::Pppoe {
                    name,
                    config: Arc::new(swapping),
                }
                .claims(),
            )
            .unwrap_err();
        assert!(err.contains("default route"), "{err}");
        // The same session without the default swap runs beside the consumer.
        claims.admit(&pppoe_mode("wan").claims()).unwrap();
    }

    // An exit provider claims the tun its adapter opens, so a body naming that
    // device is refused the same way a segment provider's NIC refuses one.
    #[test]
    fn an_exit_provider_claims_the_tun_it_opens() {
        let claims =
            SlotClaims::new(peer_claims(&[PeerSlot::new(exit_provider_slot("znx0"))])).unwrap();
        let err = claims.admit(&tap_body("znx0").claims()).unwrap_err();
        assert!(err.contains("znx0"), "{err}");
        assert!(err.contains("exit provider"), "{err}");
        claims.admit(&tap_body("zn0").claims()).unwrap();
        // The host's routing stays free: the adapter masquerades rather than
        // programming default routes.
        assert!(!exit_provider_slot("znx0").default_route());
    }

    // An exit provider takes its own tun name and masquerades out a separate
    // interface. Naming that tun as the egress would put the consumer's
    // traffic back into the tunnel carrying it, so the set is refused before
    // anything opens.
    #[test]
    fn an_exit_provider_refuses_its_own_tun_as_the_egress() {
        let peer = |iface: Option<&str>| CfgPeer {
            exit: true,
            exit_iface: iface.map(Into::into),
            segment: None,
            allow: vec!["a".repeat(64)],
        };
        let Err(err) = peer_slots(None, Some(&peer(Some(DEFAULT_PEER_EXIT_NAME)))) else {
            panic!("the provider's own tun must be refused as its egress");
        };
        assert!(err.to_string().contains(DEFAULT_PEER_EXIT_NAME), "{err}");

        for iface in [None, Some("wan0")] {
            let slots = peer_slots(None, Some(&peer(iface))).unwrap();
            assert_eq!(slots.len(), 1);
            assert_eq!(slots[0].devices(), [DEFAULT_PEER_EXIT_NAME]);
        }
    }

    // A segment provider opens its own tap and joins it to the named bridge,
    // claiming both. The tap cannot be the bridge it joins.
    #[test]
    fn a_segment_provider_claims_its_tap_and_the_bridge_it_joins() {
        let peer = |segment: &str| CfgPeer {
            exit: false,
            exit_iface: None,
            segment: Some(segment.into()),
            allow: vec!["a".repeat(64)],
        };
        let slots = peer_slots(None, Some(&peer("br0"))).unwrap();
        assert_eq!(slots.len(), 1);
        assert_eq!(slots[0].devices(), [DEFAULT_PEER_SEGMENT_NAME, "br0"]);
        assert!(!slots[0].default_route());

        let Err(err) = peer_slots(None, Some(&peer(DEFAULT_PEER_SEGMENT_NAME))) else {
            panic!("the provider's own tap must be refused as its bridge");
        };
        assert!(err.to_string().contains(DEFAULT_PEER_SEGMENT_NAME), "{err}");
    }

    // Two peer slots naming one interface contend with each other, and the
    // refusal names both holders.
    #[test]
    fn two_peer_slots_cannot_name_one_interface() {
        let err = SlotClaims::new(peer_claims(&[
            PeerSlot::new(consumer_slot("office", Some("eth1"), false)),
            PeerSlot::new(segment_provider_slot("zns0", "eth1")),
        ]))
        .unwrap_err();
        assert!(err.contains("eth1"), "{err}");
        assert!(err.contains("consumer for `office`"), "{err}");
        assert!(err.contains("segment provider"), "{err}");
    }

    // Inbound frames fan out by slot identity: a consumer by the peer and
    // capability it asks for, a provider by its capability. A set holding the
    // same identity twice is unroutable, so it is refused, and so is a
    // provider whose capability is not one bit, which no snapshot can name.
    #[test]
    fn duplicate_slot_identities_are_refused() {
        let err = check_slot_identities(&[
            PeerSlot::new(consumer_slot("office", None, false)),
            PeerSlot::new(consumer_slot("office", None, false)),
        ])
        .unwrap_err();
        assert!(err.contains("office"), "{err}");
        check_slot_identities(&[
            PeerSlot::new(consumer_slot("office", None, false)),
            PeerSlot::new(consumer_slot("depot", None, false)),
        ])
        .unwrap();

        assert!(check_slot_identities(&[
            PeerSlot::new(provider_slot(crate::proto::PROVIDES_EXIT)),
            PeerSlot::new(provider_slot(crate::proto::PROVIDES_EXIT)),
        ])
        .is_err());
        check_slot_identities(&[
            PeerSlot::new(provider_slot(crate::proto::PROVIDES_EXIT)),
            PeerSlot::new(segment_provider_slot("zns0", "eth1")),
        ])
        .unwrap();

        for provides in [
            0,
            crate::proto::PROVIDES_EXIT | crate::proto::PROVIDES_SEGMENT,
        ] {
            let err = check_slot_identities(&[PeerSlot::new(provider_slot(provides))]).unwrap_err();
            assert!(err.contains("one capability"), "{err}");
        }
    }

    // A runtime attach is admitted against the body in place and the slots
    // already running, and the cancel it fires is what starts it: the next
    // iteration reads the set the mutator left behind.
    #[tokio::test]
    async fn attaching_a_slot_admits_it_and_fires_the_cancel() {
        let active = ActiveTarget::new(target("a"));
        active
            .init_slots(
                vec![consumer_slot("office", Some("zn0"), true)],
                tap_body("ztap0"),
            )
            .unwrap();
        let (_t, _m, cancel, peers) = active.begin();
        assert_eq!(peers.len(), 1);

        // The device the body opened and the one the running consumer holds
        // are both refused, and the refusal names the attaching slot.
        let err = active
            .attach_peer(segment_provider_slot("ztap0", "eth1"), &RunMode::Idle)
            .unwrap_err();
        assert!(err.contains("ztap0"), "{err}");
        assert!(err.contains("segment provider"), "{err}");
        let err = active
            .attach_peer(exit_provider_slot("zn0"), &RunMode::Idle)
            .unwrap_err();
        assert!(err.contains("zn0"), "{err}");
        // So is any second consumer, whatever peer it names, which the one
        // `[tun]` table cannot record.
        let err = active
            .attach_peer(consumer_slot("depot", Some("zn9"), false), &RunMode::Idle)
            .unwrap_err();
        assert!(
            err.contains("already has the exit consumer for `office`"),
            "{err}"
        );
        // A refusal changes nothing: no slot added, no cancel fired.
        assert!(
            tokio_timeout(Duration::from_millis(50), cancel.notified())
                .await
                .is_err(),
            "a refused attach must not fire the cancel"
        );

        let (_t, _m, cancel, peers) = active.begin();
        assert_eq!(peers.len(), 1);
        active
            .attach_peer(exit_provider_slot("znx0"), &RunMode::Idle)
            .unwrap();
        tokio_timeout(Duration::from_secs(1), cancel.notified())
            .await
            .expect("an accepted attach did not fire the cancel");
        assert_eq!(active.begin().3.len(), 2);

        // Detaching frees what the slot held; a slot nothing answers to is
        // refused and fires nothing.
        assert!(!active.detach_peer("nobody", crate::proto::PROVIDES_EXIT));
        let (_t, _m, cancel, _) = active.begin();
        assert!(active.detach_peer("office", crate::proto::PROVIDES_EXIT));
        tokio_timeout(Duration::from_secs(1), cancel.notified())
            .await
            .expect("an accepted detach did not fire the cancel");
        assert_eq!(active.begin().3.len(), 1);
        active.set_mode(tap_body("zn0")).unwrap();
        // The provider slot still holds the tun its adapter opens.
        assert!(active.set_mode(tap_body("znx0")).is_err());
        assert!(active.detach_peer("", crate::proto::PROVIDES_EXIT));
        active.set_mode(tap_body("znx0")).unwrap();
    }

    // A parked body claims nothing while the boot body still opens its device
    // and programs its routes at the next start, so an attach is admitted
    // against both and the refusal names the boot one.
    #[tokio::test]
    async fn attaching_a_slot_is_admitted_against_the_boot_body() {
        let active = ActiveTarget::new(target("a"));
        active.init_slots(Vec::new(), tap_body("zn0")).unwrap();
        assert!(active.disconnect());

        let boot = tap_body("zn0");
        let err = active
            .attach_peer(exit_provider_slot("zn0"), &boot)
            .unwrap_err();
        assert!(err.contains("device `zn0`"), "{err}");
        assert!(err.contains("at boot"), "{err}");
        assert!(err.contains("exit provider"), "{err}");

        // The host's routing is the same claim: a consumer that exits cannot
        // attach under a boot pppoe session that swaps the default route.
        let RunMode::Pppoe { name, config } = pppoe_mode("wan") else {
            unreachable!("pppoe_mode builds a pppoe body")
        };
        let mut swapping = (*config).clone();
        swapping.default_route = true;
        let boot = RunMode::Pppoe {
            name,
            config: Arc::new(swapping),
        };
        let err = active
            .attach_peer(consumer_slot("office", Some("zn1"), true), &boot)
            .unwrap_err();
        assert!(err.contains("default route"), "{err}");
        assert!(err.contains("at boot"), "{err}");

        // Nothing was attached, and a slot the boot body leaves free is.
        assert!(active.begin().3.is_empty());
        active
            .attach_peer(consumer_slot("office", Some("zn1"), false), &boot)
            .unwrap();
        assert_eq!(active.begin().3.len(), 1);
    }

    // Every slot's interface is named in config, so a contended set is
    // decidable before anything opens: startup fails instead of running with
    // a slot silently missing.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn boot_refuses_a_contended_slot_set() {
        let settings = ClientSettings {
            servers: vec![target("a")],
            tcp: vec![],
            udp: vec![],
            tap: Some(TapConfig {
                name: "eth1".into(),
                mtu: 1400,
                bridge: None,
            }),
            tun: None,
            pppoe: vec![],
            autostart: None,
            id: ClientId::Prefix(Some("t".into())),
            peer_secret: Some(crate::secret::encode([3; 32])),
            control: None,
            config: None,
            peers: vec![segment_provider_slot("zns0", "eth1")],
            peer_sessions: None,
        };
        let err = run_switchable(ActiveTarget::new(target("a")), settings)
            .await
            .expect_err("a contended slot set must fail startup")
            .to_string();
        assert!(err.contains("eth1"), "{err}");
    }

    // A path that completes the TCP handshake but never sends Noise msg2 must
    // not park the initiator on the kernel read; connect_and_handshake has to
    // give up at its timeout, not the multi-minute retransmit window.
    #[tokio::test(start_paused = true)]
    async fn handshake_blackhole_times_out() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        // Accept and hold the connection open without ever writing msg2.
        crate::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            std::future::pending::<()>().await;
            drop(sock);
        });

        let res = connect_and_handshake(&addr, &[0u8; 32], OPEN_HANDSHAKE_TIMEOUT).await;
        assert!(res.is_err(), "expected timeout error, got Ok");
    }

    #[test]
    fn an_answered_ping_keeps_the_normal_cadence() {
        let mut pings = PingWatch::new(PING_INTERVAL);
        for _ in 0..3 {
            assert_eq!(pings.lapse(), Some(PONG_WAIT));
            assert_eq!(pings.heard(), Some(PING_INTERVAL));
        }
        // A frame with no Ping out leaves the timer alone.
        assert_eq!(pings.heard(), None);
    }

    #[test]
    fn a_silent_server_is_dead_after_three_probes() {
        let mut pings = PingWatch::new(PING_INTERVAL);
        let mut waited = Duration::ZERO;
        let mut sent = 0;
        while let Some(wait) = pings.lapse() {
            sent += 1;
            waited += wait;
        }
        assert_eq!(sent, 1 + PROBE_STRIKES);
        assert_eq!(waited, PONG_WAIT + PROBE_INTERVAL * PROBE_STRIKES);
        assert!(waited <= Duration::from_secs(15));
    }

    #[test]
    fn a_late_answer_clears_the_strikes() {
        let mut pings = PingWatch::new(PING_INTERVAL);
        assert_eq!(pings.lapse(), Some(PONG_WAIT));
        assert_eq!(pings.lapse(), Some(PROBE_INTERVAL));
        assert_eq!(pings.lapse(), Some(PROBE_INTERVAL));
        assert_eq!(pings.heard(), Some(PING_INTERVAL));
        let sent = std::iter::from_fn(|| pings.lapse()).count();
        assert_eq!(sent as u32, 1 + PROBE_STRIKES);
    }

    // The server answers the first Ping and then reads on without replying, as
    // a restarted server does to a session it never saw.
    #[tokio::test(start_paused = true)]
    async fn hold_control_returns_once_pings_go_unanswered() {
        let psk = [7u8; 32];
        let (a, b) = tokio::io::duplex(4096);
        let (cli, srv) = tokio::join!(
            crate::noise::client_handshake(a, &psk),
            crate::noise::server_handshake(b, &psk),
        );
        let (r, w) = cli.unwrap();
        let (mut sr, mut sw) = srv.unwrap();
        let server = crate::spawn(async move {
            let mut pings = 0u32;
            while let Ok(frame) = sr.recv().await {
                assert!(matches!(Msg::decode(frame), Ok(Msg::Ping)));
                if pings == 0 {
                    sw.send(&Msg::Pong.encode()).await.unwrap();
                }
                pings += 1;
            }
            pings
        });

        let start = tokio::time::Instant::now();
        hold_control(r, w, PING_INTERVAL).await;
        let silent = PONG_WAIT + PROBE_INTERVAL * PROBE_STRIKES;
        let elapsed = start.elapsed();
        assert!(elapsed >= PING_INTERVAL * 2 + silent, "{elapsed:?}");
        assert!(
            elapsed < PING_INTERVAL * 2 + silent + Duration::from_secs(1),
            "{elapsed:?}"
        );
        assert_eq!(server.await.unwrap(), 2 + PROBE_STRIKES);
    }
}
