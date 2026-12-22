use crate::map::{HashMap, HashSet};
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::Poll;
use std::time::Duration;

use crate::Result;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
#[cfg(test)]
use tokio::sync::oneshot;
use tokio::sync::Notify;
use tokio::sync::{mpsc, watch, OwnedSemaphorePermit, Semaphore};
use tokio::time::{timeout, Instant};

use crate::admission::{CookieJar, CLASS_ADMIT, CLASS_HELLO, HELLO_LEN};
use crate::bridge;
use crate::config::{self, LoadError};
use crate::dgram::{DgramRx, DgramTx, Frame};
use crate::filewatch::FileWatch;
use crate::kcp::{
    admitted_session_from, can_open_session, route, route_admitted, Accepted, ConvGuard, Delivery,
    Inbound, Session, Slot,
};
#[cfg(target_os = "linux")]
use crate::kcp::{BRIDGE_CONV, BRIDGE_ID};
#[cfg(target_os = "linux")]
use crate::netfilter;
use crate::noise::{
    server_handshake_remote, server_handshake_stateless_claim, AnnounceChallenge, AuthIdentity,
    ClientAuth, ClientCredentials, Noise, NoiseReader, NoiseWriter, StatelessNoise,
};
#[cfg(target_os = "linux")]
use crate::proto::BridgeEntry;
use crate::proto::{
    proto_name, Capability, ClientEntry, FwdOptionEntry, Listener, Msg, PairEntry, PathStatus,
    PeerIdentity, PeerRefuseReason, PeerStatus, Proto, RouteEntry, SnapshotBody, Source,
    PROVIDES_EXIT,
};
use crate::seed::Seed;
#[cfg(target_os = "linux")]
use crate::tap::TapDevice;
use crate::tap::{TapConfig, TunConfig};

const OPEN_TIMEOUT: Duration = Duration::from_secs(10);
/// Window for both parties of an accepted pair to report their punch
/// candidates, measured from the `PeerProbe` send; a party whose
/// local-candidate frame has not arrived when it lapses is reported
/// relay-only.
const PAIR_PROBE_DEADLINE: Duration = OPEN_TIMEOUT;
/// Window for both parties to claim the relay legs they were handed, measured
/// from the open. A pair whose second leg never arrives carries nothing and
/// would hold an exclusive provider's slot until a control session bounced, so
/// it is torn down here like a splice that ended. It clears the client's
/// `OPEN_HANDSHAKE_TIMEOUT`, which is what a party spends connecting and
/// handshaking a leg, plus the flight of the frame that told it to, so a leg
/// still inside its own open is never reaped out from under it.
const RELAY_CLAIM_DEADLINE: Duration = Duration::from_secs(20);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Liveness window for the control channel. The client pings every 25s, so no
/// inbound control frame for this long means the link is a black hole (no
/// FIN/RST on a NAT rebind, WAN re-dial, or silent firewall drop). Sized to a
/// few ping intervals to tolerate a missed ping without falsely tearing down a
/// healthy idle link.
const CONTROL_TIMEOUT: Duration = Duration::from_secs(90);
/// A session heard from within this window keeps its client id: a second
/// connection with the same credential is refused. The client pings every 25s,
/// so a working session never falls outside it; one that has gone quiet this
/// long gives way to the new connection.
pub const HELD_WINDOW: Duration = Duration::from_secs(40);
/// Ceiling on concurrent handshakes, shared by the TCP accept loop and the
/// KCP stream paths. The accept loop claims a permit before spawning a task
/// and drops the socket when none is free, so stalled TCP peers hold at most
/// this many pre-authentication sockets and tasks.
const MAX_INFLIGHT_HANDSHAKES: usize = 256;
/// Ceiling on concurrent public connections per forwarded TCP port: every
/// accepted connection whose bridge task is still running, from the open
/// window through bridge teardown. Each listener owns its own count, so a
/// flooded port sheds only its own overflow and every other port keeps
/// admitting.
const MAX_CONNS_PER_TCP_FORWARD: usize = 256;
/// Ceiling on tracked public sources per forwarded UDP port. A datagram from a
/// new source at the cap is dropped after one inline eviction pass over dead
/// entries; a known source keeps its slot, so a source flood cannot evict or
/// starve an established flow. Per listener, like the TCP cap.
const MAX_SOURCES_PER_UDP_FORWARD: usize = 256;
/// Minimum spacing between a listener's at-capacity drop log lines, so a flood
/// held at the cap cannot turn the log into its own denial of service.
const DROP_LOG_INTERVAL: Duration = Duration::from_secs(1);
/// Pause after a transient accept/recv error so a persistent failure (e.g. EMFILE
/// under fd pressure) does not spin the listener loop at 100% CPU.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);
/// Idle window for a per-source UDP control session. A real client sends KCP ACKs
/// and 25s control pings, so a session silent this long is dead (NAT rebind, churn,
/// or stray probe traffic). The sweep evicts it, bounding the session map on a
/// public port. Sized above the control ping interval so a healthy link survives.
const UDP_SESSION_TTL: Duration = Duration::from_secs(90);
/// How often the control loop sweeps idle/empty sessions.
const UDP_SWEEP_INTERVAL: Duration = Duration::from_secs(30);
/// Cap on source sessions retained by the UDP control port.
const MAX_UDP_SESSIONS: usize = 64;
/// Cap on verified source tuples waiting to send their first KCP packet.
const MAX_PENDING_UDP_ADMISSIONS: usize = 64;
/// A verified tuple must start its session promptly. Replaying the same cookie
/// does not extend this deadline.
const UDP_ADMISSION_TTL: Duration = Duration::from_secs(5);

struct PendingUdpAdmission {
    issued: u64,
    expires: Instant,
}

/// Admission test for a datagram from an unknown source at the control port: a
/// new source is admitted only while the session map is below the cap. Known
/// sources bypass this (they already hold a slot), so a flood of fresh sources
/// cannot evict or starve an established session.
fn admit_new_udp_session(session_count: usize) -> bool {
    session_count < MAX_UDP_SESSIONS
}

/// Whether an at-capacity drop should log now. Stamps `last` when it fires, so
/// each listener logs at most once per `DROP_LOG_INTERVAL`.
fn drop_log_due(last: &mut Option<Instant>, now: Instant) -> bool {
    if last.is_none_or(|at| now.duration_since(at) >= DROP_LOG_INTERVAL) {
        *last = Some(now);
        true
    } else {
        false
    }
}

fn record_udp_admission(
    pending: &mut HashMap<SocketAddr, PendingUdpAdmission>,
    src: SocketAddr,
    issued: u64,
    expires: Instant,
    now: Instant,
) -> bool {
    pending.retain(|_, admission| admission.expires > now);
    if expires <= now {
        return false;
    }
    if let Some(admission) = pending.get_mut(&src) {
        if issued > admission.issued {
            admission.issued = issued;
            admission.expires = expires;
        }
        return true;
    }
    if pending.len() >= MAX_PENDING_UDP_ADMISSIONS {
        return false;
    }
    pending.insert(src, PendingUdpAdmission { issued, expires });
    true
}

fn take_udp_admission(
    pending: &mut HashMap<SocketAddr, PendingUdpAdmission>,
    src: SocketAddr,
    now: Instant,
) -> bool {
    pending
        .remove(&src)
        .is_some_and(|admission| admission.expires > now)
}
/// Backstop TTL for a per-source data-listener entry. The bridge self-reaps at
/// `bridge::UDP_IDLE` (120s), closing its channel, which is the precise reclaim
/// signal; this is sized above that so the sweep never evicts a live bridge and
/// only bounds an entry whose channel somehow lingers.
const UDP_DATA_TTL: Duration = Duration::from_secs(180);

#[derive(Clone, Copy, PartialEq)]
pub enum ActiveTransport {
    Tcp,
    Udp,
}

/// Wire byte for an observed transport in a snapshot or switch port: 1 = tcp, 2 = udp.
fn transport_byte(t: ActiveTransport) -> u8 {
    match t {
        ActiveTransport::Tcp => 1,
        ActiveTransport::Udp => 2,
    }
}

/// Queue one frame on a session's control channel. A full or closed channel
/// drops the frame: a client that cannot keep up loses it like any other.
#[inline(never)]
fn send(tx: &mpsc::Sender<Vec<u8>>, msg: Msg) {
    tx.try_send(msg.encode()).ok();
}

async fn session_cancelled(cancel: &mut watch::Receiver<bool>) {
    if *cancel.borrow_and_update() {
        return;
    }
    let _ = cancel.changed().await;
}

#[inline(never)]
async fn until_cancelled_pin(
    mut fut: std::pin::Pin<&mut (dyn Future<Output = ()> + Send + '_)>,
    cancel: &mut watch::Receiver<bool>,
) -> bool {
    let cancelled = session_cancelled(cancel);
    tokio::pin!(cancelled);
    std::future::poll_fn(|cx| {
        if cancelled.as_mut().poll(cx).is_ready() {
            return Poll::Ready(false);
        }
        fut.as_mut().poll(cx).map(|()| true)
    })
    .await
}

/// Drive `fut` until it completes or the session is cancelled: its output, or
/// `None` once the session is gone. Cancellation is checked first on every
/// poll, so a cancelled session never runs `fut` again.
async fn until_cancelled<F: Future + Send>(
    fut: F,
    cancel: &mut watch::Receiver<bool>,
) -> Option<F::Output>
where
    F::Output: Send,
{
    let mut out = None;
    let done = {
        let work = async {
            out = Some(fut.await);
        };
        tokio::pin!(work);
        until_cancelled_pin(work, cancel).await
    };
    if done {
        out
    } else {
        None
    }
}

/// A public listener keyed by its bind IP, protocol, and port. The same tuple
/// keys the route table, so a public connection maps directly to a route.
type RouteKey = (Ipv4Addr, Proto, u16);

/// A connected client's control channel, the transport it arrived on, and its
/// announced per-forward options (empty until a `FwdOptions` arrives). Cloned
/// out of the registry per public connection so a `try_send` never holds a lock;
/// the options ride an `Arc` so the clone stays cheap.
#[derive(Clone)]
struct ClientHandle {
    auth: ClientAuth,
    tx: mpsc::Sender<Vec<u8>>,
    transport: ActiveTransport,
    fwd: Arc<HashMap<(Proto, u16), FwdOpt>>,
    /// The control socket's source address as observed at registration.
    /// Diagnostic only; never a punch candidate.
    observed: Option<SocketAddr>,
    /// The capability bitset from this client's proven `PeerAnnounce`, or
    /// `None` until a proof completes. Beyond the announce exchange itself,
    /// the server sends peer tags only to a client whose entry holds `Some`,
    /// so an old client never sees an undecodable frame.
    peer_provides: Option<u8>,
    /// The peer identity this client's announce proved possession of.
    /// `PeerConnect` resolves over these.
    peer_identity: Option<PeerIdentity>,
    bridge_capability: Option<Capability>,
    cancel: watch::Sender<bool>,
    /// When the session's last control frame arrived.
    heard: Arc<Mutex<Instant>>,
}

/// One forward's client-announced options: send `OpenProxy` for TCP opens, and
/// the relay idle window (`None` = proto default).
#[derive(Clone, Copy)]
struct FwdOpt {
    proxy: bool,
    idle: Option<Duration>,
}

/// A running listener's teardown handles: `cancel` stops the accept/recv loop,
/// `bridges` collects active TCP bridge tasks so they can be aborted on removal,
/// and `flush` tells a UDP recv loop to drop its per-source sessions so live
/// sources re-resolve the route table. `source` records where the listener came
/// from; `cli_locked` marks a listener pinned by a CLI arg, which admin may not
/// remove and which persists as `File` only when it is also declared in the
/// config file.
struct ListenerHandle {
    cancel: Arc<Notify>,
    bridges: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
    flush: Arc<Notify>,
    source: Source,
    cli_locked: bool,
}

/// A route's target client and where the route came from. Bundled so a mutation
/// updates the target and its source atomically under one `routes` lock.
#[derive(Clone)]
struct Route {
    client_id: String,
    source: Source,
}

/// One accepted rendezvous pair: the two parties, the capability it carries,
/// and each party's candidate-discovery progress. Removed when either party's
/// control session ends or is superseded.
struct Pair {
    consumer_id: String,
    provider_id: String,
    /// The pair's capability: the consumer's validated `want` bit.
    want: u8,
    /// The pair challenge, minted at insert and carried to both parties in
    /// `PeerProbe`; the inner handshake binds it into its prologue.
    challenge: [u8; 32],
    consumer: PartyProbe,
    provider: PartyProbe,
    /// Set once the `PeerInfo` frames go out, so a completing probe and the
    /// pairing deadline cannot both send them.
    info_sent: bool,
    /// The relay, from the first `relay` report onward; `None` while the pair
    /// is still punching.
    relay: Option<Relay>,
}

/// A pair's relay: the leg id handed to each party, and how far the two legs
/// have got.
struct Relay {
    legs: [u64; 2],
    state: RelayState,
}

/// The relay's progress, one state at a time: a parked leg and a running
/// splice cannot coexist.
enum RelayState {
    /// Both leg ids are out; neither has been claimed.
    Open,
    /// The first leg to arrive, held until the second does.
    Parked(RelayLeg),
    /// Both legs are in and the splice is running. Dropping the sender stops
    /// it, which closes both legs, so invalidating the pair tears the relay
    /// down with it.
    Spliced { _stop: crate::sync::OneshotTx<()> },
}

/// One party's claimed relay leg. A stream leg carries one inner frame per
/// Noise record and a dgram leg one per datagram, so splicing the two kinds
/// together preserves frame boundaries. Nothing else about delivery survives
/// the splice: a pair whose legs differ gets the weaker of the two, so the
/// pipe is lossy and unordered whatever a party's own leg promises. The dgram
/// guard holds the session's tag registered for the leg's life.
enum RelayLeg {
    Stream(NoiseReader, NoiseWriter),
    Dgram(DgramRx, DgramTx, ConvGuard),
}

impl RelayLeg {
    fn split(self) -> (LegRead, LegWrite) {
        match self {
            RelayLeg::Stream(r, w) => (LegRead::Stream(r), LegWrite::Stream(w)),
            RelayLeg::Dgram(rx, tx, guard) => {
                (LegRead::Dgram(rx), LegWrite::Dgram { tx, _guard: guard })
            }
        }
    }
}

enum LegRead {
    Stream(NoiseReader),
    Dgram(DgramRx),
}

enum LegWrite {
    Stream(NoiseWriter),
    Dgram { tx: DgramTx, _guard: ConvGuard },
}

impl LegRead {
    /// The next inner frame, or `None` once the leg dies. A dgram keepalive
    /// belongs to the hop, and an empty frame is a keepalive on a stream leg
    /// and vanishes when written to one, so both leg kinds drop them and the
    /// pipe carries the same frames on every path. Everything else crosses
    /// opaque.
    async fn recv(&mut self) -> Option<&[u8]> {
        match self {
            LegRead::Stream(r) => r.recv_data().await,
            LegRead::Dgram(rx) => rx.recv_data().await,
        }
    }
}

impl LegWrite {
    async fn send(&mut self, frame: &[u8]) -> Result<()> {
        match self {
            LegWrite::Stream(w) => w.send(frame).await,
            LegWrite::Dgram { tx, .. } => tx.send(frame).await,
        }
    }
}

/// Move inner frames between two claimed legs until either dies or `stop`
/// resolves, then drop both. A dgram leg carries no EOF of its own, so closing
/// the pair's other leg here is the only way its party learns the relay is
/// gone.
async fn splice_relay(a: RelayLeg, b: RelayLeg, stop: crate::sync::OneshotRx<()>) {
    let (mut a_read, mut a_write) = a.split();
    let (mut b_read, mut b_write) = b.split();
    tokio::select! {
        _ = pump_leg(&mut a_read, &mut b_write) => {}
        _ = pump_leg(&mut b_read, &mut a_write) => {}
        _ = stop => {}
    }
}

async fn pump_leg(from: &mut LegRead, to: &mut LegWrite) {
    while let Some(frame) = from.recv().await {
        if to.send(frame).await.is_err() {
            break;
        }
    }
}

/// One party's probe progress and settled path. `probe_id` is assigned when
/// the party can probe (udp control transport). `candidates` is `None` until
/// the party settles: the server-observed public mapping plus the party's
/// reported local candidate, or empty for a relay-only party. `path` holds
/// the party's `PeerPath` report, the only signal the server gets about a
/// punch that never touches it.
#[derive(Default)]
struct PartyProbe {
    probe_id: Option<u64>,
    candidates: Option<Vec<SocketAddr>>,
    path: Option<PathStatus>,
}

/// An outstanding rendezvous id (a probe or a relay leg) and the party that
/// may present it: the pair it belongs to, the client it was handed to, and
/// the capability that client must show.
struct Claim {
    pair_id: u64,
    client_id: String,
    capability: Capability,
}

/// Claim an id for `client_id` and return its pair. An id is single-use, so a
/// second claim of the same id finds nothing.
#[inline(never)]
fn take_claim(
    claims: &Mutex<HashMap<u64, Claim>>,
    id: u64,
    client_id: &str,
    capability: &Capability,
) -> Option<u64> {
    let mut claims = claims.lock().unwrap();
    let authorized = claims
        .get(&id)
        .is_some_and(|claim| client_id == claim.client_id && capability == &claim.capability);
    authorized
        .then(|| claims.remove(&id))
        .flatten()
        .map(|claim| claim.pair_id)
}

/// A parked public UDP source awaiting the matching UDP-forward setup conv.
struct UdpPending {
    client_id: String,
    control_tx: mpsc::Sender<Vec<u8>>,
    capability: Capability,
    public_socket: Arc<UdpSocket>,
    public_src: SocketAddr,
    public_local: Option<crate::pktinfo::LocalAddr>,
    dgram_rx: Inbound,
    idle: Duration,
    cancel: watch::Receiver<bool>,
}

struct PendingStream {
    client_id: String,
    control_tx: mpsc::Sender<Vec<u8>>,
    capability: Capability,
    tx: crate::sync::OneshotTx<Noise>,
}

pub(crate) struct Server {
    #[cfg(test)]
    ready: Arc<Notify>,
    tasks: crate::tasks::TaskTracker,
    fatal_tx: watch::Sender<Option<String>>,
    persistence:
        tokio::sync::Mutex<Option<crate::sync::OneshotRx<Result<config::codec::Generation>>>>,
    save_aborted: Arc<AtomicBool>,
    /// Swapped whole when the config file's `[[clients]]` change; a handshake
    /// takes the table current when it starts.
    client_credentials: RwLock<Arc<ClientCredentials>>,
    /// What a reloaded `[[clients]]` resolves against: the `--client` entries
    /// used when the file has none, and the seed for entries without a secret.
    cli_clients: Vec<config::CfgClient>,
    seed: Option<Seed>,
    admin_psk: Option<[u8; 32]>,
    discovery_psk: Option<[u8; 32]>,
    held_window: Duration,
    server_id: String,
    next_id: Mutex<u64>,
    pending: Mutex<HashMap<u64, PendingStream>>,
    udp_pending: Mutex<HashMap<u64, UdpPending>>,
    clients: Mutex<HashMap<String, ClientHandle>>,
    /// Every peer identity a completed proof has ever registered on this
    /// server, kept across disconnects so `PeerConnect` can tell an offline
    /// peer from an unknown one. An unproven claim is never remembered here.
    known_peer_identities: Mutex<HashSet<PeerIdentity>>,
    /// Accepted rendezvous pairs by `pair_id`.
    pairs: Mutex<HashMap<u64, Pair>>,
    /// Outstanding probe ids to their owning `pair_id`, letting the udp
    /// control listener classify a stateless-handshake app id as a probe.
    /// Taken after `pairs` when both are held; entries die with their pair.
    probes: Mutex<HashMap<u64, Claim>>,
    /// Outstanding relay leg ids to their owning `pair_id`, letting a claimed
    /// data channel find the pair to splice it into. Same lock rules as
    /// `probes`; a leg id is single-use and removed when it is claimed.
    relay_legs: Mutex<HashMap<u64, Claim>>,
    routes: Mutex<HashMap<RouteKey, Route>>,
    listeners: Mutex<HashMap<RouteKey, ListenerHandle>>,
    // A CLI pin survives a failed bind, which leaves no live handle.
    cli_listeners: Vec<RouteKey>,
    handshakes: Arc<Semaphore>,
    config_path: Option<PathBuf>,
    /// None uses --client. A runtime edit can explicitly select an empty list.
    file_clients: Mutex<Option<Vec<config::CfgClient>>>,
    /// Excludes reloads and other edits until the current edit finishes saving.
    save_lock: tokio::sync::Mutex<ConfigState>,
    /// Software learning switch between the one server device and its client
    /// port(s). Built once in `run()` when a `--tap`/`--tun` device is opened;
    /// absent on a runtime-only node with no device. A `--tap` switch gives each
    /// client its own port; a `--tun` switch serves one client.
    #[cfg(target_os = "linux")]
    switch: Option<Arc<bridge::TapSwitch>>,
}

impl Server {
    fn capability() -> Result<Capability> {
        let mut capability = [0u8; crate::proto::CAPABILITY_LEN];
        crate::secret::fill_bytes(&mut capability)
            .map_err(|e| -> crate::Error { errf!("cannot read the system random source: {e}") })?;
        Ok(capability)
    }

    fn client_credentials(&self) -> Arc<ClientCredentials> {
        self.client_credentials.read().unwrap().clone()
    }

    fn next_id(&self) -> u64 {
        let mut id = self.next_id.lock().unwrap();
        let next = *id;
        *id += 1;
        next
    }

    /// Resolve a public listener key to the id of the client that should serve
    /// it. An explicit route wins; with no route and exactly one connected
    /// client, that client is the implicit target (single-client deployments
    /// need no route). Locks are taken and dropped one at a time.
    fn serving_client_id(&self, key: RouteKey) -> Option<String> {
        let routed_id = self
            .routes
            .lock()
            .unwrap()
            .get(&key)
            .map(|r| r.client_id.clone());
        routed_id.or_else(|| {
            let clients = self.clients.lock().unwrap();
            if clients.len() == 1 {
                clients.keys().next().cloned()
            } else {
                None
            }
        })
    }

    /// The connected client's handle for the target `serving_client_id`
    /// resolves. Locks are never held across a `try_send`.
    fn route_to(&self, key: RouteKey) -> Option<ClientHandle> {
        let id = self.serving_client_id(key)?;
        self.clients.lock().unwrap().get(&id).cloned()
    }

    /// Register a new public stream against the routed client, notify it, and
    /// return the channel that will receive the matching data connection plus
    /// the relay's idle window (the client's per-forward option or the proto
    /// default). `addrs` is a TCP accept's `(peer, local)` pair; when the routed
    /// client flagged this TCP port for PROXY headers, the open is sent as
    /// `OpenProxy` carrying them. `None` if no client serves this key. The
    /// `try_send` runs outside every lock.
    fn open(
        &self,
        bind_ip: Ipv4Addr,
        proto: Proto,
        port: u16,
        addrs: Option<(SocketAddr, SocketAddr)>,
    ) -> Option<(
        u64,
        crate::sync::OneshotRx<Noise>,
        Duration,
        watch::Receiver<bool>,
    )> {
        let handle = self.route_to((bind_ip, proto, port))?;
        let opt = handle.fwd.get(&(proto, port)).copied();
        let idle = opt.and_then(|o| o.idle).unwrap_or(match proto {
            Proto::Tcp => bridge::TCP_IDLE,
            Proto::Udp => bridge::UDP_IDLE,
        });
        let id = self.next_id();
        let capability = Self::capability().ok()?;
        let (tx, rx) = crate::sync::oneshot_channel();
        let cancel = handle.cancel.subscribe();
        if *cancel.borrow() {
            return None;
        }
        self.pending.lock().ok()?.insert(
            id,
            PendingStream {
                client_id: handle.auth.client_id.clone(),
                control_tx: handle.tx.clone(),
                capability,
                tx,
            },
        );
        if *cancel.borrow() {
            self.pending.lock().ok()?.remove(&id);
            return None;
        }
        let msg = match addrs {
            Some((peer, local)) if proto == Proto::Tcp && opt.is_some_and(|o| o.proxy) => {
                Msg::OpenProxy {
                    port,
                    id,
                    capability,
                    peer,
                    local,
                }
                .encode()
            }
            _ => Msg::Open {
                proto,
                port,
                id,
                capability,
            }
            .encode(),
        };
        if handle.tx.try_send(msg).is_err() {
            self.pending.lock().ok()?.remove(&id);
            return None;
        }
        Some((id, rx, idle, cancel))
    }

    fn revoke_claims(&self, client_id: &str, control_tx: &mpsc::Sender<Vec<u8>>) {
        if let Ok(mut pending) = self.pending.lock() {
            pending.retain(|_, pending| {
                pending.client_id != client_id || !pending.control_tx.same_channel(control_tx)
            });
        }
        if let Ok(mut pending) = self.udp_pending.lock() {
            pending.retain(|_, pending| {
                pending.client_id != client_id || !pending.control_tx.same_channel(control_tx)
            });
        }
    }

    /// Resolve a consumer's `PeerConnect` into a `PeerResult` status, inserting
    /// a pair on acceptance. The provider is resolved by identity over the
    /// live announced clients; the pair itself is kept between the two
    /// registry client ids. `None` means drop the frame without a reply: the
    /// sending session never announced or lost its registry slot. The clients
    /// guard spans the ownership check, the provider check, and the insert, so
    /// a pair only lands while both parties' entries are live and owned; a
    /// teardown or supersession swaps the registry before invalidating pairs,
    /// so a racing insert is either refused here or cleared by that
    /// invalidation. The busy check and the insert share the pair-table lock,
    /// so two consumers racing for an exclusive provider cannot both pair, and
    /// the same lock hold drops this consumer's own prior pair for the peer and
    /// capability it is asking for again. Lock order is clients before pairs. A
    /// failure status carries pair_id 0.
    #[inline(never)]
    fn peer_connect(
        &self,
        consumer_id: &str,
        consumer_tx: &mpsc::Sender<Vec<u8>>,
        provider: &PeerIdentity,
        want: u8,
    ) -> Option<(u64, PeerStatus)> {
        let clients = self.clients.lock().unwrap();
        let consumer = clients.get(consumer_id)?;
        if !consumer.tx.same_channel(consumer_tx) || consumer.peer_provides.is_none() {
            return None;
        }
        // A party never pairs with itself. The punch elects its roles by
        // comparing the two identities, so equal identities leave both ends
        // responders: neither can send handshake message one, the pair burns
        // its deadline, and an exclusive provider's one slot is held by a
        // pair that carries nothing.
        if consumer.peer_identity.as_ref() == Some(provider) {
            return Some((0, PeerStatus::UnknownPeer));
        }
        let resolved = clients
            .iter()
            .find(|(_, h)| h.peer_identity.as_ref() == Some(provider));
        let Some((provider_id, handle)) = resolved else {
            drop(clients);
            // An identity a completed proof has registered before but that no
            // live session holds is offline; one no proof has ever landed is
            // unknown.
            if self
                .known_peer_identities
                .lock()
                .unwrap()
                .contains(provider)
            {
                return Some((0, PeerStatus::PeerOffline));
            }
            return Some((0, PeerStatus::UnknownPeer));
        };
        let provider_id = provider_id.clone();
        if handle.tx.is_closed() {
            return Some((0, PeerStatus::PeerOffline));
        }
        // A provider whose announced bitset lacks the requested bit provides
        // nothing.
        if handle.peer_provides.is_none_or(|p| p & want == 0) {
            return Some((0, PeerStatus::NotProvided));
        }
        let mut pairs = self.pairs.lock().unwrap();
        // A consumer holds one pair per peer and capability: that triple is the
        // consumer slot's identity, and a slot asks again only after it has
        // dropped whatever its last cycle left. The server sees a direct pair
        // die only through the control session that carries no part of it, so
        // a pair the consumer abandoned would otherwise answer that consumer's
        // own retry with `peer_busy` for as long as the session stayed up.
        // Dropping the replaced pair stops the splice it carried, which closes
        // both relay legs.
        for (id, pair) in pairs
            .extract_if(|_, p| {
                p.consumer_id == consumer_id && p.provider_id == provider_id && p.want == want
            })
            .collect::<Vec<_>>()
        {
            self.forget_pair_ids(&pair);
            crate::elog!("peer pair {id}: replaced by a fresh request");
        }
        // Exit is exclusive: a tun provider serves one consumer. Segment is
        // multi-consumer, so it is never busy here.
        if want == PROVIDES_EXIT
            && pairs
                .values()
                .any(|p| p.provider_id == provider_id && p.want == want)
        {
            return Some((0, PeerStatus::PeerBusy));
        }
        let pair_id = self.next_id();
        let Ok(challenge) = Self::capability() else {
            // Answered so the consumer's slot fails now with the real reason
            // instead of waiting out its cycle deadline.
            crate::elog!(
                "peer pair {consumer_id} -> {provider_id} refused: random source unavailable"
            );
            return Some((0, PeerStatus::ServerFailure));
        };
        pairs.insert(
            pair_id,
            Pair {
                consumer_id: consumer_id.to_string(),
                provider_id: provider_id.clone(),
                want,
                challenge,
                consumer: PartyProbe::default(),
                provider: PartyProbe::default(),
                info_sent: false,
                relay: None,
            },
        );
        crate::elog!("peer pair {pair_id}: {consumer_id} -> {provider_id}");
        Some((pair_id, PeerStatus::Accepted))
    }

    /// Record a proven announce: write the bitset and identity on the
    /// sender's registry entry, remember the identity, and clear the peer
    /// state of any other live session holding it. Returns the control
    /// address for the ack and the displaced sessions; the caller invalidates
    /// the displaced pairs and answers each displaced session. `None` means
    /// the sender no longer owns its registry slot, so nothing registers. The
    /// recorded entry gates every later peer tag to this client.
    #[inline(never)]
    fn record_peer_claim(
        &self,
        client_id: &str,
        tx: &mpsc::Sender<Vec<u8>>,
        provides: u8,
        identity: PeerIdentity,
    ) -> Option<(Option<SocketAddr>, Vec<DisplacedClaim>)> {
        let (observed, displaced) = {
            let mut clients = self.clients.lock().unwrap();
            if !clients
                .get(client_id)
                .is_some_and(|h| h.tx.same_channel(tx))
            {
                return None;
            }
            let mut displaced = Vec::new();
            let mut observed = None;
            for (id, h) in clients.iter_mut() {
                if *id == client_id {
                    h.peer_provides = Some(provides);
                    h.peer_identity = Some(identity);
                    observed = h.observed;
                } else if h.peer_identity == Some(identity) {
                    h.peer_provides = None;
                    h.peer_identity = None;
                    displaced.push(DisplacedClaim {
                        client_id: id.clone(),
                        tx: h.tx.clone(),
                    });
                }
            }
            (observed, displaced)
        };
        self.known_peer_identities.lock().unwrap().insert(identity);
        Some((observed, displaced))
    }

    /// Remove and return every pair `client_id` is a party to, dropping any
    /// outstanding probe and relay leg ids with them. A pair must not outlive
    /// either party's control session, so this runs when a session ends and
    /// when a reconnect supersedes it. The caller drops the returned pairs,
    /// which tears down any relay they carry.
    fn invalidate_pairs(&self, client_id: &str) -> Vec<(u64, Pair)> {
        let removed: Vec<(u64, Pair)> = self
            .pairs
            .lock()
            .unwrap()
            .extract_if(|_, p| p.consumer_id == client_id || p.provider_id == client_id)
            .collect();
        for (_, p) in &removed {
            self.forget_pair_ids(p);
        }
        removed
    }

    /// Drop the rendezvous ids a removed pair owned: its outstanding probe
    /// ids and any relay leg id still unclaimed. Both maps are taken after
    /// `pairs` and never together.
    fn forget_pair_ids(&self, pair: &Pair) {
        {
            let mut probes = self.probes.lock().unwrap();
            for id in [pair.consumer.probe_id, pair.provider.probe_id]
                .into_iter()
                .flatten()
            {
                probes.remove(&id);
            }
        }
        let mut relay_legs = self.relay_legs.lock().unwrap();
        for id in pair.relay.iter().flat_map(|r| r.legs) {
            relay_legs.remove(&id);
        }
    }

    /// Start candidate discovery for a freshly accepted pair: send both
    /// parties a `PeerProbe` naming the peer and the pair's capability, and arm
    /// the pairing deadline. Only a udp-transport party's probe id is mapped,
    /// so only that party can present it; a tcp-transport party never probes,
    /// takes the frame as the pair notification alone, and settles as
    /// relay-only at once, so a pair of tcp clients is finished before the
    /// deadline task even arms. Every party hears of a pair through a frame
    /// naming its capability, which is what lets a node announcing both bits
    /// place the pair. The sends run outside every lock; lock order is clients,
    /// pairs, probes, with `next_id` a leaf.
    #[inline(never)]
    fn start_pair_probes(self: &Arc<Self>, pair_id: u64) {
        let mut sends: Vec<(mpsc::Sender<Vec<u8>>, Vec<u8>)> = Vec::new();
        let settled = {
            let clients = self.clients.lock().unwrap();
            let mut pairs = self.pairs.lock().unwrap();
            let Some(pair) = pairs.get_mut(&pair_id) else {
                return;
            };
            let consumer_id = pair.consumer_id.clone();
            let provider_id = pair.provider_id.clone();
            let want = pair.want;
            let challenge = pair.challenge;
            let mut probes = self.probes.lock().unwrap();
            for (id, peer_id, party) in [
                (&consumer_id, &provider_id, &mut pair.consumer),
                (&provider_id, &consumer_id, &mut pair.provider),
            ] {
                // An entry gone or swapped mid-teardown is left unsettled: the
                // pending invalidation clears this pair, and a probe must not
                // ride a session that never announced.
                let Some(h) = clients.get(id).filter(|h| h.peer_provides.is_some()) else {
                    continue;
                };
                // The frame names the other party by identity; an entry that
                // lost its identity mid-teardown is left to the pending
                // invalidation like one that lost its announce.
                let Some(peer_identity) = clients.get(peer_id).and_then(|h| h.peer_identity) else {
                    continue;
                };
                let probe_id = self.next_id();
                let probe_capability = match h.transport {
                    // The id stays out of the map, so a probe presented under
                    // it is refused like any unknown app id.
                    ActiveTransport::Tcp => {
                        party.candidates = Some(Vec::new());
                        [0; crate::proto::CAPABILITY_LEN]
                    }
                    ActiveTransport::Udp => {
                        let Ok(capability) = Self::capability() else {
                            // The party gets no probe frame and the pair dies
                            // at its deadlines.
                            crate::elog!(
                                "peer pair {pair_id}: probe allocation for {id} failed: \
                                 random source unavailable"
                            );
                            continue;
                        };
                        party.probe_id = Some(probe_id);
                        probes.insert(
                            probe_id,
                            Claim {
                                pair_id,
                                client_id: id.clone(),
                                capability,
                            },
                        );
                        capability
                    }
                };
                sends.push((
                    h.tx.clone(),
                    Msg::PeerProbe {
                        pair_id,
                        peer_id: peer_identity,
                        probe_id,
                        probe_capability,
                        challenge,
                        provides: want,
                    }
                    .encode(),
                ));
            }
            pair.consumer.candidates.is_some() && pair.provider.candidates.is_some()
        };
        for (tx, msg) in sends {
            tx.try_send(msg).ok();
        }
        if settled {
            self.finish_pair(pair_id);
            return;
        }
        let srv = self.clone();
        self.tasks.spawn(async move {
            tokio::time::sleep(PAIR_PROBE_DEADLINE).await;
            srv.finish_pair(pair_id);
        });
    }

    /// Record a probing party's settled candidate list. Returns the pair id
    /// when the report completes the pair (both parties settled, info frames
    /// still unsent), telling the caller to finish it; a duplicate or
    /// orphaned report settles nothing. The probes guard is released before
    /// the pairs lock is taken.
    #[cfg(test)]
    fn settle_probe(&self, probe_id: u64, candidates: Vec<SocketAddr>) -> Option<u64> {
        let pair_id = self.probes.lock().unwrap().get(&probe_id)?.pair_id;
        self.settle_probe_for_pair(pair_id, probe_id, candidates)
    }

    #[inline(never)]
    fn settle_probe_for_pair(
        &self,
        pair_id: u64,
        probe_id: u64,
        candidates: Vec<SocketAddr>,
    ) -> Option<u64> {
        let mut pairs = self.pairs.lock().unwrap();
        let pair = pairs.get_mut(&pair_id)?;
        let party = if pair.consumer.probe_id == Some(probe_id) {
            &mut pair.consumer
        } else if pair.provider.probe_id == Some(probe_id) {
            &mut pair.provider
        } else {
            return None;
        };
        if party.candidates.is_some() {
            return None;
        }
        party.candidates = Some(candidates);
        (!pair.info_sent
            && pair.consumer.candidates.is_some()
            && pair.provider.candidates.is_some())
        .then_some(pair_id)
    }

    fn take_probe(&self, probe_id: u64, client_id: &str, capability: &Capability) -> Option<u64> {
        take_claim(&self.probes, probe_id, client_id, capability)
    }

    /// Send both parties their `PeerInfo`, each carrying the other party's
    /// candidates; a party that never settled contributes an empty
    /// (relay-only) list. Idempotent: the first call marks the pair reported
    /// and clears its probe ids. Frames go only to sessions that announced,
    /// and the sends run outside every lock.
    fn finish_pair(&self, pair_id: u64) {
        let (consumer_id, provider_id, consumer_c, provider_c) = {
            let mut pairs = self.pairs.lock().unwrap();
            let Some(pair) = pairs.get_mut(&pair_id) else {
                return;
            };
            if pair.info_sent {
                return;
            }
            pair.info_sent = true;
            let mut probes = self.probes.lock().unwrap();
            for id in [pair.consumer.probe_id, pair.provider.probe_id]
                .into_iter()
                .flatten()
            {
                probes.remove(&id);
            }
            drop(probes);
            (
                pair.consumer_id.clone(),
                pair.provider_id.clone(),
                pair.consumer.candidates.clone().unwrap_or_default(),
                pair.provider.candidates.clone().unwrap_or_default(),
            )
        };
        let (consumer_tx, provider_tx) = {
            let clients = self.clients.lock().unwrap();
            let announced = |id: &str| {
                clients
                    .get(id)
                    .filter(|h| h.peer_provides.is_some())
                    .map(|h| h.tx.clone())
            };
            (announced(&consumer_id), announced(&provider_id))
        };
        for (tx, candidates) in [(consumer_tx, provider_c), (provider_tx, consumer_c)] {
            if let Some(tx) = tx {
                send(
                    &tx,
                    Msg::PeerInfo {
                        pair_id,
                        candidates,
                    },
                );
            }
        }
    }

    /// Record a party's punch outcome against its pair, and open the relay on
    /// the first `relay` report. The sender must own its registry slot, have
    /// announced peer support, and be a party of a live pair; anything else is
    /// dropped. The first report per party wins, so a repeat cannot rewrite a
    /// settled path, and the second party's report (or a `direct` from the
    /// other side) opens no second relay. Each party gets its own leg id: two
    /// parties cannot both claim one id through a oneshot pending entry. Lock
    /// order is clients, pairs, relay legs, with `next_id` a leaf; the sends
    /// run outside every lock. Opening the relay arms the claim deadline, so a
    /// leg that never arrives cannot pin the pair.
    #[inline(never)]
    fn peer_path(
        self: &Arc<Self>,
        client_id: &str,
        tx: &mpsc::Sender<Vec<u8>>,
        pair_id: u64,
        status: PathStatus,
    ) {
        let mut sends: Vec<(mpsc::Sender<Vec<u8>>, Vec<u8>)> = Vec::new();
        let mut opened = false;
        {
            let clients = self.clients.lock().unwrap();
            let owned = clients
                .get(client_id)
                .is_some_and(|h| h.tx.same_channel(tx) && h.peer_provides.is_some());
            if !owned {
                return;
            }
            let mut pairs = self.pairs.lock().unwrap();
            let Some(pair) = pairs.get_mut(&pair_id) else {
                return;
            };
            let party = if pair.consumer_id == client_id {
                &mut pair.consumer
            } else if pair.provider_id == client_id {
                &mut pair.provider
            } else {
                return;
            };
            if party.path.is_some() {
                return;
            }
            party.path = Some(status);
            if status == PathStatus::Relay && pair.relay.is_none() {
                let legs = [self.next_id(), self.next_id()];
                let (Ok(consumer_capability), Ok(provider_capability)) =
                    (Self::capability(), Self::capability())
                else {
                    // No relay opens and the pair dies at its deadlines.
                    crate::elog!(
                        "peer pair {pair_id}: relay allocation failed: random source unavailable"
                    );
                    return;
                };
                let mut relay_legs = self.relay_legs.lock().unwrap();
                for ((&id, party_id), capability) in legs
                    .iter()
                    .zip([&pair.consumer_id, &pair.provider_id])
                    .zip([consumer_capability, provider_capability])
                {
                    relay_legs.insert(
                        id,
                        Claim {
                            pair_id,
                            client_id: party_id.clone(),
                            capability,
                        },
                    );
                    if let Some(h) = clients.get(party_id).filter(|h| h.peer_provides.is_some()) {
                        sends.push((
                            h.tx.clone(),
                            Msg::PeerRelayOpen {
                                pair_id,
                                id,
                                capability,
                            }
                            .encode(),
                        ));
                    }
                }
                drop(relay_legs);
                pair.relay = Some(Relay {
                    legs,
                    state: RelayState::Open,
                });
                opened = true;
            }
        }
        for (tx, msg) in sends {
            tx.try_send(msg).ok();
        }
        let name = crate::proto::path_name(status);
        crate::elog!("peer pair {pair_id}: {client_id} reports the {name} path");
        if opened {
            crate::elog!("peer pair {pair_id}: opening the relay");
            let srv = self.clone();
            self.tasks.spawn(async move {
                tokio::time::sleep(RELAY_CLAIM_DEADLINE).await;
                srv.reap_unclaimed_relay(pair_id);
            });
        }
    }

    /// Drop a pair whose relay opened but never spliced: neither party claimed
    /// its leg, or only one did and the other never arrived. Such a pair
    /// carries nothing, so it goes the way a finished splice goes, leaving a
    /// fresh `PeerConnect` as the recovery. A pair already spliced is left to
    /// `end_relay`.
    fn reap_unclaimed_relay(&self, pair_id: u64) {
        let removed = {
            let mut pairs = self.pairs.lock().unwrap();
            let unclaimed = pairs
                .get(&pair_id)
                .and_then(|p| p.relay.as_ref())
                .is_some_and(|r| !matches!(r.state, RelayState::Spliced { .. }));
            unclaimed.then(|| pairs.remove(&pair_id)).flatten()
        };
        let Some(pair) = removed else {
            return;
        };
        self.forget_pair_ids(&pair);
        crate::elog!("peer pair {pair_id}: the relay legs were never claimed");
    }

    /// Claim a relay leg id and return the pair it belongs to. A leg id is
    /// single-use, so a second claim of the same id finds nothing. Callers
    /// claim before they build the leg, so a duplicate claim never registers
    /// transport state the winner then loses.
    fn take_relay_leg(&self, id: u64, client_id: &str, capability: &Capability) -> Option<u64> {
        take_claim(&self.relay_legs, id, client_id, capability)
    }

    /// Park a claimed leg against its pair, splicing the two once both are in.
    /// A leg whose pair died between the claim and here is dropped, which
    /// closes it. The splice removes the pair when it ends: a relayed pair
    /// whose legs are gone carries nothing, and holding it would keep an
    /// exclusive provider busy for a session that never times out.
    fn park_relay_leg(self: &Arc<Self>, pair_id: u64, leg: RelayLeg) {
        let mut pairs = self.pairs.lock().unwrap();
        let Some(relay) = pairs.get_mut(&pair_id).and_then(|p| p.relay.as_mut()) else {
            return;
        };
        match std::mem::replace(&mut relay.state, RelayState::Open) {
            RelayState::Open => relay.state = RelayState::Parked(leg),
            RelayState::Parked(first) => {
                let (stop_tx, stop_rx) = crate::sync::oneshot_channel();
                let srv = self.clone();
                self.tasks.spawn(async move {
                    splice_relay(first, leg, stop_rx).await;
                    srv.end_relay(pair_id);
                });
                relay.state = RelayState::Spliced { _stop: stop_tx };
            }
            // A pair that is already spliced holds both its legs, so this one
            // is dropped.
            state @ RelayState::Spliced { .. } => relay.state = state,
        }
    }

    /// Remove a pair whose splice has ended, with any rendezvous ids it still
    /// owns. A fresh `PeerConnect` is the only recovery, matching every other
    /// path change.
    fn end_relay(&self, pair_id: u64) {
        let removed = self.pairs.lock().unwrap().remove(&pair_id);
        let Some(pair) = removed else {
            return;
        };
        self.forget_pair_ids(&pair);
        crate::elog!("peer pair {pair_id}: relay closed");
    }
}

/// DHT announce settings. An unset IP is auto-detected via the DHT; an unset port
/// defaults to the control port.
pub struct DhtAnnounce {
    pub ip: Option<Ipv4Addr>,
    pub port: Option<u16>,
}

/// One public listener the server starts at boot, with its config source. A
/// `cli_locked` listener is pinned by a CLI arg: admin may not remove it, and it
/// is persisted only when it is also a file-declared listener (`source == File`).
pub struct ListenerSpec {
    pub bind_ip: Ipv4Addr,
    pub proto: Proto,
    pub port: u16,
    pub source: Source,
    pub cli_locked: bool,
}

/// One route the server seeds at boot, with its config source.
pub struct RouteSpec {
    pub bind_ip: Ipv4Addr,
    pub proto: Proto,
    pub port: u16,
    pub client_id: String,
    pub source: Source,
}

struct ClientCredentialSpec {
    client_id: String,
    secret: String,
}

/// Resolve the authorized clients: the config file's `[[clients]]` when it has
/// any, else the `--client` entries. An entry without a secret takes its
/// credential from the seed.
fn client_specs(
    file: &[config::CfgClient],
    cli: &[config::CfgClient],
    seed: Option<&Seed>,
) -> Result<Vec<ClientCredentialSpec>> {
    let (entries, no_credential) = if file.is_empty() {
        (
            cli,
            "give --client ID:64-HEX or set a seed (--seed or ZERONAT_SEED)",
        )
    } else {
        (file, "add `secret` or set [server].seed")
    };
    entries
        .iter()
        .map(|client| {
            let secret = match (&client.secret, seed) {
                (Some(secret), _) => secret.clone(),
                (None, Some(seed)) => seed.client(&client.id),
                (None, None) => {
                    return Err(errf!(
                        "client `{}` has no credential: {no_credential}",
                        client.id
                    ));
                }
            };
            Ok(ClientCredentialSpec {
                client_id: client.id.clone(),
                secret,
            })
        })
        .collect()
}

/// TUN all-ports mode. The server forwards every inbound port (except the
/// control port and `except`) plus ICMP to one client over an L3 tunnel.
/// `device` is the server's tunnel endpoint (address `.1`); `client_ip` (`.2`)
/// is the NAT target. `subnet` is the tunnel network base. `exit` masquerades
/// the client's outbound traffic out `exit_iface`, or out the default-route
/// interface when `exit_iface` is unset.
pub struct ServerTun {
    pub device: TunConfig,
    pub subnet: Ipv4Addr,
    pub client_ip: Ipv4Addr,
    pub except: Vec<u16>,
    pub exit: bool,
    pub exit_iface: Option<String>,
}

/// Everything the server needs to boot. `config_path` is the file to auto-save
/// mutations into, or `None` for a runtime-only node. The `file_*` fields
/// carry the loaded `[server]` table so a save preserves it verbatim.
pub struct ServerSettings {
    pub raw: Option<crate::tap::RawConfig>,
    /// Seconds from the start of serving, including config reconciliation.
    pub exit_after: Option<u64>,
    pub bind: Ipv4Addr,
    pub control_port: u16,
    pub secret: String,
    /// The credential the DHT record is keyed by; required with `dht`, unused
    /// otherwise. Never derived from `secret`, so handing out discovery does
    /// not hand out session access.
    pub discovery: Option<String>,
    /// The `--client` entries, authorized when the config file has no
    /// `[[clients]]`.
    pub cli_clients: Vec<config::CfgClient>,
    /// Fills the credential of each client entry without a secret.
    pub seed: Option<Seed>,
    /// How long a quiet session keeps its client id against a new connection
    /// with the same credential; zero lets every new connection take over.
    pub held_window: Duration,
    pub admin_secret: Option<String>,
    pub server_id: String,
    pub tap: Option<TapConfig>,
    pub tun: Option<ServerTun>,
    pub dht: Option<DhtAnnounce>,
    pub listeners: Vec<ListenerSpec>,
    pub routes: Vec<RouteSpec>,
    pub config_path: Option<PathBuf>,
    /// Digest of a malformed file that could not be moved aside at startup.
    pub malformed_config: Option<[u8; 32]>,
    pub file_id: Option<String>,
    pub file_control: Option<String>,
    pub file_seed: Option<String>,
    pub file_admin_secret: Option<String>,
    pub file_clients: Vec<config::CfgClient>,
    pub file_exit: Option<bool>,
    pub file_exit_iface: Option<String>,
}

/// The netfilter plan for the TUN device. With `exit` on, the egress interface
/// is `exit_iface` when set, else the default-route interface parsed from
/// `route_table` (`/proc/net/route` contents).
#[cfg(target_os = "linux")]
fn tun_nat_plan(
    st: &ServerTun,
    control_port: u16,
    route_table: &str,
) -> Result<netfilter::NatPlan> {
    let egress = match (st.exit, &st.exit_iface) {
        (false, _) => None,
        (true, Some(iface)) => Some(iface.clone()),
        (true, None) => Some(
            crate::route::default_route_iface(route_table, &st.device.name)
                .ok_or("--exit could not detect the egress interface; pass --exit-iface")?,
        ),
    };
    Ok(netfilter::NatPlan {
        iface: st.device.name.clone(),
        subnet: st.subnet,
        prefix_len: st.device.prefix_len,
        server_ip: st.device.addr,
        mtu: st.device.mtu,
        dnat: Some(netfilter::DnatPlan {
            client_ip: st.client_ip,
            control_port,
            except: st.except.clone(),
        }),
        egress,
    })
}

type Background<T = ()> = std::pin::Pin<Box<dyn Future<Output = T> + Send>>;

/// Bound control sockets and devices. Drop order also applies before serving starts.
pub struct BootedServer {
    srv: Arc<Server>,
    listeners: Vec<ListenerSpec>,
    udp_control: Arc<UdpSocket>,
    tcp_control: TcpListener,
    cookies: CookieJar,
    epoch: u32,
    exit_after: Option<u64>,
    announce: Option<Background>,
    #[cfg(target_os = "linux")]
    reader: Option<Background<Result<()>>>,
    #[cfg(target_os = "linux")]
    _nat_guard: Option<netfilter::NatGuard>,
    #[cfg(target_os = "linux")]
    _firewall: Option<Arc<crate::tap::EbtablesGuard>>,
    #[cfg(target_os = "linux")]
    _iface_lock: Option<Arc<crate::tap::RawIfaceLock>>,
    #[cfg(unix)]
    _log: Arc<crate::secret::diagnostic::ServerLogGuard>,
}

static SIGNAL_EPOCH: AtomicU32 = AtomicU32::new(0);

struct Startup {
    epoch: u32,
    cancelled: Arc<AtomicBool>,
    #[cfg(unix)]
    handlers: Vec<signal_hook_registry::SigId>,
}

impl Startup {
    fn begin() -> Result<Self> {
        // Count signals received before the first boot if handlers were installed early.
        static STARTED: AtomicBool = AtomicBool::new(false);
        let epoch = SIGNAL_EPOCH.load(Ordering::SeqCst);
        let epoch = if STARTED.swap(true, Ordering::SeqCst) {
            epoch
        } else {
            0
        };
        install_startup_signals()?;
        let mut startup = Self {
            epoch,
            cancelled: Arc::default(),
            #[cfg(unix)]
            handlers: Vec::new(),
        };
        #[cfg(unix)]
        for signal in [libc::SIGINT, libc::SIGTERM] {
            let flag = startup.cancelled.clone();
            // SAFETY: the handler only stores to the flag for this boot.
            startup.handlers.push(unsafe {
                signal_hook_registry::register(signal, move || flag.store(true, Ordering::Release))?
            });
        }
        startup.check()?;
        Ok(startup)
    }

    fn check(&self) -> Result<()> {
        if self.epoch != SIGNAL_EPOCH.load(Ordering::SeqCst)
            || self.cancelled.load(Ordering::Acquire)
        {
            return Err(crate::Error::cancelled());
        }
        Ok(())
    }

    fn interrupted(&self, error: crate::Error) -> crate::Error {
        if self.cancelled.load(Ordering::Acquire)
            && error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::Interrupted)
        {
            crate::Error::cancelled()
        } else {
            error
        }
    }
}

#[cfg(unix)]
impl Drop for Startup {
    fn drop(&mut self) {
        for id in self.handlers.drain(..) {
            signal_hook_registry::unregister(id);
        }
    }
}

/// Check for interruption before the first server boot in the CLI.
pub fn startup_cancelled() -> bool {
    SIGNAL_EPOCH.load(Ordering::SeqCst) != 0
}

#[cfg(unix)]
static STARTUP_CANCEL_PIPE: std::sync::OnceLock<(std::io::PipeReader, std::io::PipeWriter)> =
    std::sync::OnceLock::new();

#[cfg(unix)]
pub(crate) fn startup_cancel_pipe() -> Option<&'static std::io::PipeReader> {
    STARTUP_CANCEL_PIPE.get().map(|(reader, _)| reader)
}

/// Share the sigaction registry with Tokio across repeated boots.
pub fn install_startup_signals() -> Result<()> {
    #[cfg(unix)]
    {
        static INSTALLED: std::sync::OnceLock<std::io::Result<()>> = std::sync::OnceLock::new();
        let result = INSTALLED.get_or_init(|| {
            use std::os::fd::AsRawFd;
            let (reader, writer) = std::io::pipe()?;
            let wake = writer.as_raw_fd();
            for fd in [reader.as_raw_fd(), wake] {
                // SAFETY: both pipe ends are open and owned by this initializer.
                if unsafe { libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            // Keep both ends alive even if only the first registration succeeds.
            STARTUP_CANCEL_PIPE
                .set((reader, writer))
                .map_err(|_| crate::secret::io_other("startup pipe already installed"))?;
            for signal in [libc::SIGINT, libc::SIGTERM] {
                // SAFETY: write is signal-safe. A full pipe already wakes the reader.
                unsafe {
                    signal_hook_registry::register(signal, move || {
                        SIGNAL_EPOCH.fetch_add(1, Ordering::SeqCst);
                        libc::write(wake, b"x".as_ptr().cast(), 1);
                    })?;
                }
            }
            Ok(())
        });
        if let Err(e) = result {
            return Err(errf!("cannot install startup signal handlers: {e}"));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn shutdown_signal() -> std::io::Result<Background> {
    register_signals(tokio::signal::unix::SignalKind::terminate())
}

#[cfg(unix)]
fn register_signals(termination: tokio::signal::unix::SignalKind) -> std::io::Result<Background> {
    use tokio::signal::unix::{signal, SignalKind};
    let epoch = SIGNAL_EPOCH.load(Ordering::SeqCst);
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(termination)?;
    Ok(Box::pin(async move {
        // Tokio may still have a notification queued from a previous boot.
        while SIGNAL_EPOCH.load(Ordering::SeqCst) == epoch {
            tokio::select! {
                _ = interrupt.recv() => {}
                _ = terminate.recv() => {}
            }
        }
    }))
}

#[cfg(windows)]
fn shutdown_signal() -> std::io::Result<Background> {
    use tokio::signal::windows;
    let mut interrupt = windows::ctrl_c()?;
    let mut brk = windows::ctrl_break()?;
    let mut close = windows::ctrl_close()?;
    Ok(Box::pin(async move {
        tokio::select! {
            _ = interrupt.recv() => {}
            _ = brk.recv() => {}
            _ = close.recv() => {}
        }
    }))
}

const ADMIN_NOT_DISTINCT: &str = "admin secret must differ from network and client credentials";
const DISCOVERY_NOT_DISTINCT: &str =
    "discovery credential must differ from network, client, and admin credentials";

/// The normalized credentials a server boots with.
struct Credentials {
    clients: ClientCredentials,
    admin_psk: Option<[u8; 32]>,
    #[cfg(feature = "dht")]
    discovery: Option<String>,
    discovery_psk: Option<[u8; 32]>,
}

/// Normalize and cross-check the network, client, admin and discovery
/// credentials.
#[inline(never)]
fn credentials(settings: &ServerSettings) -> Result<Credentials> {
    let secret = crate::secret::normalize(&settings.secret)?;
    let discovery = settings
        .discovery
        .as_deref()
        .map(crate::secret::normalize)
        .transpose()?;
    let discovery_psk = discovery.as_deref().map(crate::noise::derive_psk);
    let admin_secret = settings
        .admin_secret
        .as_deref()
        .map(crate::secret::normalize)
        .transpose()?;
    let admin_psk = admin_secret.as_deref().map(crate::noise::derive_psk);
    let specs = client_specs(
        &settings.file_clients,
        &settings.cli_clients,
        settings.seed.as_ref(),
    )?;
    let clients = client_table(&specs, admin_psk.as_ref(), discovery_psk.as_ref())?;
    if admin_secret.as_deref() == Some(secret.as_str()) {
        return Err(ADMIN_NOT_DISTINCT.into());
    }
    if let Some(d) = discovery.as_deref() {
        if d == secret || admin_secret.as_deref() == Some(d) {
            return Err(DISCOVERY_NOT_DISTINCT.into());
        }
    }
    Ok(Credentials {
        clients,
        admin_psk,
        #[cfg(feature = "dht")]
        discovery,
        discovery_psk,
    })
}

/// Build the authorized client table: ids and credentials unique, and no
/// credential equal to the admin or discovery one.
#[inline(never)]
fn client_table(
    specs: &[ClientCredentialSpec],
    admin_psk: Option<&[u8; 32]>,
    discovery_psk: Option<&[u8; 32]>,
) -> Result<ClientCredentials> {
    let mut table = ClientCredentials::new();
    let mut ids = HashSet::new();
    for credential in specs {
        config::codec::validate_string(&credential.client_id)?;
        if credential.client_id.is_empty() {
            return Err("client id must not be empty".into());
        }
        if !ids.insert(credential.client_id.clone()) {
            return Err(errf!("duplicate client id `{}`", credential.client_id));
        }
        let secret = crate::secret::normalize(&credential.secret)?;
        let psk = crate::noise::derive_psk(&secret);
        if admin_psk == Some(&psk) {
            return Err(ADMIN_NOT_DISTINCT.into());
        }
        if discovery_psk == Some(&psk) {
            return Err(DISCOVERY_NOT_DISTINCT.into());
        }
        let selector = crate::noise::client_selector(&psk);
        if table
            .insert(selector, (credential.client_id.clone(), psk))
            .is_some()
        {
            return Err("client credentials must be unique".into());
        }
    }
    Ok(table)
}

/// Open the `--tun` or `--tap` device, with the TUN NAT rules installed.
/// Carries the opened device with whether it is L2 (TAP/Ethernet) or L3
/// (TUN). The switch needs that distinction: an L2 device MAC-learns across
/// many ports, an L3 device serves exactly one client. The NAT guard tears the
/// rules down when dropped.
/// The opened device with whether it is L2, and the TUN NAT guard.
#[cfg(target_os = "linux")]
type OpenedDevice = (Option<(Arc<TapDevice>, bool)>, Option<netfilter::NatGuard>);

#[cfg(target_os = "linux")]
#[inline(never)]
fn open_device(settings: &ServerSettings) -> Result<OpenedDevice> {
    let mut nat_guard = None;
    let tap = if let Some(st) = &settings.tun {
        let route_table = std::fs::read_to_string("/proc/net/route").unwrap_or_default();
        let plan = tun_nat_plan(st, settings.control_port, &route_table)?;
        let dev = Arc::new(TapDevice::open_tun(&st.device)?);
        match netfilter::install(&plan) {
            netfilter::Outcome::Installed(g) => {
                let extra = if st.except.is_empty() {
                    String::new()
                } else {
                    format!(" + {} excluded", st.except.len())
                };
                crate::elog!(
                    "tun {}: forwarding all ports (except control{extra}) to {} via {}",
                    st.device.name,
                    st.client_ip,
                    g.backend_name(),
                );
                if settings.control_port != 22 && !st.except.contains(&22) {
                    crate::elog!(
                        "warning: port 22 (SSH) now routes to the client; pass --except 22 to keep \
                         administering this server over SSH"
                    );
                }
                if let Some(egress) = &plan.egress {
                    crate::elog!(
                        "tun {}: masquerading client traffic out {egress}",
                        st.device.name
                    );
                }
                nat_guard = Some(g);
            }
            netfilter::Outcome::Degraded(msg) => eprint!("{msg}"),
        }
        Some((dev, false))
    } else if let Some(cfg) = &settings.tap {
        Some((Arc::new(TapDevice::open(cfg)?), true))
    } else {
        None
    };
    Ok((tap, nat_guard))
}

/// Bind both control sockets and initialize admission in an entered Tokio runtime.
#[inline(never)]
pub fn boot(settings: ServerSettings) -> Result<BootedServer> {
    let startup = Startup::begin()?;
    #[cfg(unix)]
    let log = Arc::new(crate::secret::diagnostic::server_log());
    let cancel = Some(startup.cancelled.as_ref());
    crate::secret::check_entropy_readiness(Duration::from_secs(5), cancel)
        .map_err(|e| startup.interrupted(e.into()))?;
    startup.check()?;
    for value in [
        &settings.file_id,
        &settings.file_control,
        &settings.file_seed,
        &settings.file_admin_secret,
        &settings.file_exit_iface,
    ]
    .into_iter()
    .flatten()
    {
        config::codec::validate_string(value)?;
    }
    for client in settings.cli_clients.iter().chain(&settings.file_clients) {
        config::codec::validate_string(&client.id)?;
        if let Some(secret) = &client.secret {
            config::codec::validate_string(secret)?;
        }
    }
    for route in &settings.routes {
        config::codec::validate_string(&route.client_id)?;
    }
    if settings.raw.is_some()
        && (settings.tap.is_some()
            || settings.tun.is_some()
            || !settings.listeners.is_empty()
            || !settings.routes.is_empty()
            || settings.file_exit.is_some()
            || settings.file_exit_iface.is_some())
    {
        return Err(
            "--raw-iface conflicts with tunnels, listeners, routes and exit settings".into(),
        );
    }
    for listener in &settings.listeners {
        if listener.port == settings.control_port
            && (listener.bind_ip == settings.bind
                || listener.bind_ip.is_unspecified()
                || settings.bind.is_unspecified())
        {
            return Err(errf!(
                "{} listener {}:{} conflicts with control endpoint {}:{}",
                proto_name(listener.proto),
                listener.bind_ip,
                listener.port,
                settings.bind,
                settings.control_port
            ));
        }
    }
    let Credentials {
        clients: authorized_clients,
        admin_psk,
        #[cfg(feature = "dht")]
        discovery,
        discovery_psk,
    } = credentials(&settings)?;
    startup.check()?;
    let (udp_control, tcp_control) = bind_control_sockets(settings.bind, settings.control_port)?;
    let cookies = CookieJar::new()?;
    let announce: Option<Background> = if let Some(ann) = &settings.dht {
        #[cfg(feature = "dht")]
        {
            let discovery = discovery.ok_or("--server dht needs a discovery credential; pass --discovery or set ZERONAT_DISCOVERY_SECRET")?;
            let ip = ann.ip;
            let port = ann.port.unwrap_or(settings.control_port);
            Some(Box::pin(async move {
                crate::dht::announce_loop(&discovery, ip, port).await;
            }))
        }
        #[cfg(not(feature = "dht"))]
        {
            let _ = ann;
            return Err("this build has no dht support".into());
        }
    } else {
        None
    };

    startup.check()?;
    #[cfg(unix)]
    let tasks = crate::tasks::TaskTracker::with_log(log.clone());
    #[cfg(not(unix))]
    let tasks = crate::tasks::TaskTracker::default();
    let fatal_tx = watch::channel(None).0;
    #[cfg(not(target_os = "linux"))]
    if settings.raw.is_some() || settings.tap.is_some() || settings.tun.is_some() {
        return Err("--raw-iface, --tap and --tun are only supported on Linux".into());
    }
    #[cfg(target_os = "linux")]
    let (switch, reader, _nat_guard, firewall, iface_lock) = if let Some(raw) = &settings.raw {
        use crate::tap::{
            discover_raw_exclusions, EbtablesGuard, RawIfaceLock, RawPacket, WanMacPool,
        };
        let lock = Arc::new(RawIfaceLock::acquire(&raw.iface, raw.lock_dir.as_deref())?);
        let links = discover_raw_exclusions(&raw.iface, raw.bridge.as_deref(), cancel)
            .map_err(|e| startup.interrupted(e))?;
        let pool = WanMacPool::generate(&links.excluded)?;
        let mut packet =
            RawPacket::open_with_cancel(&raw.iface, cancel).map_err(|e| startup.interrupted(e))?;
        if packet.iface_mac() != links.iface_mac {
            return Err("raw interface MAC changed during startup".into());
        }
        let firewall = if raw.ebtables {
            startup.check()?;
            Some(Arc::new(EbtablesGuard::install(
                &raw.iface,
                pool.macs(),
                &lock,
                cancel,
            )?))
        } else {
            crate::elog!("warning: without --raw-ebtables, downstream frames for leased WAN MACs may flood LAN/Wi-Fi ports on a parent bridge");
            None
        };
        packet.retain_guards(firewall.clone(), lock.clone());
        let (switch, reader) =
            bridge::TapSwitch::detached_raw(packet, pool, tasks.subscribe(), fatal_tx.clone());
        (
            Some(switch),
            Some(crate::client::boxed(async move {
                reader.await;
                Ok(())
            })),
            None,
            firewall,
            Some(lock),
        )
    } else {
        let (tap, guard) = open_device(&settings)?;
        let switch = tap.map(|(dev, l2)| bridge::TapSwitch::detached(dev, l2));
        let reader = switch
            .clone()
            .map(|sw| crate::client::boxed(sw.read_until_error()));
        (switch, reader, guard, None, None)
    };

    let ServerSettings {
        server_id,
        listeners,
        routes,
        config_path,
        file_id,
        file_control,
        file_seed,
        file_admin_secret,
        file_clients,
        file_exit,
        file_exit_iface,
        cli_clients,
        seed,
        held_window,
        ..
    } = settings;
    let srv = Arc::new(Server {
        tasks,
        fatal_tx,
        #[cfg(test)]
        ready: Arc::default(),
        persistence: tokio::sync::Mutex::new(None),
        save_aborted: Arc::default(),
        client_credentials: RwLock::new(Arc::new(authorized_clients)),
        cli_clients,
        seed,
        admin_psk,
        discovery_psk,
        held_window,
        server_id,
        next_id: Mutex::new(1),
        pending: Mutex::new(HashMap::new()),
        udp_pending: Mutex::new(HashMap::new()),
        clients: Mutex::new(HashMap::new()),
        known_peer_identities: Mutex::new(HashSet::new()),
        pairs: Mutex::new(HashMap::new()),
        probes: Mutex::new(HashMap::new()),
        relay_legs: Mutex::new(HashMap::new()),
        routes: Mutex::new(
            routes
                .into_iter()
                .map(|r| {
                    (
                        (r.bind_ip, r.proto, r.port),
                        Route {
                            client_id: r.client_id,
                            source: r.source,
                        },
                    )
                })
                .collect(),
        ),
        listeners: Mutex::new(HashMap::new()),
        cli_listeners: listeners
            .iter()
            .filter(|l| l.cli_locked || l.source == Source::Cli)
            .map(|l| (l.bind_ip, l.proto, l.port))
            .collect(),
        handshakes: Arc::new(Semaphore::new(MAX_INFLIGHT_HANDSHAKES)),
        config_path,
        file_clients: Mutex::new((!file_clients.is_empty()).then_some(file_clients)),
        save_lock: tokio::sync::Mutex::new(ConfigState {
            server: config::ServerConfig {
                id: file_id,
                control: file_control,
                seed: file_seed,
                admin_secret: file_admin_secret,
                exit: file_exit,
                exit_iface: file_exit_iface,
                ..Default::default()
            },
            generation: None,
            malformed: settings.malformed_config,
            worker: None,
        }),
        #[cfg(target_os = "linux")]
        switch,
    });
    Ok(BootedServer {
        #[cfg(unix)]
        _log: log,
        srv,
        listeners,
        udp_control,
        tcp_control,
        cookies,
        epoch: startup.epoch,
        exit_after: settings.exit_after,
        announce,
        #[cfg(target_os = "linux")]
        reader,
        #[cfg(target_os = "linux")]
        _nat_guard,
        #[cfg(target_os = "linux")]
        _firewall: firewall,
        #[cfg(target_os = "linux")]
        _iface_lock: iface_lock,
    })
}

pub async fn run(settings: ServerSettings) -> Result<()> {
    match boot(settings) {
        Ok(server) => server.serve().await,
        Err(e) if e.is_cancelled() => Ok(()),
        Err(e) => Err(e),
    }
}

struct StopOnDrop<'a>(&'a Server);

impl Drop for StopOnDrop<'_> {
    fn drop(&mut self) {
        self.0.save_aborted.store(true, Ordering::Release);
        self.0.stop();
        self.0.tasks.abort();
    }
}

impl BootedServer {
    #[cfg(target_os = "linux")]
    pub fn raw_fd(&self) -> Option<std::os::fd::RawFd> {
        self.srv.switch.as_ref()?.raw_fd()
    }

    pub fn serve(self) -> std::pin::Pin<Box<dyn Future<Output = Result<()>> + Send>> {
        crate::client::boxed(async move { self.serve_with(shutdown_signal()).await })
    }

    async fn serve_with(mut self, signals: std::io::Result<Background>) -> Result<()> {
        let srv = &self.srv;
        let _stop = StopOnDrop(srv);
        let mut fatal = srv.fatal_tx.subscribe();
        let result = match signals {
            Err(e) => Err(errf!("cannot register shutdown signals: {e}")),
            Ok(_) if self.epoch != SIGNAL_EPOCH.load(Ordering::SeqCst) => Ok(()),
            Ok(signal) => {
                if let Some(announce) = self.announce.take() {
                    srv.tasks.spawn(announce);
                }
                let reader = async {
                    #[cfg(target_os = "linux")]
                    if let Some(reader) = &mut self.reader {
                        return reader.await;
                    }
                    std::future::pending::<Result<()>>().await
                };
                tokio::select! {
                    biased;
                    _ = signal => Ok(()),
                    _ = fatal.wait_for(Option::is_some) => Ok(()),
                    result = reader => result,
                    result = accept(
                        srv,
                        self.listeners,
                        self.udp_control,
                        &self.tcp_control,
                        self.cookies,
                        self.exit_after,
                    ) => result,
                }
            }
        };
        srv.shutdown().await?;
        if let Some(error) = fatal.borrow().clone() {
            return Err(error.into());
        }
        result
    }
}

impl Server {
    fn stop(&self) {
        #[cfg(target_os = "linux")]
        if let Some(switch) = &self.switch {
            switch.close();
        }
        self.tasks.stop();
    }

    async fn shutdown(&self) -> Result<()> {
        self.stop();
        for client in self
            .clients
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
        {
            client.cancel.send_replace(true);
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        let drain = async {
            if tokio::time::timeout_at(deadline, self.tasks.wait())
                .await
                .is_err()
            {
                self.tasks.abort();
                self.tasks.wait().await;
            }
        };
        let save = || tokio::time::timeout_at(deadline, self.finish_save());
        let ((), first) = tokio::join!(drain, save());
        // An admin task can register a write after the first check sees an empty slot.
        match (first, save().await) {
            (Ok(first), Ok(last)) => first.and(last).map(|_| ()),
            _ => {
                self.save_aborted.store(true, Ordering::Release);
                crate::elog!("warning: config persistence timed out during shutdown");
                Err("config persistence timed out during shutdown".into())
            }
        }
    }
}

async fn accept(
    srv: &Arc<Server>,
    listeners: Vec<ListenerSpec>,
    udp_control: Arc<UdpSocket>,
    tcp_control: &TcpListener,
    cookies: CookieJar,
    exit_after: Option<u64>,
) -> Result<()> {
    if srv.config_path.is_some() {
        let (tx, rx) = crate::sync::oneshot_channel();
        srv.reload_clients(Some(tx)).await.map_err(config_error)?;
        let watch = rx.await.map_err(|_| errf!("cannot start config watch"))?;
        srv.tasks.spawn(watch_clients(srv.clone(), watch));
    }
    let tcp_addr = tcp_control.local_addr()?;
    let udp_addr = udp_control.local_addr()?;
    // A configured forwarded port that is already in use must not kill the server:
    // log it and keep the others serving, as the single-listener path did.
    for spec in listeners {
        if let Err(e) = spawn_listener(
            srv,
            spec.bind_ip,
            spec.proto,
            spec.port,
            spec.source,
            spec.cli_locked,
        )
        .await
        {
            crate::elog!("{e}");
        }
    }

    crate::elog!("udp control listening on {udp_addr}");
    crate::elog!("control listening on {tcp_addr}");
    srv.tasks
        .track(udp_control_listener(srv.clone(), udp_control, cookies));
    #[cfg(test)]
    srv.ready.notify_one();
    let Some(secs) = exit_after else {
        return accept_tcp(srv, tcp_control).await;
    };
    tokio::select! {
        biased;
        _ = tokio::time::sleep(Duration::from_secs(secs)) => {
            crate::elog!("server exiting after --exit-after deadline");
            Ok(())
        }
        result = accept_tcp(srv, tcp_control) => result,
    }
}

async fn accept_tcp(srv: &Arc<Server>, tcp_control: &TcpListener) -> Result<()> {
    loop {
        // A transient accept error (EMFILE, ECONNABORTED, ...) must not kill the
        // control loop or the process; log it, back off briefly, and keep serving.
        let (sock, peer) = match tcp_control.accept().await {
            Ok(v) => v,
            Err(e) => {
                crate::elog!("control accept error: {e}");
                tokio::time::sleep(ACCEPT_BACKOFF).await;
                continue;
            }
        };
        // Admission happens at the accept boundary: with every handshake
        // permit held, the socket is dropped before it can pin a task or fd,
        // so stalled peers cannot queue unbounded state behind the semaphore.
        let Ok(permit) = srv.handshakes.clone().try_acquire_owned() else {
            continue;
        };
        let srv = srv.clone();
        srv.tasks.clone().spawn(async move {
            if let Err(e) = handle_incoming(srv, sock, peer, permit).await {
                crate::elog!("connection from {peer} ended: {e}");
            }
        });
    }
}

async fn handle_incoming(
    srv: Arc<Server>,
    sock: TcpStream,
    peer: SocketAddr,
    permit: OwnedSemaphorePermit,
) -> Result<()> {
    sock.set_nodelay(true).ok();
    let client_credentials = srv.client_credentials();
    let (role, (r, w)) = {
        let _permit = permit;
        match timeout(
            HANDSHAKE_TIMEOUT,
            server_handshake_remote(sock, &client_credentials, srv.admin_psk.as_ref()),
        )
        .await
        {
            Ok(res) => res?,
            Err(_) => return Err("handshake timed out".into()),
        }
    };
    serve_stream(srv, role, r, w, ActiveTransport::Tcp, Some(peer)).await
}

/// A live session whose peer claim a fresh proof displaced: its registry
/// client id and the control channel its verdict rides.
struct DisplacedClaim {
    client_id: String,
    tx: mpsc::Sender<Vec<u8>>,
}

/// One control session's announce mid-exchange: the claim it asserted and the
/// challenge minted for it. A fresh announce replaces it and the proof takes
/// it, so at most one exchange is pending per session, and it dies with the
/// session task that holds it.
struct PendingAnnounce {
    provides: u8,
    identity: PeerIdentity,
    challenge: AnnounceChallenge,
}

/// Dispatch a freshly authenticated client or admin stream over either transport.
/// The first message must match the authenticated role.
pub(crate) async fn serve_stream(
    srv: Arc<Server>,
    auth_identity: AuthIdentity,
    mut r: crate::noise::NoiseReader,
    w: crate::noise::NoiseWriter,
    transport: ActiveTransport,
    peer: Option<SocketAddr>,
) -> Result<()> {
    // Guard the first role frame: a peer can finish the handshake then never send
    // its role, parking this task and its fd forever (half-death, NAT rebind,
    // buggy reconnect). Bound it so the task and fd are released, mirroring the
    // post-ClientHello control loop.
    let first = match timeout(CONTROL_TIMEOUT, r.recv()).await {
        Ok(res) => res?,
        Err(_) => return Err("timed out waiting for role frame".into()),
    };
    match (auth_identity, Msg::decode(first)?) {
        (AuthIdentity::Client(auth), Msg::ClientHello { version, .. }) => {
            check_version(version)?;
            let (tx, mut cancelled, writer, heard) =
                match register_client(&srv, &auth, transport, peer, w)? {
                    Admit::Registered(registered) => registered,
                    Admit::Refused(mut w) => {
                        w.send(&Msg::ClientHelloRefuse.encode()).await.ok();
                        return Ok(());
                    }
                };
            let client_id = auth.client_id;
            // Drain inbound control frames. Any frame (Ping, ...) resets the
            // liveness deadline; reply to Ping with Pong so the client's own
            // deadline also keeps resetting. A timeout (no inbound frame for the
            // whole window) or a recv error breaks the loop and tears down: a
            // black-holed link delivers no FIN/RST, so only the deadline catches it.
            let mut pending_announce: Option<PendingAnnounce> = None;
            loop {
                let bytes =
                    match until_cancelled(timeout(CONTROL_TIMEOUT, r.recv()), &mut cancelled).await
                    {
                        Some(Ok(Ok(bytes))) => bytes,
                        _ => break,
                    };
                *heard.lock().unwrap() = Instant::now();
                handle_control_frame(&srv, &client_id, &tx, &mut pending_announce, bytes);
            }
            unregister_client(&srv, &client_id, &tx);
            writer.abort();
            Ok(())
        }
        (AuthIdentity::Admin, Msg::AdminHello { version, mode }) => {
            check_version(version)?;
            let admin: std::pin::Pin<Box<dyn Future<Output = Result<()>> + Send>> =
                Box::pin(serve_admin(srv, r, w, mode));
            admin.await
        }
        (
            AuthIdentity::Client(auth),
            Msg::Data {
                version,
                id,
                capability,
            },
        ) => {
            check_version(version)?;
            #[cfg(target_os = "linux")]
            if id == BRIDGE_ID {
                if let Some((handle, mut cancel)) =
                    attach_bridge_stream(&srv, &auth, capability, transport, peer)?
                {
                    until_cancelled(bridge::switch_port_stream(handle, r, w), &mut cancel).await;
                }
                return Ok(());
            }
            // The peer address is only consumed by the linux-only switch above.
            #[cfg(not(target_os = "linux"))]
            let _ = &peer;
            claim_data_stream(&srv, &auth.client_id, id, capability, r, w)
        }
        (identity, other) => Err(errf!(
            "message {other:?} is not valid for {identity:?} authentication"
        )),
    }
}

/// One admin exchange: a snapshot in mode 0, a mutation and its verdict in
/// mode 1.
async fn serve_admin(
    srv: Arc<Server>,
    mut r: crate::noise::NoiseReader,
    mut w: crate::noise::NoiseWriter,
    mode: u8,
) -> Result<()> {
    match mode {
        0 => {
            // No log line: the console polls this every second, which would flood the log.
            w.send(&Msg::Snapshot(srv.snapshot()).encode()).await?;
            Ok(())
        }
        1 => {
            crate::elog!("admin connected (mutate)");
            // Same guard as the first role frame: an admin that says it
            // will mutate but never sends the request must not park here.
            let bytes = match timeout(CONTROL_TIMEOUT, r.recv()).await {
                Ok(res) => res?,
                Err(_) => return Err("timed out waiting for admin request".into()),
            };
            let req = Msg::decode(bytes)?;
            let (ok, msg) = apply_mutation(&srv, req).await;
            crate::elog!("admin mutation: ok={ok} {msg}");
            w.send(&Msg::MutationResult { ok, msg }.encode()).await?;
            Ok(())
        }
        other => Err(errf!("unsupported admin mode {other}")),
    }
}

#[inline(never)]
fn check_version(version: u8) -> Result<()> {
    if version != crate::identity::PROTO_VERSION {
        return Err("unsupported protocol version".into());
    }
    Ok(())
}

/// A registered client session: its control channel, the cancellation it
/// watches, the task that writes its outbound frames, and the time its last
/// control frame arrived.
type Registered = (
    mpsc::Sender<Vec<u8>>,
    watch::Receiver<bool>,
    tokio::task::JoinHandle<()>,
    Arc<Mutex<Instant>>,
);

/// The outcome of a client hello: a registered session, or a refusal because
/// another live session holds the id, with the writer to send it on.
enum Admit {
    Registered(Registered),
    Refused(crate::noise::NoiseWriter),
}

fn addr_label(addr: Option<SocketAddr>) -> String {
    addr.map_or_else(|| "an unknown address".to_string(), |a| a.to_string())
}

/// Register a client session under its id, ack the hello, and start the task
/// that writes its outbound frames. While the id's current session is live the
/// new one is refused; one that has gone quiet is superseded.
#[inline(never)]
fn register_client(
    srv: &Server,
    auth: &ClientAuth,
    transport: ActiveTransport,
    peer: Option<SocketAddr>,
    mut w: crate::noise::NoiseWriter,
) -> Result<Admit> {
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);
    let (cancel, cancelled) = watch::channel(false);
    let heard = Arc::new(Mutex::new(Instant::now()));
    let client_id = auth.client_id.as_str();
    // Check and register in one lock acquisition, so two hellos for one id
    // cannot both find the slot free. A superseded handle's routing slot is
    // reclaimed immediately; the old reader self-reaps.
    let bridge_capability;
    let superseded = {
        let mut clients = srv.clients.lock().unwrap();
        if !auth.matches(&srv.client_credentials()) {
            return Ok(Admit::Refused(w));
        }
        if let Some(held) = clients.get(client_id).filter(|held| !*held.cancel.borrow()) {
            if held.heard.lock().unwrap().elapsed() < srv.held_window {
                crate::elog!(
                    "client {client_id}: refused a connection from {}: the session from {} is live; \
                     two clients may share this credential",
                    addr_label(peer),
                    addr_label(held.observed)
                );
                return Ok(Admit::Refused(w));
            }
        }
        bridge_capability = Server::capability()?;
        clients.insert(
            client_id.to_string(),
            ClientHandle {
                auth: auth.clone(),
                tx: tx.clone(),
                transport,
                fwd: Arc::new(HashMap::new()),
                observed: peer,
                peer_provides: None,
                peer_identity: None,
                bridge_capability: Some(bridge_capability),
                cancel,
                heard: heard.clone(),
            },
        )
    };
    send(
        &tx,
        Msg::ClientHelloAck {
            client_id: client_id.to_string(),
            bridge_capability,
        },
    );
    if let Some(superseded) = superseded {
        crate::elog!(
            "client {client_id} reconnected from {}, superseding its quiet session from {}",
            addr_label(peer),
            addr_label(superseded.observed)
        );
        superseded.cancel.send(true).ok();
        srv.revoke_claims(client_id, &superseded.tx);
        srv.invalidate_pairs(client_id);
    }
    crate::elog!("client {client_id} connected");
    let writer = srv.tasks.spawn(async move {
        while let Some(bytes) = rx.recv().await {
            if w.send(&bytes).await.is_err() {
                break;
            }
        }
    });
    Ok(Admit::Registered((tx, cancelled, writer, heard)))
}

/// Remove a client session at its end, but only if the registry still points
/// at this session's channel. A superseding session overwrote the entry, so
/// its tx no longer matches and this teardown preserves the new session.
#[inline(never)]
fn unregister_client(srv: &Server, client_id: &str, tx: &mpsc::Sender<Vec<u8>>) {
    let removed = {
        let mut clients = srv.clients.lock().unwrap();
        let owned = clients
            .get(client_id)
            .is_some_and(|h| h.tx.same_channel(tx));
        if owned {
            clients.remove(client_id)
        } else {
            None
        }
    };
    // Gated on the real removal so a stale reader's teardown cannot drop
    // pairs the superseding session created or cancel its paths.
    if let Some(removed) = removed {
        removed.cancel.send(true).ok();
        srv.revoke_claims(client_id, &removed.tx);
        srv.invalidate_pairs(client_id);
        crate::elog!("client {client_id} disconnected");
    }
}

/// Handle one inbound control frame of a registered client session.
#[inline(never)]
fn handle_control_frame(
    srv: &Arc<Server>,
    client_id: &str,
    tx: &mpsc::Sender<Vec<u8>>,
    pending_announce: &mut Option<PendingAnnounce>,
    bytes: &[u8],
) {
    match Msg::decode(bytes) {
        Ok(Msg::Ping) => {
            send(tx, Msg::Pong);
        }
        Ok(Msg::FwdOptions { entries }) => {
            let map: HashMap<(Proto, u16), FwdOpt> = entries
                .iter()
                .map(|e| {
                    (
                        (e.proto, e.port),
                        FwdOpt {
                            // PROXY headers are a TCP framing; a udp
                            // entry claiming one is never honored.
                            proxy: e.proxy && e.proto == Proto::Tcp,
                            idle: (e.idle_secs > 0)
                                .then(|| Duration::from_secs(e.idle_secs.into())),
                        },
                    )
                })
                .collect();
            // Swap the options into the registry only while this
            // session still owns its slot (same guard as the
            // teardown), so a superseding session's options
            // are never clobbered by a stale reader.
            {
                let mut clients = srv.clients.lock().unwrap();
                if let Some(h) = clients.get_mut(client_id) {
                    if h.tx.same_channel(tx) {
                        h.fwd = Arc::new(map);
                    }
                }
            }
            // The ack tells the client its options (PROXY headers
            // included) are honored; it is only ever sent in reply,
            // so an old client never sees an undecodable frame.
            send(tx, Msg::FwdOptionsAck);
        }
        Ok(Msg::PeerAnnounce { provides, identity }) => {
            // The announce only claims an identity; nothing
            // registers until the proof settles. A repeat replaces
            // the pending exchange, so the newest challenge is the
            // only one a proof can answer.
            match AnnounceChallenge::mint(&identity) {
                Ok(Some(challenge)) => {
                    let msg = Msg::PeerChallenge {
                        eph_pub: challenge.eph_pub,
                        nonce: challenge.nonce,
                    };
                    *pending_announce = Some(PendingAnnounce {
                        provides,
                        identity,
                        challenge,
                    });
                    send(tx, msg);
                }
                Ok(None) => {
                    *pending_announce = None;
                    let hex = crate::secret::encode(identity);
                    crate::elog!(
                        "client {client_id}: peer announce for {hex} refused: \
                         malformed identity"
                    );
                    send(
                        tx,
                        Msg::PeerAnnounceRefuse {
                            reason: PeerRefuseReason::MalformedIdentity,
                        },
                    );
                }
                Err(e) => {
                    // Answered like any other refusal: without a
                    // verdict the client would read the silence as
                    // a server with no peer support.
                    *pending_announce = None;
                    let hex = crate::secret::encode(identity);
                    crate::elog!(
                        "client {client_id}: peer announce for {hex} refused: \
                         challenge failed: {e}"
                    );
                    send(
                        tx,
                        Msg::PeerAnnounceRefuse {
                            reason: PeerRefuseReason::ChallengeFailed,
                        },
                    );
                }
            }
        }
        Ok(Msg::PeerProof { mac }) => {
            // A proof with no exchange pending answers nothing on
            // this session, so there is no verdict to send.
            let Some(pending) = pending_announce.take() else {
                crate::elog!("client {client_id}: peer proof with no announce pending dropped");
                return;
            };
            let hex = crate::secret::encode(pending.identity);
            if !pending.challenge.verify(pending.provides, client_id, &mac) {
                crate::elog!("client {client_id}: peer announce for {hex} refused: failed proof");
                send(
                    tx,
                    Msg::PeerAnnounceRefuse {
                        reason: PeerRefuseReason::FailedProof,
                    },
                );
                return;
            }
            // A session that lost its slot mid-exchange registers
            // nothing and gets no verdict: the supersession that
            // took the slot is already tearing this session down,
            // and the closed connection is what its client sees.
            let Some((observed, displaced)) =
                srv.record_peer_claim(client_id, tx, pending.provides, pending.identity)
            else {
                return;
            };
            for claim in displaced {
                srv.invalidate_pairs(&claim.client_id);
                crate::elog!(
                    "peer identity {hex} proven by client {client_id}, \
                     superseding client {}; displaced peer state \
                     invalidated",
                    claim.client_id
                );
                // The displaced session stays live with no claim;
                // without a verdict its slots would retry into
                // silence until each cycle's deadline.
                send(
                    &claim.tx,
                    Msg::PeerAnnounceRefuse {
                        reason: PeerRefuseReason::IdentityClaimed,
                    },
                );
            }
            // The ack echoes the control address recorded at
            // registration; like FwdOptionsAck it is only ever sent
            // in reply.
            if let Some(observed) = observed {
                send(tx, Msg::PeerAnnounceAck { observed });
            }
        }
        Ok(Msg::PeerConnect { peer_id, want }) => {
            // `None` marks a sender that never announced or lost
            // its slot; the frame is dropped like any unknown
            // frame, since replying would send a peer tag through
            // an unannounced session.
            if let Some((pair_id, status)) = srv.peer_connect(client_id, tx, &peer_id, want) {
                send(
                    tx,
                    Msg::PeerResult {
                        peer_id,
                        want,
                        pair_id,
                        status,
                    },
                );
                if status == PeerStatus::Accepted {
                    srv.start_pair_probes(pair_id);
                }
            }
        }
        Ok(Msg::PeerPath { pair_id, status }) => {
            srv.peer_path(client_id, tx, pair_id, status);
        }
        _ => {}
    }
}

#[cfg(target_os = "linux")]
fn claim_bridge<T>(
    srv: &Server,
    auth: &ClientAuth,
    capability: Capability,
    attach: impl FnOnce(&Arc<bridge::TapSwitch>) -> Result<T>,
) -> Result<Option<(T, watch::Receiver<bool>)>> {
    let Some(switch) = &srv.switch else {
        return Ok(None);
    };
    let mut clients = srv
        .clients
        .lock()
        .map_err(|_| "client registry lock poisoned")?;
    let Some(handle) = clients.get_mut(&auth.client_id) else {
        return Ok(None);
    };
    if handle.auth != *auth
        || *handle.cancel.borrow()
        || !auth.matches(&srv.client_credentials())
        || handle.bridge_capability != Some(capability)
    {
        return Ok(None);
    }
    handle.bridge_capability = None;
    let port = attach(switch)?;
    Ok(Some((port, handle.cancel.subscribe())))
}

#[cfg(target_os = "linux")]
fn attach_bridge_stream(
    srv: &Server,
    auth: &ClientAuth,
    capability: Capability,
    transport: ActiveTransport,
    peer: Option<SocketAddr>,
) -> Result<Option<(bridge::SwitchHandle, watch::Receiver<bool>)>> {
    claim_bridge(srv, auth, capability, |switch| {
        let handle = switch.add_port_with_auth(transport_byte(transport), peer, auth.clone())?;
        handle.set_name(&auth.client_id);
        Ok(handle)
    })
}

/// Hand a client's `Data` stream to the public connection that opened it, or
/// park it as a relay leg. Forward opens and relay legs draw ids from one
/// counter, so an id no forward parked can only be a relay leg's.
#[inline(never)]
fn claim_data_stream(
    srv: &Arc<Server>,
    client_id: &str,
    id: u64,
    capability: Capability,
    r: crate::noise::NoiseReader,
    w: crate::noise::NoiseWriter,
) -> Result<()> {
    let claimed = {
        let clients = srv
            .clients
            .lock()
            .map_err(|_| "client registry lock poisoned")?;
        let mut pending = srv
            .pending
            .lock()
            .map_err(|_| "pending stream lock poisoned")?;
        let owned = pending.get(&id).is_some_and(|entry| {
            entry.client_id == client_id
                && entry.capability == capability
                && clients
                    .get(client_id)
                    .is_some_and(|h| h.tx.same_channel(&entry.control_tx))
        });
        if owned {
            pending.remove(&id)
        } else {
            None
        }
    };
    match claimed {
        Some(PendingStream { tx, .. }) => {
            let _ = tx.send((r, w));
        }
        None => {
            if let Some(pair_id) = srv.take_relay_leg(id, client_id, &capability) {
                srv.park_relay_leg(pair_id, RelayLeg::Stream(r, w));
            }
        }
    }
    Ok(())
}

/// Stable insertion sort for the short snapshot lists, ordered by `less`.
fn sort_by<T>(v: &mut [T], less: impl Fn(&T, &T) -> bool) {
    for i in 1..v.len() {
        let mut j = i;
        while j > 0 && less(&v[j], &v[j - 1]) {
            v.swap(j, j - 1);
            j -= 1;
        }
    }
}

impl Server {
    /// Build a point-in-time snapshot of this server's topology. Each lock is held
    /// only long enough to copy its contents; the connected client ids are snapped
    /// into a local set so route states are computed without re-locking `clients`.
    #[inline(never)]
    fn snapshot(&self) -> SnapshotBody {
        let (connected, clients): (HashSet<String>, Vec<ClientEntry>) = {
            let map = self.clients.lock().unwrap();
            let connected = map.keys().cloned().collect();
            let clients = map
                .iter()
                .map(|(id, h)| {
                    let mut fwd: Vec<FwdOptionEntry> = h
                        .fwd
                        .iter()
                        .map(|(&(proto, port), o)| FwdOptionEntry {
                            proto,
                            port,
                            proxy: o.proxy,
                            idle_secs: o
                                .idle
                                .map(|d| d.as_secs().try_into().unwrap_or(u32::MAX))
                                .unwrap_or(0),
                        })
                        .collect();
                    sort_by(&mut fwd, |a, b| {
                        (a.port, a.proto == Proto::Udp) < (b.port, b.proto == Proto::Udp)
                    });
                    ClientEntry {
                        client_id: id.clone(),
                        transport: transport_byte(h.transport),
                        fwd,
                    }
                })
                .collect();
            (connected, clients)
        };
        let listeners = self
            .listeners
            .lock()
            .unwrap()
            .iter()
            .map(|(&(bind_ip, proto, port), h)| Listener {
                bind_ip,
                proto,
                port,
                // A CLI-locked listener displays as `cli` so admin sees it cannot
                // be removed, even when it is also a file-declared listener.
                source: if h.cli_locked { Source::Cli } else { h.source },
            })
            .collect();
        let routes = self
            .routes
            .lock()
            .unwrap()
            .iter()
            .map(|(&(bind_ip, proto, port), route)| RouteEntry {
                bind_ip,
                proto,
                port,
                client_id: route.client_id.clone(),
                state: if connected.contains(&route.client_id) {
                    0
                } else {
                    1
                },
                source: route.source,
            })
            .collect();
        // L2 bridge clients attach to the switch, not the forward client registry,
        // so the fleet view reads them from the switch's port table. The switch is
        // linux-only; other platforms report no bridge clients.
        #[cfg(target_os = "linux")]
        let bridge_clients = self
            .switch
            .as_ref()
            .map(|sw| {
                sw.ports_snapshot()
                    .into_iter()
                    .map(|p| {
                        let named = p.name.as_ref().is_some_and(|s| !s.is_empty());
                        let peer = p.peer.map(|a| a.to_string()).unwrap_or_default();
                        let label = p.name.filter(|s| !s.is_empty()).unwrap_or_else(|| {
                            if p.peer.is_some() {
                                peer.clone()
                            } else {
                                format!("bridge-{}", p.port_id)
                            }
                        });
                        BridgeEntry {
                            label,
                            named,
                            transport: p.transport,
                            peer,
                            macs: p.macs,
                            rx_bytes: p.rx_bytes,
                            rx_frames: p.rx_frames,
                            tx_bytes: p.tx_bytes,
                            tx_frames: p.tx_frames,
                            uptime_secs: p.uptime_secs,
                            idle_secs: p.idle_secs,
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        #[cfg(not(target_os = "linux"))]
        let bridge_clients = Vec::new();
        // Accepted pairs, each with the path its two parties settled on. The
        // relay is the server's own fact and outranks a stale `direct` report;
        // a punched pair needs both reports, since one party reporting direct
        // while the other has not says nothing about a path that carries
        // traffic. Everything else is a pair still pairing.
        let mut pairs: Vec<PairEntry> = self
            .pairs
            .lock()
            .unwrap()
            .values()
            .map(|p| PairEntry {
                consumer_id: p.consumer_id.clone(),
                provider_id: p.provider_id.clone(),
                want: p.want,
                path: if p.relay.is_some() {
                    Some(PathStatus::Relay)
                } else if p.consumer.path == Some(PathStatus::Direct)
                    && p.provider.path == Some(PathStatus::Direct)
                {
                    Some(PathStatus::Direct)
                } else {
                    None
                },
            })
            .collect();
        sort_by(&mut pairs, |a, b| {
            (&a.consumer_id, &a.provider_id, a.want) < (&b.consumer_id, &b.provider_id, b.want)
        });

        SnapshotBody {
            version: crate::identity::PROTO_VERSION,
            server_id: self.server_id.clone(),
            listeners,
            clients,
            routes,
            bridge_clients,
            pairs,
        }
    }

    async fn persist_locked(
        &self,
        state: &mut ConfigState,
        next_server: config::ServerConfig,
    ) -> Result<()> {
        let Some(path) = self.config_path.clone() else {
            return Ok(());
        };
        let text = config::serialize(&next_server);
        let generation = state.generation;
        let mut slot = self.persistence.lock().await;
        let (tx, rx) = crate::sync::oneshot_channel();
        let aborted = self.save_aborted.clone();
        // Runtime destruction waits for Tokio blocking workers without a deadline.
        // This worker owns only the snapshot and can outlive a timed-out shutdown.
        crate::spawn_thread(move || {
            let _ = tx.send(config::codec::save_atomic_with_abort(
                &path,
                &text,
                &aborted,
                Some(&generation),
            ));
        })?;
        *slot = Some(rx);
        drop(slot);
        let saved = self
            .finish_save()
            .await?
            .ok_or("config save drained by shutdown")?;
        state.generation = Some(saved);
        state.server = next_server;
        state.malformed = None;
        Ok(())
    }

    async fn finish_save(&self) -> Result<Option<config::codec::Generation>> {
        let mut slot = self.persistence.lock().await;
        let Some(rx) = slot.as_mut() else {
            return Ok(None);
        };
        // Await by reference so cancelling the requester leaves the save joinable.
        let result = rx.await;
        *slot = None;
        result
            .map_err(|e| errf!("config save worker failed: {e}"))?
            .map(Some)
    }

    fn replace_clients(&self, entries: Vec<config::CfgClient>) -> Result<()> {
        let prepared = self.prepare_clients((!entries.is_empty()).then_some(entries))?;
        self.install_clients("config", prepared);
        Ok(())
    }

    // None restores CLI credentials. An explicit empty list revokes all clients.
    fn prepare_clients(&self, entries: Option<Vec<config::CfgClient>>) -> Result<PreparedClients> {
        let specs = match &entries {
            Some(next) => client_specs(next, &[], self.seed.as_ref())?,
            None => client_specs(&[], &self.cli_clients, self.seed.as_ref())?,
        };
        let table = Arc::new(client_table(
            &specs,
            self.admin_psk.as_ref(),
            self.discovery_psk.as_ref(),
        )?);
        Ok(PreparedClients { entries, table })
    }

    #[inline(never)]
    fn install_clients(&self, source: &str, prepared: PreparedClients) {
        let PreparedClients { entries, table } = prepared;
        let mut list = self.file_clients.lock().unwrap_or_else(|e| e.into_inner());
        let by_id = |t: &ClientCredentials| -> HashMap<String, [u8; 32]> {
            t.values().map(|(id, psk)| (id.clone(), *psk)).collect()
        };
        let new = by_id(&table);
        // Registration and bridge claims take these locks in the same order.
        let clients = self.clients.lock().unwrap_or_else(|e| e.into_inner());
        let old = std::mem::replace(
            &mut *self
                .client_credentials
                .write()
                .unwrap_or_else(|e| e.into_inner()),
            table,
        );
        for (id, handle) in clients.iter() {
            if new
                .get(id)
                .is_none_or(|psk| crate::hash::blake2s(&[psk]) != handle.auth.cred_fingerprint)
            {
                handle.cancel.send_replace(true);
            }
        }
        drop(clients);
        *list = entries;
        drop(list);

        let old = by_id(&old);
        let mut added: Vec<&str> = new
            .keys()
            .filter(|id| !old.contains_key(*id))
            .map(String::as_str)
            .collect();
        let mut removed: Vec<&str> = old
            .keys()
            .filter(|id| !new.contains_key(*id))
            .map(String::as_str)
            .collect();
        let mut changed: Vec<&str> = old
            .iter()
            .filter(|(id, psk)| new.get(*id).is_some_and(|p| p != *psk))
            .map(|(id, _)| id.as_str())
            .collect();
        added.sort_unstable();
        removed.sort_unstable();
        changed.sort_unstable();
        let mut summary = Vec::new();
        for (what, ids) in [
            ("added", &added),
            ("removed", &removed),
            ("new credential for", &changed),
        ] {
            if !ids.is_empty() {
                summary.push(format!("{what} {}", ids.join(", ")));
            }
        }
        if !summary.is_empty() {
            crate::elog!("{source}: clients changed: {}", summary.join("; "));
        }
    }

    /// A client entry for `client_id` with `secret`, or with the credential
    /// the seed derives when `secret` is `None`.
    fn client_entry(&self, client_id: &str, secret: Option<[u8; 32]>) -> Result<config::CfgClient> {
        if secret.is_none() && self.seed.is_none() {
            return Err(errf!(
                "server {} has no seed to derive a credential for `{client_id}` from; give a secret",
                self.server_id
            ));
        }
        Ok(config::CfgClient {
            id: client_id.to_string(),
            secret: secret.map(crate::secret::encode),
        })
    }
}

struct PreparedClients {
    entries: Option<Vec<config::CfgClient>>,
    table: Arc<ClientCredentials>,
}

#[derive(Default)]
struct ConfigState {
    // Keep file-owned listeners and routes even when a listener fails to bind.
    server: config::ServerConfig,
    generation: Option<config::codec::Generation>,
    malformed: Option<[u8; 32]>,
    worker: Option<crate::sync::OneshotRx<config::FileRead>>,
}

fn config_error(error: LoadError) -> crate::Error {
    match error {
        LoadError::Malformed(e) | LoadError::Unreadable(e) => e,
    }
}

impl ConfigState {
    async fn join(&mut self) -> Result<config::FileRead> {
        let worker = self.worker.as_mut().ok_or("missing config reader")?;
        let result = worker.await;
        self.worker = None;
        result.map_err(|_| errf!("config reader panicked"))
    }

    async fn read(
        &mut self,
        path: PathBuf,
        watch: Option<crate::sync::OneshotTx<FileWatch>>,
        shutdown: watch::Receiver<bool>,
        aborted: Arc<AtomicBool>,
    ) -> Result<config::FileRead> {
        // A cancelled requester can leave a read in progress. Its snapshot
        // predates this edit, so reap it before starting a fresh read.
        if self.worker.is_some() {
            let _ = self.join().await;
        }
        // A blocked filesystem can outlive even the server that started a read.
        static READERS: Semaphore = Semaphore::const_new(16);
        let permit = READERS.acquire().await?;
        let watch = watch.map(|tx| (tx, tokio::runtime::Handle::current()));
        let (done, worker) = crate::sync::oneshot_channel();
        crate::spawn_thread(move || {
            let _permit = permit;
            // Arm the watch before reading so a replacement during startup
            // remains queued. Only watch registration needs the runtime.
            if let Some((tx, runtime)) = watch {
                let _enter = runtime.enter();
                let _ = tx.send(FileWatch::new(&path));
            }
            let cancelled = || {
                *shutdown.borrow()
                    || shutdown.has_changed().is_err()
                    || aborted.load(Ordering::Acquire)
            };
            let _ = done.send(config::load_optional_for_recovery(&path, &cancelled));
        })?;
        self.worker = Some(worker);
        self.join().await
    }
}

impl Server {
    async fn reconcile_locked(
        &self,
        state: &mut ConfigState,
        watch: Option<crate::sync::OneshotTx<FileWatch>>,
    ) -> std::result::Result<(), LoadError> {
        let Some(path) = &self.config_path else {
            return Ok(());
        };
        if let Err(e) = self.finish_save().await {
            crate::elog!("previous config save failed: {e}");
        }
        let mut shutdown = self.tasks.subscribe();
        let read = until_cancelled(
            state.read(
                path.clone(),
                watch,
                shutdown.clone(),
                self.save_aborted.clone(),
            ),
            &mut shutdown,
        )
        .await
        .ok_or_else(|| LoadError::Unreadable("config reload cancelled".into()))?
        .map_err(LoadError::Unreadable)?;
        let clients = match read {
            Ok(Some((file, generation))) => {
                state.generation = Some(generation);
                state.server = file;
                state.server.clients.clone()
            }
            // Keep the resolved settings when startup moved a malformed file aside.
            Ok(None) => {
                state.generation = None;
                state.server.clients.clear();
                state.server.listeners.clear();
                state.server.routes.clear();
                Vec::new()
            }
            Err((LoadError::Malformed(_), Some(generation)))
                if Some(generation.digest) == state.malformed =>
            {
                state.generation = Some(generation);
                return Ok(());
            }
            Err((error, _)) => {
                if matches!(error, LoadError::Malformed(_)) {
                    state.malformed = None;
                }
                return Err(error);
            }
        };
        state.malformed = None;
        self.replace_clients(clients).map_err(LoadError::Malformed)
    }

    async fn reload_clients(
        &self,
        watch: Option<crate::sync::OneshotTx<FileWatch>>,
    ) -> std::result::Result<(), LoadError> {
        let mut state = self.save_lock.lock().await;
        self.reconcile_locked(&mut state, watch).await
    }
}

async fn watch_clients(srv: Arc<Server>, mut watch: FileWatch) {
    let mut shutdown = srv.tasks.subscribe();
    let mut retry = None;
    loop {
        tokio::select! {
            biased;
            _ = shutdown.wait_for(|stop| *stop) => return,
            _ = watch.changed() => retry = None,
            _ = tokio::time::sleep(retry.unwrap_or_default()), if retry.is_some() => {}
        }
        match srv.reload_clients(None).await {
            Ok(()) => retry = None,
            Err(error) => {
                retry = match &error {
                    LoadError::Malformed(_) => None,
                    LoadError::Unreadable(_) => Some(
                        (retry.unwrap_or(Duration::from_millis(125)) * 2)
                            .min(Duration::from_secs(10)),
                    ),
                };
                crate::elog!(
                    "config: {}; keeping the current clients",
                    config_error(error)
                );
            }
        }
    }
}

/// Apply one admin mutation against the running server, persisting to the config
/// file when the node is config-backed. Returns `(ok, msg)`: `(true, "")` on a
/// success that also persisted (or needed no save), `(false, reason)` on a
/// bind/registry/lock error or on a save failure. A save failure returns `false`
/// even when the change is live or the rename has already succeeded.
async fn apply_mutation(srv: &Arc<Server>, req: Msg) -> (bool, String) {
    #[cfg(target_os = "linux")]
    if matches!(req, Msg::AddListener { .. } | Msg::SetRoute { .. })
        && srv.switch.as_ref().and_then(|sw| sw.raw_fd()).is_some()
    {
        return (
            false,
            "raw mode does not support listeners or routes".into(),
        );
    }
    if let Msg::DisconnectClient { client_id } = &req {
        return match srv
            .clients
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(client_id)
        {
            Some(handle) => {
                handle.cancel.send(true).ok();
                (true, String::new())
            }
            None => (false, format!("client `{client_id}` is not connected")),
        };
    }
    let prepare = async {
        let mut state = srv.save_lock.lock().await;
        srv.reconcile_locked(&mut state, None)
            .await
            .map_err(config_error)?;
        Ok::<_, crate::Error>(state)
    };
    let mut state = match timeout(Duration::from_secs(1), prepare).await {
        Ok(Ok(state)) => state,
        Ok(Err(e)) => return (false, format!("rejected config save: {e}")),
        Err(_) => {
            return (
                false,
                "rejected config save: config reload timed out".into(),
            )
        }
    };
    #[cfg(target_os = "linux")]
    if srv.switch.as_ref().and_then(|sw| sw.raw_fd()).is_some()
        && (!state.server.listeners.is_empty()
            || !state.server.routes.is_empty()
            || state.server.exit.is_some()
            || state.server.exit_iface.is_some())
    {
        return (
            false,
            "raw mode conflicts with configured listeners, routes, exit or exit_iface".into(),
        );
    }
    let mut next_server = state.server.clone();
    let mut clients = None;
    let applied = match req {
        Msg::AddClient { .. } | Msg::SetClientSecret { .. } | Msg::RemoveClient { .. } => {
            prepare_client_mutation(srv, req).map(|prepared| clients = Some(prepared))
        }
        Msg::AddListener {
            bind_ip,
            proto,
            port,
        } => {
            let listener = config::CfgListener {
                bind_ip,
                proto,
                port,
            };
            if srv.cli_listeners.contains(&(bind_ip, proto, port)) {
                return (
                    false,
                    format!(
                        "listener {bind_ip} {} {port} already exists",
                        proto_name(proto)
                    ),
                );
            }
            let missing = !next_server.listeners.contains(&listener);
            // A failed save can leave the file behind the live registry.
            let retry = missing
                && srv.config_path.is_some()
                && srv
                    .listeners
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&(bind_ip, proto, port))
                    .is_some_and(|h| h.source == Source::File && !h.cli_locked);
            let result = if retry {
                Ok(())
            } else {
                spawn_listener(srv, bind_ip, proto, port, mutation_source(srv), false).await
            };
            if result.is_ok() && missing {
                next_server.listeners.push(listener);
            }
            result
        }
        other => apply_sync_mutation(srv, &mut next_server, other),
    };
    match applied {
        Ok(()) => save_after_mutation(srv, &mut state, next_server, clients).await,
        Err(e) => (false, e.to_string()),
    }
}

/// File-owned on a config-backed node, runtime-owned otherwise.
fn mutation_source(srv: &Server) -> Source {
    if srv.config_path.is_some() {
        Source::File
    } else {
        Source::Runtime
    }
}

#[inline(never)]
fn apply_sync_mutation(srv: &Server, file: &mut config::ServerConfig, req: Msg) -> Result<()> {
    match req {
        Msg::RemoveListener {
            bind_ip,
            proto,
            port,
        } => {
            let key = (bind_ip, proto, port);
            let configured = srv.config_path.is_some()
                && file
                    .listeners
                    .iter()
                    .any(|l| (l.bind_ip, l.proto, l.port) == key);
            remove_listener(srv, key, configured)?;
            file.listeners
                .retain(|l| (l.bind_ip, l.proto, l.port) != key);
            Ok(())
        }
        Msg::SetRoute {
            bind_ip,
            proto,
            port,
            client_id,
        } => {
            let key = (bind_ip, proto, port);
            config::codec::validate_string(&client_id)?;
            // Compared against the new target so re-pointing a route at the
            // client already serving it does not cut its traffic.
            let prev = srv.serving_client_id(key);
            srv.routes.lock().unwrap_or_else(|e| e.into_inner()).insert(
                key,
                Route {
                    client_id: client_id.clone(),
                    source: mutation_source(srv),
                },
            );
            if prev.as_deref() != Some(client_id.as_str()) {
                cut_established(srv, key);
            }
            file.routes.retain(|r| (r.bind_ip, r.proto, r.port) != key);
            file.routes.push(config::CfgRoute {
                bind_ip,
                proto,
                port,
                client: client_id,
            });
            Ok(())
        }
        Msg::ClearRoute {
            bind_ip,
            proto,
            port,
        } => {
            let key = (bind_ip, proto, port);
            let prev = srv.serving_client_id(key);
            srv.routes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&key);
            file.routes.retain(|r| (r.bind_ip, r.proto, r.port) != key);
            // Clearing an explicit route can hand the key to the single-client
            // fallback; only a change in the resolved target cuts traffic.
            if prev != srv.serving_client_id(key) {
                cut_established(srv, key);
            }
            Ok(())
        }
        other => Err(errf!("unexpected mutation message: {other:?}")),
    }
}

fn prepare_client_mutation(srv: &Server, req: Msg) -> Result<PreparedClients> {
    let mut list = srv
        .file_clients
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .unwrap_or(&srv.cli_clients)
        .clone();
    match req {
        Msg::AddClient { client_id, secret } => {
            let entry = srv.client_entry(&client_id, secret)?;
            if list.iter().any(|c| c.id == entry.id) {
                return Err(errf!("client `{}` already exists", entry.id));
            }
            list.push(entry);
        }
        Msg::SetClientSecret { client_id, secret } => {
            let entry = srv.client_entry(&client_id, secret)?;
            let held = list
                .iter_mut()
                .find(|c| c.id == entry.id)
                .ok_or_else(|| errf!("no client `{}`", entry.id))?;
            held.secret = entry.secret;
        }
        Msg::RemoveClient { client_id } => {
            let at = list
                .iter()
                .position(|c| c.id == client_id)
                .ok_or_else(|| errf!("no client `{client_id}`"))?;
            if list.len() == 1 && srv.config_path.is_some() && !srv.cli_clients.is_empty() {
                return Err(errf!(
                    "cannot remove the last client: an empty config would restore --client entries"
                ));
            }
            list.remove(at);
        }
        other => return Err(errf!("unexpected mutation message: {other:?}")),
    }
    srv.prepare_clients(Some(list))
}

/// Persist after an applied mutation and map the outcome to an admin `(ok, msg)`.
/// A runtime-only node never writes, so this is `(true, "")` there too.
async fn save_after_mutation(
    srv: &Server,
    state: &mut ConfigState,
    mut next_server: config::ServerConfig,
    clients: Option<PreparedClients>,
) -> (bool, String) {
    if let Some(prepared) = &clients {
        next_server.clients = prepared.entries.clone().unwrap_or_default();
    }
    match srv.persist_locked(state, next_server).await {
        Ok(()) => {
            if let Some(prepared) = clients {
                srv.install_clients("admin", prepared);
            }
            (true, String::new())
        }
        Err(e) => {
            let mut message = format!("server {} rejected config save: {e}", srv.server_id);
            // Keep the save lock until the winning file has revoked any live sessions.
            match timeout(Duration::from_secs(1), srv.reconcile_locked(state, None)).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    message.push_str(&format!(". Reload failed: {}", config_error(error)))
                }
                Err(_) => message.push_str(". Reload timed out"),
            }
            (false, message)
        }
    }
}

/// Bind the requested public port synchronously, register a cancellable listener,
/// and spawn its accept/recv loop. The bind happens before the registry insert so
/// an in-use port reports its error to the caller instead of failing in a task.
fn spawn_listener<'a>(
    srv: &'a Arc<Server>,
    bind_ip: Ipv4Addr,
    proto: Proto,
    port: u16,
    source: Source,
    cli_locked: bool,
) -> std::pin::Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
    Box::pin(bind_listener(srv, bind_ip, proto, port, source, cli_locked))
}

async fn bind_listener(
    srv: &Arc<Server>,
    bind_ip: Ipv4Addr,
    proto: Proto,
    port: u16,
    source: Source,
    cli_locked: bool,
) -> Result<()> {
    let key = (bind_ip, proto, port);
    if srv
        .listeners
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains_key(&key)
    {
        return Err(errf!(
            "listener {bind_ip} {} {port} already exists",
            proto_name(proto)
        ));
    }
    let addr = SocketAddr::from((bind_ip, port));
    let bound = match proto {
        Proto::Tcp => match TcpListener::bind(addr).await {
            Ok(l) => Bound::Tcp(l),
            Err(e) => return Err(bind_error(bind_ip, port, e)),
        },
        Proto::Udp => match UdpSocket::bind(addr).await {
            Ok(s) => Bound::Udp(s),
            Err(e) => return Err(bind_error(bind_ip, port, e)),
        },
    };
    start_listener(srv, key, source, cli_locked, bound)
}

/// A freshly bound public socket, before its listener loop runs.
enum Bound {
    Tcp(TcpListener),
    Udp(UdpSocket),
}

#[inline(never)]
fn bind_error(bind_ip: Ipv4Addr, port: u16, e: std::io::Error) -> crate::Error {
    errf!("cannot bind {bind_ip}:{port}: {e}")
}

/// Register a bound socket's listener handle and spawn its accept/recv loop.
#[inline(never)]
fn start_listener(
    srv: &Arc<Server>,
    key: RouteKey,
    source: Source,
    cli_locked: bool,
    bound: Bound,
) -> Result<()> {
    let (bind_ip, proto, port) = key;
    let cancel = Arc::new(Notify::new());
    let bridges = Arc::new(Mutex::new(Vec::new()));
    let flush = Arc::new(Notify::new());

    match bound {
        Bound::Tcp(l) => {
            srv.listeners
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(
                    key,
                    ListenerHandle {
                        cancel: cancel.clone(),
                        bridges: bridges.clone(),
                        flush,
                        source,
                        cli_locked,
                    },
                );
            srv.tasks
                .spawn(tcp_listener(srv.clone(), l, bind_ip, port, cancel, bridges));
        }
        Bound::Udp(socket) => {
            let socket = Arc::new(socket);
            // A bind covering more than one local address must answer each source
            // from the address that source sent to; a forwarded client whose
            // socket is connected to the dialed address drops every other reply,
            // and UDP has no fallback path to fail over to.
            crate::pktinfo::record_local_addr(&socket).map_err(|e| -> crate::Error {
                errf!("cannot record local addresses on {bind_ip}:{port}: {e}")
            })?;
            crate::kcp::fit_datagrams(&socket);
            srv.listeners
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(
                    key,
                    ListenerHandle {
                        cancel: cancel.clone(),
                        bridges,
                        flush: flush.clone(),
                        source,
                        cli_locked,
                    },
                );
            srv.tasks.spawn(udp_listener(
                srv.clone(),
                socket,
                bind_ip,
                port,
                cancel,
                flush,
            ));
        }
    }
    crate::elog!("listener added: {bind_ip} {} {port}", proto_name(proto));
    Ok(())
}

/// Cut every established flow on a listener so traffic re-resolves the route
/// table: abort the active TCP bridges (the peer sees a reset and reconnects)
/// and flush the UDP loop's per-source sessions, which closes each inbound
/// channel and ends the matching bridge. The listener itself stays bound, so
/// new connections and datagrams are served throughout. A connection accepted
/// concurrently with the cut can register its bridge after the drain and keep
/// the old target; the window is microseconds and accepted.
fn cut_established(srv: &Server, key: RouteKey) {
    let handles = srv
        .listeners
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&key)
        .map(|h| (h.bridges.clone(), h.flush.clone()));
    let Some((bridges, flush)) = handles else {
        return;
    };
    for bridge in bridges.lock().unwrap_or_else(|e| e.into_inner()).drain(..) {
        bridge.abort();
    }
    flush.notify_one();
    let (bind_ip, proto, port) = key;
    crate::elog!(
        "route changed: cutting established flows on {bind_ip} {} {port}",
        proto_name(proto)
    );
}

/// Remove a listener: cancel its accept/recv loop, then abort any active TCP
/// bridges it spawned. Cancelling the loop releases the bound socket so the port
/// stops accepting; for UDP the loop also drops its per-source sessions map, which
/// closes every inbound channel and tears down active UDP sources.
fn remove_listener(srv: &Server, key: RouteKey, configured: bool) -> Result<()> {
    let (bind_ip, proto, port) = key;
    let mut listeners = srv.listeners.lock().unwrap_or_else(|e| e.into_inner());
    if srv.cli_listeners.contains(&key)
        || listeners
            .get(&key)
            .is_some_and(|h| h.cli_locked || h.source == Source::Cli)
    {
        return Err(errf!(
            "listener {bind_ip} {} {port} is controlled by CLI args",
            proto_name(proto)
        ));
    }
    let handle = listeners.remove(&key);
    drop(listeners);
    match handle {
        Some(h) => {
            h.cancel.notify_one();
            for bridge in h
                .bridges
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .drain(..)
            {
                bridge.abort();
            }
            crate::elog!("listener removed: {bind_ip} {} {port}", proto_name(proto));
            Ok(())
        }
        None if configured => Ok(()),
        None => Err(errf!(
            "no such listener {bind_ip} {} {port}",
            proto_name(proto)
        )),
    }
}

/// Removes a `pending` open entry when dropped. Held by a bridge task across
/// its open window so an abort (route cut, listener removal) cannot strand the
/// entry; once the client's data connection claims it, the remove is a no-op.
struct PendingReclaim {
    srv: Arc<Server>,
    id: u64,
}

impl Drop for PendingReclaim {
    fn drop(&mut self) {
        self.srv.pending.lock().unwrap().remove(&self.id);
    }
}

/// Accept public TCP connections on a pre-bound listener and bridge each to the
/// routed client, until `cancel` fires. Active bridge tasks are pushed into the
/// shared `bridges` vector so `remove_listener` can abort them on teardown.
async fn tcp_listener(
    srv: Arc<Server>,
    l: TcpListener,
    bind_ip: Ipv4Addr,
    port: u16,
    cancel: Arc<Notify>,
    bridges: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
) {
    let mut last_drop_log = None;
    loop {
        let (public, peer) = tokio::select! {
            _ = cancel.notified() => break,
            r = l.accept() => match r {
                Ok(v) => v,
                // Keep the forwarded port alive across transient accept errors so
                // fd pressure does not silently and permanently kill this listener.
                Err(e) => {
                    crate::elog!("tcp listener {bind_ip}:{port} accept error: {e}");
                    tokio::time::sleep(ACCEPT_BACKOFF).await;
                    continue;
                }
            },
        };
        admit_tcp_conn(
            &srv,
            &bridges,
            bind_ip,
            port,
            public,
            peer,
            &mut last_drop_log,
        );
    }
}

/// Admit one accepted public connection against its listener's own live-task
/// count, so one flooded port cannot spend another port's capacity, and start
/// its bridge task. Dropping `public` closes the socket before it can pin a
/// task, a pending entry, or a client open.
#[inline(never)]
fn admit_tcp_conn(
    srv: &Arc<Server>,
    bridges: &Mutex<Vec<tokio::task::JoinHandle<()>>>,
    bind_ip: Ipv4Addr,
    port: u16,
    public: TcpStream,
    peer: SocketAddr,
    last_drop_log: &mut Option<Instant>,
) {
    let at_cap = {
        let mut active = bridges.lock().unwrap();
        active.retain(|h| !h.is_finished());
        active.len() >= MAX_CONNS_PER_TCP_FORWARD
    };
    if at_cap {
        if drop_log_due(last_drop_log, Instant::now()) {
            crate::elog!(
                "tcp listener {bind_ip}:{port}: \
                 {MAX_CONNS_PER_TCP_FORWARD} connections active, \
                 dropping new connections ({peer})"
            );
        }
        return;
    }
    let srv = srv.clone();
    let handle = srv.tasks.clone().spawn(async move {
        // The accept's peer and local addresses feed a PROXY header when the
        // routed client asked for one; the bound tuple stands in if the
        // kernel cannot report the local side.
        let local = public
            .local_addr()
            .unwrap_or_else(|_| SocketAddr::from((bind_ip, port)));
        let Some((id, rx, idle, mut session_cancel)) =
            srv.open(bind_ip, Proto::Tcp, port, Some((peer, local)))
        else {
            return;
        };
        let _reclaim = PendingReclaim {
            srv: srv.clone(),
            id,
        };
        if let Some(Ok(Ok((nr, nw)))) =
            until_cancelled(timeout(OPEN_TIMEOUT, rx), &mut session_cancel).await
        {
            until_cancelled(bridge::tcp(public, nr, nw, idle), &mut session_cancel).await;
        }
    });
    bridges.lock().unwrap().push(handle);
}

/// Accept public UDP datagrams on a pre-bound socket, demux per source, and bridge
/// each source to the routed client, until `cancel` fires. On cancel the task
/// returns, dropping `sessions`; that closes every per-source `dtx`, which ends the
/// matching `bridge::udp_server` / `udp_server_stateless` and tears down active UDP
/// sources (see `accept_udp_forward`'s teardown comment). A `flush` clears the
/// sessions map the same way but keeps the loop serving, so each live source is
/// torn down and its next datagram re-resolves the route table.
async fn udp_listener(
    srv: Arc<Server>,
    socket: Arc<UdpSocket>,
    bind_ip: Ipv4Addr,
    port: u16,
    cancel: Arc<Notify>,
    flush: Arc<Notify>,
) {
    // Each entry holds the bridge's inbound channel, the last time a datagram
    // reached it, and its eviction TTL (UDP_DATA_TTL, widened when the forward
    // carries a custom idle so the sweep never undercuts a longer-lived bridge).
    // A closed channel (bridge ended) or a stale TTL evicts the entry, so a
    // source that sends once and vanishes cannot pin a dead Sender slot forever.
    let mut sessions: HashMap<SocketAddr, (Slot, Instant, Duration)> = HashMap::new();
    let mut last_drop_log = None;
    let mut buf = [0u8; 65535];
    let mut sweep = tokio::time::interval(UDP_SWEEP_INTERVAL);
    sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let mut batch = crate::tasks::ReceiveBatch::default();
    loop {
        batch.step().await;
        // A transient recv error must not kill the forwarded UDP port; log, back
        // off briefly, and keep serving. The sweep runs between recvs.
        let (n, src, local) = tokio::select! {
            _ = cancel.notified() => break,
            _ = flush.notified() => {
                sessions.clear();
                continue;
            }
            r = crate::pktinfo::recv_from(&socket, &mut buf) => match r {
                Ok(v) => v,
                Err(e) => {
                    crate::elog!("udp listener {bind_ip}:{port} recv error: {e}");
                    tokio::time::sleep(ACCEPT_BACKOFF).await;
                    continue;
                }
            },
            _ = sweep.tick() => {
                let now = Instant::now();
                sessions.retain(|_, (slot, last, ttl)| {
                    !slot.is_closed() && now.duration_since(*last) < *ttl
                });
                continue;
            }
        };
        // Route to an existing session; recover the datagram if it is dead.
        let data = if let Some((slot, last, _)) = sessions.get_mut(&src) {
            match slot.deliver(&buf[..n]) {
                Delivery::Queued | Delivery::Full => {
                    *last = Instant::now();
                    continue;
                }
                Delivery::Closed(v) => {
                    sessions.remove(&src);
                    v
                }
            }
        } else {
            buf[..n].to_vec()
        };

        park_udp_source(
            &srv,
            &socket,
            bind_ip,
            port,
            src,
            local,
            data,
            &mut sessions,
            &mut last_drop_log,
        );
    }
}

/// Park a datagram from a new public source: admit it against the listener's
/// own session count, resolve the client serving the port, and open the
/// bridge that will carry the source. A refused source parks nothing and
/// reaches no client.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn park_udp_source(
    srv: &Arc<Server>,
    socket: &Arc<UdpSocket>,
    bind_ip: Ipv4Addr,
    port: u16,
    src: SocketAddr,
    local: Option<crate::pktinfo::LocalAddr>,
    data: Vec<u8>,
    sessions: &mut HashMap<SocketAddr, (Slot, Instant, Duration)>,
    last_drop_log: &mut Option<Instant>,
) {
    // Admit the new source against this listener's own session count, so a
    // source flood on one port cannot spend another port's capacity. At the
    // cap, one eviction pass reclaims dead entries the sweep has not
    // reached yet; a source refused here parks nothing and reaches no
    // client.
    if sessions.len() >= MAX_SOURCES_PER_UDP_FORWARD {
        let now = Instant::now();
        sessions
            .retain(|_, (slot, last, ttl)| !slot.is_closed() && now.duration_since(*last) < *ttl);
        if sessions.len() >= MAX_SOURCES_PER_UDP_FORWARD {
            if drop_log_due(last_drop_log, now) {
                crate::elog!(
                    "udp listener {bind_ip}:{port}: \
                     {MAX_SOURCES_PER_UDP_FORWARD} sources active, \
                     dropping datagrams from new sources ({src})"
                );
            }
            return;
        }
    }

    // Resolve the client serving this listener before parking the source. A
    // source with no route (and no single-client fallback) is dropped.
    let Some(handle) = srv.route_to((bind_ip, Proto::Udp, port)) else {
        return;
    };

    // A custom per-forward idle widens the entry's TTL so the sweep cannot
    // evict a source whose bridge is deliberately allowed to idle longer.
    let fwd_idle = handle.fwd.get(&(Proto::Udp, port)).and_then(|o| o.idle);
    let ttl = match fwd_idle {
        Some(idle) => UDP_DATA_TTL.max(idle + Duration::from_secs(60)),
        None => UDP_DATA_TTL,
    };
    let (mut slot, drx) = Slot::pair(64);
    slot.deliver(&data);
    sessions.insert(src, (slot, Instant::now(), ttl));

    match handle.transport {
        ActiveTransport::Tcp => {
            let Some((id, rx, idle, mut session_cancel)) =
                srv.open(bind_ip, Proto::Udp, port, None)
            else {
                sessions.remove(&src);
                return;
            };
            let socket = socket.clone();
            let srv = srv.clone();
            srv.tasks.clone().spawn(async move {
                match until_cancelled(timeout(OPEN_TIMEOUT, rx), &mut session_cancel).await {
                    Some(Ok(Ok((nr, nw)))) => {
                        until_cancelled(
                            bridge::udp_server(socket, src, local, drx, nr, nw, idle),
                            &mut session_cancel,
                        )
                        .await;
                    }
                    _ => {
                        if let Ok(mut pending) = srv.pending.lock() {
                            pending.remove(&id);
                        }
                    }
                }
            });
        }
        ActiveTransport::Udp => {
            let id = srv.next_id();
            let Ok(capability) = Server::capability() else {
                sessions.remove(&src);
                return;
            };
            let idle = fwd_idle.unwrap_or(bridge::UDP_IDLE);
            let cancel = handle.cancel.subscribe();
            if *cancel.borrow() {
                sessions.remove(&src);
                return;
            }
            let Ok(mut pending) = srv.udp_pending.lock() else {
                sessions.remove(&src);
                return;
            };
            pending.insert(
                id,
                UdpPending {
                    client_id: handle.auth.client_id.clone(),
                    control_tx: handle.tx.clone(),
                    capability,
                    public_socket: socket.clone(),
                    public_src: src,
                    public_local: local,
                    dgram_rx: drx,
                    idle,
                    cancel,
                },
            );
            drop(pending);
            if *handle.cancel.borrow() {
                if let Ok(mut pending) = srv.udp_pending.lock() {
                    pending.remove(&id);
                }
                sessions.remove(&src);
                return;
            }
            if handle
                .tx
                .try_send(
                    Msg::Open {
                        proto: Proto::Udp,
                        port,
                        id,
                        capability,
                    }
                    .encode(),
                )
                .is_err()
            {
                if let Ok(mut pending) = srv.udp_pending.lock() {
                    pending.remove(&id);
                }
                sessions.remove(&src);
            } else {
                // Reclaim the parked entry if the matching setup conv never
                // arrives (vanished/spoofed source). `remove` by id is a no-op
                // once `take_udp_pending` claimed it, so this is idempotent.
                let srv = srv.clone();
                srv.tasks.clone().spawn(async move {
                    tokio::time::sleep(OPEN_TIMEOUT).await;
                    if let Ok(mut pending) = srv.udp_pending.lock() {
                        pending.remove(&id);
                    }
                });
            }
        }
    }
}

/// Bind a UDP socket on the control port, demux per source address into a session
/// registry, and dispatch accepted convs: stream convs run the streaming server
/// handshake plus `serve_stream`; setup convs run the stateless handshake plus the
/// UDP-forward bridge.
// Bind both control sockets up front so a transient bind failure (EMFILE/
// ENOBUFS/ENOMEM) propagates out of run() and lets the supervisor restart the
// process. The UDP/KCP control transport must not be silently lost while the
// TCP listener keeps the process alive, so both binds are symmetric and fatal.
fn bind_control_sockets(
    bind: Ipv4Addr,
    control_port: u16,
) -> Result<(Arc<UdpSocket>, TcpListener)> {
    let udp = std::net::UdpSocket::bind((bind, control_port))?;
    udp.set_nonblocking(true)?;
    let udp_control = Arc::new(UdpSocket::from_std(udp)?);
    crate::kcp::fit_datagrams(&udp_control);
    // A bind covering more than one local address must answer each client from
    // the address that client dialed, not from the one the route back to it
    // selects, or a client whose socket is connected to the dialed address drops
    // every reply.
    crate::pktinfo::record_local_addr(&udp_control)?;
    let tcp = std::net::TcpListener::bind((bind, control_port))?;
    tcp.set_nonblocking(true)?;
    let tcp_control = TcpListener::from_std(tcp)?;
    Ok((udp_control, tcp_control))
}

async fn udp_control_listener(srv: Arc<Server>, socket: Arc<UdpSocket>, cookies: CookieJar) {
    // Each entry holds the session and the last time a datagram reached it. The
    // map only retains a source once a datagram from it routes to a valid conv,
    // and the periodic sweep evicts idle or conv-less entries, so the map cannot
    // grow without bound from stray/unroutable traffic on a public port.
    let mut sessions: HashMap<SocketAddr, (Arc<Session>, Instant)> = HashMap::new();
    let mut shutdown = srv.tasks.subscribe();
    until_cancelled(
        route_udp(&srv, &socket, cookies, &mut sessions),
        &mut shutdown,
    )
    .await;
    for (session, _) in sessions.values() {
        session.close();
    }
    for (session, _) in sessions.into_values() {
        session.close_and_wait().await;
    }
}

async fn route_udp(
    srv: &Arc<Server>,
    socket: &Arc<UdpSocket>,
    cookies: CookieJar,
    sessions: &mut HashMap<SocketAddr, (Arc<Session>, Instant)>,
) {
    let mut pending: HashMap<SocketAddr, PendingUdpAdmission> = HashMap::new();
    let mut buf = vec![0u8; 65535];
    let mut sweep = tokio::time::interval(UDP_SWEEP_INTERVAL);
    sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let mut batch = crate::tasks::ReceiveBatch::default();
    loop {
        batch.step().await;
        // A transient recv error must not kill the control loop or the process;
        // log, back off briefly, and keep serving.
        let (n, src, local) = tokio::select! {
            r = crate::pktinfo::recv_from(socket, &mut buf) => match r {
                Ok(v) => v,
                Err(e) => {
                    crate::elog!("udp control recv error: {e}");
                    tokio::time::sleep(ACCEPT_BACKOFF).await;
                    continue;
                }
            },
            _ = sweep.tick() => {
                let now = Instant::now();
                let mut expired = Vec::new();
                for (&addr, (session, last)) in sessions.iter() {
                    if now.duration_since(*last) >= UDP_SESSION_TTL || session.is_idle() {
                        session.close();
                        expired.push(addr);
                    }
                }
                for addr in expired {
                    sessions[&addr].0.close_and_wait().await;
                    sessions.remove(&addr);
                }
                pending.retain(|_, admission| admission.expires > now);
                continue;
            }
        };

        let packet = &buf[..n];
        if let Some((&class, body)) = packet.split_first() {
            match class {
                CLASS_HELLO if packet.len() >= HELLO_LEN => {
                    let challenge = cookies.challenge(src);
                    let _ = crate::pktinfo::send_to(socket, &challenge, src, local).await;
                    continue;
                }
                CLASS_ADMIT => {
                    if !sessions.contains_key(&src) && admit_new_udp_session(sessions.len()) {
                        admit_udp_source(&cookies, &mut pending, src, body);
                    }
                    continue;
                }
                _ => {}
            }
        }
        let (sess, known, first_permit) = match sessions.get(&src) {
            Some((sess, _)) => (sess.clone(), true, None),
            None => {
                if !can_open_session(packet) || !admit_new_udp_session(sessions.len()) {
                    continue;
                }
                let Some((sess, permit)) = open_udp_session(srv, socket, &mut pending, src, local)
                else {
                    continue;
                };
                (sess, false, Some(permit))
            }
        };

        let accepted = match first_permit {
            Some(permit) => route_admitted(&sess, packet, permit),
            None => route(&sess, packet),
        };
        if known {
            // Existing session: refresh its activity deadline.
            if let Some(entry) = sessions.get_mut(&src) {
                entry.1 = Instant::now();
            }
        } else if accepted.is_some() || !sess.is_idle() {
            // First datagram from this source routed to a valid conv: retain it.
            sessions.insert(src, (sess.clone(), Instant::now()));
        } else {
            sess.close_and_wait().await;
            continue;
        }

        dispatch_accepted(srv, &sess, src, accepted);
    }
}

/// Start the task that serves a conv the session router accepted: a stream
/// conv runs the streaming server handshake plus `serve_stream`; a setup conv
/// runs the stateless handshake and then attaches as a bridge, probe, relay
/// leg or UDP-forward.
#[inline(never)]
fn dispatch_accepted(
    srv: &Arc<Server>,
    sess: &Arc<Session>,
    src: SocketAddr,
    accepted: Option<Accepted>,
) {
    match accepted {
        Some(Accepted::Stream {
            stream,
            permit: Some(permit),
            ..
        }) => {
            let srv = srv.clone();
            let client_credentials = srv.client_credentials();
            let admin_psk = srv.admin_psk;
            srv.tasks.clone().spawn(async move {
                let handshake = timeout(
                    HANDSHAKE_TIMEOUT,
                    server_handshake_remote(stream, &client_credentials, admin_psk.as_ref()),
                )
                .await;
                drop(permit);
                if let Ok(Ok((role, (r, w)))) = handshake {
                    let _ = serve_stream(srv, role, r, w, ActiveTransport::Udp, Some(src)).await;
                }
            });
        }
        Some(Accepted::Setup {
            conv,
            stream,
            permit: Some(permit),
        }) => {
            let srv = srv.clone();
            let sess2 = sess.clone();
            let client_credentials = srv.client_credentials();
            srv.tasks.clone().spawn(async move {
                // Message 2's payload carries the datagram source address
                // back to the initiator: a probe reads its public mapping
                // from it, every other initiator discards it.
                let reply = crate::proto::encode_sockaddr(src);
                let handshake = timeout(
                    HANDSHAKE_TIMEOUT,
                    server_handshake_stateless_claim(stream, &client_credentials, &reply),
                )
                .await;
                drop(permit);
                if let Ok(Ok((auth, id, capability, noise))) = handshake {
                    #[cfg(target_os = "linux")]
                    if conv == BRIDGE_CONV {
                        accept_bridge(srv, sess2, conv, &auth, capability, noise, src).await;
                        return;
                    }
                    let client_id = auth.client_id;
                    if let Some(pair_id) = srv.take_probe(id, &client_id, &capability) {
                        let probe: std::pin::Pin<Box<dyn Future<Output = ()> + Send>> =
                            Box::pin(accept_probe(srv, sess2, conv, pair_id, id, noise, src));
                        probe.await;
                    } else if srv.relay_legs.lock().unwrap().contains_key(&id) {
                        accept_relay_leg(&srv, &sess2, conv, id, &client_id, capability, noise);
                    } else {
                        accept_udp_forward(srv, sess2, conv, id, &client_id, capability, noise)
                            .await;
                    }
                }
            });
        }
        Some(_) => {}
        None => {}
    }
}

/// Record a verified admit cookie from `src` as a pending admission.
#[inline(never)]
fn admit_udp_source(
    cookies: &CookieJar,
    pending: &mut HashMap<SocketAddr, PendingUdpAdmission>,
    src: SocketAddr,
    body: &[u8],
) {
    if let Some((issued, issued_at)) = cookies.verify(src, body) {
        record_udp_admission(
            pending,
            src,
            issued,
            issued_at + UDP_ADMISSION_TTL,
            Instant::now(),
        );
    }
}

/// Open a session for a source whose admission is pending and unexpired, with
/// the handshake permit its first conv will hold. `None` refuses the source:
/// no live admission, or every permit taken.
#[inline(never)]
fn open_udp_session(
    srv: &Server,
    socket: &Arc<UdpSocket>,
    pending: &mut HashMap<SocketAddr, PendingUdpAdmission>,
    src: SocketAddr,
    local: Option<crate::pktinfo::LocalAddr>,
) -> Option<(Arc<Session>, OwnedSemaphorePermit)> {
    let now = Instant::now();
    if pending
        .get(&src)
        .is_none_or(|admission| admission.expires <= now)
    {
        pending.remove(&src);
        return None;
    }
    let Ok(permit) = srv.handshakes.clone().try_acquire_owned() else {
        return None;
    };
    if !take_udp_admission(pending, src, now) {
        return None;
    }
    Some((
        admitted_session_from(
            socket.clone(),
            src,
            local,
            0,
            srv.handshakes.clone(),
            srv.tasks.child(),
        ),
        permit,
    ))
}

/// Bridge a UDP-forward setup conv to its parked public source. The matching public
/// `Open` parked `(public socket, public src, inbound datagram channel)` under `id`;
/// the setup conv carries the same id, with `conv` (== `(id as u32) | high bit`) used
/// as the datagram tag. Replies must go out on the parked public socket so the public
/// client sees them from the port it sent to.
///
/// Cross-task UDP-source teardown chain: `udp_listener` owns the per-source sessions
/// map and the receiving end (`dgram_rx`) of each source's channel. When that
/// listener is removed (or torn down), it drops the map, closing every `dgram_rx`;
/// `udp_server_stateless` observes the closed receiver, ends, and drops its
/// `ConvGuard`, releasing the session slot.
async fn accept_udp_forward(
    srv: Arc<Server>,
    sess: Arc<Session>,
    conv: u32,
    id: u64,
    client_id: &str,
    capability: Capability,
    noise: StatelessNoise,
) {
    let Some(UdpPending {
        public_socket,
        public_src,
        public_local,
        dgram_rx,
        idle,
        mut cancel,
        ..
    }) = take_udp_pending(&srv, id, client_id, &capability)
    else {
        return;
    };
    // `_guard` keeps the session counted live for the whole bridge.
    let (rx, tx, _guard) = dgram_leg(&sess, conv, noise);
    until_cancelled(
        crate::bridge::udp_server_stateless(
            public_socket,
            public_src,
            public_local,
            dgram_rx,
            rx,
            tx,
            idle,
        ),
        &mut cancel,
    )
    .await;
}

/// The datagram channel of a stateless conv: the inner-frame reader and
/// writer under `conv`'s tag, and the guard that keeps the session counted
/// live while the tag is registered.
#[inline(never)]
fn dgram_leg(sess: &Session, conv: u32, noise: StatelessNoise) -> (DgramRx, DgramTx, ConvGuard) {
    let noise = Arc::new(noise);
    let (inbound, guard) = sess.register_dgram(conv);
    let tx = DgramTx::new(sess.send_tx(), conv, noise.clone());
    let rx = DgramRx::new(inbound, noise);
    (rx, tx, guard)
}

#[inline(never)]
fn take_udp_pending(
    srv: &Server,
    id: u64,
    client_id: &str,
    capability: &Capability,
) -> Option<UdpPending> {
    let clients = srv.clients.lock().ok()?;
    let mut pending = srv.udp_pending.lock().ok()?;
    if pending.get(&id).is_some_and(|entry| {
        entry.client_id == client_id
            && &entry.capability == capability
            && clients
                .get(&entry.client_id)
                .is_some_and(|h| h.tx.same_channel(&entry.control_tx))
    }) {
        pending.remove(&id)
    } else {
        None
    }
}

/// Claim a udp-transport party's relay leg: the setup conv's app id is the leg
/// id its `PeerRelayOpen` carried, and the datagram channel under the matching
/// tag carries one inner frame per datagram.
#[inline(never)]
fn accept_relay_leg(
    srv: &Arc<Server>,
    sess: &Session,
    conv: u32,
    id: u64,
    client_id: &str,
    capability: Capability,
    noise: StatelessNoise,
) {
    // Claim the id before registering the tag: two handshakes completing for
    // one leg id would otherwise both register it, and the loser's guard would
    // erase the winner's entry on the way out.
    let Some(pair_id) = srv.take_relay_leg(id, client_id, &capability) else {
        return;
    };
    // The guard rides the leg, keeping the session counted live for as long as
    // the splice holds it.
    let (rx, tx, guard) = dgram_leg(sess, conv, noise);
    srv.park_relay_leg(pair_id, RelayLeg::Dgram(rx, tx, guard));
}

/// Record a probe session's candidates against its pair: the datagram source
/// is the party's public mapping, and the first frame on the authenticated
/// session carries its local candidate. A probe whose frame never arrives
/// settles nothing; the pairing deadline reports that party relay-only.
async fn accept_probe(
    srv: Arc<Server>,
    sess: Arc<Session>,
    conv: u32,
    pair_id: u64,
    probe_id: u64,
    noise: StatelessNoise,
    src: SocketAddr,
) {
    // `_guard` keeps the session counted live while the frame is awaited.
    let (inbound, _guard) = sess.register_dgram(conv);
    let mut rx = DgramRx::new(inbound, Arc::new(noise));
    let local = loop {
        match timeout(PAIR_PROBE_DEADLINE, rx.recv()).await {
            Ok(Some(Frame::Data(body))) => match crate::proto::decode_sockaddr(body) {
                Ok(a) => break a,
                Err(_) => return,
            },
            Ok(Some(_)) => continue,
            Ok(None) | Err(_) => return,
        }
    };
    if srv
        .settle_probe_for_pair(pair_id, probe_id, vec![src, local])
        .is_some()
    {
        srv.finish_pair(pair_id);
    }
}

/// Attach a client's UDP bridge conv to the software switch. The bridge setup conv
/// carries the fixed `BRIDGE_CONV` (also the datagram tag); each client gets its
/// own switch port, so multiple clients share the one TAP. The idle reaper inside
/// the relay (plus the session's `register_dgram` guard) reclaims a silent port.
#[cfg(target_os = "linux")]
async fn accept_bridge(
    srv: Arc<Server>,
    sess: Arc<Session>,
    conv: u32,
    auth: &ClientAuth,
    capability: Capability,
    noise: StatelessNoise,
    src: SocketAddr,
) {
    let claim = claim_bridge(&srv, auth, capability, |switch| {
        let bridge_guard = sess.try_attach_bridge().ok_or("bridge already attached")?;
        // Register the tag before the port can receive its first frame.
        let (inbound, guard) = sess.register_dgram(conv);
        let handle = switch.add_dgram_port_with_auth(src, auth.clone())?;
        handle.set_name(&auth.client_id);
        Ok((bridge_guard, guard, inbound, handle))
    });
    // Unregister the datagram tag before another bridge can claim this session.
    let ((_bridge_guard, _guard, inbound, handle), mut cancel) = match claim {
        Ok(Some(claim)) => claim,
        Ok(None) => return,
        Err(e) => {
            crate::elog!("rejecting bridge conv: {e}");
            return;
        }
    };
    let noise = Arc::new(noise);
    let tx = DgramTx::new(sess.send_tx(), conv, noise.clone());
    let rx = DgramRx::new(inbound, noise);
    until_cancelled(bridge::switch_port_dgram(handle, rx, tx), &mut cancel).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    // The UDP control bind must be fatal, exactly like the TCP control bind, so
    // a transient failure propagates out of run() and the supervisor restarts.
    // run() binds both sockets via bind_control_sockets; here we hold the UDP
    // control port first and assert the helper returns Err instead of swallowing
    // it. EADDRINUSE stands in for the EMFILE/ENOBUFS/ENOMEM cases that need root.
    // The session admission gate must enforce MAX_UDP_SESSIONS exactly: admit
    // while below the cap, refuse at and above it. This is the bound that stops a
    // flood of distinct source addresses on the public control port from growing
    // the session map (and its socket_writer tasks) without limit.
    #[test]
    fn admit_new_udp_session_enforces_cap() {
        assert!(admit_new_udp_session(0));
        assert!(admit_new_udp_session(MAX_UDP_SESSIONS - 1));
        assert!(!admit_new_udp_session(MAX_UDP_SESSIONS));
        assert!(!admit_new_udp_session(MAX_UDP_SESSIONS + 10_000));
    }

    // The first drop after a quiet period always logs, and a sustained flood
    // logs once per interval instead of once per drop.
    #[test]
    fn drop_log_fires_first_then_once_per_interval() {
        let start = Instant::now();
        let mut last = None;
        assert!(drop_log_due(&mut last, start));
        assert!(!drop_log_due(&mut last, start));
        assert!(!drop_log_due(
            &mut last,
            start + DROP_LOG_INTERVAL - Duration::from_millis(1)
        ));
        assert!(drop_log_due(&mut last, start + DROP_LOG_INTERVAL));
        assert!(!drop_log_due(
            &mut last,
            start + DROP_LOG_INTERVAL + Duration::from_millis(1)
        ));
    }

    // The control loop only gates *unknown* sources on the cap; a known source
    // already holds a slot and routes regardless of map fullness. This mirrors
    // that branch: at the cap, an established session still routes (real traffic
    // is not starved) while a fresh source is refused admission.
    #[test]
    fn established_session_not_starved_by_flood() {
        let mut sessions: HashMap<SocketAddr, ()> = HashMap::new();
        let established: SocketAddr = "127.0.0.1:1".parse().unwrap();
        sessions.insert(established, ());
        while sessions.len() < MAX_UDP_SESSIONS {
            let n = sessions.len() as u32;
            sessions.insert(format!("127.0.0.2:{}", n + 1).parse().unwrap(), ());
        }

        // A fresh source at the cap is refused: no new entry, no socket_writer.
        assert!(!admit_new_udp_session(sessions.len()));
        // The established source is a known key: it routes without re-admission.
        assert!(sessions.contains_key(&established));
    }

    #[test]
    fn pending_udp_admissions_are_capped_and_expire() {
        let start = Instant::now();
        let mut pending = HashMap::new();
        for port in 1..=MAX_PENDING_UDP_ADMISSIONS as u16 {
            let src = SocketAddr::from(([127, 0, 0, 1], port));
            assert!(record_udp_admission(
                &mut pending,
                src,
                1,
                start + UDP_ADMISSION_TTL,
                start,
            ));
        }
        let extra = SocketAddr::from(([127, 0, 0, 2], 1));
        assert!(!record_udp_admission(
            &mut pending,
            extra,
            1,
            start + UDP_ADMISSION_TTL,
            start,
        ));

        let first = SocketAddr::from(([127, 0, 0, 1], 1));
        assert!(record_udp_admission(
            &mut pending,
            first,
            1,
            start + UDP_ADMISSION_TTL,
            start + UDP_ADMISSION_TTL - Duration::from_millis(1),
        ));
        assert!(!take_udp_admission(
            &mut pending,
            first,
            start + UDP_ADMISSION_TTL,
        ));
        assert!(!record_udp_admission(
            &mut pending,
            extra,
            1,
            start + UDP_ADMISSION_TTL,
            start + UDP_ADMISSION_TTL,
        ));
        assert!(!pending.contains_key(&extra));

        assert!(record_udp_admission(
            &mut pending,
            extra,
            2,
            start + UDP_ADMISSION_TTL * 2,
            start + UDP_ADMISSION_TTL,
        ));
        assert!(!take_udp_admission(
            &mut pending,
            extra,
            start + UDP_ADMISSION_TTL * 2,
        ));
    }

    fn test_settings(bind: Ipv4Addr, control_port: u16) -> ServerSettings {
        ServerSettings {
            bind,
            control_port,
            secret: "01".repeat(32),
            discovery: None,
            cli_clients: Vec::new(),
            seed: None,
            held_window: HELD_WINDOW,
            admin_secret: None,
            server_id: "test".into(),
            raw: None,
            exit_after: None,
            tap: None,
            tun: None,
            dht: None,
            listeners: Vec::new(),
            routes: Vec::new(),
            config_path: None,
            malformed_config: None,
            file_id: None,
            file_control: None,
            file_seed: None,
            file_admin_secret: None,
            file_clients: Vec::new(),
            file_exit: None,
            file_exit_iface: None,
        }
    }

    // Process signals, save hooks and descriptor counts must be isolated from
    // the other libtest workers.
    #[cfg(target_os = "linux")]
    fn isolated() -> bool {
        let thread = std::thread::current();
        let name = thread.name().unwrap();
        if std::env::var("ZERONAT_ISOLATED_TEST").as_deref() == Ok(name) {
            return true;
        }
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name])
            .env("ZERONAT_ISOLATED_TEST", name)
            .status()
            .unwrap();
        assert!(status.success(), "{status}");
        false
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn cancelled_server_keeps_log_until_tasks_drop() {
        if std::env::var_os("ZERONAT_TEST_LOG_CANCEL").is_none() {
            let path = std::env::temp_dir().join(crate::secret::generate().unwrap());
            let file = std::fs::File::create_new(&path).unwrap();
            std::fs::remove_file(path).unwrap();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", std::thread::current().name().unwrap()])
                .env("ZERONAT_TEST_LOG_CANCEL", "1")
                .stderr(file)
                .status()
                .unwrap();
            assert!(status.success(), "{status}");
            return;
        }

        let server = boot(test_settings(Ipv4Addr::LOCALHOST, 0)).unwrap();
        let log = Arc::downgrade(&server._log);
        let task = server.srv.tasks.track(std::future::pending());
        tokio::select! {
            biased;
            result = server.serve() => panic!("unexpected exit: {result:?}"),
            _ = std::future::ready(()) => {}
        }
        assert!(log.upgrade().is_some());
        timeout(Duration::from_secs(2), async {
            assert!(task.await.unwrap_err().is_cancelled());
            while log.upgrade().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn tap_and_tun_reader_failure_stops_the_server() {
        for l2 in [true, false] {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .build()
                .unwrap();
            let (tap, peer) = {
                let _enter = rt.enter();
                TapDevice::socketpair_for_test(1500).unwrap()
            };
            let _peer = crate::tap::DeviceFd(peer);
            rt.shutdown_background();
            let mut server = boot(test_settings(Ipv4Addr::LOCALHOST, 0)).unwrap();
            let switch = bridge::TapSwitch::detached(Arc::new(tap), l2);
            server.reader = Some(crate::client::boxed(switch.read_until_error()));
            let error = timeout(Duration::from_secs(1), server.serve())
                .await
                .unwrap()
                .unwrap_err();
            assert!(error.is::<std::io::Error>(), "{error}");
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn raw_mode_rejects_admin_listener_and_route_mutations() {
        use crate::tap::{RawPacket, WanMacPool};
        let local = Ipv4Addr::LOCALHOST;
        let path = std::env::temp_dir().join(crate::secret::generate().unwrap());
        let original = "[server]\nid = \"server\"\n";
        std::fs::write(&path, original).unwrap();
        let mut settings = test_settings(local, 0);
        settings.admin_secret = Some("03".repeat(32));
        settings.config_path = Some(path.clone());
        let mut booted = boot(settings).unwrap();
        let (sock, _peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
        sock.set_nonblocking(true).unwrap();
        let packet = RawPacket::test_socket(sock.into(), [2; 6], 1500).unwrap();
        let srv = Arc::get_mut(&mut booted.srv).unwrap();
        let (sw, reader) = bridge::TapSwitch::detached_raw(
            packet,
            WanMacPool::generate(&HashSet::new()).unwrap(),
            srv.tasks.subscribe(),
            srv.fatal_tx.clone(),
        );
        srv.switch = Some(sw);
        booted.reader = Some(Box::pin(async move {
            reader.await;
            Ok(())
        }));
        let held = TcpListener::bind((local, 0)).await.unwrap();
        let port = held.local_addr().unwrap().port();
        let addr = booted.tcp_control.local_addr().unwrap().to_string();
        let srv = booted.srv.clone();
        let psk = srv.admin_psk.unwrap();
        let serving = crate::spawn(booted.serve());
        for mutation in [
            Msg::AddListener {
                bind_ip: local,
                proto: Proto::Tcp,
                port,
            },
            Msg::SetRoute {
                bind_ip: local,
                proto: Proto::Tcp,
                port,
                client_id: "client".into(),
            },
        ] {
            let (ok, reason) = crate::admin::mutate(&addr, &psk, mutation).await.unwrap();
            assert!(!ok && reason.contains("raw mode"), "{reason}");
            assert!(srv
                .listeners
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty());
            assert!(srv
                .routes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty());
            assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
        }
        let fatal = srv.fatal_tx.clone();
        drop(srv);
        fatal.send_replace(Some("device lost".into()));
        assert_eq!(
            serving.await.unwrap().unwrap_err().to_string(),
            "device lost"
        );
        std::fs::remove_file(config::lock_path(&path)).unwrap();
        std::fs::remove_file(path).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn startup_signal_and_handoff_boundary_clean_exit() {
        if !isolated() {
            return;
        }
        let settings = || test_settings(Ipv4Addr::LOCALHOST, 0);
        install_startup_signals().unwrap();
        crate::secret::check_entropy_readiness(Duration::from_secs(1), None).unwrap();
        let held = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let mut conflict = settings();
        conflict.control_port = held.local_addr().unwrap().port();
        assert_eq!(unsafe { libc::raise(libc::SIGTERM) }, 0);
        let cancelled = boot(conflict).err().unwrap();
        assert!(cancelled.is_cancelled());
        drop(held);
        {
            let counters = crate::secret::test_hooks::Counters::default();
            counters.set("1");
            let _rng = counters.install("", "/dev/urandom", true);
            use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
            use std::os::unix::ffi::OsStrExt;
            let path =
                std::ffi::CString::new(counters.entropy_path().as_os_str().as_bytes()).unwrap();
            let fd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC) };
            assert!(fd >= 0);
            let events = unsafe { OwnedFd::from_raw_fd(fd) };
            assert!(unsafe { libc::inotify_add_watch(fd, path.as_ptr(), libc::IN_ACCESS) } >= 0);
            let sender = std::thread::spawn(move || {
                let mut poll = libc::pollfd {
                    fd: events.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                assert_eq!(unsafe { libc::poll(&mut poll, 1, 2000) }, 1);
                assert_eq!(unsafe { libc::raise(libc::SIGTERM) }, 0);
            });
            let start = Instant::now();
            run(settings()).await.unwrap();
            sender.join().unwrap();
            assert!(start.elapsed() < Duration::from_millis(500));
        }
        let server = boot(settings()).unwrap();
        let addr = server.tcp_control.local_addr().unwrap();
        let entered = Arc::new(AtomicBool::new(false));
        let mut server = server;
        let observed = entered.clone();
        server.announce = Some(Box::pin(
            async move { observed.store(true, Ordering::SeqCst) },
        ));
        assert_eq!(unsafe { libc::raise(libc::SIGINT) }, 0);
        timeout(Duration::from_millis(500), server.serve())
            .await
            .unwrap()
            .unwrap();
        assert!(!entered.load(Ordering::SeqCst));
        drop(TcpListener::bind(addr).await.unwrap());

        let server = boot(settings()).unwrap();
        let addr = server.udp_control.local_addr().unwrap();
        let signals = register_signals(tokio::signal::unix::SignalKind::from_raw(libc::SIGKILL));
        let err = server.serve_with(signals).await.unwrap_err();
        assert!(err.to_string().contains("cannot register shutdown signals"));
        drop(UdpSocket::bind(addr).await.unwrap());

        let server = boot(settings()).unwrap();
        let mut stopping = server.srv.tasks.subscribe();
        server.srv.tasks.track(async move {
            session_cancelled(&mut stopping).await;
            assert_eq!(unsafe { libc::raise(libc::SIGTERM) }, 0);
        });
        assert_eq!(unsafe { libc::raise(libc::SIGTERM) }, 0);
        server.serve().await.unwrap();

        let mut server = boot(settings()).unwrap();
        server.exit_after = Some(2);
        let start = Instant::now();
        timeout(Duration::from_secs(3), server.serve())
            .await
            .unwrap()
            .unwrap();
        assert!(start.elapsed() >= Duration::from_secs(2));
    }

    #[cfg(target_os = "linux")]
    fn fd_count() -> usize {
        std::fs::read_dir("/proc/self/fd").unwrap().count()
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn shutdown_reaps_kcp_timers_and_rebinds_across_20_cycles() {
        if !isolated() {
            return;
        }
        use crate::noise::{client_handshake_remote, AuthRole};
        let local = Ipv4Addr::LOCALHOST;
        let path = std::env::temp_dir().join(crate::secret::generate().unwrap());
        std::fs::write(&path, "[server]\n").unwrap();
        install_startup_signals().unwrap();
        drop(shutdown_signal().unwrap());
        let fds = fd_count();
        let runtime = tokio::runtime::Handle::current().metrics();
        let tasks = runtime.num_alive_tasks();
        let mut port = 0;
        for _ in 0..20 {
            let mut settings = test_settings(local, port);
            settings.admin_secret = Some("03".repeat(32));
            settings.config_path = Some(path.clone());
            let server = boot(settings).unwrap();
            let udp = server.udp_control.local_addr().unwrap();
            let tcp = server.tcp_control.local_addr().unwrap();
            port = udp.port();
            let srv = &server.srv;
            let weak = Arc::downgrade(srv);
            let psk = srv.admin_psk.unwrap();
            let (_p_tx, mut p_rx) =
                register_peer_client_with(srv, "prov", Some(PROVIDES_EXIT), ActiveTransport::Udp);
            let (c_tx, mut c_rx) =
                register_peer_client_with(srv, "c", Some(0), ActiveTransport::Udp);
            let (id, _, _) = paired_udp_probes(srv, &c_tx, &mut c_rx, &mut p_rx);
            srv.peer_path("c", &c_tx, id, PathStatus::Relay);
            assert!(srv.pairs.lock().unwrap_or_else(|e| e.into_inner())[&id]
                .relay
                .is_some());
            let serving = crate::spawn(server.serve());
            let silent = TcpStream::connect(tcp).await.unwrap();
            let sock = Arc::new(UdpSocket::bind((local, 0)).await.unwrap());
            crate::admission::admit(&sock, udp).await.unwrap();
            let session = crate::kcp::session(sock.clone(), udp, 1);
            let (_, stream) = session.open_conv(crate::kcp::CLASS_KCP);
            let handshake = crate::spawn(async move {
                let _ = client_handshake_remote(stream, &psk, AuthRole::Admin).await;
            });
            // Leave the server's Noise response unacknowledged on the wire.
            timeout(Duration::from_secs(2), async {
                let mut buf = [0; 1500];
                loop {
                    let (n, _) = sock.recv_from(&mut buf).await.unwrap();
                    if buf[0] == crate::kcp::CLASS_KCP
                        && n > 1 + zeronat_hot::KCP_OVERHEAD
                        && buf[1..n]
                            .chunks(zeronat_hot::KCP_OVERHEAD)
                            .any(|s| s.get(4) == Some(&81))
                    {
                        break;
                    }
                }
            })
            .await
            .unwrap();
            let start = Instant::now();
            assert_eq!(unsafe { libc::raise(libc::SIGTERM) }, 0);
            timeout(Duration::from_secs(2), serving)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert!(start.elapsed() < Duration::from_millis(500));
            assert!(weak.upgrade().is_none());
            drop(UdpSocket::bind(udp).await.unwrap());
            drop(TcpListener::bind(tcp).await.unwrap());
            session.close_and_wait().await;
            handshake.await.unwrap();
            drop((session, sock, silent));
            assert_eq!(fd_count(), fds);
            assert_eq!(runtime.num_alive_tasks(), tasks);
        }
        std::fs::remove_file(config::lock_path(&path)).unwrap();
        std::fs::remove_file(path).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn forced_shutdown_reaps_admitted_kcp_writer_and_unacked_conv() {
        use tokio::io::AsyncWriteExt;
        if !isolated() {
            return;
        }
        let runtime = tokio::runtime::Handle::current().metrics();
        let baseline = runtime.num_alive_tasks();
        let srv = test_server();
        let socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
        let addr = socket.local_addr().unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let src = peer.local_addr().unwrap();
        let mut pending = HashMap::new();
        let now = Instant::now();
        record_udp_admission(&mut pending, src, 1, now + UDP_ADMISSION_TTL, now);
        let (session, _permit) = open_udp_session(&srv, &socket, &mut pending, src, None).unwrap();
        drop(socket);
        let (_, mut stream) = session.open_conv(crate::kcp::CLASS_KCP);
        stream.write_all(b"unacknowledged").await.unwrap();
        timeout(Duration::from_secs(1), peer.recv(&mut [0; 1500]))
            .await
            .unwrap()
            .unwrap();
        // Retain the session past the deadline, even after its owner is aborted.
        let stuck = srv.tasks.track(std::future::pending());
        let (saved, pending_save) = crate::sync::oneshot_channel();
        *srv.persistence.lock().await = Some(pending_save);
        let mut stopping = srv.tasks.subscribe();
        let observer = srv.clone();
        let finish = crate::spawn(async move {
            session_cancelled(&mut stopping).await;
            timeout(Duration::from_secs(1), async {
                while observer.persistence.try_lock().is_ok() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            assert!(saved.send(Ok(Default::default())).is_ok());
        });
        let start = Instant::now();
        timeout(Duration::from_secs(3), srv.shutdown())
            .await
            .unwrap()
            .unwrap();
        assert!(start.elapsed() >= Duration::from_secs(2));
        finish.await.unwrap();
        assert!(stuck.is_finished());
        assert!(session.is_idle());
        assert_eq!(runtime.num_alive_tasks(), baseline);
        drop(UdpSocket::bind(addr).await.unwrap());
    }

    #[tokio::test]
    async fn stalled_poll_releases_sockets_on_shutdown() {
        let path = std::env::temp_dir()
            .join(crate::secret::generate().unwrap())
            .join("server.toml");
        let mut watch = FileWatch::new(&path);
        let (entered, checking) = oneshot::channel();
        let (release, blocked) = std::sync::mpsc::sync_channel(1);
        watch.before_stamp = Some(Box::new(move || {
            entered.send(()).unwrap();
            let _ = blocked.recv_timeout(Duration::from_secs(3));
        }));
        let server = boot(test_settings(Ipv4Addr::LOCALHOST, 0)).unwrap();
        let tcp = server.tcp_control.local_addr().unwrap();
        let udp = server.udp_control.local_addr().unwrap();
        let weak = Arc::downgrade(&server.srv);
        server
            .srv
            .tasks
            .spawn(watch_clients(server.srv.clone(), watch));
        let (stop, stopped) = oneshot::channel();
        let serving =
            crate::spawn(server.serve_with(Ok(Box::pin(async move { stopped.await.unwrap() }))));
        timeout(Duration::from_secs(4), checking)
            .await
            .unwrap()
            .unwrap();
        stop.send(()).unwrap();
        timeout(Duration::from_millis(500), serving)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(weak.upgrade().is_none());
        drop(TcpListener::bind(tcp).await.unwrap());
        drop(UdpSocket::bind(udp).await.unwrap());
        release.send(()).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn blocked_config_reload_releases_sockets_on_shutdown() {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::OpenOptionsExt;
        // A concurrent fork can retain a copy of the control sockets until exec.
        if !isolated() {
            return;
        }
        for startup in [true, false] {
            let dir = std::env::temp_dir().join(crate::secret::generate().unwrap());
            std::fs::create_dir(&dir).unwrap();
            let path = dir.join("server.toml");
            std::fs::write(&path, "[server]\n").unwrap();
            let mut settings = test_settings(Ipv4Addr::LOCALHOST, 0);
            settings.config_path = Some(path.clone());
            let server = boot(settings).unwrap();
            let tcp = server.tcp_control.local_addr().unwrap();
            let udp = server.udp_control.local_addr().unwrap();
            let weak = Arc::downgrade(&server.srv);
            let (stop, stopped) = oneshot::channel();
            let fifo = dir.join("fifo");
            let name = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
            if startup {
                std::fs::rename(&fifo, &path).unwrap();
            }
            let ready = server.srv.ready.clone();
            let serving = crate::spawn(
                server.serve_with(Ok(Box::pin(async move { stopped.await.unwrap() }))),
            );
            if !startup {
                ready.notified().await;
                std::fs::rename(&fifo, &path).unwrap();
            }
            let writer = timeout(Duration::from_secs(3), async {
                loop {
                    match std::fs::OpenOptions::new()
                        .write(true)
                        .custom_flags(libc::O_NONBLOCK)
                        .open(&path)
                    {
                        Ok(file) => break file,
                        Err(e) if e.raw_os_error() == Some(libc::ENXIO) => {
                            tokio::time::sleep(Duration::from_millis(5)).await
                        }
                        Err(e) => panic!("{e}"),
                    }
                }
            })
            .await
            .unwrap();
            stop.send(()).unwrap();
            timeout(Duration::from_millis(500), serving)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert!(weak.upgrade().is_none());
            drop(TcpListener::bind(tcp).await.unwrap());
            drop(UdpSocket::bind(udp).await.unwrap());
            drop(writer);
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[cfg(target_os = "linux")]
    fn hold_save() -> (std::sync::mpsc::Sender<()>, oneshot::Receiver<()>) {
        let (ready, waiting) = oneshot::channel();
        let (release, held) = std::sync::mpsc::channel();
        *config::codec::BEFORE_LOCK.lock().unwrap() = Some(Box::new(move || {
            ready.send(()).unwrap();
            let _ = held.recv();
        }));
        (release, waiting)
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn interrupted_first_save_never_truncates_live_hard_link() {
        use std::fs;
        if !isolated() {
            return;
        }
        let dir = std::env::temp_dir().join(crate::secret::generate().unwrap());
        fs::create_dir(&dir).unwrap();
        let path = dir.join("server.toml");
        let original = "[server]\nid = \"original\"\n";
        fs::write(&path, original).unwrap();
        let mut settings = test_settings(Ipv4Addr::LOCALHOST, 0);
        settings.config_path = Some(path.clone());
        let srv = boot(settings).unwrap().srv;
        for (seq, cancel) in [(0, true), (2, false)] {
            let collision = dir.join(format!(".server.toml.{}.{seq}.tmp", std::process::id()));
            fs::hard_link(&path, &collision).unwrap();
            srv.save_aborted.store(cancel, Ordering::Release);
            let (ok, reason) = apply_mutation(&srv, add_other()).await;
            assert_eq!(fs::read_to_string(&collision).unwrap(), original);
            assert_eq!(ok, !cancel, "{reason}");
            if cancel {
                assert!(reason.contains("cancelled"));
                assert_eq!(fs::read_to_string(&path).unwrap(), original);
            } else {
                assert_eq!(config::load(&path).unwrap().clients[0].id, "other");
            }
            assert_eq!(fs::read_dir(&dir).unwrap().count(), 3);
            fs::remove_file(collision).unwrap();
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn stalled_config_save_and_dir_sync_failure_preserve_recoverable_config() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        if !isolated() {
            return;
        }

        let add = || Msg::AddClient {
            client_id: "station".into(),
            secret: Some([4; 32]),
        };
        let mut settings = test_settings(Ipv4Addr::LOCALHOST, 0);
        settings.admin_secret = Some("03".repeat(32));
        let runtime = boot(settings).unwrap();
        assert!(apply_mutation(&runtime.srv, add()).await.0);
        assert_eq!(runtime.srv.client_credentials().len(), 1);
        drop(runtime);

        let dir = std::env::temp_dir().join(crate::secret::generate().unwrap());
        fs::create_dir(&dir).unwrap();
        let path = dir.join("server.toml");
        fs::write(&path, "[server]\n").unwrap();
        let load = || {
            let mut settings = test_settings(Ipv4Addr::LOCALHOST, 0);
            settings.admin_secret = Some("03".repeat(32));
            settings.config_path = Some(path.clone());
            settings.file_clients = config::load(&path).unwrap().clients;
            settings
        };

        let server = boot(load()).unwrap();
        let addr = server.tcp_control.local_addr().unwrap().to_string();
        let psk = server.srv.admin_psk.unwrap();
        let serving = crate::spawn(server.serve());
        // Write and search allow rename, while opening the parent for sync needs read.
        struct RestoreFsuid;
        impl Drop for RestoreFsuid {
            fn drop(&mut self) {
                unsafe { libc::setfsuid(0) };
            }
        }
        let root = unsafe { libc::geteuid() } == 0;
        if root {
            std::os::unix::fs::chown(&dir, Some(65534), None).unwrap();
        }
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o300)).unwrap();
        let restore = root.then(|| {
            assert_eq!(unsafe { libc::setfsuid(65534) }, 0);
            RestoreFsuid
        });
        let result = crate::admin::mutate(&addr, &psk, add()).await;
        drop(restore);
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let (ok, error) = result.unwrap();
        assert!(!ok && error.contains("durability indeterminate"), "{error}");
        assert_eq!(load().file_clients[0].secret, Some("04".repeat(32)));
        assert_eq!(unsafe { libc::raise(libc::SIGTERM) }, 0);
        serving.await.unwrap().unwrap();

        for (seq, stall) in [(1, false), (2, true)] {
            let tmp = dir.join(format!(".server.toml.{}.{seq}.tmp", std::process::id()));
            let (release, waiting) = hold_save();
            let server = boot(load()).unwrap();
            let addr = server.tcp_control.local_addr().unwrap().to_string();
            let tcp = server.tcp_control.local_addr().unwrap();
            let udp = server.udp_control.local_addr().unwrap();
            let weak = Arc::downgrade(&server.srv);
            let mut shutdown = server.srv.tasks.subscribe();
            let serving = crate::spawn(server.serve());
            let rotate = Msg::SetClientSecret {
                client_id: "station".into(),
                secret: Some([seq + 4; 32]),
            };
            let request =
                crate::spawn(async move { crate::admin::mutate(&addr, &psk, rotate).await });
            timeout(Duration::from_secs(2), waiting)
                .await
                .unwrap()
                .unwrap();
            assert!(!request.is_finished());
            // A conflicting open of the sibling lock blocks in the kernel,
            // before the worker can reach its cancellable flock loop.
            let mut release = Some(release);
            let lease = if stall {
                use std::os::fd::AsRawFd;
                let lock = fs::File::options()
                    .write(true)
                    .open(config::lock_path(&path))
                    .unwrap();
                let fd = lock.as_raw_fd();
                // SAFETY: lock owns fd. Suppress SIGIO to the test process.
                unsafe {
                    assert_eq!(libc::fcntl(fd, libc::F_SETLEASE, libc::F_WRLCK), 0);
                    assert_eq!(libc::fcntl(fd, libc::F_SETOWN, 0), 0);
                }
                drop(release.take());
                timeout(Duration::from_secs(1), async {
                    // SAFETY: lock stays open until after the shutdown deadline.
                    while unsafe { libc::fcntl(fd, libc::F_GETLEASE) } == libc::F_WRLCK {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .unwrap();
                Some(lock)
            } else {
                None
            };
            let start = Instant::now();
            assert_eq!(unsafe { libc::raise(libc::SIGTERM) }, 0);
            if stall {
                let error = timeout(Duration::from_secs(12), serving)
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap_err();
                assert_eq!(
                    error.to_string(),
                    "config persistence timed out during shutdown"
                );
                assert!(
                    (Duration::from_secs(2)..=Duration::from_secs(12)).contains(&start.elapsed())
                );
                assert!(weak.upgrade().is_none());
                drop(TcpListener::bind(tcp).await.unwrap());
                drop(UdpSocket::bind(udp).await.unwrap());
                assert!(tmp.exists());
                assert_eq!(load().file_clients[0].secret, Some("05".repeat(32)));
                let newer = boot(load()).unwrap();
                drop(lease);
                assert!(
                    apply_mutation(
                        &newer.srv,
                        Msg::SetClientSecret {
                            client_id: "station".into(),
                            secret: Some([7; 32]),
                        }
                    )
                    .await
                    .0
                );
                let committed = fs::read(&path).unwrap();
                timeout(Duration::from_secs(1), async {
                    while tmp.exists() {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                })
                .await
                .unwrap();
                assert_eq!(fs::read(&path).unwrap(), committed);
            } else {
                timeout(Duration::from_secs(1), session_cancelled(&mut shutdown))
                    .await
                    .unwrap();
                assert!(*shutdown.borrow());
                assert!(!serving.is_finished());
                drop(release);
                timeout(Duration::from_millis(500), serving)
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap();
            }
            assert!(request.await.unwrap().is_err());
            let restart = boot(load()).unwrap();
            let expected =
                crate::noise::derive_psk(&crate::secret::encode([if stall { 7 } else { 5 }; 32]));
            assert!(restart
                .srv
                .client_credentials()
                .contains_key(&crate::noise::client_selector(&expected)));
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires root netns"]
    async fn raw_shutdown_20_cycles_and_ebtables_order() {
        assert_eq!(unsafe { libc::geteuid() }, 0);
        use crate::tap::{ebtables, netns_test, RawConfig, RawIfaceLock};
        use std::{fs, os::unix::fs::PermissionsExt, process::Command};
        let dir = std::env::temp_dir().join(crate::secret::generate().unwrap());
        if let Some(dir) = std::env::var_os("ZERONAT_FIREWALL_TEST_DIR") {
            let dir = PathBuf::from(dir);
            let _topology = netns_test::BridgedVethTopology::new().unwrap();
            netns_test::set_link_up("lo").unwrap();
            let iface = "wan0_veth";
            let chain = ebtables::chain_name(iface).unwrap();
            let listing = || {
                let out = Command::new("ebtables")
                    .args(["-t", "filter", "-L"])
                    .output()
                    .unwrap();
                assert!(out.status.success());
                String::from_utf8(out.stdout).unwrap()
            };
            install_startup_signals().unwrap();
            drop(shutdown_signal().unwrap());
            let baseline = fd_count();
            let settings = || {
                let mut settings = test_settings(Ipv4Addr::LOCALHOST, 0);
                settings.raw = Some(RawConfig {
                    iface: iface.into(),
                    bridge: Some("br0".into()),
                    ebtables: true,
                    lock_dir: Some(dir.clone()),
                });
                settings
            };
            let held = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let mut conflict = settings();
            conflict.control_port = held.local_addr().unwrap().port();
            let err = boot(conflict).err().unwrap();
            assert_eq!(
                err.downcast_ref::<std::io::Error>().unwrap().kind(),
                std::io::ErrorKind::AddrInUse
            );
            assert!(!listing().contains(&chain));
            assert!(!fs::read_dir(&dir).unwrap().any(|entry| entry
                .unwrap()
                .path()
                .extension()
                .is_some_and(|ext| ext == "lock")));
            drop(held);
            fs::write(dir.join("interrupt"), []).unwrap();
            let err = run(settings()).await.unwrap_err().to_string();
            assert!(
                err.contains("ebtables -N") && err.contains("residual state unknown"),
                "{err}"
            );
            assert!(listing().contains(&chain));
            assert!(Command::new("ebtables")
                .args(["-t", "filter", "-X", &chain])
                .status()
                .unwrap()
                .success());
            for cycle in 0..21 {
                let server = boot(settings()).unwrap();
                let fd = server.raw_fd().unwrap();
                let socket = fs::read_link(format!("/proc/self/fd/{fd}")).unwrap();
                assert!(listing().contains(&chain));
                assert!(RawIfaceLock::acquire(iface, Some(&dir)).is_err());
                let lock = server._iface_lock.as_ref().unwrap().path();
                fs::write(
                    dir.join("observe"),
                    format!("{fd}\n{}\n{}\n", socket.display(), lock.display()),
                )
                .unwrap();
                let weak = Arc::downgrade(server.srv.switch.as_ref().unwrap());
                let ready = server.srv.ready.clone();
                let serving = crate::spawn(server.serve());
                timeout(Duration::from_secs(2), ready.notified())
                    .await
                    .unwrap();
                let start = Instant::now();
                if cycle == 20 {
                    serving.abort();
                    assert!(serving.await.unwrap_err().is_cancelled());
                    timeout(Duration::from_secs(2), async {
                        while weak.upgrade().is_some() {
                            tokio::task::yield_now().await;
                        }
                    })
                    .await
                    .unwrap();
                } else {
                    assert_eq!(unsafe { libc::raise(libc::SIGTERM) }, 0);
                    timeout(Duration::from_secs(2), serving)
                        .await
                        .unwrap()
                        .unwrap()
                        .unwrap();
                }
                assert!(start.elapsed() < Duration::from_millis(500));
                assert!(weak.upgrade().is_none());
                assert!(dir.join("observed").exists());
                fs::remove_file(dir.join("observed")).unwrap();
                assert!(!listing().contains(&chain));
                drop(RawIfaceLock::acquire(iface, Some(&dir)).unwrap());
                assert_eq!(fd_count(), baseline);
            }
            return;
        }

        // Observe the parent's actual descriptors at the first cleanup command,
        // then pass every command through to the system ebtables binary.
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let wrapper = dir.join("ebtables");
        fs::write(
            &wrapper,
            r#"#!/bin/sh
set -eu
dir=$ZERONAT_FIREWALL_TEST_DIR
if test "$3" = "-N" && test -f "$dir/interrupt"; then
    rm "$dir/interrupt"
    PATH=$ZERONAT_SYSTEM_PATH ebtables "$@"
    kill -TERM "$PPID"
    exit 1
fi
if test -f "$dir/observe"; then
    { read -r fd; read -r socket; read -r lock; } < "$dir/observe"
    test "$(readlink "/proc/$PPID/fd/$fd" || :)" != "$socket"
    if flock -n "$lock" true; then exit 1; fi
    mv "$dir/observe" "$dir/observed"
fi
PATH=$ZERONAT_SYSTEM_PATH
exec ebtables "$@"
"#,
        )
        .unwrap();
        fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o700)).unwrap();
        let path = std::env::var("PATH").unwrap();
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                std::thread::current().name().unwrap(),
            ])
            .env("ZERONAT_FIREWALL_TEST_DIR", &dir)
            .env("ZERONAT_SYSTEM_PATH", &path)
            .env("PATH", format!("{}:{path}", dir.display()))
            .status()
            .unwrap();
        fs::remove_dir_all(dir).unwrap();
        assert!(status.success(), "{status}");
    }

    #[tokio::test]
    async fn control_conflicts_preserve_file_and_allow_retry() {
        let path = std::env::temp_dir().join(crate::secret::generate().unwrap());
        let load = || {
            let file = config::load(&path).unwrap();
            let control: std::net::SocketAddrV4 = file.control.as_ref().unwrap().parse().unwrap();
            let mut settings = test_settings(*control.ip(), control.port());
            settings.config_path = Some(path.clone());
            settings.file_control = file.control;
            for listener in file.listeners {
                settings.listeners.push(ListenerSpec {
                    bind_ip: listener.bind_ip,
                    proto: listener.proto,
                    port: listener.port,
                    source: Source::File,
                    cli_locked: false,
                });
            }
            settings
        };
        let local = Ipv4Addr::LOCALHOST;
        let any = Ipv4Addr::UNSPECIFIED;
        for proto in [Proto::Tcp, Proto::Udp] {
            for (bind, bind_ip) in [(local, local), (local, any), (any, local)] {
                let probe = TcpListener::bind((bind, 0)).await.unwrap();
                let port = probe.local_addr().unwrap().port();
                let other = TcpListener::bind((bind_ip, 0)).await.unwrap();
                let other_port = other.local_addr().unwrap().port();
                drop((probe, other));
                let name = proto_name(proto);
                let config = |listener_port| {
                    format!(
                        "[server]\ncontrol = \"{bind}:{port}\"\n\n[[listeners]]\n\
                         bind_ip = \"{bind_ip}\"\nproto = \"{name}\"\nport = {listener_port}\n"
                    )
                };
                let original = config(port);
                std::fs::write(&path, &original).unwrap();
                let err = boot(load()).err().expect("accepted control conflict");
                let message = err.to_string();
                assert!(message.contains(&format!("{name} listener {bind_ip}:{port}")));
                assert!(message.contains(&format!("control endpoint {bind}:{port}")));
                assert_eq!(std::fs::read(&path).unwrap(), original.as_bytes());

                let fixed = config(other_port);
                std::fs::write(&path, &fixed).unwrap();
                let booted = boot(load()).unwrap();
                assert_eq!(booted.listeners[0].port, other_port);
                let request = Msg::AddListener {
                    bind_ip,
                    proto,
                    port,
                };
                let (ok, error) = apply_mutation(&booted.srv, request).await;
                assert!(!ok && error.contains("cannot bind"), "{error}");
                assert_eq!(std::fs::read(&path).unwrap(), fixed.as_bytes());
            }
        }
        std::fs::remove_file(config::lock_path(&path)).unwrap();
        std::fs::remove_file(path).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn cookie_failure_releases_control_sockets_for_retry() {
        let bind = Ipv4Addr::LOCALHOST;
        let probe = TcpListener::bind((bind, 0)).await.unwrap();
        let control_port = probe.local_addr().unwrap().port();
        let settings = || test_settings(bind, control_port);
        drop(probe);
        let counters = crate::secret::test_hooks::Counters::default();
        // Pass readiness, then fail the cookie read after both sockets bind.
        let rng = counters.install("/dev/random", "/dev/null", false);
        let err = timeout(Duration::from_secs(1), run(settings()))
            .await
            .expect("server kept running without cookies")
            .unwrap_err();
        assert_eq!(
            err.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::UnexpectedEof
        );
        drop(rng);
        drop(bind_control_sockets(bind, control_port).unwrap());
        let booted = boot(settings()).unwrap();
        assert_eq!(
            booted.udp_control.local_addr().unwrap().port(),
            control_port
        );
        assert_eq!(
            booted.tcp_control.local_addr().unwrap().port(),
            control_port
        );
    }

    #[tokio::test]
    async fn udp_control_bind_failure_is_fatal() {
        let bind = "127.0.0.1";
        let held = UdpSocket::bind((bind, 0u16)).await.expect("bind probe");
        let port = held.local_addr().expect("local addr").port();

        let err = bind_control_sockets(Ipv4Addr::LOCALHOST, port);
        assert!(
            err.is_err(),
            "occupied udp control port must make bind_control_sockets return Err"
        );
    }

    // A free port binds both control sockets and yields a usable pair.
    #[tokio::test]
    async fn bind_control_sockets_binds_both() {
        let (udp, tcp) =
            bind_control_sockets(Ipv4Addr::LOCALHOST, 0).expect("bind both control sockets");
        assert!(udp.local_addr().is_ok());
        assert!(tcp.local_addr().is_ok());
    }

    #[cfg(target_os = "linux")]
    fn test_tun(exit: bool, exit_iface: Option<&str>) -> ServerTun {
        ServerTun {
            device: TunConfig {
                name: "zn0".into(),
                mtu: 1400,
                addr: Ipv4Addr::new(10, 9, 8, 1),
                prefix_len: 24,
            },
            subnet: Ipv4Addr::new(10, 9, 8, 0),
            client_ip: Ipv4Addr::new(10, 9, 8, 2),
            except: Vec::new(),
            exit,
            exit_iface: exit_iface.map(str::to_string),
        }
    }

    // One default via eth0 plus a connected route, in /proc/net/route layout.
    #[cfg(target_os = "linux")]
    const PROC_ROUTE: &str = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
eth0\t00000000\t0150A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
eth0\t0050A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
";

    #[cfg(target_os = "linux")]
    #[test]
    fn tun_nat_plan_without_exit_has_no_egress() {
        let plan = tun_nat_plan(&test_tun(false, None), 2222, PROC_ROUTE).unwrap();
        assert!(plan.egress.is_none());
        assert!(plan.dnat.is_some());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn tun_nat_plan_exit_iface_wins_over_default_route() {
        let plan = tun_nat_plan(&test_tun(true, Some("wan1")), 2222, PROC_ROUTE).unwrap();
        assert_eq!(plan.egress.as_deref(), Some("wan1"));
        // The inbound DNAT rides along untouched: the two are independent.
        assert!(plan.dnat.is_some());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn tun_nat_plan_exit_auto_detects_default_route() {
        let plan = tun_nat_plan(&test_tun(true, None), 2222, PROC_ROUTE).unwrap();
        assert_eq!(plan.egress.as_deref(), Some("eth0"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn tun_nat_plan_exit_auto_detects_gatewayless_default() {
        // A point-to-point uplink carries the default with no gateway; it is
        // still the egress interface.
        let ppp_route = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
ppp0\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0
";
        let plan = tun_nat_plan(&test_tun(true, None), 2222, ppp_route).unwrap();
        assert_eq!(plan.egress.as_deref(), Some("ppp0"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn tun_nat_plan_exit_without_default_route_is_fatal() {
        // A default route already on the tun device does not count either.
        let tun_default = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
zn0\t00000000\t0150A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
";
        assert!(tun_nat_plan(&test_tun(true, None), 2222, "").is_err());
        assert!(tun_nat_plan(&test_tun(true, None), 2222, tun_default).is_err());
    }

    /// The shared key tests use to build the Noise pairs `serve_stream` takes.
    fn test_psk() -> [u8; 32] {
        crate::noise::derive_psk("test-secret")
    }

    fn test_server() -> Arc<Server> {
        let client_psk = test_psk();
        let client_credentials = [(
            crate::noise::client_selector(&client_psk),
            ("authorized".to_string(), client_psk),
        )]
        .into_iter()
        .collect();
        Arc::new(Server {
            tasks: Default::default(),
            fatal_tx: watch::channel(None).0,
            #[cfg(test)]
            ready: Arc::default(),
            persistence: tokio::sync::Mutex::new(None),
            save_aborted: Arc::default(),
            client_credentials: RwLock::new(Arc::new(client_credentials)),
            cli_clients: Vec::new(),
            seed: None,
            admin_psk: Some(crate::noise::derive_psk("test-admin-secret")),
            discovery_psk: None,
            held_window: HELD_WINDOW,
            server_id: "test".into(),
            next_id: Mutex::new(1),
            pending: Mutex::new(HashMap::new()),
            udp_pending: Mutex::new(HashMap::new()),
            clients: Mutex::new(HashMap::new()),
            known_peer_identities: Mutex::new(HashSet::new()),
            pairs: Mutex::new(HashMap::new()),
            probes: Mutex::new(HashMap::new()),
            relay_legs: Mutex::new(HashMap::new()),
            routes: Mutex::new(HashMap::new()),
            listeners: Mutex::new(HashMap::new()),
            cli_listeners: Vec::new(),
            handshakes: Arc::new(Semaphore::new(MAX_INFLIGHT_HANDSHAKES)),
            config_path: None,
            file_clients: Mutex::new(None),
            save_lock: Default::default(),
            #[cfg(target_os = "linux")]
            switch: None,
        })
    }

    async fn dispatch_first(srv: Arc<Server>, identity: AuthIdentity, msg: Msg) -> Result<()> {
        let (client_io, server_io) = tokio::io::duplex(8192);
        let psk = test_psk();
        let client = crate::spawn(async move {
            let (_r, mut w) = crate::noise::client_handshake(client_io, &psk)
                .await
                .expect("client handshake");
            w.send(&msg.encode()).await.expect("send first message");
        });
        let (r, w) = crate::noise::server_handshake(server_io, &test_psk())
            .await
            .expect("server handshake");
        let result = serve_stream(srv, identity, r, w, ActiveTransport::Tcp, None).await;
        client.await.expect("client task");
        result
    }

    #[tokio::test]
    async fn authenticated_role_restricts_first_message() {
        let srv = test_server();
        assert!(dispatch_first(
            srv.clone(),
            AuthIdentity::Admin,
            Msg::ClientHello {
                version: crate::identity::PROTO_VERSION,
                client_id: "impostor".into(),
            },
        )
        .await
        .is_err());
        assert!(srv.clients.lock().unwrap().is_empty());

        for id in [1, u64::MAX] {
            assert!(dispatch_first(
                srv.clone(),
                AuthIdentity::Admin,
                Msg::Data {
                    version: crate::identity::PROTO_VERSION,
                    id,
                    capability: [0; crate::proto::CAPABILITY_LEN],
                },
            )
            .await
            .is_err());
        }

        assert!(dispatch_first(
            srv,
            AuthIdentity::Client(ClientAuth::new("authorized", &test_psk())),
            Msg::AdminHello {
                version: crate::identity::PROTO_VERSION,
                mode: 0,
            },
        )
        .await
        .is_err());
    }

    #[cfg(target_os = "linux")]
    async fn prepare_client_save(
        srv: &Server,
        request: Msg,
    ) -> impl Future<Output = (bool, String)> + '_ {
        let mut state = srv.save_lock.lock().await;
        srv.reconcile_locked(&mut state, None).await.unwrap();
        let clients = prepare_client_mutation(srv, request).unwrap();
        let next_server = state.server.clone();
        async move { save_after_mutation(srv, &mut state, next_server, Some(clients)).await }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn credential_provenance_and_live_revocation_across_stages() {
        use crate::noise::{client_handshake_remote, AuthRole};
        use crate::tap::{RawPacket, WanMacPool};
        use std::os::unix::net::UnixDatagram;

        async fn handshake(srv: &Server, psk: &[u8; 32]) -> (Noise, ClientAuth, Noise) {
            let (a, b) = tokio::io::duplex(8192);
            let table = srv.client_credentials();
            let (client, server) = tokio::join!(
                client_handshake_remote(a, psk, AuthRole::Client),
                server_handshake_remote(b, &table, None)
            );
            let (AuthIdentity::Client(auth), noise) = server.unwrap() else {
                panic!()
            };
            assert_eq!(auth.cred_fingerprint, crate::hash::blake2s(&[psk]));
            (client.unwrap(), auth, noise)
        }

        let id = "station";
        let psk = crate::noise::derive_psk(&crate::secret::encode([1; 32]));
        let add = || Msg::AddClient {
            client_id: id.into(),
            secret: Some([1; 32]),
        };
        let change = |remove| {
            if remove {
                Msg::RemoveClient {
                    client_id: id.into(),
                }
            } else {
                Msg::SetClientSecret {
                    client_id: id.into(),
                    secret: Some([2; 32]),
                }
            }
        };
        let reset = || Msg::SetClientSecret {
            client_id: id.into(),
            secret: Some([1; 32]),
        };
        let peer = "127.0.0.1:9000".parse().unwrap();
        for remove in [false, true] {
            for udp in [false, true] {
                let mut srv = test_server();
                let (sender, wan) = UnixDatagram::pair().unwrap();
                sender.set_nonblocking(true).unwrap();
                wan.set_nonblocking(true).unwrap();
                let packet = RawPacket::test_socket(sender.into(), [2; 6], 1500).unwrap();
                let (shutdown, rx) = watch::channel(false);
                let (fatal, failure) = watch::channel(None);
                let pool = WanMacPool::generate(&Default::default()).unwrap();
                let (sw, reader) = bridge::TapSwitch::detached_raw(packet, pool, rx, fatal);
                Arc::get_mut(&mut srv).unwrap().switch = Some(sw.clone());
                let reader = crate::spawn(reader);
                assert!(apply_mutation(&srv, add()).await.0);
                let (_, stale, (_, w)) = handshake(&srv, &psk).await;
                assert!(apply_mutation(&srv, change(remove)).await.0);
                assert!(matches!(
                    register_client(&srv, &stale, ActiveTransport::Tcp, None, w).unwrap(),
                    Admit::Refused(_)
                ));
                assert!(srv.clients.lock().unwrap().is_empty());
                assert!(
                    apply_mutation(&srv, if remove { add() } else { reset() })
                        .await
                        .0
                );

                for active in [false, true] {
                    let ((mut cr, mut cw), auth, (r, w)) = handshake(&srv, &psk).await;
                    let control = crate::spawn(serve_stream(
                        srv.clone(),
                        AuthIdentity::Client(auth.clone()),
                        r,
                        w,
                        ActiveTransport::Tcp,
                        Some(peer),
                    ));
                    cw.send(
                        &Msg::ClientHello {
                            version: crate::identity::PROTO_VERSION,
                            client_id: "ignored".into(),
                        }
                        .encode(),
                    )
                    .await
                    .unwrap();
                    let Msg::ClientHelloAck {
                        client_id,
                        bridge_capability: cap,
                    } = Msg::decode(cr.recv().await.unwrap()).unwrap()
                    else {
                        panic!()
                    };
                    assert_eq!(client_id, id);
                    let wrong = ClientAuth::new(id, &[3; 32]);
                    assert!(
                        attach_bridge_stream(&srv, &wrong, cap, ActiveTransport::Tcp, None)
                            .unwrap()
                            .is_none()
                    );
                    let (claim, client, noise) = bridge_claim(&srv, &psk, cap).await;
                    assert_eq!(auth, claim);
                    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                    let sess = crate::kcp::session(socket, peer, 1);
                    if !active {
                        assert!(apply_mutation(&srv, change(remove)).await.0);
                        assert!(
                            attach_bridge_stream(&srv, &auth, cap, ActiveTransport::Tcp, None)
                                .unwrap()
                                .is_none()
                        );
                        accept_bridge(
                            srv.clone(),
                            sess.clone(),
                            BRIDGE_CONV,
                            &claim,
                            cap,
                            noise,
                            peer,
                        )
                        .await;
                        assert!(sw.ports_snapshot().is_empty());
                        assert!(
                            apply_mutation(&srv, if remove { add() } else { reset() })
                                .await
                                .0
                        );
                        assert!(
                            attach_bridge_stream(&srv, &auth, cap, ActiveTransport::Tcp, None)
                                .unwrap()
                                .is_none()
                        );
                    } else {
                        let ((_dr, mut dw), stream_auth, (r, w)) = handshake(&srv, &psk).await;
                        let frame = crate::pppoe::discovery::build_padi([4; 6].into(), b"", None);
                        let relay = if udp {
                            let server = srv.clone();
                            let session = sess.clone();
                            let relay = crate::spawn(async move {
                                accept_bridge(
                                    server,
                                    session,
                                    BRIDGE_CONV,
                                    &claim,
                                    cap,
                                    noise,
                                    peer,
                                )
                                .await;
                            });
                            timeout(Duration::from_secs(1), async {
                                while sw.ports_snapshot().is_empty() {
                                    tokio::task::yield_now().await;
                                }
                            })
                            .await
                            .unwrap();
                            let (tx, mut rx) = mpsc::channel(1);
                            DgramTx::new(tx, BRIDGE_CONV, Arc::new(client))
                                .send(&frame)
                                .await
                                .unwrap();
                            crate::kcp::route(&sess, &rx.recv().await.unwrap().pkt);
                            relay
                        } else {
                            let server = srv.clone();
                            let relay = crate::spawn(async move {
                                serve_stream(
                                    server,
                                    AuthIdentity::Client(stream_auth),
                                    r,
                                    w,
                                    ActiveTransport::Tcp,
                                    Some(peer),
                                )
                                .await
                                .unwrap();
                            });
                            dw.send(
                                &Msg::Data {
                                    version: crate::identity::PROTO_VERSION,
                                    id: BRIDGE_ID,
                                    capability: cap,
                                }
                                .encode(),
                            )
                            .await
                            .unwrap();
                            dw.send(&frame).await.unwrap();
                            relay
                        };
                        timeout(Duration::from_secs(1), async {
                            while wan.recv(&mut [0; 2048]).is_err() {
                                tokio::task::yield_now().await;
                            }
                        })
                        .await
                        .unwrap();
                        assert_eq!(sw.ports_snapshot()[0].macs, [[4; 6]]);
                        assert!(
                            attach_bridge_stream(&srv, &auth, cap, ActiveTransport::Tcp, None)
                                .unwrap()
                                .is_none()
                        );
                        assert!(apply_mutation(&srv, change(remove)).await.0);
                        if !remove {
                            shutdown.send_replace(true);
                        }
                        timeout(Duration::from_secs(1), relay)
                            .await
                            .unwrap()
                            .unwrap();
                        assert!(sw.ports_snapshot().is_empty());
                    }
                    sess.close();
                    timeout(Duration::from_secs(1), control)
                        .await
                        .unwrap()
                        .unwrap()
                        .unwrap();
                    assert!(srv.clients.lock().unwrap().is_empty());
                }
                shutdown.send_replace(true);
                reader.await.unwrap();
                assert!(failure.borrow().is_none());
            }
        }

        // Cancel the request after the save is submitted. Shutdown still owns
        // the write even if the admin connection has already gone away.
        let path = std::env::temp_dir().join(crate::secret::generate().unwrap());
        let mut settings = test_settings(Ipv4Addr::LOCALHOST, 0);
        settings.config_path = Some(path.clone());
        let server = boot(settings).unwrap();
        assert!(apply_mutation(&server.srv, add()).await.0);
        let save = prepare_client_save(&server.srv, change(false)).await;
        tokio::select! {
            biased;
            result = save => assert!(result.0),
            _ = std::future::ready(()) => {}
        }
        server
            .serve_with(Ok(Box::pin(std::future::ready(()))))
            .await
            .unwrap();
        assert_eq!(
            config::load(&path).unwrap().clients[0].secret,
            Some("02".repeat(32))
        );
        std::fs::remove_file(config::lock_path(&path)).unwrap();
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn cancellation_sent_before_subscription_is_observed() {
        let (cancel, held) = watch::channel(false);
        cancel.send(true).unwrap();
        let mut late = cancel.subscribe();
        drop(held);
        timeout(Duration::from_millis(50), session_cancelled(&mut late))
            .await
            .expect("late cancellation subscriber blocked");
    }

    #[tokio::test]
    async fn client_session_cannot_claim_another_clients_pending_data() {
        let srv = test_server();
        let (victim_tx, _victim_rx) = register_peer_client(&srv, "victim", None);
        let (tx, _rx) = crate::sync::oneshot_channel();
        let capability = [9; crate::proto::CAPABILITY_LEN];
        srv.pending.lock().unwrap().insert(
            41,
            PendingStream {
                client_id: "victim".into(),
                control_tx: victim_tx,
                capability,
                tx,
            },
        );

        dispatch_first(
            srv.clone(),
            AuthIdentity::Client(ClientAuth::new("attacker", &test_psk())),
            Msg::Data {
                version: crate::identity::PROTO_VERSION,
                id: 41,
                capability,
            },
        )
        .await
        .unwrap();

        assert!(
            srv.pending.lock().unwrap().contains_key(&41),
            "a client session consumed another client's pending data claim"
        );
    }

    // A probe or relay leg claim admits only the client it was created for:
    // another authenticated client presenting the right id and capability
    // takes nothing, and the owner's later claim still lands.
    #[test]
    fn stateless_claims_admit_only_the_recorded_client() {
        let srv = test_server();
        let capability = [3; crate::proto::CAPABILITY_LEN];
        srv.probes.lock().unwrap().insert(
            7,
            Claim {
                pair_id: 40,
                client_id: "owner".into(),
                capability,
            },
        );
        assert_eq!(srv.take_probe(7, "attacker", &capability), None);
        assert_eq!(
            srv.take_probe(7, "owner", &[0; crate::proto::CAPABILITY_LEN]),
            None
        );
        assert_eq!(srv.take_probe(7, "owner", &capability), Some(40));
        assert_eq!(srv.take_probe(7, "owner", &capability), None);

        srv.relay_legs.lock().unwrap().insert(
            8,
            Claim {
                pair_id: 41,
                client_id: "owner".into(),
                capability,
            },
        );
        assert_eq!(srv.take_relay_leg(8, "attacker", &capability), None);
        assert_eq!(srv.take_relay_leg(8, "owner", &capability), Some(41));
        assert_eq!(srv.take_relay_leg(8, "owner", &capability), None);
    }

    // A parked UDP forward admits only the client its Open was sent to.
    #[tokio::test]
    async fn udp_pending_claims_admit_only_the_recorded_client() {
        let srv = test_server();
        let (owner_tx, _owner_rx) = register_peer_client(&srv, "owner", None);
        register_peer_client(&srv, "attacker", None);
        let capability = [5; crate::proto::CAPABILITY_LEN];
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let (_dgram_tx, dgram_rx) = mpsc::channel(1);
        let dgram_rx = Inbound::from(dgram_rx);
        let (cancel_tx, cancel) = watch::channel(false);
        srv.udp_pending.lock().unwrap().insert(
            9,
            UdpPending {
                client_id: "owner".into(),
                control_tx: owner_tx,
                capability,
                public_socket: socket,
                public_src: "203.0.113.5:5000".parse().unwrap(),
                public_local: None,
                dgram_rx,
                idle: Duration::from_secs(1),
                cancel,
            },
        );

        assert!(take_udp_pending(&srv, 9, "attacker", &capability).is_none());
        assert!(take_udp_pending(&srv, 9, "owner", &capability).is_some());
        assert!(take_udp_pending(&srv, 9, "owner", &capability).is_none());
        drop(cancel_tx);
    }

    #[cfg(target_os = "linux")]
    fn install_raw_switch(
        srv: &mut Arc<Server>,
    ) -> (watch::Sender<bool>, std::os::unix::net::UnixDatagram) {
        use crate::tap::{RawPacket, WanMacPool};
        let (sender, wan) = std::os::unix::net::UnixDatagram::pair().unwrap();
        sender.set_nonblocking(true).unwrap();
        wan.set_nonblocking(true).unwrap();
        let packet = RawPacket::test_socket(sender.into(), [2; 6], 1500).unwrap();
        let (shutdown, rx) = watch::channel(false);
        let (fatal, _) = watch::channel(None);
        let pool = WanMacPool::generate(&Default::default()).unwrap();
        let (sw, reader) = bridge::TapSwitch::detached_raw(packet, pool, rx, fatal);
        drop(reader);
        Arc::get_mut(srv).unwrap().switch = Some(sw);
        (shutdown, wan)
    }

    #[cfg(target_os = "linux")]
    async fn bridge_claim(
        srv: &Server,
        psk: &[u8; 32],
        cap: Capability,
    ) -> (ClientAuth, StatelessNoise, StatelessNoise) {
        let table = srv.client_credentials();
        let (a, b) = tokio::io::duplex(8192);
        let (client, server) = tokio::join!(
            crate::noise::client_handshake_stateless_claim(a, psk, BRIDGE_ID, &cap),
            server_handshake_stateless_claim(b, &table, &[])
        );
        let (auth, id, token, noise) = server.unwrap();
        assert_eq!(id, BRIDGE_ID);
        assert_eq!(token, cap);
        (auth, client.unwrap(), noise)
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn client_session_cannot_claim_another_clients_bridge() {
        let mut srv = test_server();
        let (_shutdown, _wan) = install_raw_switch(&mut srv);
        let sw = srv.switch.as_ref().unwrap();
        let peer = "127.0.0.1:9000".parse().unwrap();
        let (_ar, _aw, _a, ack) = hello_control(&srv, "owner", peer).await;
        let Msg::ClientHelloAck {
            bridge_capability: cap,
            ..
        } = ack
        else {
            panic!()
        };
        let (_br, _bw, _b) = connect_control(&srv, "other", peer).await;
        let (other, _, noise) = bridge_claim(&srv, &crate::noise::derive_psk("other"), cap).await;
        assert_eq!(other.client_id, "other");
        assert!(
            attach_bridge_stream(&srv, &other, cap, ActiveTransport::Tcp, None)
                .unwrap()
                .is_none()
        );
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sess = crate::kcp::session(socket, peer, 1);
        timeout(
            Duration::from_secs(1),
            accept_bridge(
                srv.clone(),
                sess.clone(),
                BRIDGE_CONV,
                &other,
                cap,
                noise,
                peer,
            ),
        )
        .await
        .unwrap();
        assert!(sw.ports_snapshot().is_empty());
        let owner = ClientAuth::new("owner", &crate::noise::derive_psk("owner"));
        let port = attach_bridge_stream(&srv, &owner, cap, ActiveTransport::Tcp, None)
            .unwrap()
            .unwrap();
        assert_eq!(sw.ports_snapshot().len(), 1);
        drop(port);
        sess.close();
    }

    fn cli_settings() -> ServerSettings {
        let mut settings = test_settings(Ipv4Addr::LOCALHOST, 0);
        settings.cli_clients.push(config::CfgClient {
            id: "station".into(),
            secret: Some(crate::secret::encode([2; 32])),
        });
        settings
    }

    fn remove_station() -> Msg {
        Msg::RemoveClient {
            client_id: "station".into(),
        }
    }

    fn add_other() -> Msg {
        Msg::AddClient {
            client_id: "other".into(),
            secret: Some([4; 32]),
        }
    }

    async fn retry_listener_change(add: bool) {
        let path = std::env::temp_dir().join(crate::secret::generate().unwrap());
        let bind_ip = Ipv4Addr::LOCALHOST;
        let proto = Proto::Tcp;
        let port = TcpListener::bind((bind_ip, 0))
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let listener = config::CfgListener {
            bind_ip,
            proto,
            port,
        };
        let key = (bind_ip, proto, port);
        let change = || {
            if add {
                Msg::AddListener {
                    bind_ip,
                    proto,
                    port,
                }
            } else {
                Msg::RemoveListener {
                    bind_ip,
                    proto,
                    port,
                }
            }
        };
        let initial = config::ServerConfig {
            listeners: if add { vec![] } else { vec![listener.clone()] },
            ..Default::default()
        };
        std::fs::write(&path, config::serialize(&initial)).unwrap();
        let load = || {
            let mut settings = test_settings(bind_ip, 0);
            settings.config_path = Some(path.clone());
            for l in config::load(&path).unwrap().listeners {
                settings.listeners.push(ListenerSpec {
                    bind_ip: l.bind_ip,
                    proto: l.proto,
                    port: l.port,
                    source: Source::File,
                    cli_locked: false,
                });
            }
            settings
        };
        let mut pinned = load();
        pinned.listeners = vec![ListenerSpec {
            bind_ip,
            proto,
            port,
            source: Source::File,
            cli_locked: true,
        }];
        let srv = boot(pinned).unwrap().srv;
        // Even an unbound pin must not turn into a file-only mutation.
        assert!(!apply_mutation(&srv, change()).await.0);
        assert_eq!(config::load(&path).unwrap(), initial);
        spawn_listener(&srv, bind_ip, proto, port, Source::Cli, true)
            .await
            .unwrap();
        let (ok, reason) = apply_mutation(&srv, change()).await;
        assert!(
            !ok && reason.contains(if add { "already exists" } else { "CLI args" }),
            "{reason}"
        );
        assert!(srv.listeners.lock().unwrap()[&key].cli_locked);
        assert_eq!(config::load(&path).unwrap(), initial);
        srv.tasks.stop();
        srv.tasks.wait().await;

        for restart in [false, true] {
            let server = boot(load()).unwrap();
            let srv = server.srv.clone();
            let (stop, stopped) = oneshot::channel();
            let serving = crate::spawn(server.serve_with(Ok(Box::pin(async move {
                let _ = stopped.await;
            }))));
            timeout(Duration::from_secs(2), srv.ready.notified())
                .await
                .unwrap();
            let live = || srv.listeners.lock().unwrap().contains_key(&key);
            assert_eq!(live(), add == restart);
            if !restart {
                srv.save_aborted.store(true, Ordering::Release);
                let (ok, reason) = apply_mutation(&srv, change()).await;
                assert!(!ok && reason.contains("cancelled"), "{reason}");
                assert_eq!(live(), add);
                assert_eq!(config::load(&path).unwrap(), initial);
                srv.save_aborted.store(false, Ordering::Release);
                let (ok, reason) = apply_mutation(&srv, change()).await;
                assert!(ok, "{reason}");
            }
            assert_eq!(
                config::load(&path).unwrap().listeners.contains(&listener),
                add
            );
            let (ok, reason) = apply_mutation(&srv, change()).await;
            assert!(
                !ok && reason.contains(if add {
                    "already exists"
                } else {
                    "no such listener"
                }),
                "{reason}"
            );
            stop.send(()).unwrap();
            serving.await.unwrap().unwrap();
        }
        std::fs::remove_file(config::lock_path(&path)).unwrap();
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn add_listener_retry_persists_after_failed_save() {
        retry_listener_change(true).await;
    }

    #[tokio::test]
    async fn remove_listener_retry_persists_after_failed_save() {
        retry_listener_change(false).await;
    }

    #[tokio::test]
    async fn credential_save_preserves_external_forwarding_edits() {
        let path = std::env::temp_dir().join(crate::secret::generate().unwrap());
        let mut settings = test_settings(Ipv4Addr::LOCALHOST, 0);
        settings.config_path = Some(path.clone());
        let srv = boot(settings).unwrap().srv;
        let external = "[[listeners]]\nbind_ip = \"127.0.0.1\"\nproto = \"tcp\"\nport = 8022\n\
                        [[routes]]\nbind_ip = \"127.0.0.1\"\nproto = \"tcp\"\nport = 8022\nclient = \"other\"\n";
        std::fs::write(&path, external).unwrap();
        let file = config::load(&path).unwrap();
        let (ok, reason) = apply_mutation(&srv, add_other()).await;
        assert!(ok, "{reason}");
        let saved = config::load(&path).unwrap();
        assert_eq!(saved.listeners, file.listeners);
        assert_eq!(saved.routes, file.routes);
        assert_eq!(saved.clients.len(), 1);
        std::fs::remove_file(config::lock_path(&path)).unwrap();
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn credential_save_preserves_listener_that_failed_to_bind() {
        let path = std::env::temp_dir().join(crate::secret::generate().unwrap());
        let local = Ipv4Addr::LOCALHOST;
        let held = TcpListener::bind((local, 0)).await.unwrap();
        let port = held.local_addr().unwrap().port();
        let mut settings = test_settings(local, 0);
        settings.config_path = Some(path.clone());
        settings.listeners.push(ListenerSpec {
            bind_ip: local,
            proto: Proto::Tcp,
            port,
            source: Source::File,
            cli_locked: false,
        });
        let listener = config::CfgListener {
            bind_ip: local,
            proto: Proto::Tcp,
            port,
        };
        let text = config::serialize(&config::ServerConfig {
            listeners: vec![listener.clone()],
            ..Default::default()
        });
        std::fs::write(&path, text).unwrap();
        let server = boot(settings).unwrap();
        let srv = server.srv.clone();
        let (stop, stopped) = oneshot::channel();
        let serving = crate::spawn(server.serve_with(Ok(Box::pin(async move {
            let _ = stopped.await;
        }))));
        timeout(Duration::from_secs(2), srv.ready.notified())
            .await
            .unwrap();
        assert!(srv.listeners.lock().unwrap().is_empty());
        let (ok, reason) = apply_mutation(&srv, add_other()).await;
        assert!(ok, "{reason}");
        assert_eq!(config::load(&path).unwrap().listeners, [listener]);
        stop.send(()).unwrap();
        serving.await.unwrap().unwrap();
        std::fs::remove_file(config::lock_path(&path)).unwrap();
        std::fs::remove_file(path).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn raw_mode_rejects_credential_save_with_file_forwarding() {
        let path = std::env::temp_dir().join(crate::secret::generate().unwrap());
        let mut srv = test_server();
        Arc::get_mut(&mut srv).unwrap().config_path = Some(path.clone());
        let (_stop, _peer) = install_raw_switch(&mut srv);
        for text in [
            "[[listeners]]\nbind_ip = \"127.0.0.1\"\nproto = \"tcp\"\nport = 8022\n",
            "[[routes]]\nbind_ip = \"127.0.0.1\"\nproto = \"udp\"\nport = 8022\nclient = \"other\"\n",
            "[server]\nexit = true\n",
            "[server]\nexit_iface = \"wan0\"\n",
        ] {
            std::fs::write(&path, text).unwrap();
            let (ok, reason) = apply_mutation(&srv, add_other()).await;
            assert!(!ok && reason.contains("raw mode"), "{reason}");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
            assert!(srv.client_credentials().is_empty());
        }
        std::fs::remove_file(config::lock_path(&path)).unwrap();
        std::fs::remove_file(path).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn external_revocation_wins_during_stalled_admin_save() {
        concurrent_revocation(false).await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn in_place_revocation_with_preserved_metadata_wins_during_save() {
        concurrent_revocation(true).await;
    }

    #[cfg(target_os = "linux")]
    async fn concurrent_revocation(in_place: bool) {
        use std::fs;
        if !isolated() {
            return;
        }
        let dir = std::env::temp_dir().join(crate::secret::generate().unwrap());
        fs::create_dir(&dir).unwrap();
        let path = dir.join("server.toml");
        let (release, waiting) = hold_save();
        let lock = fs::File::create_new(config::lock_path(&path)).unwrap();
        let secret = crate::secret::encode([2; 32]);
        let psk = crate::noise::derive_psk(&secret);
        fs::write(
            &path,
            format!("[[clients]]\nid = \"station\"\nsecret = \"{secret}\"\n"),
        )
        .unwrap();
        let start = || {
            let mut settings = test_settings(Ipv4Addr::LOCALHOST, 0);
            settings.admin_secret = Some("03".repeat(32));
            settings.config_path = Some(path.clone());
            settings.file_clients = config::load(&path).unwrap().clients;
            boot(settings).unwrap()
        };
        let server = start();
        let addr = server.tcp_control.local_addr().unwrap().to_string();
        let srv = server.srv.clone();
        let admin = srv.admin_psk.unwrap();
        let serving = crate::spawn(server.serve());
        let (_r, _w, session, ack) =
            hello_with_psk(&srv, "station", "127.0.0.1:9000".parse().unwrap(), psk).await;
        assert!(matches!(ack, Msg::ClientHelloAck { .. }));
        let request =
            crate::spawn(async move { crate::admin::mutate(&addr, &admin, add_other()).await });
        timeout(Duration::from_secs(2), waiting)
            .await
            .unwrap()
            .unwrap();
        lock.lock().unwrap();
        let (busy, blocked) = oneshot::channel();
        *config::codec::LOCK_BUSY.lock().unwrap() = Some(busy);
        drop(release);
        timeout(Duration::from_secs(1), blocked)
            .await
            .unwrap()
            .unwrap();
        assert!(!request.is_finished());
        let original = fs::read(&path).unwrap();
        if in_place {
            let file = fs::File::options().write(true).open(&path).unwrap();
            use std::os::unix::fs::MetadataExt;
            let before = file.metadata().unwrap();
            let modified = before.modified().unwrap();
            let mut edit = vec![b' '; original.len()];
            edit[..9].copy_from_slice(b"[server]\n");
            fs::write(&path, edit).unwrap();
            file.set_modified(modified).unwrap();
            file.sync_all().unwrap();
            let after = fs::metadata(&path).unwrap();
            assert_eq!(before.ino(), after.ino());
            assert_eq!(before.len(), after.len());
            assert_eq!(modified, after.modified().unwrap());
        } else {
            let replacement = dir.join("new");
            fs::write(&replacement, "[server]\n").unwrap();
            fs::rename(replacement, &path).unwrap();
        }
        let edited = fs::read(&path).unwrap();
        assert_ne!(original, edited);
        assert!(!request.is_finished());
        drop(lock);
        let (ok, reason) = timeout(Duration::from_secs(2), request)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(!ok && reason.contains("conflict"), "{reason}");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
        assert_eq!(fs::read(&path).unwrap(), edited);
        assert!(srv.client_credentials().is_empty());
        timeout(Duration::from_secs(1), session)
            .await
            .unwrap()
            .unwrap();
        for server in [&srv, &start().srv] {
            let (a, b) = tokio::io::duplex(8192);
            let table = server.client_credentials();
            let (client, remote) = tokio::join!(
                crate::noise::client_handshake_remote(a, &psk, crate::noise::AuthRole::Client),
                server_handshake_remote(b, &table, None)
            );
            assert!(remote.is_err() && client.is_err());
        }
        assert_eq!(unsafe { libc::raise(libc::SIGTERM) }, 0);
        serving.await.unwrap().unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn cancelled_save_releases_temp_while_writer_holds_lock() {
        use std::fs;
        if !isolated() {
            return;
        }
        let dir = std::env::temp_dir().join(crate::secret::generate().unwrap());
        fs::create_dir(&dir).unwrap();
        let path = dir.join("server.toml");
        config::save_atomic(&path, "[server]\n").unwrap();
        let lock = fs::File::options()
            .write(true)
            .open(config::lock_path(&path))
            .unwrap();
        let (release, waiting) = hold_save();
        let (busy, blocked) = oneshot::channel();
        *config::codec::LOCK_BUSY.lock().unwrap() = Some(busy);
        let mut settings = test_settings(Ipv4Addr::LOCALHOST, 0);
        settings.config_path = Some(path.clone());
        let srv = boot(settings).unwrap().srv;
        let aborted = srv.save_aborted.clone();
        let request = crate::spawn(async move { apply_mutation(&srv, add_other()).await });
        timeout(Duration::from_secs(1), waiting)
            .await
            .unwrap()
            .unwrap();
        lock.lock().unwrap();
        drop(release);
        timeout(Duration::from_secs(1), blocked)
            .await
            .unwrap()
            .unwrap();
        aborted.store(true, Ordering::Release);
        let (ok, reason) = timeout(Duration::from_secs(1), request)
            .await
            .unwrap()
            .unwrap();
        assert!(!ok && reason.contains("cancelled"), "{reason}");
        assert_eq!(fs::read_to_string(&path).unwrap(), "[server]\n");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
        drop(lock);
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn abort_before_rename_preserves_original_credentials() {
        use std::fs;
        if !isolated() {
            return;
        }
        let dir = std::env::temp_dir().join(crate::secret::generate().unwrap());
        fs::create_dir(&dir).unwrap();
        let path = dir.join("server.toml");
        let secret = crate::secret::encode([2; 32]);
        let original = format!("[[clients]]\nid = \"station\"\nsecret = \"{secret}\"\n");
        fs::write(&path, &original).unwrap();
        let start = || {
            let mut settings = test_settings(Ipv4Addr::LOCALHOST, 0);
            settings.config_path = Some(path.clone());
            settings.file_clients = config::load(&path).unwrap().clients;
            boot(settings).unwrap().srv
        };
        let srv = start();
        let aborted = srv.save_aborted.clone();
        let live = path.clone();
        let before = original.clone();
        *config::codec::BEFORE_RENAME.lock().unwrap() = Some(Box::new(move || {
            assert_eq!(fs::read_to_string(live).unwrap(), before);
            aborted.store(true, Ordering::Release);
        }));
        let (ok, reason) = apply_mutation(&srv, add_other()).await;
        assert!(!ok && reason.contains("cancelled"), "{reason}");
        assert_eq!(fs::read_to_string(&path).unwrap(), original);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
        let selector = crate::noise::client_selector(&crate::noise::derive_psk(&secret));
        for server in [srv, start()] {
            let table = server.client_credentials();
            assert_eq!(table.len(), 1);
            assert!(table.contains_key(&selector));
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn watcher_and_admin_wait_for_in_place_writer() {
        use std::fs;
        let dir = std::env::temp_dir().join(crate::secret::generate().unwrap());
        fs::create_dir(&dir).unwrap();
        let path = dir.join("server.toml");
        let config_text = |key| {
            let secret = crate::secret::encode([key; 32]);
            format!("[[clients]]\nid = \"station\"\nsecret = \"{secret}\"\n")
        };
        config::save_atomic(&path, &config_text(3)).unwrap();
        let mut settings = cli_settings();
        settings.config_path = Some(path.clone());
        let srv = boot(settings).unwrap().srv;
        srv.reload_clients(None).await.unwrap();
        let confirmed = srv.client_credentials();
        let watcher = crate::spawn(watch_clients(srv.clone(), FileWatch::new(&path)));
        let lock = fs::File::open(config::lock_path(&path)).unwrap();
        lock.lock().unwrap();
        fs::write(&path, []).unwrap();
        timeout(Duration::from_secs(2), async {
            while srv.save_lock.try_lock().is_ok() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let request = apply_mutation(&srv, add_other());
        tokio::pin!(request);
        assert!(timeout(Duration::from_millis(100), &mut request)
            .await
            .is_err());
        assert!(Arc::ptr_eq(&confirmed, &srv.client_credentials()));
        fs::write(&path, config_text(5)).unwrap();
        drop(lock);
        let (ok, reason) = timeout(Duration::from_secs(2), request).await.unwrap();
        assert!(ok, "{reason}");
        let table = srv.client_credentials();
        assert_eq!(table.len(), 2);
        assert!(
            ClientAuth::new("station", &crate::noise::derive_psk(&"05".repeat(32))).matches(&table)
        );
        srv.stop();
        watcher.await.unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn read_only_config_waits_for_lock_and_cancels_on_shutdown() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        // SAFETY: geteuid takes no arguments.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let dir = std::env::temp_dir().join(crate::secret::generate().unwrap());
        fs::create_dir(&dir).unwrap();
        let path = dir.join("server.toml");
        fs::write(&path, "[server]\nid = \"readonly\"\n").unwrap();
        let mut srv = test_server();
        Arc::get_mut(&mut srv).unwrap().config_path = Some(path.clone());
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
        srv.reload_clients(None).await.unwrap();
        assert_eq!(
            srv.save_lock.lock().await.server.id.as_deref(),
            Some("readonly")
        );
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let lock = fs::File::create_new(config::lock_path(&path)).unwrap();
        lock.set_permissions(fs::Permissions::from_mode(0o400))
            .unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
        lock.lock().unwrap();
        let read = srv.reload_clients(None);
        tokio::pin!(read);
        assert!(timeout(Duration::from_millis(100), &mut read)
            .await
            .is_err());
        srv.stop();
        assert!(timeout(Duration::from_millis(500), read)
            .await
            .unwrap()
            .is_err());
        let mut state = srv.save_lock.lock().await;
        let result = timeout(Duration::from_millis(500), state.join())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(result, Err((LoadError::Unreadable(_), _))));
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn polling_reloads_rotation_with_preserved_metadata() {
        use std::fs;
        use std::os::unix::fs::MetadataExt;
        let dir = std::env::temp_dir().join(crate::secret::generate().unwrap());
        fs::create_dir(&dir).unwrap();
        let path = dir.join("server.toml");
        let text = |key| {
            format!(
                "[[clients]]\nid = \"station\"\nsecret = \"{}\"\n",
                crate::secret::encode([key; 32])
            )
        };
        fs::write(&path, text(2)).unwrap();
        let mut srv = test_server();
        Arc::get_mut(&mut srv).unwrap().config_path = Some(path.clone());
        srv.reload_clients(None).await.unwrap();
        let mut watch = FileWatch::new(&path);
        watch.force_polling();
        let watcher = crate::spawn(watch_clients(srv.clone(), watch));
        let file = fs::File::open(&path).unwrap();
        let old = file.metadata().unwrap();
        fs::write(&path, text(3)).unwrap();
        file.set_modified(old.modified().unwrap()).unwrap();
        let new = fs::metadata(&path).unwrap();
        assert_eq!(old.ino(), new.ino());
        assert_eq!(old.len(), new.len());
        assert_eq!(old.modified().unwrap(), new.modified().unwrap());
        let rotated = ClientAuth::new("station", &crate::noise::derive_psk(&"03".repeat(32)));
        timeout(Duration::from_secs(6), async {
            while !rotated.matches(&srv.client_credentials()) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(srv.client_credentials().len(), 1);
        srv.stop();
        watcher.await.unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn sibling_writes_do_not_delay_revocation() {
        let dir = std::env::temp_dir().join(crate::secret::generate().unwrap());
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("server.toml");
        let mut srv = test_server();
        Arc::get_mut(&mut srv).unwrap().config_path = Some(path.clone());
        std::fs::write(
            &path,
            format!(
                "[[clients]]\nid = \"station\"\nsecret = \"{}\"\n",
                crate::secret::encode([2; 32])
            ),
        )
        .unwrap();
        srv.reload_clients(None).await.unwrap();
        assert_eq!(srv.client_credentials().len(), 1);
        let watcher = crate::spawn(watch_clients(srv.clone(), FileWatch::new(&path)));
        std::fs::write(&path, "[server]\n").unwrap();
        timeout(Duration::from_millis(1250), async {
            while !srv.client_credentials().is_empty() {
                std::fs::write(dir.join("other"), []).unwrap();
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        watcher.abort();
        assert!(watcher.await.unwrap_err().is_cancelled());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn malformed_startup_credential_retries_survive_restart() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        // SAFETY: geteuid takes no arguments.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let rotate = || Msg::SetClientSecret {
            client_id: "station".into(),
            secret: Some([5; 32]),
        };
        for change in [add_other as fn() -> Msg, rotate, remove_station] {
            let dir = std::env::temp_dir().join(crate::secret::generate().unwrap());
            fs::create_dir(&dir).unwrap();
            let path = dir.join("server.toml");
            fs::write(&path, "[broken").unwrap();
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
            let start = || {
                let mut settings = cli_settings();
                settings.cli_clients.push(config::CfgClient {
                    id: "spare".into(),
                    secret: Some(crate::secret::encode([3; 32])),
                });
                settings.config_path = Some(path.clone());
                let startup = config::load_for_startup(&path).unwrap();
                settings.file_clients = startup.file.clients;
                settings.malformed_config = startup.malformed;
                boot(settings).unwrap().srv
            };
            let srv = start();
            let confirmed = srv.client_credentials();
            let (ok, reason) = apply_mutation(&srv, change()).await;
            assert!(!ok && reason.contains("Permission denied"), "{reason}");
            assert!(srv.file_clients.lock().unwrap().is_none());
            assert!(Arc::ptr_eq(&confirmed, &srv.client_credentials()));
            assert_eq!(fs::read(&path).unwrap(), b"[broken");
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
            let (ok, reason) = apply_mutation(&srv, change()).await;
            assert!(ok, "{reason}");
            let saved = srv.client_credentials();
            assert!(*saved != *confirmed);
            drop(srv);
            assert!(*start().client_credentials() == *saved);
            fs::remove_dir_all(dir).unwrap();
        }
    }

    #[tokio::test]
    async fn config_rejects_last_client_removal_with_cli_fallback() {
        let path = std::env::temp_dir().join(crate::secret::generate().unwrap());
        let mut settings = cli_settings();
        settings.config_path = Some(path.clone());
        std::fs::write(&path, "[server]\n").unwrap();
        let srv = boot(settings).unwrap().srv;
        let auth = ClientAuth::new(
            "station",
            &crate::noise::derive_psk(&crate::secret::encode([2; 32])),
        );
        let (ok, error) = apply_mutation(&srv, remove_station()).await;
        assert!(!ok && error.contains("--client"));
        assert!(auth.matches(&srv.client_credentials()));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "[server]\n");
        srv.reload_clients(None).await.unwrap();
        assert!(auth.matches(&srv.client_credentials()));
        std::fs::remove_file(config::lock_path(&path)).unwrap();
        std::fs::remove_file(path).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn runtime_last_cli_removal_revokes_bridge_and_allows_same_session_reattach() {
        let mut srv = boot(cli_settings()).unwrap().srv;
        let (_shutdown, wan) = install_raw_switch(&mut srv);
        let sw = srv.switch.as_ref().unwrap();
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let peer = "127.0.0.1:9000".parse().unwrap();
        let sess = crate::kcp::session(socket, peer, 1);
        for key in [2, 3] {
            if key == 3 {
                assert!(
                    apply_mutation(
                        &srv,
                        Msg::AddClient {
                            client_id: "station".into(),
                            secret: Some([key; 32]),
                        }
                    )
                    .await
                    .0
                );
            }
            let psk = crate::noise::derive_psk(&crate::secret::encode([key; 32]));
            let (_r, _w, control, ack) = hello_with_psk(&srv, "station", peer, psk).await;
            let Msg::ClientHelloAck {
                bridge_capability: cap,
                ..
            } = ack
            else {
                panic!()
            };
            let (auth, client, noise) = bridge_claim(&srv, &psk, cap).await;
            let server = srv.clone();
            let session = sess.clone();
            let relay = crate::spawn(async move {
                accept_bridge(server, session, BRIDGE_CONV, &auth, cap, noise, peer).await;
            });
            timeout(Duration::from_secs(1), async {
                while sw.ports_snapshot().is_empty() {
                    tokio::task::yield_now().await;
                }
                let (tx, mut rx) = mpsc::channel(1);
                let frame = crate::pppoe::discovery::build_padi([4; 6].into(), b"", None);
                DgramTx::new(tx, BRIDGE_CONV, Arc::new(client))
                    .send(&frame)
                    .await
                    .unwrap();
                crate::kcp::route(&sess, &rx.recv().await.unwrap().pkt);
                while wan.recv(&mut [0; 2048]).is_err() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            assert_eq!(sw.ports_snapshot()[0].macs, [[4; 6]]);
            let (checked, mut result) = oneshot::channel();
            let session = Arc::downgrade(&sess);
            sess.before_bridge_removal(move || {
                let session = session.upgrade().unwrap();
                checked.send(session.try_attach_bridge().is_none()).unwrap();
            });
            assert!(apply_mutation(&srv, remove_station()).await.0);
            assert!(srv.client_credentials().is_empty());
            timeout(Duration::from_secs(1), relay)
                .await
                .unwrap()
                .unwrap();
            assert!(
                result.try_recv().unwrap(),
                "bridge slot released before tag removal"
            );
            timeout(Duration::from_secs(1), control)
                .await
                .unwrap()
                .unwrap();
            assert!(sw.ports_snapshot().is_empty());
            assert!(srv.clients.lock().unwrap().is_empty());
            assert!(!apply_mutation(&srv, remove_station()).await.0);
            assert!(srv.client_credentials().is_empty());
        }
        sess.close();
    }

    #[tokio::test]
    async fn shutdown_checks_saves_registered_during_task_drain() {
        let srv = test_server();
        let admin = srv.clone();
        let mut stop = srv.tasks.subscribe();
        srv.tasks.track(async move {
            session_cancelled(&mut stop).await;
            let (tx, rx) = crate::sync::oneshot_channel();
            *admin.persistence.lock().await = Some(rx);
            assert!(tx.send(Err("late save failed".into())).is_ok());
        });
        let error = srv.shutdown().await.unwrap_err();
        assert_eq!(error.to_string(), "late save failed");
    }

    #[tokio::test]
    async fn failed_save_from_cancelled_request_does_not_skip_next_write() {
        let dir = std::env::temp_dir().join(crate::secret::generate().unwrap());
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("server.toml");
        let mut settings = cli_settings();
        settings.config_path = Some(path.clone());
        let server = boot(settings).unwrap();
        // The first requester has gone away, leaving a failed write to drain.
        let (tx, rx) = crate::sync::oneshot_channel();
        let failure =
            config::codec::save_atomic_with_abort(&dir, "", &AtomicBool::new(false), None);
        std::fs::remove_file(config::lock_path(&dir)).unwrap();
        assert!(failure.is_err());
        assert!(tx.send(failure).is_ok());
        *server.srv.persistence.lock().await = Some(rx);
        let (ok, reason) = apply_mutation(
            &server.srv,
            Msg::AddClient {
                client_id: "other".into(),
                secret: Some([3; 32]),
            },
        )
        .await;
        assert!(ok, "{reason}");
        let saved = config::load(&path).unwrap();
        assert_eq!(saved.clients.len(), 2);
        assert!(saved.clients.iter().any(|c| c.id == "other"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn watcher_cannot_restore_credentials_during_concurrent_saves() {
        if !isolated() {
            return;
        }
        let dir = std::env::temp_dir().join(crate::secret::generate().unwrap());
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("server.toml");
        let (release, waiting) = hold_save();
        let mut srv = test_server();
        Arc::get_mut(&mut srv).unwrap().config_path = Some(path.clone());
        let watcher = crate::spawn(watch_clients(
            srv.clone(),
            crate::filewatch::FileWatch::new(&path),
        ));

        // Stop polling the first save after dispatching the blocking write.
        // Its rename reaches the watcher before the save can release the lock.
        let first = apply_mutation(
            &srv,
            Msg::AddClient {
                client_id: "station".into(),
                secret: Some([2; 32]),
            },
        );
        tokio::pin!(first);
        tokio::select! {
            result = &mut first => panic!("save returned before publication: {result:?}"),
            result = timeout(Duration::from_secs(2), waiting) => result.unwrap().unwrap(),
        }
        assert!(srv.save_lock.try_lock().is_err());
        drop(release);
        timeout(Duration::from_secs(2), async {
            while !path.exists() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(config::load(&path).unwrap().clients.len(), 1);
        let pending = srv.client_credentials();
        let second = apply_mutation(&srv, remove_station());
        tokio::pin!(second);
        assert!(timeout(Duration::from_millis(600), &mut second)
            .await
            .is_err());
        assert!(Arc::ptr_eq(&pending, &srv.client_credentials()));
        assert!(first.await.0);
        assert!(second.await.0);
        let saved = srv.client_credentials();
        assert!(saved.is_empty());
        assert!(config::load(&path).unwrap().clients.is_empty());
        timeout(Duration::from_secs(2), async {
            while Arc::ptr_eq(&saved, &srv.client_credentials()) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(srv.client_credentials().is_empty());
        watcher.abort();
        assert!(watcher.await.unwrap_err().is_cancelled());
        std::fs::remove_dir_all(dir).unwrap();
    }

    // A peer that finishes the handshake then never sends its role frame must not
    // park serve_stream forever (the fd/task leak this guard closes). Under paused
    // time the CONTROL_TIMEOUT window elapses with no real wait, and serve_stream
    // returns Err so the task and its half of the duplex are dropped. The client
    // handshake end is held open for the whole window to model a live-but-silent
    // peer (a closed end would fail the read early and hide the timeout path).
    #[tokio::test(start_paused = true)]
    async fn serve_stream_times_out_silent_role_frame() {
        let srv = test_server();
        let (client_io, server_io) = tokio::io::duplex(8192);
        let psk = test_psk();

        let client = crate::spawn(async move {
            let (_cr, _cw) = crate::noise::client_handshake(client_io, &psk)
                .await
                .expect("client handshake");
            // Never send a role frame; keep the connection open and idle.
            std::future::pending::<()>().await;
        });

        let (r, w) = crate::noise::server_handshake(server_io, &test_psk())
            .await
            .expect("server handshake");
        let res = serve_stream(
            srv,
            AuthIdentity::Client(ClientAuth::new("authorized", &test_psk())),
            r,
            w,
            ActiveTransport::Tcp,
            None,
        )
        .await;
        assert!(
            res.is_err(),
            "silent role frame must time out and release the task"
        );
        client.abort();
    }

    // The admin mutate path takes a second read after AdminHello. An admin that
    // announces mode 1 then never sends the request must hit the same guard.
    #[tokio::test(start_paused = true)]
    async fn serve_stream_times_out_silent_admin_request() {
        let srv = test_server();
        let (client_io, server_io) = tokio::io::duplex(8192);
        let psk = test_psk();

        let client = crate::spawn(async move {
            let (_cr, mut cw) = crate::noise::client_handshake(client_io, &psk)
                .await
                .expect("client handshake");
            let hello = Msg::AdminHello {
                version: crate::identity::PROTO_VERSION,
                mode: 1,
            }
            .encode();
            cw.send(&hello).await.expect("send admin hello");
            // Never send the mutation request; keep the connection open and idle.
            std::future::pending::<()>().await;
        });

        let (r, w) = crate::noise::server_handshake(server_io, &test_psk())
            .await
            .expect("server handshake");
        let res = serve_stream(srv, AuthIdentity::Admin, r, w, ActiveTransport::Tcp, None).await;
        assert!(
            res.is_err(),
            "silent admin request must time out and release the task"
        );
        client.abort();
    }

    /// The peer identity a test client announces, derived from its id.
    fn test_identity(id: &str) -> PeerIdentity {
        crate::noise::public_identity(&crate::noise::derive_psk(id))
    }

    /// Insert a live client handle with the given announced peer bitset. An
    /// announced entry (`Some` bitset) also carries the identity a real
    /// `PeerAnnounce` records, remembered like a real announce remembers it.
    /// Returns the handle's control sender (the session identity
    /// `peer_connect` checks) and the receiver keeping the channel open;
    /// dropping the receiver models an entry whose control session is no
    /// longer live.
    fn register_peer_client(
        srv: &Server,
        id: &str,
        peer_provides: Option<u8>,
    ) -> (mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>) {
        register_peer_client_with(srv, id, peer_provides, ActiveTransport::Tcp)
    }

    fn register_peer_client_with(
        srv: &Server,
        id: &str,
        peer_provides: Option<u8>,
        transport: ActiveTransport,
    ) -> (mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>) {
        let (tx, rx) = mpsc::channel(8);
        let (cancel, _) = watch::channel(false);
        let peer_identity = peer_provides.map(|_| test_identity(id));
        srv.clients.lock().unwrap().insert(
            id.into(),
            ClientHandle {
                auth: ClientAuth::new(id, &test_psk()),
                tx: tx.clone(),
                transport,
                fwd: Arc::new(HashMap::new()),
                observed: None,
                peer_provides,
                peer_identity,
                bridge_capability: None,
                cancel,
                heard: Arc::new(Mutex::new(Instant::now())),
            },
        );
        if let Some(identity) = peer_identity {
            srv.known_peer_identities.lock().unwrap().insert(identity);
        }
        (tx, rx)
    }

    // The connection cap is per listener: with one TCP forward held at
    // MAX_CONNS_PER_TCP_FORWARD, the overflow connection is closed and opens
    // nothing, while a connection to a different forwarded port is admitted.
    // Deleting the cap check admits the overflow, so the closed-socket read
    // and the exact pending count both fail against a broken cap.
    #[tokio::test]
    async fn a_saturated_tcp_forward_does_not_starve_another_port() {
        use tokio::io::AsyncReadExt;

        let srv = test_server();
        let (_tx, mut control_rx) = register_peer_client(&srv, "client", None);
        let drain = crate::spawn(async move { while control_rx.recv().await.is_some() {} });

        let mut ports = Vec::new();
        for _ in 0..2 {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let cancel = Arc::new(Notify::new());
            let bridges = Arc::new(Mutex::new(Vec::new()));
            let task = crate::spawn(tcp_listener(
                srv.clone(),
                listener,
                Ipv4Addr::LOCALHOST,
                port,
                cancel.clone(),
                bridges.clone(),
            ));
            ports.push((port, cancel, bridges, task));
        }

        let mut held = Vec::new();
        timeout(Duration::from_secs(10), async {
            for _ in 0..MAX_CONNS_PER_TCP_FORWARD {
                held.push(
                    TcpStream::connect((Ipv4Addr::LOCALHOST, ports[0].0))
                        .await
                        .unwrap(),
                );
            }
            while srv.pending.lock().unwrap().len() < MAX_CONNS_PER_TCP_FORWARD {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the flooded port never reached its cap");

        let mut extra = TcpStream::connect((Ipv4Addr::LOCALHOST, ports[0].0))
            .await
            .unwrap();
        let mut buf = [0u8; 1];
        let read = timeout(Duration::from_secs(5), extra.read(&mut buf))
            .await
            .expect("the overflow connection was not closed");
        assert!(matches!(read, Ok(0) | Err(_)));
        assert_eq!(srv.pending.lock().unwrap().len(), MAX_CONNS_PER_TCP_FORWARD);

        let _admitted = TcpStream::connect((Ipv4Addr::LOCALHOST, ports[1].0))
            .await
            .unwrap();
        timeout(Duration::from_secs(5), async {
            while srv.pending.lock().unwrap().len() < MAX_CONNS_PER_TCP_FORWARD + 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the quiet port stopped admitting while the other was saturated");

        for (_, cancel, bridges, task) in ports {
            cancel.notify_one();
            task.await.unwrap();
            for bridge in bridges.lock().unwrap().drain(..) {
                bridge.abort();
            }
        }
        drain.abort();
    }

    // The source cap is per listener: with one UDP forward tracking
    // MAX_SOURCES_PER_UDP_FORWARD sources, a fresh source on that port parks
    // nothing (proved through a barrier datagram that shows the refused one
    // was processed), while a fresh source on a different forwarded port is
    // admitted. Deleting the cap check parks the refused source, so the
    // exact pending count and the absent-entry check both fail against a
    // broken cap.
    #[tokio::test]
    async fn a_saturated_udp_forward_does_not_starve_another_port() {
        let srv = test_server();
        let (_tx, mut control_rx) =
            register_peer_client_with(&srv, "client", None, ActiveTransport::Udp);
        let drain = crate::spawn(async move { while control_rx.recv().await.is_some() {} });

        let mut ports = Vec::new();
        for _ in 0..2 {
            let socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
            crate::pktinfo::record_local_addr(&socket).unwrap();
            let addr = socket.local_addr().unwrap();
            let cancel = Arc::new(Notify::new());
            let flush = Arc::new(Notify::new());
            let task = crate::spawn(udp_listener(
                srv.clone(),
                socket,
                Ipv4Addr::LOCALHOST,
                addr.port(),
                cancel.clone(),
                flush,
            ));
            ports.push((addr, cancel, task));
        }

        let mut sources = Vec::new();
        timeout(Duration::from_secs(10), async {
            while srv.udp_pending.lock().unwrap().len() < MAX_SOURCES_PER_UDP_FORWARD {
                let source = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
                source.send_to(b"x", ports[0].0).await.unwrap();
                sources.push(source);
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the flooded port never reached its cap");

        let refused = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let refused_addr = refused.local_addr().unwrap();
        refused.send_to(b"x", ports[0].0).await.unwrap();

        // A barrier datagram from an established source, sent after the
        // refused one, proves the listener has processed both once it lands.
        let (barrier_id, barrier_src) = {
            let pending = srv.udp_pending.lock().unwrap();
            let (id, entry) = pending.iter().next().unwrap();
            (*id, entry.public_src)
        };
        let barrier_source = sources
            .iter()
            .find(|s| s.local_addr().unwrap() == barrier_src)
            .unwrap();
        barrier_source
            .send_to(b"barrier", ports[0].0)
            .await
            .unwrap();
        timeout(Duration::from_secs(5), async {
            loop {
                let received = srv
                    .udp_pending
                    .lock()
                    .unwrap()
                    .get_mut(&barrier_id)
                    .and_then(|entry| entry.dgram_rx.try_recv().ok());
                if received.as_deref() == Some(b"barrier") {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the saturated port stopped serving its established sources");

        {
            let pending = srv.udp_pending.lock().unwrap();
            assert_eq!(pending.len(), MAX_SOURCES_PER_UDP_FORWARD);
            assert!(pending.values().all(|e| e.public_src != refused_addr));
        }

        let admitted = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let admitted_addr = admitted.local_addr().unwrap();
        admitted.send_to(b"x", ports[1].0).await.unwrap();
        timeout(Duration::from_secs(5), async {
            while !srv
                .udp_pending
                .lock()
                .unwrap()
                .values()
                .any(|e| e.public_src == admitted_addr)
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the quiet port stopped admitting while the other was saturated");

        for (_, cancel, task) in ports {
            cancel.notify_one();
            task.await.unwrap();
        }
        drain.abort();
    }

    // Every PeerConnect failure names its reason: an identity no announce has
    // ever asserted, one a past announce asserted with no live session (torn
    // down or mid-teardown), and a live provider whose announced bitset lacks
    // the requested bit. None of them may insert a pair.
    #[test]
    fn peer_connect_failure_statuses() {
        use crate::proto::PROVIDES_SEGMENT;
        let srv = test_server();
        let (c_tx, _c_rx) = register_peer_client(&srv, "c", Some(0));

        assert_eq!(
            srv.peer_connect("c", &c_tx, &test_identity("ghost"), PROVIDES_EXIT),
            Some((0, PeerStatus::UnknownPeer))
        );

        // A completed disconnect removes the registry entry; the identity
        // stays known.
        drop(register_peer_client(&srv, "left", Some(PROVIDES_EXIT)));
        srv.clients.lock().unwrap().remove("left");
        assert_eq!(
            srv.peer_connect("c", &c_tx, &test_identity("left"), PROVIDES_EXIT),
            Some((0, PeerStatus::PeerOffline))
        );

        // Mid-teardown the entry lingers with a closed channel; still offline.
        drop(register_peer_client(&srv, "gone", Some(PROVIDES_EXIT)));
        assert_eq!(
            srv.peer_connect("c", &c_tx, &test_identity("gone"), PROVIDES_EXIT),
            Some((0, PeerStatus::PeerOffline))
        );

        // A registered client that never announced holds no identity, so its
        // would-be identity is one the server has never seen.
        let _mute = register_peer_client(&srv, "mute", None);
        assert_eq!(
            srv.peer_connect("c", &c_tx, &test_identity("mute"), PROVIDES_EXIT),
            Some((0, PeerStatus::UnknownPeer))
        );

        let _seg = register_peer_client(&srv, "seg", Some(PROVIDES_SEGMENT));
        assert_eq!(
            srv.peer_connect("c", &c_tx, &test_identity("seg"), PROVIDES_EXIT),
            Some((0, PeerStatus::NotProvided))
        );

        // A party naming its own identity reads as unknown, whether or not it
        // provides the capability it asks for. The punch elects roles by
        // comparing the two identities, so a self-pair would leave both ends
        // responders while holding the provider's exclusive slot.
        let (self_tx, _self_rx) = register_peer_client(&srv, "solo", Some(PROVIDES_EXIT));
        assert_eq!(
            srv.peer_connect("solo", &self_tx, &test_identity("solo"), PROVIDES_EXIT),
            Some((0, PeerStatus::UnknownPeer))
        );
        assert_eq!(
            srv.peer_connect("c", &c_tx, &test_identity("c"), PROVIDES_EXIT),
            Some((0, PeerStatus::UnknownPeer))
        );

        assert!(srv.pairs.lock().unwrap().is_empty());
    }

    // Busy is per capability (a dual provider's segment side stays open while
    // its exit slot is taken), and invalidating the holding consumer frees the
    // exclusive slot.
    #[test]
    fn exit_pairs_are_exclusive_segment_pairs_are_not() {
        use crate::proto::PROVIDES_SEGMENT;
        let srv = test_server();
        let (_prov_tx, _prov_rx) =
            register_peer_client(&srv, "prov", Some(PROVIDES_EXIT | PROVIDES_SEGMENT));
        let (c1_tx, _c1_rx) = register_peer_client(&srv, "c1", Some(0));
        let (c2_tx, _c2_rx) = register_peer_client(&srv, "c2", Some(0));

        let (exit_pair, status) = srv
            .peer_connect("c1", &c1_tx, &test_identity("prov"), PROVIDES_EXIT)
            .unwrap();
        assert_eq!(status, PeerStatus::Accepted);
        assert_ne!(exit_pair, 0);
        assert_eq!(
            srv.peer_connect("c2", &c2_tx, &test_identity("prov"), PROVIDES_EXIT),
            Some((0, PeerStatus::PeerBusy))
        );

        let (seg1, status1) = srv
            .peer_connect("c1", &c1_tx, &test_identity("prov"), PROVIDES_SEGMENT)
            .unwrap();
        let (seg2, status2) = srv
            .peer_connect("c2", &c2_tx, &test_identity("prov"), PROVIDES_SEGMENT)
            .unwrap();
        assert_eq!(status1, PeerStatus::Accepted);
        assert_eq!(status2, PeerStatus::Accepted);
        assert_ne!(seg1, seg2);

        srv.invalidate_pairs("c1");
        let (_, status) = srv
            .peer_connect("c2", &c2_tx, &test_identity("prov"), PROVIDES_EXIT)
            .unwrap();
        assert_eq!(status, PeerStatus::Accepted);
    }

    // A fresh connect replaces the pair its consumer already holds for that
    // peer and capability, and reclaims the rendezvous ids that pair owned.
    // Pairs the same consumer holds for another peer, or for another
    // capability of the same peer, stand.
    #[tokio::test(start_paused = true)]
    async fn consumer_pairs_are_replaced_by_a_fresh_connect() {
        use crate::proto::PROVIDES_SEGMENT;
        let srv = test_server();
        let (_prov_tx, _prov_rx) =
            register_peer_client(&srv, "prov", Some(PROVIDES_EXIT | PROVIDES_SEGMENT));
        let (_prov2_tx, _prov2_rx) = register_peer_client(&srv, "prov2", Some(PROVIDES_EXIT));
        let (c_tx, _c_rx) = register_peer_client(&srv, "c", Some(0));
        let (other_tx, _other_rx) = register_peer_client(&srv, "other", Some(0));

        let (first, status) = srv
            .peer_connect("c", &c_tx, &test_identity("prov"), PROVIDES_EXIT)
            .unwrap();
        assert_eq!(status, PeerStatus::Accepted);
        srv.peer_path("c", &c_tx, first, PathStatus::Relay);
        assert_eq!(srv.relay_legs.lock().unwrap().len(), 2);

        let (second, status) = srv
            .peer_connect("c", &c_tx, &test_identity("prov"), PROVIDES_EXIT)
            .unwrap();
        assert_eq!(status, PeerStatus::Accepted);
        assert_ne!(second, first);
        let pairs = srv.pairs.lock().unwrap();
        assert_eq!(pairs.len(), 1);
        assert!(pairs.contains_key(&second));
        drop(pairs);
        assert!(srv.relay_legs.lock().unwrap().is_empty());

        // The one exclusive slot is held by the live pair, so another consumer
        // still reads busy.
        assert_eq!(
            srv.peer_connect("other", &other_tx, &test_identity("prov"), PROVIDES_EXIT),
            Some((0, PeerStatus::PeerBusy))
        );

        // A connect naming a different peer replaces nothing.
        let (_, status) = srv
            .peer_connect("c", &c_tx, &test_identity("prov2"), PROVIDES_EXIT)
            .unwrap();
        assert_eq!(status, PeerStatus::Accepted);
        assert!(
            srv.pairs.lock().unwrap().contains_key(&second),
            "the pair for the other peer stands"
        );

        // Neither does one naming a different capability of the same peer.
        let (_, status) = srv
            .peer_connect("c", &c_tx, &test_identity("prov"), PROVIDES_SEGMENT)
            .unwrap();
        assert_eq!(status, PeerStatus::Accepted);
        assert!(
            srv.pairs.lock().unwrap().contains_key(&second),
            "the exit pair stands while the segment pair opens"
        );
    }

    /// Let the claim deadline lapse and give the reaper it armed a turn.
    async fn advance_past_claim_deadline() {
        tokio::time::sleep(RELAY_CLAIM_DEADLINE + Duration::from_secs(1)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
    }

    // Opening the relay arms a claim deadline. A relay that spliced in time
    // survives it and is left to its own teardown; one whose second leg never
    // arrives is dropped, because the pair carries nothing and holding it
    // would answer the consumer's own retry with peer_busy for as long as
    // both control sessions stayed up.
    #[tokio::test(start_paused = true)]
    async fn unclaimed_relay_legs_free_the_exclusive_provider() {
        let srv = test_server();
        let (_prov_tx, _prov_rx) = register_peer_client(&srv, "prov", Some(PROVIDES_EXIT));
        let (c1_tx, _c1_rx) = register_peer_client(&srv, "c1", Some(0));
        let (c2_tx, _c2_rx) = register_peer_client(&srv, "c2", Some(0));

        let (spliced, status) = srv
            .peer_connect("c1", &c1_tx, &test_identity("prov"), PROVIDES_EXIT)
            .unwrap();
        assert_eq!(status, PeerStatus::Accepted);
        srv.peer_path("c1", &c1_tx, spliced, PathStatus::Relay);
        let (stop, _stop_rx) = crate::sync::oneshot_channel();
        {
            let mut pairs = srv.pairs.lock().unwrap();
            let relay = pairs
                .get_mut(&spliced)
                .and_then(|p| p.relay.as_mut())
                .expect("the report opened the relay");
            relay.state = RelayState::Spliced { _stop: stop };
        }

        advance_past_claim_deadline().await;
        assert!(
            srv.pairs.lock().unwrap().contains_key(&spliced),
            "a spliced relay outlives the claim deadline"
        );
        assert_eq!(
            srv.peer_connect("c2", &c2_tx, &test_identity("prov"), PROVIDES_EXIT),
            Some((0, PeerStatus::PeerBusy))
        );

        // The next pair is handed its legs and neither party ever claims one.
        srv.end_relay(spliced);
        let (unclaimed, status) = srv
            .peer_connect("c2", &c2_tx, &test_identity("prov"), PROVIDES_EXIT)
            .unwrap();
        assert_eq!(status, PeerStatus::Accepted);
        srv.peer_path("c2", &c2_tx, unclaimed, PathStatus::Relay);

        advance_past_claim_deadline().await;
        assert!(srv.pairs.lock().unwrap().is_empty());
        assert!(srv.relay_legs.lock().unwrap().is_empty());
        let (next, status) = srv
            .peer_connect("c2", &c2_tx, &test_identity("prov"), PROVIDES_EXIT)
            .unwrap();
        assert_eq!(status, PeerStatus::Accepted);
        assert_ne!(next, unclaimed);
    }

    // The liveness check and the pair insert share the clients guard, so a
    // pair only lands while the provider entry is live and the teardown that
    // removes the entry always invalidates it afterwards. The cross-task
    // interleaving itself is not reachable from a test seam; this pins the
    // observable invariant by replaying the teardown order: after removal
    // plus invalidation no stale pair remains, and the provider's reconnect
    // pairs instead of reading busy.
    #[test]
    fn provider_teardown_leaves_no_stale_pair_to_wedge_reconnect() {
        let srv = test_server();
        let live = register_peer_client(&srv, "prov", Some(PROVIDES_EXIT));
        let (c_tx, _c_rx) = register_peer_client(&srv, "c", Some(0));
        let (first, status) = srv
            .peer_connect("c", &c_tx, &test_identity("prov"), PROVIDES_EXIT)
            .unwrap();
        assert_eq!(status, PeerStatus::Accepted);

        drop(live);
        srv.clients.lock().unwrap().remove("prov");
        srv.invalidate_pairs("prov");
        assert_eq!(
            srv.peer_connect("c", &c_tx, &test_identity("prov"), PROVIDES_EXIT),
            Some((0, PeerStatus::PeerOffline))
        );
        assert!(srv.pairs.lock().unwrap().is_empty());

        let (_prov_tx, _prov_rx) = register_peer_client(&srv, "prov", Some(PROVIDES_EXIT));
        let (second, status) = srv
            .peer_connect("c", &c_tx, &test_identity("prov"), PROVIDES_EXIT)
            .unwrap();
        assert_eq!(status, PeerStatus::Accepted);
        assert_ne!(second, first);
    }

    // Invalidation removes and returns every pair the client is a party to,
    // consumer and provider roles alike.
    #[test]
    fn invalidate_pairs_covers_both_roles() {
        use crate::proto::PROVIDES_SEGMENT;
        let srv = test_server();
        let (_a_tx, _a_rx) = register_peer_client(&srv, "a", Some(PROVIDES_EXIT));
        let (b_tx, _b_rx) = register_peer_client(&srv, "b", Some(PROVIDES_SEGMENT));
        let (c_tx, _c_rx) = register_peer_client(&srv, "c", Some(0));

        srv.peer_connect("b", &b_tx, &test_identity("a"), PROVIDES_EXIT);
        srv.peer_connect("c", &c_tx, &test_identity("b"), PROVIDES_SEGMENT);
        assert_eq!(srv.pairs.lock().unwrap().len(), 2);

        assert_eq!(srv.invalidate_pairs("b").len(), 2);
        assert!(srv.pairs.lock().unwrap().is_empty());
    }

    // A connect from a session whose registry slot was swapped by a reconnect
    // under the same id inserts nothing and gets no reply, so a stale reader
    // cannot wedge an exclusive provider with a pair no live session owns.
    #[test]
    fn superseded_consumer_connect_is_dropped() {
        let srv = test_server();
        let (_prov_tx, _prov_rx) = register_peer_client(&srv, "prov", Some(PROVIDES_EXIT));
        let (stale_tx, _stale_rx) = register_peer_client(&srv, "c", Some(0));
        let (new_tx, _new_rx) = register_peer_client(&srv, "c", Some(0));

        assert_eq!(
            srv.peer_connect("c", &stale_tx, &test_identity("prov"), PROVIDES_EXIT),
            None
        );
        assert!(srv.pairs.lock().unwrap().is_empty());

        // The session that owns the slot pairs as usual.
        let (pair_id, status) = srv
            .peer_connect("c", &new_tx, &test_identity("prov"), PROVIDES_EXIT)
            .unwrap();
        assert_eq!(status, PeerStatus::Accepted);
        assert_ne!(pair_id, 0);
    }

    // A proof that settles after another session took the registry slot
    // registers nothing and displaces nothing; the session that owns the slot
    // registers as usual.
    #[test]
    fn stale_session_claim_registers_nothing() {
        let srv = test_server();
        let identity = test_identity("c");
        let (stale_tx, _stale_rx) = register_peer_client(&srv, "c", None);
        let (new_tx, _new_rx) = register_peer_client(&srv, "c", None);

        assert!(srv
            .record_peer_claim("c", &stale_tx, PROVIDES_EXIT, identity)
            .is_none());
        {
            let clients = srv.clients.lock().unwrap();
            assert_eq!(clients.get("c").unwrap().peer_identity, None);
            assert_eq!(clients.get("c").unwrap().peer_provides, None);
        }
        assert!(!srv
            .known_peer_identities
            .lock()
            .unwrap()
            .contains(&identity));

        let (_, displaced) = srv
            .record_peer_claim("c", &new_tx, PROVIDES_EXIT, identity)
            .unwrap();
        assert!(displaced.is_empty());
        assert_eq!(
            srv.clients.lock().unwrap().get("c").unwrap().peer_identity,
            Some(identity)
        );
        assert!(srv
            .known_peer_identities
            .lock()
            .unwrap()
            .contains(&identity));
    }

    /// Connect a hand-rolled control session through `serve_stream` and read
    /// the `ClientHelloAck`, returning the session halves and the server task.
    async fn connect_control(
        srv: &Arc<Server>,
        client_id: &str,
        observed: SocketAddr,
    ) -> (NoiseReader, NoiseWriter, tokio::task::JoinHandle<()>) {
        let (cr, cw, server, reply) = hello_control(srv, client_id, observed).await;
        assert!(matches!(reply, Msg::ClientHelloAck { .. }));
        (cr, cw, server)
    }

    /// Open a hand-rolled control session, send `ClientHello`, and return the
    /// session halves, the server task, and the server's reply.
    async fn hello_control(
        srv: &Arc<Server>,
        client_id: &str,
        observed: SocketAddr,
    ) -> (NoiseReader, NoiseWriter, tokio::task::JoinHandle<()>, Msg) {
        let psk = crate::noise::derive_psk(client_id);
        Arc::make_mut(&mut srv.client_credentials.write().unwrap()).insert(
            crate::noise::client_selector(&psk),
            (client_id.to_string(), psk),
        );
        hello_with_psk(srv, client_id, observed, psk).await
    }

    async fn hello_with_psk(
        srv: &Arc<Server>,
        client_id: &str,
        observed: SocketAddr,
        psk: [u8; 32],
    ) -> (NoiseReader, NoiseWriter, tokio::task::JoinHandle<()>, Msg) {
        let (client_io, server_io) = tokio::io::duplex(8192);
        let table = srv.client_credentials();
        let (client, remote) = tokio::join!(
            crate::noise::client_handshake_remote(client_io, &psk, crate::noise::AuthRole::Client),
            server_handshake_remote(server_io, &table, None)
        );
        let (mut cr, mut cw) = client.unwrap();
        let (identity, (r, w)) = remote.unwrap();
        let srv = srv.clone();
        let server = crate::spawn(async move {
            let _ = serve_stream(srv, identity, r, w, ActiveTransport::Tcp, Some(observed)).await;
        });
        cw.send(
            &Msg::ClientHello {
                version: crate::identity::PROTO_VERSION,
                client_id: client_id.into(),
            }
            .encode(),
        )
        .await
        .unwrap();
        let bytes = cr.recv().await.unwrap();
        let reply = Msg::decode(bytes).unwrap();
        (cr, cw, server, reply)
    }

    #[tokio::test]
    async fn a_live_session_keeps_its_id_and_a_quiet_one_gives_way() {
        let srv = test_server();
        let first: SocketAddr = "198.51.100.1:4000".parse().unwrap();
        let second: SocketAddr = "198.51.100.2:4000".parse().unwrap();
        let (mut ar, _aw, a_task) = connect_control(&srv, "c", first).await;

        // A second connection with the credential while the first is live is
        // refused and closed; the first keeps the registry slot.
        let (mut br, _bw, b_task, reply) = hello_control(&srv, "c", second).await;
        assert!(matches!(reply, Msg::ClientHelloRefuse));
        assert!(timeout(Duration::from_secs(2), br.recv())
            .await
            .unwrap()
            .is_err());
        b_task.await.unwrap();
        assert_eq!(
            srv.clients.lock().unwrap().get("c").unwrap().observed,
            Some(first)
        );

        // Once the first has been quiet for the window, a new connection
        // supersedes it and the old session is torn down.
        {
            let clients = srv.clients.lock().unwrap();
            let mut heard = clients.get("c").unwrap().heard.lock().unwrap();
            *heard = heard.checked_sub(HELD_WINDOW).unwrap();
        }
        let (_cr, _cw, _c_task) = connect_control(&srv, "c", second).await;
        assert!(timeout(Duration::from_secs(2), ar.recv())
            .await
            .unwrap()
            .is_err());
        a_task.await.unwrap();
        assert_eq!(
            srv.clients.lock().unwrap().get("c").unwrap().observed,
            Some(second)
        );
    }

    /// Drive the four-message announce exchange, answering the challenge with
    /// `static_private`, and return the server's verdict frame. A refusal sent
    /// in place of the challenge is returned as the verdict.
    async fn announce_exchange(
        cr: &mut NoiseReader,
        cw: &mut NoiseWriter,
        static_private: &[u8; 32],
        identity: PeerIdentity,
        provides: u8,
        client_id: &str,
    ) -> Msg {
        cw.send(&Msg::PeerAnnounce { provides, identity }.encode())
            .await
            .unwrap();
        let bytes = timeout(Duration::from_secs(10), cr.recv())
            .await
            .expect("no challenge")
            .unwrap();
        let (eph_pub, nonce) = match Msg::decode(bytes).unwrap() {
            Msg::PeerChallenge { eph_pub, nonce } => (eph_pub, nonce),
            other => return other,
        };
        cw.send(
            &Msg::PeerProof {
                mac: crate::noise::announce_proof(
                    static_private,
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
        let bytes = timeout(Duration::from_secs(10), cr.recv())
            .await
            .expect("no announce verdict")
            .unwrap();
        Msg::decode(bytes).unwrap()
    }

    // A proven announce is acked with the control address recorded at
    // registration, and the announced bitset and identity land on the registry
    // entry that gates every later peer tag.
    #[tokio::test]
    async fn peer_announce_acked_with_recorded_address() {
        let srv = test_server();
        let observed: SocketAddr = "203.0.113.7:4321".parse().unwrap();
        let static_private = crate::noise::derive_psk("prov announce static");
        let identity = crate::noise::public_identity(&static_private);
        let (mut cr, mut cw, server) = connect_control(&srv, "prov", observed).await;

        match announce_exchange(
            &mut cr,
            &mut cw,
            &static_private,
            identity,
            PROVIDES_EXIT,
            "prov",
        )
        .await
        {
            Msg::PeerAnnounceAck { observed: got } => assert_eq!(got, observed),
            other => panic!("expected announce ack, got {other:?}"),
        }
        {
            let clients = srv.clients.lock().unwrap();
            let handle = clients.get("prov").unwrap();
            assert_eq!(handle.peer_provides, Some(PROVIDES_EXIT));
            assert_eq!(handle.peer_identity, Some(identity));
        }
        assert!(srv
            .known_peer_identities
            .lock()
            .unwrap()
            .contains(&identity));
        server.abort();
    }

    // An impostor announcing an identity it cannot prove is refused and
    // registers nothing, while the key holder still lands the same identity
    // afterwards. The two verdicts differ inside one test, so a verifier that
    // accepts everything or refuses everything fails it either way.
    #[tokio::test]
    async fn announce_proof_refuses_impostors_and_admits_the_key_holder() {
        let srv = test_server();
        let observed: SocketAddr = "203.0.113.7:4321".parse().unwrap();
        let owner_static = crate::noise::derive_psk("owner announce static");
        let impostor_static = crate::noise::derive_psk("impostor announce static");
        let identity = crate::noise::public_identity(&owner_static);

        let (mut ir, mut iw, impostor_task) = connect_control(&srv, "impostor", observed).await;
        match announce_exchange(
            &mut ir,
            &mut iw,
            &impostor_static,
            identity,
            PROVIDES_EXIT,
            "impostor",
        )
        .await
        {
            Msg::PeerAnnounceRefuse { reason } => {
                assert_eq!(reason, PeerRefuseReason::FailedProof);
            }
            other => panic!("expected an announce refusal, got {other:?}"),
        }
        {
            let clients = srv.clients.lock().unwrap();
            let handle = clients.get("impostor").unwrap();
            assert_eq!(handle.peer_provides, None);
            assert_eq!(handle.peer_identity, None);
        }
        assert!(!srv
            .known_peer_identities
            .lock()
            .unwrap()
            .contains(&identity));

        let (mut or, mut ow, owner_task) = connect_control(&srv, "owner", observed).await;
        match announce_exchange(
            &mut or,
            &mut ow,
            &owner_static,
            identity,
            PROVIDES_EXIT,
            "owner",
        )
        .await
        {
            Msg::PeerAnnounceAck { .. } => {}
            other => panic!("expected an announce ack, got {other:?}"),
        }
        assert_eq!(
            srv.clients
                .lock()
                .unwrap()
                .get("owner")
                .unwrap()
                .peer_identity,
            Some(identity)
        );
        assert!(srv
            .known_peer_identities
            .lock()
            .unwrap()
            .contains(&identity));
        impostor_task.abort();
        owner_task.abort();
    }

    // A small-order identity is refused at the announce, before any challenge
    // goes out, and registers nothing.
    #[tokio::test]
    async fn announce_refuses_a_malformed_identity() {
        let srv = test_server();
        let observed: SocketAddr = "203.0.113.7:4321".parse().unwrap();
        let (mut cr, mut cw, server) = connect_control(&srv, "prov", observed).await;
        cw.send(
            &Msg::PeerAnnounce {
                provides: PROVIDES_EXIT,
                identity: [0; 32],
            }
            .encode(),
        )
        .await
        .unwrap();
        let bytes = timeout(Duration::from_secs(10), cr.recv())
            .await
            .expect("no refusal")
            .unwrap();
        match Msg::decode(bytes).unwrap() {
            Msg::PeerAnnounceRefuse { reason } => {
                assert_eq!(reason, PeerRefuseReason::MalformedIdentity);
            }
            other => panic!("expected an announce refusal, got {other:?}"),
        }
        let clients = srv.clients.lock().unwrap();
        assert_eq!(clients.get("prov").unwrap().peer_identity, None);
        drop(clients);
        server.abort();
    }

    // A repeat announce replaces the pending exchange, so a proof answering
    // the replaced challenge is refused as a failed proof, and the proof that
    // follows finds no exchange pending and is dropped without a reply.
    // Control replies are ordered, so the Pong for the trailing ping proves
    // no verdict was queued for the stray proof.
    #[tokio::test]
    async fn replaced_announce_refuses_the_stale_proof_and_drops_the_stray() {
        let srv = test_server();
        let observed: SocketAddr = "203.0.113.7:4321".parse().unwrap();
        let static_private = crate::noise::derive_psk("replaced announce static");
        let identity = crate::noise::public_identity(&static_private);
        let (mut cr, mut cw, server) = connect_control(&srv, "c", observed).await;

        let announce = Msg::PeerAnnounce {
            provides: PROVIDES_EXIT,
            identity,
        }
        .encode();
        cw.send(&announce).await.unwrap();
        let bytes = timeout(Duration::from_secs(10), cr.recv())
            .await
            .expect("no first challenge")
            .unwrap();
        let (eph_pub, nonce) = match Msg::decode(bytes).unwrap() {
            Msg::PeerChallenge { eph_pub, nonce } => (eph_pub, nonce),
            other => panic!("expected a challenge, got {other:?}"),
        };
        cw.send(&announce).await.unwrap();
        let bytes = timeout(Duration::from_secs(10), cr.recv())
            .await
            .expect("no second challenge")
            .unwrap();
        assert!(matches!(
            Msg::decode(bytes).unwrap(),
            Msg::PeerChallenge { .. }
        ));

        // The stale proof answers the replaced challenge.
        cw.send(
            &Msg::PeerProof {
                mac: crate::noise::announce_proof(
                    &static_private,
                    &eph_pub,
                    &nonce,
                    PROVIDES_EXIT,
                    "c",
                ),
            }
            .encode(),
        )
        .await
        .unwrap();
        let bytes = timeout(Duration::from_secs(10), cr.recv())
            .await
            .expect("no refusal")
            .unwrap();
        match Msg::decode(bytes).unwrap() {
            Msg::PeerAnnounceRefuse { reason } => {
                assert_eq!(reason, PeerRefuseReason::FailedProof);
            }
            other => panic!("expected an announce refusal, got {other:?}"),
        }

        // The refusal took the exchange, so this proof finds nothing pending.
        cw.send(&Msg::PeerProof { mac: [0; 32] }.encode())
            .await
            .unwrap();
        cw.send(&Msg::Ping.encode()).await.unwrap();
        let bytes = timeout(Duration::from_secs(10), cr.recv())
            .await
            .expect("no pong")
            .unwrap();
        assert!(
            matches!(Msg::decode(bytes), Ok(Msg::Pong)),
            "a stray proof must be dropped without a reply"
        );
        assert_eq!(
            srv.clients.lock().unwrap().get("c").unwrap().peer_identity,
            None
        );
        server.abort();
    }

    // Possession defines rightful: a second session proving the same identity
    // displaces the first, whose peer state and pairs are invalidated, and a
    // failed proof afterwards leaves the standing claim untouched.
    #[tokio::test]
    async fn proven_claim_supersedes_and_a_failed_proof_does_not() {
        let srv = test_server();
        let observed: SocketAddr = "203.0.113.7:4321".parse().unwrap();
        let static_private = crate::noise::derive_psk("shared announce static");
        let impostor_static = crate::noise::derive_psk("impostor announce static");
        let identity = crate::noise::public_identity(&static_private);

        let (mut ar, mut aw, a_task) = connect_control(&srv, "a", observed).await;
        assert!(matches!(
            announce_exchange(
                &mut ar,
                &mut aw,
                &static_private,
                identity,
                PROVIDES_EXIT,
                "a"
            )
            .await,
            Msg::PeerAnnounceAck { .. }
        ));
        // Pair a consumer against the claim so the displacement has a pair to
        // invalidate.
        let (c_tx, _c_rx) = register_peer_client(&srv, "c", Some(0));
        let (_pair_id, status) = srv
            .peer_connect("c", &c_tx, &identity, PROVIDES_EXIT)
            .unwrap();
        assert_eq!(status, PeerStatus::Accepted);

        let (mut br, mut bw, b_task) = connect_control(&srv, "b", observed).await;
        assert!(matches!(
            announce_exchange(
                &mut br,
                &mut bw,
                &static_private,
                identity,
                PROVIDES_EXIT,
                "b"
            )
            .await,
            Msg::PeerAnnounceAck { .. }
        ));
        {
            let clients = srv.clients.lock().unwrap();
            assert_eq!(clients.get("a").unwrap().peer_identity, None);
            assert_eq!(clients.get("a").unwrap().peer_provides, None);
            assert_eq!(clients.get("b").unwrap().peer_identity, Some(identity));
        }
        assert!(
            srv.pairs.lock().unwrap().is_empty(),
            "the displaced claim's pair is invalidated"
        );
        // The displaced session hears that its claim is gone; nothing else
        // was queued for it after its ack.
        let bytes = timeout(Duration::from_secs(10), ar.recv())
            .await
            .expect("no displacement verdict")
            .unwrap();
        match Msg::decode(bytes).unwrap() {
            Msg::PeerAnnounceRefuse { reason } => {
                assert_eq!(reason, PeerRefuseReason::IdentityClaimed);
            }
            other => panic!("expected an announce refusal, got {other:?}"),
        }

        // An impostor's failed proof leaves the standing claim untouched.
        let (mut er, mut ew, evil_task) = connect_control(&srv, "evil", observed).await;
        match announce_exchange(
            &mut er,
            &mut ew,
            &impostor_static,
            identity,
            PROVIDES_EXIT,
            "evil",
        )
        .await
        {
            Msg::PeerAnnounceRefuse { reason } => {
                assert_eq!(reason, PeerRefuseReason::FailedProof);
            }
            other => panic!("expected an announce refusal, got {other:?}"),
        }
        assert_eq!(
            srv.clients.lock().unwrap().get("b").unwrap().peer_identity,
            Some(identity)
        );
        a_task.abort();
        b_task.abort();
        evil_task.abort();
    }

    // An identity whose proof never arrives registers nothing: to a consumer
    // it is unknown, not offline, and the known-identity memory stays empty.
    #[tokio::test]
    async fn unproven_identity_is_unknown_not_offline() {
        let srv = test_server();
        let observed: SocketAddr = "203.0.113.7:4321".parse().unwrap();
        let static_private = crate::noise::derive_psk("silent announce static");
        let identity = crate::noise::public_identity(&static_private);
        let (mut cr, mut cw, server) = connect_control(&srv, "silent", observed).await;
        cw.send(
            &Msg::PeerAnnounce {
                provides: PROVIDES_EXIT,
                identity,
            }
            .encode(),
        )
        .await
        .unwrap();
        let bytes = timeout(Duration::from_secs(10), cr.recv())
            .await
            .expect("no challenge")
            .unwrap();
        assert!(matches!(
            Msg::decode(bytes).unwrap(),
            Msg::PeerChallenge { .. }
        ));
        // The proof never arrives; the claim occupies nothing.
        let (c_tx, _c_rx) = register_peer_client(&srv, "c", Some(0));
        assert_eq!(
            srv.peer_connect("c", &c_tx, &identity, PROVIDES_EXIT),
            Some((0, PeerStatus::UnknownPeer))
        );
        assert!(!srv
            .known_peer_identities
            .lock()
            .unwrap()
            .contains(&identity));
        server.abort();
    }

    // A PeerConnect from a client that never announced gets no reply. Control
    // replies are ordered, so the Pong for the ping sent right after the
    // connect proves no PeerResult was queued ahead of it.
    #[tokio::test]
    async fn peer_connect_before_announce_is_dropped() {
        let srv = test_server();
        let (mut cr, mut cw, server) =
            connect_control(&srv, "c", "192.0.2.1:1".parse().unwrap()).await;
        cw.send(
            &Msg::PeerConnect {
                peer_id: test_identity("prov"),
                want: PROVIDES_EXIT,
            }
            .encode(),
        )
        .await
        .unwrap();
        cw.send(&Msg::Ping.encode()).await.unwrap();

        let bytes = timeout(Duration::from_secs(10), cr.recv())
            .await
            .expect("no pong")
            .unwrap();
        assert!(
            matches!(Msg::decode(bytes), Ok(Msg::Pong)),
            "unannounced PeerConnect must be dropped without a reply"
        );
        assert!(srv.pairs.lock().unwrap().is_empty());
        server.abort();
    }

    /// Decode the next frame queued on a registered client's control channel.
    fn next_msg(rx: &mut mpsc::Receiver<Vec<u8>>) -> Msg {
        Msg::decode(&rx.try_recv().expect("queued control frame")).expect("decodable frame")
    }

    /// Pair two registered udp-transport clients, start their probes, and
    /// return the pair id plus each party's `PeerProbe`-assigned probe id.
    fn paired_udp_probes(
        srv: &Arc<Server>,
        c_tx: &mpsc::Sender<Vec<u8>>,
        c_rx: &mut mpsc::Receiver<Vec<u8>>,
        p_rx: &mut mpsc::Receiver<Vec<u8>>,
    ) -> (u64, u64, u64) {
        let (pair_id, status) = srv
            .peer_connect("c", c_tx, &test_identity("prov"), PROVIDES_EXIT)
            .unwrap();
        assert_eq!(status, PeerStatus::Accepted);
        srv.start_pair_probes(pair_id);
        let probe_of = |rx: &mut mpsc::Receiver<Vec<u8>>, peer: &str| match next_msg(rx) {
            Msg::PeerProbe {
                pair_id: got,
                peer_id,
                probe_id,
                provides,
                ..
            } => {
                assert_eq!(got, pair_id);
                assert_eq!(peer_id, test_identity(peer));
                assert_eq!(provides, PROVIDES_EXIT);
                probe_id
            }
            other => panic!("expected peer probe, got {other:?}"),
        };
        let c_probe = probe_of(c_rx, "prov");
        let p_probe = probe_of(p_rx, "c");
        assert_ne!(c_probe, p_probe);
        (pair_id, c_probe, p_probe)
    }

    // Each udp party gets its own probe id, mapped for app-id classification,
    // and a party that never reports is announced relay-only at the deadline
    // while the reporting party's candidates still reach the other side.
    #[tokio::test(start_paused = true)]
    async fn pair_probe_deadline_reports_silent_party_relay_only() {
        let srv = test_server();
        let (_p_tx, mut p_rx) =
            register_peer_client_with(&srv, "prov", Some(PROVIDES_EXIT), ActiveTransport::Udp);
        let (c_tx, mut c_rx) = register_peer_client_with(&srv, "c", Some(0), ActiveTransport::Udp);
        let (pair_id, c_probe, p_probe) = paired_udp_probes(&srv, &c_tx, &mut c_rx, &mut p_rx);
        {
            let probes = srv.probes.lock().unwrap();
            assert_eq!(
                probes.get(&c_probe).map(|claim| claim.pair_id),
                Some(pair_id)
            );
            assert_eq!(
                probes.get(&p_probe).map(|claim| claim.pair_id),
                Some(pair_id)
            );
        }

        // The provider reports; the consumer stays silent past the deadline.
        let public: SocketAddr = "203.0.113.9:41641".parse().unwrap();
        let local: SocketAddr = "192.168.1.9:41641".parse().unwrap();
        assert_eq!(srv.settle_probe(p_probe, vec![public, local]), None);

        let bytes = timeout(Duration::from_secs(60), c_rx.recv())
            .await
            .expect("no peer info at the deadline")
            .unwrap();
        match Msg::decode(&bytes).unwrap() {
            Msg::PeerInfo {
                pair_id: got,
                candidates,
            } => {
                assert_eq!(got, pair_id);
                assert_eq!(candidates, vec![public, local]);
            }
            other => panic!("expected peer info, got {other:?}"),
        }
        match next_msg(&mut p_rx) {
            Msg::PeerInfo { candidates, .. } => assert!(candidates.is_empty()),
            other => panic!("expected peer info, got {other:?}"),
        }
        // A reported pair holds no probe ids, and a late report settles nothing.
        assert!(srv.probes.lock().unwrap().is_empty());
        assert_eq!(srv.settle_probe(c_probe, vec![public]), None);
    }

    // Both parties reporting completes the pair before the deadline: each
    // side's `PeerInfo` carries the other's candidates, duplicate and late
    // reports are ignored, and the lapsed deadline sends nothing further.
    #[tokio::test(start_paused = true)]
    async fn pair_probe_completion_sends_info_before_deadline() {
        let srv = test_server();
        let (_p_tx, mut p_rx) =
            register_peer_client_with(&srv, "prov", Some(PROVIDES_EXIT), ActiveTransport::Udp);
        let (c_tx, mut c_rx) = register_peer_client_with(&srv, "c", Some(0), ActiveTransport::Udp);
        let (pair_id, c_probe, p_probe) = paired_udp_probes(&srv, &c_tx, &mut c_rx, &mut p_rx);

        let c_cand: Vec<SocketAddr> = vec![
            "198.51.100.1:1000".parse().unwrap(),
            "10.0.0.1:1000".parse().unwrap(),
        ];
        let p_cand: Vec<SocketAddr> = vec![
            "198.51.100.2:2000".parse().unwrap(),
            "10.0.0.2:2000".parse().unwrap(),
        ];
        assert_eq!(srv.settle_probe(c_probe, c_cand.clone()), None);
        assert_eq!(srv.settle_probe(p_probe, p_cand.clone()), Some(pair_id));
        srv.finish_pair(pair_id);

        match next_msg(&mut c_rx) {
            Msg::PeerInfo { candidates, .. } => assert_eq!(candidates, p_cand),
            other => panic!("expected peer info, got {other:?}"),
        }
        match next_msg(&mut p_rx) {
            Msg::PeerInfo { candidates, .. } => assert_eq!(candidates, c_cand),
            other => panic!("expected peer info, got {other:?}"),
        }
        assert!(srv.probes.lock().unwrap().is_empty());
        assert_eq!(srv.settle_probe(c_probe, c_cand), None);

        tokio::time::sleep(PAIR_PROBE_DEADLINE * 2).await;
        assert!(c_rx.try_recv().is_err());
        assert!(p_rx.try_recv().is_err());
    }

    // A tcp-transport party takes its `PeerProbe` as the pair notification
    // alone: the frame names the peer and the capability, its probe id is
    // mapped nowhere, and the party settles relay-only at once, so the
    // `PeerInfo` follows immediately with an empty candidate list.
    #[tokio::test]
    async fn tcp_transport_parties_settle_relay_only_immediately() {
        let srv = test_server();
        let (_p_tx, mut p_rx) = register_peer_client(&srv, "prov", Some(PROVIDES_EXIT));
        let (c_tx, mut c_rx) = register_peer_client(&srv, "c", Some(0));
        let (pair_id, status) = srv
            .peer_connect("c", &c_tx, &test_identity("prov"), PROVIDES_EXIT)
            .unwrap();
        assert_eq!(status, PeerStatus::Accepted);
        srv.start_pair_probes(pair_id);

        for (rx, peer) in [(&mut c_rx, "prov"), (&mut p_rx, "c")] {
            let probe_id = match next_msg(rx) {
                Msg::PeerProbe {
                    pair_id: got,
                    peer_id,
                    probe_id,
                    provides,
                    ..
                } => {
                    assert_eq!(got, pair_id);
                    assert_eq!(peer_id, test_identity(peer));
                    assert_eq!(provides, PROVIDES_EXIT);
                    probe_id
                }
                other => panic!("expected peer probe, got {other:?}"),
            };
            // The id is inert: nothing can be settled under it.
            assert_eq!(srv.settle_probe(probe_id, vec![]), None);
            match next_msg(rx) {
                Msg::PeerInfo {
                    pair_id: got,
                    candidates,
                } => {
                    assert_eq!(got, pair_id);
                    assert!(candidates.is_empty());
                }
                other => panic!("expected immediate peer info, got {other:?}"),
            }
        }
        assert!(srv.probes.lock().unwrap().is_empty());
    }

    // A punch outcome lands on the pair only when the reporting session owns
    // its registry slot and is a party to it. A stranger's report, one naming
    // an unknown pair, a repeat after the first, and one from a session a
    // reconnect superseded are all dropped.
    #[tokio::test]
    async fn peer_path_records_only_a_live_party() {
        let srv = test_server();
        let (p_tx, _p_rx) = register_peer_client(&srv, "prov", Some(PROVIDES_EXIT));
        let (c_tx, _c_rx) = register_peer_client(&srv, "c", Some(0));
        let (o_tx, _o_rx) = register_peer_client(&srv, "other", Some(0));
        let (pair_id, status) = srv
            .peer_connect("c", &c_tx, &test_identity("prov"), PROVIDES_EXIT)
            .unwrap();
        assert_eq!(status, PeerStatus::Accepted);

        // Both slots are still empty, so a stranger's report has somewhere to
        // land if the membership check regresses. A report for a pair id that
        // does not exist must return rather than panic.
        srv.peer_path("other", &o_tx, pair_id, PathStatus::Relay);
        srv.peer_path("c", &c_tx, pair_id + 1000, PathStatus::Relay);
        {
            let pairs = srv.pairs.lock().unwrap();
            let pair = pairs.get(&pair_id).unwrap();
            assert_eq!(pair.consumer.path, None);
            assert_eq!(pair.provider.path, None);
        }

        // Each party's own report lands, and the repeat that follows does not
        // rewrite it.
        srv.peer_path("c", &c_tx, pair_id, PathStatus::Direct);
        srv.peer_path("prov", &p_tx, pair_id, PathStatus::Relay);
        srv.peer_path("c", &c_tx, pair_id, PathStatus::Relay);
        {
            let pairs = srv.pairs.lock().unwrap();
            let pair = pairs.get(&pair_id).unwrap();
            assert_eq!(pair.consumer.path, Some(PathStatus::Direct));
            assert_eq!(pair.provider.path, Some(PathStatus::Relay));
        }

        // A reconnect under the same id swaps the registry entry, so the
        // stale session's report lands nowhere.
        srv.invalidate_pairs("c");
        let (new_tx, _new_rx) = register_peer_client(&srv, "c", Some(0));
        let (pair2, status) = srv
            .peer_connect("c", &new_tx, &test_identity("prov"), PROVIDES_EXIT)
            .unwrap();
        assert_eq!(status, PeerStatus::Accepted);
        srv.peer_path("c", &c_tx, pair2, PathStatus::Direct);
        assert_eq!(
            srv.pairs.lock().unwrap().get(&pair2).unwrap().consumer.path,
            None
        );
    }

    // The path a snapshot shows is the pair's, not a party's: a punched path
    // needs both reports, the relay is the server's own fact and outranks a
    // party still reporting direct, and anything short of that is pairing.
    #[tokio::test]
    async fn snapshot_pairs_settle_on_both_reports() {
        let srv = test_server();
        // Exit is exclusive, so the two pairs take a provider each.
        let (p_tx, _p_rx) = register_peer_client(&srv, "prov", Some(PROVIDES_EXIT));
        let (q_tx, _q_rx) = register_peer_client(&srv, "prov2", Some(PROVIDES_EXIT));
        let (c_tx, _c_rx) = register_peer_client(&srv, "c", Some(0));
        let (d_tx, _d_rx) = register_peer_client(&srv, "d", Some(0));
        let (punched, status) = srv
            .peer_connect("c", &c_tx, &test_identity("prov"), PROVIDES_EXIT)
            .unwrap();
        assert_eq!(status, PeerStatus::Accepted);
        let (relayed, status) = srv
            .peer_connect("d", &d_tx, &test_identity("prov2"), PROVIDES_EXIT)
            .unwrap();
        assert_eq!(status, PeerStatus::Accepted);
        let path = |consumer: &str| {
            srv.snapshot()
                .pairs
                .into_iter()
                .find(|p| p.consumer_id == consumer)
                .expect("pair in the snapshot")
                .path
        };

        // Neither party has reported yet.
        assert_eq!(path("c"), None);

        // One direct report says nothing about a path that carries traffic.
        srv.peer_path("c", &c_tx, punched, PathStatus::Direct);
        assert_eq!(path("c"), None);
        srv.peer_path("prov", &p_tx, punched, PathStatus::Direct);
        assert_eq!(path("c"), Some(PathStatus::Direct));

        // The relay the server opened outranks the direct report the other
        // party filed before it.
        srv.peer_path("d", &d_tx, relayed, PathStatus::Direct);
        srv.peer_path("prov2", &q_tx, relayed, PathStatus::Relay);
        assert_eq!(path("d"), Some(PathStatus::Relay));
    }

    // Probe state dies with the pair: invalidation drops the outstanding
    // probe ids, so a report for a dead pair settles nothing.
    #[tokio::test(start_paused = true)]
    async fn invalidate_pairs_clears_probe_state() {
        let srv = test_server();
        let (_p_tx, mut p_rx) =
            register_peer_client_with(&srv, "prov", Some(PROVIDES_EXIT), ActiveTransport::Udp);
        let (c_tx, mut c_rx) = register_peer_client_with(&srv, "c", Some(0), ActiveTransport::Udp);
        let (_pair_id, c_probe, _p_probe) = paired_udp_probes(&srv, &c_tx, &mut c_rx, &mut p_rx);

        assert_eq!(srv.invalidate_pairs("c").len(), 1);
        assert!(srv.probes.lock().unwrap().is_empty());
        assert_eq!(
            srv.settle_probe(c_probe, vec!["203.0.113.9:41641".parse().unwrap()]),
            None
        );
    }
}
