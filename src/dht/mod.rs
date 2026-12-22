//! Server discovery over the Mainline DHT. The server publishes its reachable
//! address as a signed, encrypted BEP44 mutable item; the client looks it up.
//! Both derive the signing key, salt, and sealing key from a shared discovery
//! credential, so there is no out-of-band key exchange. The discovery
//! credential is independent of the session secret: holding it locates the
//! server but does not authenticate a session, and the session secret alone
//! can neither publish nor read a record.

mod bencode;
mod bep44;
mod node;

use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use chacha20poly1305::aead::Aead;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use ed25519_dalek::SigningKey;
use tokio::time::{sleep, Duration, Instant};

use crate::Result;
use node::{Node, Seeds};

const REPUBLISH_INTERVAL: Duration = Duration::from_secs(600);
/// First delay after a publish that failed or that no node stored. It doubles up
/// to `RETRY_BACKOFF_MAX`, so a server that boots or changes address before its
/// network is up is announced soon after the network returns.
const RETRY_BACKOFF: Duration = Duration::from_secs(2);
const RETRY_BACKOFF_MAX: Duration = Duration::from_secs(60);
/// Gap between checks of the public address while a record is published. Clients
/// cannot find a server whose address changed until it publishes again.
const ADDRESS_CHECK_INTERVAL: Duration = Duration::from_secs(60);
/// A cached server address older than this is ignored, forcing a fresh DHT
/// resolve so a stale-but-accepting old IP cannot pin the client forever.
const CACHE_TTL: Duration = Duration::from_secs(6 * 3600);
const ADDR_VERSION: u8 = 0x02;

/// DHT identity derived from the discovery credential, shared by the publisher
/// and every resolver holding that credential.
pub struct Identity {
    signing: SigningKey,
    pubkey: [u8; 32],
    salt: Vec<u8>,
    addr_key: [u8; 32],
    target: [u8; 20],
}

impl Identity {
    pub fn derive(discovery: &str) -> Result<Self> {
        let discovery = crate::secret::normalize(discovery)?;
        let signing = SigningKey::from_bytes(&blake(b"zeronat-dht-ed25519-v2", &discovery));
        let pubkey = signing.verifying_key().to_bytes();
        let salt = blake(b"zeronat-dht-salt-v2", &discovery)[..20].to_vec();
        let addr_key = blake(b"zeronat-dht-addr-key-v2", &discovery);
        let target = bep44::target(&pubkey, Some(&salt));
        Ok(Identity {
            signing,
            pubkey,
            salt,
            addr_key,
            target,
        })
    }
}

fn blake(domain: &[u8], credential: &str) -> [u8; 32] {
    crate::hash::blake2s(&[domain, credential.as_bytes()])
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Strictly increasing BEP44 seq: never below `last + 1`, so a backward wall-clock
/// step can never lower the seq and make a republish un-storable under DHT CAS.
fn next_seq(now: i64, last: i64) -> i64 {
    now.max(last.saturating_add(1))
}

/// Seal `ip:port` into a BEP44 `v` value: `[nonce:8][ciphertext]`, the nonce
/// also serving as the AEAD counter.
fn seal_addr(key: &[u8; 32], ip: Ipv4Addr, port: u16, seq: i64) -> Vec<u8> {
    let mut pt = [0u8; 7];
    pt[0] = ADDR_VERSION;
    pt[1..5].copy_from_slice(&ip.octets());
    pt[5..7].copy_from_slice(&port.to_be_bytes());
    let nonce = seq as u64;
    let ct = ChaCha20Poly1305::new(key.into())
        .encrypt(&aead_nonce(nonce), pt.as_ref())
        .expect("chacha20poly1305 encrypt is infallible for valid sizes");
    let mut out = Vec::with_capacity(8 + ct.len());
    out.extend_from_slice(&nonce.to_be_bytes());
    out.extend_from_slice(&ct);
    out
}

fn open_addr(key: &[u8; 32], v: &[u8]) -> Option<(Ipv4Addr, u16)> {
    if v.len() < 8 + 16 {
        return None;
    }
    let nonce = u64::from_be_bytes(v[..8].try_into().ok()?);
    let pt = ChaCha20Poly1305::new(key.into())
        .decrypt(&aead_nonce(nonce), &v[8..])
        .ok()?;
    if pt.len() != 7 || pt[0] != ADDR_VERSION {
        return None;
    }
    let ip = Ipv4Addr::new(pt[1], pt[2], pt[3], pt[4]);
    let port = u16::from_be_bytes([pt[5], pt[6]]);
    Some((ip, port))
}

fn aead_nonce(n: u64) -> Nonce {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&n.to_le_bytes());
    Nonce::from(nonce)
}

/// The signed, sealed BEP44 record for `ip:port` at `seq`: the value bytes and
/// their signature under `id`'s key and salt.
fn sealed_record(id: &Identity, ip: Ipv4Addr, port: u16, seq: i64) -> (Vec<u8>, [u8; 64]) {
    let v = seal_addr(&id.addr_key, ip, port, seq);
    let sig = bep44::sign(&id.signing, Some(&id.salt), seq, &v);
    (v, sig)
}

/// The address carried by one looked-up value, if it is a record `id` accepts:
/// published under `id`'s public key, signed over `id`'s salt, and sealed with
/// `id`'s address key.
fn accept(id: &Identity, val: &node::Value) -> Option<SocketAddr> {
    if val.k != id.pubkey {
        return None;
    }
    if !bep44::verify(&val.k, Some(&id.salt), val.seq, &val.v, &val.sig) {
        return None;
    }
    let (ip, port) = open_addr(&id.addr_key, &val.v)?;
    Some(SocketAddr::new(IpAddr::V4(ip), port))
}

/// The accepted value with the highest seq; among equals, the first found.
fn newest(id: &Identity, values: &[node::Value]) -> Option<(i64, SocketAddr)> {
    let mut best: Option<(i64, SocketAddr)> = None;
    for val in values {
        if best.is_some_and(|(seq, _)| seq >= val.seq) {
            continue;
        }
        if let Some(addr) = accept(id, val) {
            best = Some((val.seq, addr));
        }
    }
    best
}

/// Resolve the server's current address from the DHT.
pub async fn resolve(id: &Identity) -> Result<SocketAddr> {
    let seeds = Seeds::mainline(state_dir().as_deref());
    let node = Node::new().await?;
    let values = node.lookup(id.target, &seeds).await?.values;
    newest(id, &values)
        .map(|(_, addr)| addr)
        .ok_or_else(|| "no valid DHT record found".into())
}

/// What one publish did.
struct Published {
    ip: Ipv4Addr,
    /// How many nodes stored the record.
    stored: usize,
    /// Nodes that answered the lookup, asked later for our public address.
    live: Vec<SocketAddrV4>,
}

/// Publishes one server's address under its DHT identity.
struct Announcer {
    id: Identity,
    /// The address to announce; unset announces the one the DHT sees us from.
    announce_ip: Option<Ipv4Addr>,
    port: u16,
    seeds: Seeds,
    seq_file: Option<PathBuf>,
}

impl Announcer {
    /// Publish the server address once. With `announce_ip` unset, the IP is the
    /// one the DHT reports seeing us from (BEP42).
    async fn publish(&self) -> Result<Published> {
        let id = &self.id;
        let node = Node::new().await?;
        let lookup = node.lookup(id.target, &self.seeds).await?;
        let ip = self
            .announce_ip
            .or(lookup.external_ip)
            .ok_or("could not determine external IP from the DHT; pass --announce-ip")?;
        // Nodes refuse a seq below the one they hold, and resolvers take the
        // highest. A host that boots with its clock behind and no persisted seq
        // still has to outrank the record it published before.
        let held = newest(id, &lookup.values).map_or(0, |(seq, _)| seq);
        let last = self.seq_file.as_deref().map_or(0, read_seq);
        let seq = next_seq(now_unix(), held.max(last));
        // Persist the seq before the put so a crash between persist and put still
        // leaves the next boot with a strictly higher seq, never a re-used one.
        if let Some(path) = &self.seq_file {
            write_seq(path, seq);
        }
        let (v, sig) = sealed_record(id, ip, self.port, seq);
        let stored = node
            .put(&id.pubkey, Some(&id.salt), seq, &v, &sig, &lookup.storers)
            .await;
        Ok(Published {
            ip,
            stored,
            live: lookup.live,
        })
    }

    /// Republish forever: every `REPUBLISH_INTERVAL`, as soon as the public
    /// address changes, and on a growing backoff while publishing fails.
    async fn run(&self) {
        let mut backoff = RETRY_BACKOFF;
        loop {
            match self.publish().await {
                Ok(done) => {
                    crate::elog!(
                        "dht: announced {}:{} to {} nodes",
                        done.ip,
                        self.port,
                        done.stored
                    );
                    if done.stored > 0 {
                        backoff = RETRY_BACKOFF;
                        self.until_due(&done).await;
                        continue;
                    }
                }
                Err(e) => crate::elog!("dht: announce failed: {e}"),
            }
            sleep(backoff).await;
            backoff = (backoff * 2).min(RETRY_BACKOFF_MAX);
        }
    }

    /// Wait until the record `done` published is due again: a full interval, or
    /// less when the DHT sees us from another address.
    async fn until_due(&self, done: &Published) {
        if self.announce_ip.is_some() {
            return sleep(REPUBLISH_INTERVAL).await;
        }
        let due = Instant::now() + REPUBLISH_INTERVAL;
        loop {
            sleep(ADDRESS_CHECK_INTERVAL).await;
            if Instant::now() >= due {
                return;
            }
            // A new socket each time: one opened before the change can stay
            // mapped to the old address by a NAT in front of this host.
            let Ok(node) = Node::new().await else {
                continue;
            };
            if let Some(ip) = node.external_ip(&done.live).await {
                if ip != done.ip {
                    crate::elog!("dht: public address changed from {} to {ip}", done.ip);
                    return;
                }
            }
        }
    }
}

/// Keep the server address published for as long as the server runs.
pub async fn announce_loop(discovery: &str, announce_ip: Option<Ipv4Addr>, port: u16) {
    let id = match Identity::derive(discovery) {
        Ok(id) => id,
        Err(e) => {
            crate::elog!("dht: invalid discovery credential: {e}");
            return;
        }
    };
    let dir = state_dir();
    let announcer = Announcer {
        announce_ip,
        port,
        seeds: Seeds::mainline(dir.as_deref()),
        seq_file: dir.map(|d| seq_file(&d, &id)),
        id,
    };
    announcer.run().await;
}

fn cache_dir() -> Option<PathBuf> {
    // A service manager that provisions a persistent, writable state directory wins:
    // systemd exports STATE_DIRECTORY when the unit declares `StateDirectory=`. A
    // daemon runs with no HOME/XDG_CACHE_HOME, so without this the cache silently has
    // nowhere to live and every reconnect re-resolves. The value may be a
    // colon-separated list; take the first entry.
    if let Ok(x) = std::env::var("STATE_DIRECTORY") {
        if let Some(first) = x.split(':').find(|s| !s.is_empty()) {
            return Some(PathBuf::from(first));
        }
    }
    if let Ok(x) = std::env::var("XDG_CACHE_HOME") {
        if !x.is_empty() {
            return Some(PathBuf::from(x));
        }
    }
    #[cfg(windows)]
    if let Ok(x) = std::env::var("LOCALAPPDATA") {
        if !x.is_empty() {
            return Some(PathBuf::from(x));
        }
    }
    #[cfg(not(windows))]
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() {
            return Some(PathBuf::from(home).join(".cache"));
        }
    }
    None
}

/// The directory every DHT file lives in.
fn state_dir() -> Option<PathBuf> {
    Some(cache_dir()?.join("zeronat"))
}

fn cache_file(id: &Identity) -> Option<PathBuf> {
    Some(state_dir()?.join(crate::secret::hex(&id.target)))
}

/// Per-identity seq counter, stored alongside the address cache.
fn seq_file(dir: &Path, id: &Identity) -> PathBuf {
    dir.join(crate::secret::hex(&id.target))
        .with_extension("seq")
}

/// Last persisted seq, or 0 if the file is missing or corrupt.
fn read_seq(path: &Path) -> i64 {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0)
}

fn write_seq(path: &Path, seq: i64) {
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::write(path, seq.to_string());
}

/// Last-known server address, if cached and fresh. Lets a reconnect skip the DHT.
/// An entry older than `CACHE_TTL` is treated as a miss so a stale-but-accepting
/// old IP cannot keep the client off the DHT forever.
pub fn read_cache(id: &Identity) -> Option<SocketAddr> {
    let path = cache_file(id)?;
    let fresh = std::fs::metadata(&path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok())
        .map(|age| age < CACHE_TTL)
        .unwrap_or(false);
    if !fresh {
        return None;
    }
    let s = std::fs::read_to_string(path).ok()?;
    s.trim().parse().ok()
}

pub fn write_cache(id: &Identity, addr: SocketAddr) {
    let Some(path) = cache_file(id) else {
        return;
    };
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::write(path, addr.to_string());
}

/// Drop the cached address so the next resolve consults the DHT. Called after a
/// cached address fails to connect, e.g. because the server's IP changed.
pub fn clear_cache(id: &Identity) {
    if let Some(path) = cache_file(id) {
        let _ = std::fs::remove_file(path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_is_deterministic() {
        let a = Identity::derive(&"a".repeat(64)).unwrap();
        let b = Identity::derive(&"a".repeat(64)).unwrap();
        let c = Identity::derive(&"b".repeat(64)).unwrap();
        assert_eq!(a.pubkey, b.pubkey);
        assert_eq!(a.target, b.target);
        assert_eq!(a.salt, b.salt);
        assert_ne!(a.pubkey, c.pubkey);
        assert_ne!(a.target, c.target);
    }

    #[test]
    fn seal_open_roundtrip() {
        let id = Identity::derive(&"a".repeat(64)).unwrap();
        let ip = Ipv4Addr::new(203, 0, 113, 7);
        let v = seal_addr(&id.addr_key, ip, 2222, 1700000000);
        assert_eq!(open_addr(&id.addr_key, &v), Some((ip, 2222)));
    }

    #[test]
    fn open_rejects_wrong_key() {
        let a = Identity::derive(&"a".repeat(64)).unwrap();
        let b = Identity::derive(&"b".repeat(64)).unwrap();
        let v = seal_addr(&a.addr_key, Ipv4Addr::LOCALHOST, 1, 5);
        assert_eq!(open_addr(&b.addr_key, &v), None);
    }

    #[test]
    fn identity_rejects_invalid_discovery_credentials() {
        assert!(Identity::derive("short").is_err());
        assert!(Identity::derive(&"g".repeat(64)).is_err());
        assert!(Identity::derive(&"a".repeat(64)).is_ok());
    }

    // The record path each side runs, minus the network: the publisher builds
    // its value through `sealed_record` and a resolver admits looked-up values
    // through `accept`, exactly as `publish` and `resolve` do.
    #[test]
    fn session_secret_cannot_publish_or_resolve_a_discovery_record() {
        let discovery = "a".repeat(64);
        let session = "b".repeat(64);
        let server = Identity::derive(&discovery).unwrap();
        let session_holder = Identity::derive(&session).unwrap();
        let ip = Ipv4Addr::new(203, 0, 113, 7);
        let seq = 1_700_000_000;

        // The record published under the discovery credential resolves for a
        // holder of that credential and for no one keyed by the session secret.
        let (v, sig) = sealed_record(&server, ip, 2222, seq);
        let published = node::Value {
            k: server.pubkey,
            seq,
            v,
            sig,
        };
        assert_eq!(
            accept(&server, &published),
            Some(SocketAddr::new(IpAddr::V4(ip), 2222))
        );
        assert_eq!(accept(&session_holder, &published), None);

        // A record built from the session secret is not accepted by the
        // discovery side, even when stamped with the discovery public key.
        let (v, sig) = sealed_record(&session_holder, ip, 2222, seq);
        assert_eq!(
            accept(
                &server,
                &node::Value {
                    k: session_holder.pubkey,
                    seq,
                    v: v.clone(),
                    sig,
                }
            ),
            None
        );
        assert_eq!(
            accept(
                &server,
                &node::Value {
                    k: server.pubkey,
                    seq,
                    v,
                    sig,
                }
            ),
            None
        );

        // The two credentials do not even address the same DHT slot.
        assert_ne!(server.target, session_holder.target);
    }

    #[test]
    fn next_seq_is_strictly_monotonic_under_backward_clock() {
        // Forward clock: seq tracks wall time.
        assert_eq!(next_seq(1000, 0), 1000);
        assert_eq!(next_seq(1001, 1000), 1001);
        // Clock steps backward: seq still advances past the last value.
        assert_eq!(next_seq(500, 1001), 1002);
        assert_eq!(next_seq(0, 1002), 1003);
        // Replay a descending clock from a high last seq; seq only ever climbs.
        let mut last = 1003;
        for now in [900, 800, 0, 42, 1] {
            let s = next_seq(now, last);
            assert!(s > last, "seq {s} must exceed last {last}");
            last = s;
        }
    }

    #[test]
    fn seq_file_roundtrip_defaults_to_zero() {
        let dir = std::env::temp_dir().join(format!("zeronat-seq-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("seq");
        // Missing file reads as 0.
        let _ = std::fs::remove_file(&path);
        assert_eq!(read_seq(&path), 0);
        write_seq(&path, 7);
        assert_eq!(read_seq(&path), 7);
        // Corrupt content reads as 0.
        std::fs::write(&path, "not-a-number").unwrap();
        assert_eq!(read_seq(&path), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// What every node of a fake DHT on loopback shares: the address it reports
    /// callers from, whether it answers at all, and the record it stores.
    struct FakeDht {
        sees: Ipv4Addr,
        online: bool,
        record: Option<node::Value>,
    }

    type Shared = std::sync::Arc<std::sync::Mutex<FakeDht>>;

    const OLD: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);
    const NEW: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 9);

    /// The reply to one query. A put below the stored seq is refused, as BEP44
    /// has nodes do.
    fn fake_reply(dht: &Shared, node_id: u8, query: &[u8]) -> Option<Vec<u8>> {
        use bencode::{decode, insert, Ben, Dict};

        let mut dht = dht.lock().unwrap();
        if !dht.online {
            return None;
        }
        let msg = decode(query)?;
        let field = |d: &Ben, k: &[u8]| Some(d.get(k)?.bytes()?.to_vec());
        let mut r = Dict::new();
        insert(&mut r, b"id", Ben::Bytes(vec![node_id; 20]));
        let mut refused = false;
        match msg.get(b"q")?.bytes()? {
            b"get" => {
                insert(&mut r, b"token", Ben::Bytes(b"tok".to_vec()));
                if let Some(rec) = &dht.record {
                    insert(&mut r, b"k", Ben::Bytes(rec.k.to_vec()));
                    insert(&mut r, b"seq", Ben::Int(rec.seq));
                    insert(&mut r, b"sig", Ben::Bytes(rec.sig.to_vec()));
                    insert(&mut r, b"v", Ben::Bytes(rec.v.clone()));
                }
            }
            b"put" => {
                let a = msg.get(b"a")?;
                let seq = a.get(b"seq")?.int()?;
                refused = dht.record.as_ref().is_some_and(|rec| seq < rec.seq);
                if !refused {
                    dht.record = Some(node::Value {
                        k: field(a, b"k")?.try_into().ok()?,
                        seq,
                        v: field(a, b"v")?,
                        sig: field(a, b"sig")?.try_into().ok()?,
                    });
                }
            }
            _ => {}
        }
        let mut d = Dict::new();
        let mut ip = dht.sees.octets().to_vec();
        ip.extend_from_slice(&6881u16.to_be_bytes());
        insert(&mut d, b"ip", Ben::Bytes(ip));
        insert(&mut d, b"t", Ben::Bytes(field(&msg, b"t")?));
        if refused {
            let e = vec![Ben::Int(302), Ben::Bytes(b"seq too low".to_vec())];
            insert(&mut d, b"e", Ben::List(e));
            insert(&mut d, b"y", Ben::Bytes(b"e".to_vec()));
        } else {
            insert(&mut d, b"r", Ben::Dict(r));
            insert(&mut d, b"y", Ben::Bytes(b"r".to_vec()));
        }
        Some(Ben::Dict(d).encode())
    }

    /// Start a two-node fake DHT and an announcer that bootstraps from it.
    async fn fake_dht() -> (Shared, Announcer) {
        let dht: Shared = std::sync::Arc::new(std::sync::Mutex::new(FakeDht {
            sees: OLD,
            online: true,
            record: None,
        }));
        let mut routers = Vec::new();
        for node_id in [1u8, 2] {
            let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            routers.push(sock.local_addr().unwrap().to_string());
            let dht = dht.clone();
            crate::spawn(async move {
                let mut buf = [0u8; 2048];
                while let Ok((n, from)) = sock.recv_from(&mut buf).await {
                    if let Some(reply) = fake_reply(&dht, node_id, &buf[..n]) {
                        sock.send_to(&reply, from).await.unwrap();
                    }
                }
            });
        }
        let announcer = Announcer {
            id: Identity::derive(&"a".repeat(64)).unwrap(),
            announce_ip: None,
            port: 2222,
            seeds: Seeds {
                routers,
                cache: None,
            },
            seq_file: None,
        };
        (dht, announcer)
    }

    /// The address a client would resolve from the stored record.
    fn stored_ip(dht: &Shared) -> Option<IpAddr> {
        let id = Identity::derive(&"a".repeat(64)).unwrap();
        let dht = dht.lock().unwrap();
        accept(&id, dht.record.as_ref()?).map(|a| a.ip())
    }

    /// How long until the stored record names `ip`, up to `limit`.
    async fn until_stored(dht: &Shared, ip: Ipv4Addr, limit: Duration) -> Duration {
        let start = Instant::now();
        while stored_ip(dht) != Some(IpAddr::V4(ip)) {
            assert!(
                start.elapsed() < limit,
                "{ip} not published within {limit:?}"
            );
            sleep(Duration::from_secs(1)).await;
        }
        start.elapsed()
    }

    #[tokio::test(start_paused = true)]
    async fn changed_address_is_published_before_the_next_interval() {
        let (dht, announcer) = fake_dht().await;
        let task = crate::spawn(async move { announcer.run().await });
        until_stored(&dht, OLD, Duration::from_secs(30)).await;

        dht.lock().unwrap().sees = NEW;
        until_stored(&dht, NEW, ADDRESS_CHECK_INTERVAL * 2).await;
        task.abort();
    }

    // The WAN drops for longer than a republish interval and returns with
    // another address, so the announce in between fails after earlier ones
    // succeeded.
    #[tokio::test(start_paused = true)]
    async fn address_changed_across_an_outage_is_published_soon_after_it_ends() {
        let (dht, announcer) = fake_dht().await;
        let task = crate::spawn(async move { announcer.run().await });
        until_stored(&dht, OLD, Duration::from_secs(30)).await;

        dht.lock().unwrap().online = false;
        sleep(REPUBLISH_INTERVAL + Duration::from_secs(90)).await;
        {
            let mut dht = dht.lock().unwrap();
            dht.online = true;
            dht.sees = NEW;
        }
        until_stored(&dht, NEW, RETRY_BACKOFF_MAX * 2).await;
        task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn unchanged_address_is_not_republished_early() {
        let (dht, announcer) = fake_dht().await;
        let task = crate::spawn(async move { announcer.run().await });
        until_stored(&dht, OLD, Duration::from_secs(30)).await;

        dht.lock().unwrap().record = None;
        let waited = until_stored(&dht, OLD, REPUBLISH_INTERVAL * 2).await;
        assert!(waited > REPUBLISH_INTERVAL - ADDRESS_CHECK_INTERVAL);
        task.abort();
    }

    // A host that boots with its clock behind and no seq on disk publishes over
    // a record from before the reboot, whose seq is ahead of that clock.
    #[tokio::test(start_paused = true)]
    async fn publish_outranks_a_record_ahead_of_the_clock() {
        let (dht, announcer) = fake_dht().await;
        let ahead = now_unix() + 18 * 24 * 3600;
        let (v, sig) = sealed_record(&announcer.id, OLD, 2222, ahead);
        {
            let mut dht = dht.lock().unwrap();
            dht.sees = NEW;
            dht.record = Some(node::Value {
                k: announcer.id.pubkey,
                seq: ahead,
                v,
                sig,
            });
        }

        let done = announcer.publish().await.unwrap();
        assert_eq!((done.ip, done.stored), (NEW, 2));
        assert_eq!(stored_ip(&dht), Some(IpAddr::V4(NEW)));
        assert_eq!(dht.lock().unwrap().record.as_ref().unwrap().seq, ahead + 1);
    }

    #[tokio::test(start_paused = true)]
    async fn offline_lookup_keeps_the_saved_nodes() {
        let (dht, mut announcer) = fake_dht().await;
        let dir = std::env::temp_dir().join(format!("zeronat-nodes-{}", std::process::id()));
        let cache = dir.join("dht-nodes");
        announcer.seeds.cache = Some(cache.clone());
        announcer.publish().await.unwrap();
        let saved = std::fs::read(&cache).unwrap();
        assert_eq!(saved.len(), 2 * 6);

        dht.lock().unwrap().online = false;
        assert!(announcer.publish().await.is_err());
        assert_eq!(std::fs::read(&cache).unwrap(), saved);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // One node naming another address is not a change; it takes two.
    #[tokio::test(start_paused = true)]
    async fn external_ip_needs_two_matching_votes() {
        let (dht, announcer) = fake_dht().await;
        let nodes: Vec<SocketAddrV4> = announcer
            .seeds
            .routers
            .iter()
            .map(|a| a.parse().unwrap())
            .collect();
        let node = Node::new().await.unwrap();
        assert_eq!(node.external_ip(&nodes[..1]).await, None);
        assert_eq!(node.external_ip(&nodes).await, Some(OLD));
        dht.lock().unwrap().online = false;
        assert_eq!(node.external_ip(&nodes).await, None);
    }
}
