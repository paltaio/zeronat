//! One zeronat L2 bridge channel to the server, carried over UDP/KCP. Every
//! PPPoE session in this process shares this single channel; the server learns
//! all of their MACs on the one port and bridges them to the real PPPoE segment.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use tokio::net::UdpSocket;
use tokio::sync::Notify;

use zeronat::dgram::{DgramRx, DgramTx};
use zeronat::kcp::{
    route, session as kcp_session, Session, BRIDGE_CONV, BRIDGE_ID, CLASS_KCP, CLASS_SETUP,
};
use zeronat::noise::{
    client_handshake_remote, client_handshake_stateless_claim, derive_psk, AuthRole,
};
use zeronat::proto::Msg;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// Gap between control-channel Pings while the server answers them.
const PING_INTERVAL: Duration = Duration::from_secs(10);

/// Where the server lives: a fixed address, or a DHT identity resolved at dial
/// time (and re-resolved on reconnect). The DHT identity is derived from the
/// discovery credential the server announces under, never from the session
/// secret.
pub enum Target {
    Host(SocketAddr),
    Dht {
        id: Box<zeronat::dht::Identity>,
        /// The address last logged, so a retry against the same one is silent.
        logged: Option<SocketAddr>,
    },
}

impl Target {
    pub fn new(host: Option<&str>, dht: bool, discovery: Option<&str>) -> Result<Target> {
        if dht {
            let discovery = discovery.context("ZN_DISCOVERY_SECRET env is required with --dht")?;
            Ok(Target::Dht {
                id: Box::new(
                    zeronat::dht::Identity::derive(discovery)
                        .map_err(|e| anyhow!("invalid ZN_DISCOVERY_SECRET: {e}"))?,
                ),
                logged: None,
            })
        } else {
            let h = host.context("--host IP:PORT or --dht is required")?;
            Ok(Target::Host(h.parse().with_context(|| {
                format!("--host must be ip:port, got {h}")
            })?))
        }
    }

    /// Resolve to a concrete address, using the DHT cache when present.
    pub async fn resolve(&mut self) -> Result<SocketAddr> {
        match self {
            Target::Host(a) => Ok(*a),
            Target::Dht { id, logged } => {
                let addr = match zeronat::dht::read_cache(id) {
                    Some(a) => a,
                    None => {
                        let a = zeronat::dht::resolve(id)
                            .await
                            .map_err(|e| anyhow!("dht resolve: {e}"))?;
                        zeronat::dht::write_cache(id, a);
                        a
                    }
                };
                if logged.replace(addr) != Some(addr) {
                    eprintln!("znpppoe: server address from dht: {addr}");
                }
                Ok(addr)
            }
        }
    }

    /// Drop a stale cached address so the next `resolve` re-queries the DHT.
    pub fn invalidate(&self) {
        if let Target::Dht { id, .. } = self {
            zeronat::dht::clear_cache(id);
        }
    }
}

/// The frame send/receive ends of the bridge plus the handles that must outlive
/// them.
pub struct Bridge {
    pub tx: DgramTx,
    pub rx: DgramRx,
    pub cancel: Arc<Notify>,
    pub hold: BridgeHold,
}

/// What the send and receive ends need alive under them: the control session,
/// KCP session, conv registration guard, and UDP receive pump.
pub struct BridgeHold {
    _sess: Arc<Session>,
    _guard: zeronat::kcp::ConvGuard,
    _pump: AbortOnDrop,
    _control: AbortOnDrop,
}

/// Aborts its task when dropped. Ties a task's lifetime to the scope that owns
/// this guard, so no error path can strand it (and whatever it holds open) as a
/// detached task.
pub struct AbortOnDrop(pub tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Dial `addr`, establish the bridge setup conv, run the stateless Noise
/// handshake, and return the bridge ready to carry L2 frames. `client_id` is
/// announced so the server's fleet view names the port.
pub async fn connect(addr: SocketAddr, credential: &str, client_id: &str) -> Result<Bridge> {
    let socket = Arc::new(
        UdpSocket::bind("0.0.0.0:0")
            .await
            .context("bind udp socket")?,
    );
    socket.connect(addr).await.context("connect udp socket")?;
    zeronat::admission::admit(&socket, addr)
        .await
        .map_err(|e| anyhow!("udp source admission failed: {e}"))?;

    let sess = kcp_session(socket.clone(), addr, 1);

    let cancel = Arc::new(Notify::new());
    let pump = AbortOnDrop({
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
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                }
            }
        })
    });

    let credential_psk = derive_psk(credential);
    let (_control_conv, control_stream) = sess.open_conv(CLASS_KCP);
    let (mut control_r, mut control_w) = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        client_handshake_remote(control_stream, &credential_psk, AuthRole::Client),
    )
    .await
    .context("client authorization handshake timed out")?
    .map_err(|e| anyhow::anyhow!("client authorization handshake failed: {e}"))?;
    control_w
        .send(
            &Msg::ClientHello {
                version: zeronat::identity::PROTO_VERSION,
                client_id: client_id.to_string(),
            }
            .encode(),
        )
        .await
        .map_err(|e| anyhow!("send client authorization: {e}"))?;
    let frame = tokio::time::timeout(HANDSHAKE_TIMEOUT, control_r.recv())
        .await
        .context("client authorization timed out")?
        .map_err(|e| anyhow!("read client authorization: {e}"))?;
    let bridge_capability = match Msg::decode(frame).map_err(|e| anyhow!(e.to_string()))? {
        Msg::ClientHelloAck {
            bridge_capability, ..
        } => bridge_capability,
        Msg::ClientHelloRefuse => return Err(anyhow!(zeronat::client::CredentialInUse)),
        _ => return Err(anyhow!("server did not authorize the bridge client")),
    };
    let control = AbortOnDrop(crate::spawn({
        let cancel = cancel.clone();
        async move {
            zeronat::client::hold_control(control_r, control_w, PING_INTERVAL).await;
            eprintln!("znpppoe: the server stopped answering on the control channel");
            cancel.notify_one();
        }
    }));

    let stream = sess.open_conv_with(CLASS_SETUP, BRIDGE_CONV);
    let noise = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        client_handshake_stateless_claim(stream, &credential_psk, BRIDGE_ID, &bridge_capability),
    )
    .await
    .context("bridge handshake timed out")?
    .map_err(|e| anyhow::anyhow!("bridge handshake failed: {e}"))?;

    let noise = Arc::new(noise);
    let (inbound, guard) = sess.register_dgram(BRIDGE_CONV);
    let tx = DgramTx::new(sess.send_tx(), BRIDGE_CONV, noise.clone());
    let rx = DgramRx::new(inbound, noise);

    Ok(Bridge {
        tx,
        rx,
        cancel,
        hold: BridgeHold {
            _sess: sess,
            _guard: guard,
            _pump: pump,
            _control: control,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A dial whose handshake times out must not strand any task: the pump
    /// guard aborts on the error return, the conv driver exits at its idle
    /// backstop, and the socket-writer follows once every sender is gone. The
    /// socket is held only by those tasks, so no surviving task means the fd
    /// is released too.
    #[tokio::test(start_paused = true)]
    async fn handshake_timeout_leaves_no_tasks_behind() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let metrics = tokio::runtime::Handle::current().metrics();
        let baseline = metrics.num_alive_tasks();

        assert!(connect(addr, "credential", "test").await.is_err());

        for _ in 0..200 {
            tokio::time::advance(Duration::from_secs(2)).await;
            tokio::task::yield_now().await;
            if metrics.num_alive_tasks() <= baseline {
                break;
            }
        }
        assert_eq!(metrics.num_alive_tasks(), baseline);
    }
}
