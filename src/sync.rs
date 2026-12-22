//! Type-erased wrappers over `tokio::sync::{oneshot, mpsc}` for cold control
//! and handover channels.
//!
//! Each distinct payload type `T` on a raw tokio channel monomorphizes its own
//! channel state machine, list nodes, and drop glue (~1-2 KB per type on MIPS).
//! Routing infrequent setup/control channels through a single
//! `Box<dyn Any + Send>` instantiation keeps hot packet lanes untouched while
//! collapsing cold channel code size.

use std::any::Any;
use std::future::Future;
use std::io;
use std::marker::PhantomData;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot};

/// Unspecified IPv4 ephemeral socket address (`0.0.0.0:0`). Passing a concrete
/// `SocketAddr` to `UdpSocket::bind` avoids monomorphizing `ToSocketAddrs` for
/// `&str`.
pub(crate) const UNSPECIFIED_V4: SocketAddr = SocketAddr::V4(std::net::SocketAddrV4::new(
    std::net::Ipv4Addr::UNSPECIFIED,
    0,
));

/// Connect a TCP stream to `addr` (`ip:port` or `host:port`) while keeping only
/// `TcpStream::connect::<SocketAddr>` monomorphized across the crate.
#[inline(never)]
pub(crate) async fn connect_tcp_str(addr: &str) -> io::Result<TcpStream> {
    if let Ok(sa) = addr.parse::<SocketAddr>() {
        return TcpStream::connect(sa).await;
    }
    let mut last = None;
    for sa in tokio::net::lookup_host(addr).await? {
        match TcpStream::connect(sa).await {
            Ok(s) => return Ok(s),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| {
        crate::secret::io_error(io::ErrorKind::InvalidInput, "could not resolve address")
    }))
}

/// Connect an already-bound UDP socket to `addr` (`ip:port` or `host:port`)
/// without monomorphizing `UdpSocket::connect::<&str>`.
#[inline(never)]
pub(crate) async fn connect_udp_str(sock: &UdpSocket, addr: &str) -> io::Result<()> {
    if let Ok(sa) = addr.parse::<SocketAddr>() {
        return sock.connect(sa).await;
    }
    let mut last = None;
    for sa in tokio::net::lookup_host(addr).await? {
        match sock.connect(sa).await {
            Ok(()) => return Ok(()),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| {
        crate::secret::io_error(io::ErrorKind::InvalidInput, "could not resolve address")
    }))
}

type Erased = Box<dyn Any + Send>;

pub(crate) struct OneshotTx<T>(oneshot::Sender<Erased>, PhantomData<fn(T)>);
pub(crate) struct OneshotRx<T>(oneshot::Receiver<Erased>, PhantomData<fn() -> T>);

#[inline(never)]
fn raw_oneshot() -> (oneshot::Sender<Erased>, oneshot::Receiver<Erased>) {
    oneshot::channel()
}

pub(crate) fn oneshot_channel<T: Send + 'static>() -> (OneshotTx<T>, OneshotRx<T>) {
    let (tx, rx) = raw_oneshot();
    (OneshotTx(tx, PhantomData), OneshotRx(rx, PhantomData))
}

impl<T: Send + 'static> OneshotTx<T> {
    pub(crate) fn send(self, value: T) -> Result<(), T> {
        self.0
            .send(Box::new(value))
            .map_err(|b| *b.downcast::<T>().expect("oneshot payload type mismatch"))
    }
}

impl<T: Send + 'static> Future for OneshotRx<T> {
    type Output = Result<T, oneshot::error::RecvError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.0)
            .poll(cx)
            .map(|r| r.map(|b| *b.downcast::<T>().expect("oneshot payload type mismatch")))
    }
}

pub(crate) struct BoxTx<T>(mpsc::Sender<Erased>, PhantomData<fn(T)>);
pub(crate) struct BoxRx<T>(mpsc::Receiver<Erased>, PhantomData<fn() -> T>);

impl<T> Clone for BoxTx<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone(), PhantomData)
    }
}

#[inline(never)]
fn raw_mpsc(cap: usize) -> (mpsc::Sender<Erased>, mpsc::Receiver<Erased>) {
    mpsc::channel(cap)
}

pub(crate) fn mpsc_channel<T: Send + 'static>(cap: usize) -> (BoxTx<T>, BoxRx<T>) {
    let (tx, rx) = raw_mpsc(cap);
    (BoxTx(tx, PhantomData), BoxRx(rx, PhantomData))
}

impl<T: Send + 'static> BoxTx<T> {
    pub(crate) async fn send(&self, value: T) -> Result<(), mpsc::error::SendError<T>> {
        self.0
            .send(Box::new(value))
            .await
            .map_err(|e| mpsc::error::SendError(*e.0.downcast::<T>().expect("mpsc type mismatch")))
    }

    #[allow(dead_code)]
    pub(crate) fn try_send(&self, value: T) -> Result<(), mpsc::error::TrySendError<T>> {
        self.0.try_send(Box::new(value)).map_err(|e| match e {
            mpsc::error::TrySendError::Full(b) => {
                mpsc::error::TrySendError::Full(*b.downcast::<T>().expect("mpsc type mismatch"))
            }
            mpsc::error::TrySendError::Closed(b) => {
                mpsc::error::TrySendError::Closed(*b.downcast::<T>().expect("mpsc type mismatch"))
            }
        })
    }
}

impl<T: Send + 'static> BoxRx<T> {
    pub(crate) async fn recv(&mut self) -> Option<T> {
        self.0
            .recv()
            .await
            .map(|b| *b.downcast::<T>().expect("mpsc type mismatch"))
    }
}

#[inline(never)]
fn raw_spawn_blocking(f: Box<dyn FnOnce() -> Erased + Send>) -> tokio::task::JoinHandle<Erased> {
    tokio::task::spawn_blocking(f)
}

/// Run a blocking closure on tokio's blocking pool through a single erased
/// `BlockingTask` instantiation instead of monomorphizing one per closure type.
pub(crate) async fn spawn_blocking<T: Send + 'static>(
    f: impl FnOnce() -> T + Send + 'static,
) -> Result<T, tokio::task::JoinError> {
    let any = raw_spawn_blocking(Box::new(move || Box::new(f()) as Erased)).await?;
    Ok(*any
        .downcast::<T>()
        .expect("spawn_blocking return type mismatch"))
}
