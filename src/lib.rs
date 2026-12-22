/// Concrete error type used across `zeronat`. Keeping a single thin boxed type
/// avoids per-error vtables, fat-pointer `Result` bloat, and `<str as Debug>`
/// Unicode escaping tables.
pub struct Error(Box<ErrorInner>);

enum ErrorInner {
    Msg(Box<str>),
    Static(&'static str),
    Io(std::io::Error),
    Cancelled,
    CredentialInUse(crate::client::CredentialInUse),
}

impl Error {
    #[cold]
    #[inline(never)]
    fn boxed(inner: ErrorInner) -> Self {
        Self(Box::new(inner))
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn cancelled() -> Self {
        Self::boxed(ErrorInner::Cancelled)
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        matches!(*self.0, ErrorInner::Cancelled)
    }

    pub fn is<T: 'static>(&self) -> bool {
        self.downcast_ref::<T>().is_some()
    }

    pub fn downcast_ref<T: 'static>(&self) -> Option<&T> {
        match &*self.0 {
            ErrorInner::Io(e) => (e as &dyn std::any::Any).downcast_ref::<T>(),
            ErrorInner::CredentialInUse(e) => (e as &dyn std::any::Any).downcast_ref::<T>(),
            _ => None,
        }
    }

    pub fn downcast<T: 'static>(self) -> std::result::Result<Box<T>, Self> {
        if std::any::TypeId::of::<T>() == std::any::TypeId::of::<std::io::Error>() {
            if let ErrorInner::Io(e) = *self.0 {
                let any: Box<dyn std::any::Any> = Box::new(e);
                return Ok(any.downcast::<T>().expect("TypeId matched io::Error"));
            }
        }
        Err(self)
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &*self.0 {
            ErrorInner::Msg(s) => f.write_str(s),
            ErrorInner::Static(s) => f.write_str(s),
            ErrorInner::Io(e) => std::fmt::Display::fmt(e, f),
            ErrorInner::Cancelled => f.write_str("server startup cancelled"),
            ErrorInner::CredentialInUse(e) => std::fmt::Display::fmt(e, f),
        }
    }
}

impl std::fmt::Debug for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

impl std::error::Error for Error {}

impl From<String> for Error {
    #[cold]
    #[inline(never)]
    fn from(s: String) -> Self {
        Self::boxed(ErrorInner::Msg(s.into_boxed_str()))
    }
}

impl From<&'static str> for Error {
    #[cold]
    #[inline(never)]
    fn from(s: &'static str) -> Self {
        Self::boxed(ErrorInner::Static(s))
    }
}

impl From<std::io::Error> for Error {
    #[cold]
    #[inline(never)]
    fn from(e: std::io::Error) -> Self {
        Self::boxed(ErrorInner::Io(e))
    }
}

impl From<std::fs::TryLockError> for Error {
    #[cold]
    #[inline(never)]
    fn from(e: std::fs::TryLockError) -> Self {
        match e {
            std::fs::TryLockError::WouldBlock => Self::from("file is already locked"),
            std::fs::TryLockError::Error(io) => Self::from(io),
        }
    }
}

macro_rules! impl_from_display {
    ($($ty:ty),* $(,)?) => {
        $(
            impl From<$ty> for Error {
                #[cold]
                #[inline(never)]
                fn from(e: $ty) -> Self {
                    Self::from(e.to_string())
                }
            }
        )*
    };
}

impl_from_display!(
    std::net::AddrParseError,
    std::num::ParseIntError,
    std::num::TryFromIntError,
    std::str::Utf8Error,
    std::string::FromUtf8Error,
    std::env::VarError,
    std::ffi::NulError,
    tokio::sync::AcquireError,
    tokio::sync::oneshot::error::RecvError,
    tokio::task::JoinError,
    tokio::time::error::Elapsed,
    zeronat_secret::FormatError,
    crate::pppoe::Error,
);

impl<T> From<std::sync::mpsc::SendError<T>> for Error {
    #[cold]
    #[inline(never)]
    fn from(_: std::sync::mpsc::SendError<T>) -> Self {
        Self::from("sending on a closed channel")
    }
}

impl From<crate::client::CredentialInUse> for Error {
    #[cold]
    #[inline(never)]
    fn from(e: crate::client::CredentialInUse) -> Self {
        Self::boxed(ErrorInner::CredentialInUse(e))
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// Builds a message error from format arguments.
#[cold]
#[inline(never)]
pub fn errf(args: std::fmt::Arguments<'_>) -> Error {
    Error::from(std::fmt::format(args))
}

/// `format!` whose result is an [`Error`].
#[macro_export]
macro_rules! errf {
    ($($arg:tt)*) => {
        $crate::errf(format_args!($($arg)*))
    };
}

pub mod admin;
pub mod admission;
pub mod bridge;
pub mod client;
pub mod client_admin;
pub mod clientcfg;
pub mod clientctl;
pub mod clientproto;
pub mod config;
pub mod dgram;
#[cfg(feature = "dht")]
pub mod dht;
#[cfg(target_os = "linux")]
pub mod exitroute;
pub(crate) mod filewatch;
pub mod hash;
pub mod identity;
pub mod kcp;
pub mod logging;
pub mod map;
#[cfg(target_os = "linux")]
pub mod netfilter;
pub mod noise;
pub mod peer;
#[cfg(target_os = "linux")]
pub(crate) mod peerexit;
#[cfg(target_os = "linux")]
pub(crate) mod peersegment;
pub mod peerslot;
pub mod pktinfo;
pub mod pppoe;
pub mod proto;
pub mod proxyproto;
pub mod punch;
#[cfg(target_os = "linux")]
pub mod route;
pub use zeronat_secret as secret;
pub mod seed;
pub mod server;
#[cfg(unix)]
pub(crate) mod spawn;
pub(crate) mod sync;
pub mod tap;
mod tasks;
#[cfg(all(feature = "tui", unix))]
pub mod tui;
pub mod upgrade;

/// Spawn an OS thread through a single erased entry point so callers do not
/// each monomorphize `std::thread::Builder::spawn_unchecked`.
pub(crate) fn spawn_thread(
    f: impl FnOnce() + Send + 'static,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    #[inline(never)]
    fn spawn_boxed(
        f: Box<dyn FnOnce() + Send + 'static>,
    ) -> std::io::Result<std::thread::JoinHandle<()>> {
        std::thread::Builder::new().spawn(f)
    }
    spawn_boxed(Box::new(f))
}

/// Spawn a task on the tokio runtime.
///
/// A direct `tokio::spawn` instantiates the spawn path and the task vtable for
/// every future type it is handed; erasing the future first leaves one
/// instantiation per output type, at the cost of an allocation per task and an
/// indirect call per poll.
#[track_caller]
#[allow(clippy::disallowed_methods)]
pub(crate) fn spawn<T: Send + 'static>(
    f: impl std::future::Future<Output = T> + Send + 'static,
) -> tokio::task::JoinHandle<T> {
    let f: std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send>> = Box::pin(f);
    tokio::spawn(f)
}

/// Static musl's `pthread_setname_np` formats a `/proc/self/task/<tid>/comm`
/// path with `snprintf`, which links the whole printf engine into the binary.
/// This definition takes precedence over the libc archive member. std names
/// threads only from the thread itself, and that path is a single `prctl`.
#[cfg(all(target_os = "linux", target_env = "musl"))]
#[no_mangle]
pub unsafe extern "C" fn pthread_setname_np(
    thread: libc::pthread_t,
    name: *const libc::c_char,
) -> libc::c_int {
    if libc::strnlen(name, 16) > 15 {
        return libc::ERANGE;
    }
    if thread != libc::pthread_self() {
        return libc::EINVAL;
    }
    if libc::prctl(libc::PR_SET_NAME, name as libc::c_ulong, 0, 0, 0) != 0 {
        return *libc::__errno_location();
    }
    0
}

/// Static musl's `pow` pulls in multi-kilobyte log/exp lookup tables, yet the
/// only caller in this binary is tokio's poll-time moving average with an
/// integral exponent.
#[cfg(all(target_os = "linux", target_env = "musl"))]
#[no_mangle]
pub extern "C" fn pow(mut x: f64, y: f64) -> f64 {
    let neg = y < 0.0;
    let mut n = y.abs() as u64;
    let mut r = 1.0;
    while n != 0 {
        if n & 1 != 0 {
            r *= x;
        }
        x *= x;
        n >>= 1;
    }
    if neg {
        1.0 / r
    } else {
        r
    }
}

/// Static musl's `qsort` is only called by `getaddrinfo` to sort at most a
/// handful of candidate addresses (<= 48). Insertion sort avoids linking the
/// smoothsort implementation.
///
/// # Safety
/// `base` must point to `nmemb` contiguous elements of `size` bytes each (when
/// `nmemb >= 2` and `size > 0`), and `compar` must safely compare any two
/// elements in that array.
#[cfg(all(target_os = "linux", target_env = "musl"))]
#[no_mangle]
pub unsafe extern "C" fn qsort(
    base: *mut u8,
    nmemb: usize,
    size: usize,
    compar: unsafe extern "C" fn(*const u8, *const u8) -> libc::c_int,
) {
    if nmemb < 2 || size == 0 || base.is_null() {
        return;
    }
    for i in 1..nmemb {
        let mut j = i;
        // SAFETY: `j < nmemb` and `j - 1 < nmemb`, so both element pointers lie
        // within the caller-supplied `nmemb * size`-byte buffer.
        while j > 0 && compar(base.add((j - 1) * size), base.add(j * size)) > 0 {
            for k in 0..size {
                std::ptr::swap(base.add((j - 1) * size + k), base.add(j * size + k));
            }
            j -= 1;
        }
    }
}
