pub type Error = Box<dyn std::error::Error + Send + Sync>;
pub type Result<T> = std::result::Result<T, Error>;

/// Builds a message error from format arguments.
#[inline(never)]
pub fn errf(args: std::fmt::Arguments<'_>) -> Error {
    std::fmt::format(args).into()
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
pub mod tap;
mod tasks;
#[cfg(all(feature = "tui", unix))]
pub mod tui;
pub mod upgrade;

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
