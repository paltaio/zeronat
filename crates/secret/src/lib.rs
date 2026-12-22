use std::sync::atomic::AtomicBool;
use std::time::Duration;
use std::{fmt, io};

#[cfg(unix)]
#[doc(hidden)]
pub mod diagnostic;

#[cfg(target_os = "linux")]
mod linux;

#[cfg(all(target_os = "linux", any(test, feature = "test-hooks")))]
#[doc(hidden)]
pub mod test_hooks {
    use super::*;
    use std::{fs, path::PathBuf};

    pub struct Counters {
        pub(super) dir: PathBuf,
        pub(super) entropy: PathBuf,
        pub(super) threshold: PathBuf,
    }

    impl Default for Counters {
        fn default() -> Self {
            let dir = std::env::temp_dir().join(generate().unwrap());
            fs::create_dir(&dir).unwrap();
            Self {
                entropy: dir.join("entropy_avail"),
                threshold: dir.join("read_wakeup_threshold"),
                dir,
            }
        }
    }

    impl Counters {
        pub fn entropy_path(&self) -> &std::path::Path {
            &self.entropy
        }

        pub fn set(&self, value: &str) {
            let next = self.dir.join("next");
            fs::write(&next, value).unwrap();
            fs::rename(next, &self.entropy).unwrap();
        }

        pub(super) fn legacy(&self, allow: bool) -> linux::Rng {
            let mut rng = linux::Rng::system();
            rng.syscall = |_, _| Err(io::Error::from_raw_os_error(libc::ENOSYS));
            rng.random = "".into();
            rng.entropy = self.entropy.to_str().unwrap().to_owned().into();
            rng.threshold = self.threshold.to_str().unwrap().to_owned().into();
            rng.interval = Duration::from_millis(5);
            rng.set_allow_legacy_urandom(allow);
            rng
        }
    }

    impl Drop for Counters {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.dir).unwrap();
        }
    }

    #[cfg(feature = "test-hooks")]
    mod scoped {
        use super::*;
        use std::{cell::RefCell, marker::PhantomData, rc::Rc};

        thread_local! {
            static ACTIVE: RefCell<Option<linux::Rng>> = const { RefCell::new(None) };
        }

        pub(crate) fn with_rng<T>(f: impl FnOnce(&linux::Rng) -> T) -> T {
            ACTIVE.with_borrow(|rng| f(rng.as_ref().unwrap_or(&linux::RNG)))
        }

        #[must_use]
        pub struct ScopedRng(PhantomData<Rc<()>>);

        impl Counters {
            pub fn install(&self, random: &str, urandom: &str, allow: bool) -> ScopedRng {
                let mut rng = self.legacy(allow);
                rng.random = random.to_owned().into();
                rng.urandom = urandom.to_owned().into();
                // The EOF fixture must pass readiness and fail on read.
                rng.check_rdev = (random, urandom) != ("/dev/random", "/dev/null");
                rng.fill_timeout = Duration::from_millis(100);
                ACTIVE.with_borrow_mut(|slot| {
                    assert!(slot.is_none());
                    *slot = Some(rng);
                });
                ScopedRng(PhantomData)
            }
        }

        impl Drop for ScopedRng {
            fn drop(&mut self) {
                ACTIVE.take();
            }
        }
    }

    #[cfg(feature = "test-hooks")]
    pub(crate) use scoped::with_rng;
    #[cfg(feature = "test-hooks")]
    pub use scoped::ScopedRng;
}

#[cfg(all(target_os = "linux", feature = "test-hooks"))]
use test_hooks::with_rng;

#[cfg(all(target_os = "linux", not(feature = "test-hooks")))]
fn with_rng<T>(f: impl FnOnce(&linux::Rng) -> T) -> T {
    f(&linux::RNG)
}

/// Override ZERONAT_ALLOW_LEGACY_URANDOM before the first Linux entropy check.
pub fn set_allow_legacy_urandom(allow: bool) {
    #[cfg(target_os = "linux")]
    with_rng(|rng| rng.set_allow_legacy_urandom(allow));
    #[cfg(not(target_os = "linux"))]
    let _ = allow;
}

/// Check the system random source. Linux remembers successful checks process-wide.
///
/// # Errors
/// Returns an error on cancellation, timeout or an unavailable random source.
pub fn check_entropy_readiness(timeout: Duration, cancel: Option<&AtomicBool>) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    return with_rng(|rng| rng.check_entropy_readiness_with(timeout, cancel));
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (timeout, cancel);
        fill_bytes(&mut [0])
    }
}

struct PlainError(std::borrow::Cow<'static, str>);

impl fmt::Display for PlainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for PlainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PlainError {}

/// Build an `io::Error` carrying a plain text message without pulling in
/// `Box<dyn Error>::from(String)` or `<str as Debug>::fmt`.
#[cold]
#[inline(never)]
pub fn io_error(kind: io::ErrorKind, msg: impl Into<std::borrow::Cow<'static, str>>) -> io::Error {
    io::Error::new(kind, PlainError(msg.into()))
}

#[cold]
#[inline(never)]
pub fn io_other(msg: impl Into<std::borrow::Cow<'static, str>>) -> io::Error {
    io_error(io::ErrorKind::Other, msg)
}

/// Fill the entire buffer with system randomness.
///
/// # Errors
/// Discard the buffer if readiness or any read fails.
pub fn fill_bytes(buf: &mut [u8]) -> io::Result<()> {
    if buf.is_empty() {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    return with_rng(|rng| rng.fill_bytes_with(buf));
    #[cfg(not(target_os = "linux"))]
    {
        getrandom::getrandom(buf).map_err(|e| io_other(e.to_string()))
    }
}

pub const BYTE_LEN: usize = 32;
pub const HEX_LEN: usize = BYTE_LEN * 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FormatError;

impl fmt::Display for FormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("secret must be exactly 64 hexadecimal characters (32 bytes)")
    }
}

impl std::error::Error for FormatError {}

pub fn decode(value: &str) -> Result<[u8; BYTE_LEN], FormatError> {
    if value.len() != HEX_LEN {
        return Err(FormatError);
    }

    let mut decoded = [0u8; BYTE_LEN];
    for (out, pair) in decoded.iter_mut().zip(value.as_bytes().as_chunks::<2>().0) {
        *out = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Ok(decoded)
}

pub fn normalize(value: &str) -> Result<String, FormatError> {
    decode(value).map(encode)
}

/// Generate a hex-encoded secret.
///
/// # Errors
/// Returns the system random source error if generation fails.
pub fn generate() -> io::Result<String> {
    let mut bytes = [0u8; BYTE_LEN];
    fill_bytes(&mut bytes)?;
    Ok(encode(bytes))
}

pub fn encode(bytes: [u8; BYTE_LEN]) -> String {
    hex(&bytes)
}

/// Lowercase hex, two characters per byte.
pub fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        encoded.push(HEX[(byte >> 4) as usize] as char);
        encoded.push(HEX[(byte & 0x0f) as usize] as char);
    }
    encoded
}

fn nibble(value: u8) -> Result<u8, FormatError> {
    match value {
        b'0'..=b'9' => Ok(value - b'0'),
        b'a'..=b'f' => Ok(value - b'a' + 10),
        b'A'..=b'F' => Ok(value - b'A' + 10),
        _ => Err(FormatError),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_one_32_byte_hex_encoding() {
        let lower = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        let upper = lower.to_ascii_uppercase();
        assert_eq!(decode(lower).unwrap(), decode(&upper).unwrap());
        assert_eq!(normalize(&upper).unwrap(), lower);
    }

    #[test]
    fn rejects_wrong_length_and_non_hex() {
        for invalid in [
            "a".repeat(63),
            "a".repeat(65),
            format!("{}g", "a".repeat(63)),
            format!("{}é", "a".repeat(63)),
        ] {
            assert_eq!(decode(&invalid), Err(FormatError));
        }
    }

    #[test]
    fn generated_secret_uses_the_runtime_format() {
        let secret = generate().unwrap();
        assert_eq!(secret.len(), HEX_LEN);
        assert!(secret.bytes().all(|byte| byte.is_ascii_hexdigit()));
    }

    #[cfg(target_os = "linux")]
    use std::{fs, io::ErrorKind, sync::atomic::Ordering, thread, time::Instant};

    #[cfg(target_os = "linux")]
    use test_hooks::Counters;

    #[cfg(target_os = "linux")]
    #[test]
    fn getrandom_dev_random_and_legacy_urandom_fail_closed_and_opt_in() {
        let mut buf = [0; 32];
        let mut rng = linux::Rng::system();
        rng.random = "".into();
        rng.urandom = "".into();
        rng.fill_bytes_with(&mut buf).unwrap();
        assert_ne!(buf, [0; 32]);

        let counters = Counters::default();
        let mut rng = counters.legacy(false);
        rng.random = "/dev/random".into();
        rng.fill_bytes_with(&mut buf).unwrap();
        rng.syscall = |_, _| panic!("missing syscall must stay cached");
        rng.random = "".into();
        rng.fill_bytes_with(&mut buf).unwrap();

        counters.set("64");
        let rng = counters.legacy(false);
        let err = rng.fill_bytes_with(&mut buf).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("ZERONAT_ALLOW_LEGACY_URANDOM=1"));
        rng.set_allow_legacy_urandom(true);
        rng.fill_bytes_with(&mut buf).unwrap();

        let mut rng = counters.legacy(true);
        rng.random = "/dev/null/x".into();
        let err = rng.fill_bytes_with(&mut buf).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ENOTDIR));
        rng.random = "".into();
        rng.urandom = "/dev/zero".into();
        rng.check_rdev = false;
        let err = rng.fill_bytes_with(&mut buf).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        assert!(err.to_string().contains("32 identical bytes"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn urandom_missing_or_eof_fails_closed() {
        let counters = Counters::default();
        counters.set("64");
        let mut rng = counters.legacy(true);
        for (path, kind) in [
            ("", ErrorKind::NotFound),
            (counters.entropy.to_str().unwrap(), ErrorKind::InvalidData),
            ("/dev/null", ErrorKind::InvalidData),
        ] {
            rng.urandom = path.to_owned().into();
            assert_eq!(rng.fill_bytes_with(&mut [0; 32]).unwrap_err().kind(), kind);
        }
        rng.urandom = "/dev/null".into();
        rng.check_rdev = false;
        assert_eq!(
            rng.fill_bytes_with(&mut [0; 32]).unwrap_err().kind(),
            ErrorKind::UnexpectedEof
        );
        rng.check_rdev = true;
        use std::os::unix::fs::OpenOptionsExt;
        let fifo = counters.dir.join("fifo");
        let path = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: path is a live, nul-terminated pathname.
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
        rng.urandom = fifo.to_str().unwrap().to_owned().into();
        thread::scope(|scope| {
            let (done, result) = std::sync::mpsc::channel();
            let source = &rng;
            scope.spawn(move || done.send(source.fill_bytes_with(&mut [0])).unwrap());
            let result = result.recv_timeout(Duration::from_secs(1));
            if result.is_err() {
                // Release a blocked reader before joining the worker.
                let _writer = fs::File::options()
                    .read(true)
                    .write(true)
                    .open(&fifo)
                    .unwrap();
                panic!("blocked opening a FIFO");
            }
            assert_eq!(result.unwrap().unwrap_err().kind(), ErrorKind::InvalidData);
        });
        let writer = fs::File::options()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&fifo);
        assert_eq!(writer.unwrap_err().raw_os_error(), Some(libc::ENXIO));
        rng.random = rng.entropy.clone();
        rng.urandom = "/dev/urandom".into();
        assert_eq!(
            rng.fill_bytes_with(&mut [0]).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
        rng.random = "/dev/random".into();
        rng.fill_bytes_with(&mut [0]).unwrap();
        rng.urandom = "/dev/null".into();
        rng.check_rdev = false;
        assert_eq!(
            rng.fill_bytes_with(&mut [0]).unwrap_err().kind(),
            ErrorKind::UnexpectedEof
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn entropy_readiness_waits_times_out_and_cancels() {
        let counters = Counters::default();
        let mut rng = counters.legacy(true);
        let timeout = Duration::from_millis(35);
        let check = || rng.check_entropy_readiness_with(timeout, None).unwrap_err();
        assert_eq!(check().kind(), ErrorKind::NotFound);
        counters.set("bad");
        let err = check();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        assert!(err.to_string().contains("bad"));

        fs::write(&counters.threshold, "1").unwrap();
        counters.set("15");
        let start = Instant::now();
        let err = check();
        assert_eq!(err.kind(), ErrorKind::TimedOut);
        assert!(start.elapsed() >= timeout);
        assert!(err.to_string().contains("entropy_avail"));
        assert!(err.to_string().contains("15 bits, need 16"));

        let cancel = AtomicBool::new(false);
        thread::scope(|scope| {
            scope.spawn(|| {
                thread::sleep(Duration::from_millis(15));
                cancel.store(true, Ordering::Release);
            });
            let err = rng
                .check_entropy_readiness_with(Duration::from_secs(2), Some(&cancel))
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::Interrupted);
        });

        fs::write(&counters.threshold, "128").unwrap();
        rng.interval = Duration::from_secs(1);
        thread::scope(|scope| {
            scope.spawn(|| {
                thread::sleep(Duration::from_millis(20));
                counters.set("64\n");
            });
            rng.check_entropy_readiness_with(Duration::from_millis(300), None)
                .unwrap();
        });
        fs::remove_file(&counters.entropy).unwrap();
        rng.fill_bytes_with(&mut [0]).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn poll_waits_times_out_cancels_and_wakes() {
        use std::io::Write;
        use std::os::fd::{AsRawFd, FromRawFd};
        use std::ptr::null_mut;

        let (mut master, mut slave) = (-1, -1);
        // SAFETY: both output pointers are writable and optional arguments are null.
        let rc =
            unsafe { libc::openpty(&mut master, &mut slave, null_mut(), null_mut(), null_mut()) };
        assert_eq!(rc, 0, "{}", io::Error::last_os_error());
        // SAFETY: openpty returned two distinct, owned descriptors.
        let (mut master, slave) =
            unsafe { (fs::File::from_raw_fd(master), fs::File::from_raw_fd(slave)) };
        let counters = Counters::default();
        let mut rng = counters.legacy(false);
        rng.random = format!("/proc/self/fd/{}", slave.as_raw_fd()).into();
        rng.check_rdev = false;
        for timeout in [Duration::ZERO, Duration::from_millis(30)] {
            let start = Instant::now();
            let err = rng.check_entropy_readiness_with(timeout, None).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::TimedOut);
            assert!(start.elapsed() >= timeout);
        }

        let cancel = AtomicBool::new(false);
        let timeout = Duration::from_secs(2);
        thread::scope(|scope| {
            scope.spawn(|| {
                thread::sleep(Duration::from_millis(20));
                cancel.store(true, Ordering::Release);
            });
            let err = rng
                .check_entropy_readiness_with(timeout, Some(&cancel))
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::Interrupted);
        });
        thread::scope(|scope| {
            scope.spawn(|| {
                thread::sleep(Duration::from_millis(20));
                master.write_all(b"x\n").unwrap();
            });
            rng.check_entropy_readiness_with(timeout, None).unwrap();
        });
        rng.fill_bytes_with(&mut [0; 32]).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn successful_probe_cannot_latch_after_cancel_or_timeout() {
        static CANCEL: AtomicBool = AtomicBool::new(false);
        let mut rng = linux::Rng::system();
        rng.syscall = |_, _| {
            CANCEL.store(true, Ordering::Release);
            Ok(1)
        };
        let err = rng
            .check_entropy_readiness_with(Duration::from_secs(1), Some(&CANCEL))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Interrupted);

        rng.syscall = |_, _| {
            thread::sleep(Duration::from_millis(20));
            Ok(1)
        };
        let err = rng
            .check_entropy_readiness_with(Duration::from_millis(5), None)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::TimedOut);
        rng.syscall = |_, _| Err(io::Error::from_raw_os_error(libc::EPERM));
        assert_eq!(
            rng.check_entropy_readiness_with(Duration::from_secs(1), None)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EPERM)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn zero_timeout_probes_each_source_once() {
        let mut rng = linux::Rng::system();
        rng.syscall = |_, _| Err(io::Error::from_raw_os_error(libc::EAGAIN));
        assert_eq!(
            rng.check_entropy_readiness_with(Duration::ZERO, None)
                .unwrap_err()
                .kind(),
            ErrorKind::TimedOut
        );
        rng.syscall = |_, _| Ok(1);
        rng.check_entropy_readiness_with(Duration::ZERO, None)
            .unwrap();

        let counters = Counters::default();
        let mut rng = counters.legacy(false);
        rng.random = "/dev/random".into();
        rng.check_entropy_readiness_with(Duration::ZERO, None)
            .unwrap();
        let rng = counters.legacy(true);
        counters.set("1");
        assert_eq!(
            rng.check_entropy_readiness_with(Duration::ZERO, None)
                .unwrap_err()
                .kind(),
            ErrorKind::TimedOut
        );
        counters.set("64");
        rng.check_entropy_readiness_with(Duration::ZERO, None)
            .unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn syscall_retries_and_fallback_preserve_partial_reads() {
        let mut rng = linux::Rng::system();
        rng.syscall = |_, _| Err(io::Error::from_raw_os_error(libc::EAGAIN));
        assert_eq!(
            rng.check_entropy_readiness_with(Duration::from_millis(10), None)
                .unwrap_err()
                .kind(),
            ErrorKind::TimedOut
        );
        rng.syscall = |_, _| Err(io::Error::from_raw_os_error(libc::EPERM));
        assert_eq!(
            rng.fill_bytes_with(&mut [0]).unwrap_err().raw_os_error(),
            Some(libc::EPERM)
        );

        rng.urandom = "/dev/zero".into();
        rng.check_rdev = false;
        rng.syscall = |buf, flags| {
            static INTERRUPT: AtomicBool = AtomicBool::new(true);
            if flags == libc::GRND_NONBLOCK {
                return Ok(1);
            }
            if INTERRUPT.swap(false, Ordering::Relaxed) {
                return Err(ErrorKind::Interrupted.into());
            }
            if buf.len() == 4 {
                buf[0] = 42;
                return Ok(1);
            }
            Err(io::Error::from_raw_os_error(libc::ENOENT))
        };
        let mut buf = [1; 4];
        rng.fill_bytes_with(&mut buf).unwrap();
        assert_eq!(buf, [42, 0, 0, 0]);
    }
}
