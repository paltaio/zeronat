use std::borrow::Cow;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::thread;
use std::time::{Duration, Instant};

pub(super) static RNG: Rng = Rng::system();

enum Device {
    Random,
    Urandom,
}

pub(super) struct Rng {
    ready: AtomicBool,
    getrandom_enosys: AtomicBool,
    legacy: AtomicU8,
    pub(super) random: Cow<'static, str>,
    pub(super) urandom: Cow<'static, str>,
    pub(super) entropy: Cow<'static, str>,
    pub(super) threshold: Cow<'static, str>,
    pub(super) interval: Duration,
    #[cfg(feature = "test-hooks")]
    pub(super) fill_timeout: Duration,
    #[cfg(any(test, feature = "test-hooks"))]
    pub(super) syscall: fn(&mut [u8], libc::c_uint) -> io::Result<usize>,
    #[cfg(any(test, feature = "test-hooks"))]
    pub(super) check_rdev: bool,
}

impl Rng {
    pub(super) const fn system() -> Self {
        Self {
            ready: AtomicBool::new(false),
            getrandom_enosys: AtomicBool::new(false),
            legacy: AtomicU8::new(0),
            random: Cow::Borrowed("/dev/random"),
            urandom: Cow::Borrowed("/dev/urandom"),
            entropy: Cow::Borrowed("/proc/sys/kernel/random/entropy_avail"),
            threshold: Cow::Borrowed("/proc/sys/kernel/random/read_wakeup_threshold"),
            interval: Duration::from_millis(50),
            #[cfg(feature = "test-hooks")]
            fill_timeout: Duration::from_secs(5),
            #[cfg(any(test, feature = "test-hooks"))]
            syscall: getrandom,
            #[cfg(any(test, feature = "test-hooks"))]
            check_rdev: true,
        }
    }

    pub(super) fn set_allow_legacy_urandom(&self, allow: bool) {
        self.legacy
            .store(if allow { 2 } else { 1 }, Ordering::Release);
    }

    fn allow_legacy(&self, lookup: impl FnOnce(&str) -> Option<std::ffi::OsString>) -> bool {
        match self.legacy.load(Ordering::Acquire) {
            0 => lookup("ZERONAT_ALLOW_LEGACY_URANDOM").as_deref() == Some("1".as_ref()),
            2 => true,
            _ => false,
        }
    }

    // Only a missing syscall permits a switch to the device path.
    fn try_getrandom(&self, buf: &mut [u8], flags: libc::c_uint) -> io::Result<Option<usize>> {
        if self.getrandom_enosys.load(Ordering::Relaxed) {
            return Ok(None);
        }
        #[cfg(any(test, feature = "test-hooks"))]
        let getrandom = self.syscall;
        match getrandom(buf, flags) {
            Ok(0) => Err(ErrorKind::UnexpectedEof.into()),
            Ok(n) => Ok(Some(n)),
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOSYS | libc::ENOENT)) => {
                self.getrandom_enosys.store(true, Ordering::Relaxed);
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    pub(super) fn fill_bytes_with(&self, mut buf: &mut [u8]) -> io::Result<()> {
        #[cfg(feature = "test-hooks")]
        let timeout = self.fill_timeout;
        #[cfg(not(feature = "test-hooks"))]
        let timeout = Duration::from_secs(5);
        self.check_entropy_readiness_with(timeout, None)?;
        while !buf.is_empty() {
            match self.try_getrandom(buf, 0) {
                Ok(Some(n)) => buf = &mut buf[n..],
                Ok(None) => return self.open_device(Device::Urandom)?.read_exact(buf),
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    pub(super) fn check_entropy_readiness_with(
        &self,
        timeout: Duration,
        cancel: Option<&AtomicBool>,
    ) -> io::Result<()> {
        if self.ready.load(Ordering::Acquire) {
            return Ok(());
        }
        let wait = Wait {
            start: Instant::now(),
            timeout,
            cancel,
        };
        wait.check_cancel()?;
        loop {
            match self.try_getrandom(&mut [0], libc::GRND_NONBLOCK) {
                Ok(Some(1)) => break,
                Ok(Some(_)) => return Err(ErrorKind::InvalidData.into()),
                Ok(None) => {
                    self.check_devices(&wait)?;
                    break;
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => {
                    wait.remaining()?;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => wait.pause(self.interval)?,
                Err(e) => return Err(e),
            }
        }
        wait.check_probe()?;
        self.ready.store(true, Ordering::Release);
        Ok(())
    }

    fn open_device(&self, device: Device) -> io::Result<File> {
        let (path, expected) = match device {
            Device::Random => (&self.random, libc::makedev(1, 8)),
            Device::Urandom => (&self.urandom, libc::makedev(1, 9)),
        };
        let file = File::options()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(path.as_ref())?;
        let metadata = file.metadata()?;
        if !metadata.file_type().is_char_device() {
            return Err(crate::io_error(
                ErrorKind::InvalidData,
                "expected a character device",
            ));
        }
        #[cfg(any(test, feature = "test-hooks"))]
        if !self.check_rdev {
            return Ok(file);
        }
        if metadata.rdev() != expected {
            return Err(crate::io_error(
                ErrorKind::InvalidData,
                format!("{path} has the wrong device number"),
            ));
        }
        Ok(file)
    }

    fn check_devices(&self, wait: &Wait<'_>) -> io::Result<()> {
        let random = match self.open_device(Device::Random) {
            Ok(file) => file,
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return self.check_legacy(wait),
            Err(e) => return Err(e),
        };
        let mut fd = libc::pollfd {
            fd: random.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let mut remaining = wait.check_probe()?;
        loop {
            let slice = remaining.min(self.interval);
            let ms = slice
                .as_secs()
                .saturating_mul(1000)
                .saturating_add(u64::from(slice.subsec_nanos().div_ceil(1_000_000)))
                .min(libc::c_int::MAX as u64) as libc::c_int;
            // SAFETY: fd is one writable pollfd and random owns the descriptor.
            if unsafe { libc::poll(&mut fd, 1, ms) } < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == ErrorKind::Interrupted {
                    remaining = wait.remaining()?;
                    continue;
                }
                return Err(e);
            }
            if fd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                return Err(crate::io_other(format!(
                    "poll {} returned {:#x}",
                    self.random, fd.revents
                )));
            }
            if fd.revents & libc::POLLIN != 0 {
                wait.check_probe()?;
                drop(random);
                self.open_device(Device::Urandom)?;
                return Ok(());
            }
            remaining = wait.remaining()?;
        }
    }

    fn check_legacy(&self, wait: &Wait<'_>) -> io::Result<()> {
        if !self.allow_legacy(|key| std::env::var_os(key)) {
            return Err(crate::io_error(ErrorKind::PermissionDenied,
                "kernel lacks getrandom(2) and /dev/random. Cannot verify random pool initialization. Verify hardware entropy before setting --allow-legacy-urandom or ZERONAT_ALLOW_LEGACY_URANDOM=1"));
        }
        static WARNED: AtomicBool = AtomicBool::new(false);
        if !WARNED.swap(true, Ordering::AcqRel) {
            warn_legacy(libc::STDERR_FILENO);
        }
        let threshold = fs::read_to_string(self.threshold.as_ref())
            .ok()
            .and_then(|s| s.trim_ascii().parse::<u32>().ok())
            .unwrap_or(64)
            .clamp(16, 64);
        wait.check_probe()?;
        loop {
            let raw = fs::read_to_string(self.entropy.as_ref())
                .map_err(|e| wait.context(&self.entropy, e))?;
            let raw = raw.trim_ascii();
            let last = raw.parse::<u32>().map_err(|_| {
                let value = escape_ascii_bounded(raw, 32);
                wait.context(
                    &self.entropy,
                    crate::io_error(ErrorKind::InvalidData, format!("invalid value \"{value}\"")),
                )
            })?;
            if last >= threshold {
                break;
            }
            wait.pause(self.interval * 2).map_err(|e| {
                wait.context(
                    &self.entropy,
                    crate::io_error(
                        e.kind(),
                        format!("{e}, last value {last} bits, need {threshold}"),
                    ),
                )
            })?;
        }
        let mut probe = [0; 32];
        self.open_device(Device::Urandom)
            .and_then(|mut file| file.read_exact(&mut probe))
            .map_err(|e| wait.context(&self.urandom, e))?;
        if probe.iter().all(|&b| b == probe[0]) {
            return Err(wait.context(
                &self.urandom,
                crate::io_error(ErrorKind::InvalidData, "32 identical bytes"),
            ));
        }
        Ok(())
    }
}

const LEGACY_WARNING: &str =
    "warning: using legacy /dev/urandom without getrandom(2) or /dev/random";

fn warn_legacy(fd: RawFd) {
    crate::diagnostic::write_bounded(fd, format_args!("{LEGACY_WARNING}"));
}

fn getrandom(buf: &mut [u8], flags: libc::c_uint) -> io::Result<usize> {
    // SAFETY: the kernel can write at most buf.len() bytes to this exclusive slice.
    let n = unsafe { libc::syscall(libc::SYS_getrandom, buf.as_mut_ptr(), buf.len(), flags) };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

struct Wait<'a> {
    start: Instant,
    timeout: Duration,
    cancel: Option<&'a AtomicBool>,
}

impl Wait<'_> {
    fn check_cancel(&self) -> io::Result<()> {
        if self.cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(ErrorKind::Interrupted.into());
        }
        Ok(())
    }

    fn pause(&self, interval: Duration) -> io::Result<()> {
        // Leave time for a last probe when the interval exceeds the budget.
        thread::sleep(interval.min(self.remaining()? / 2));
        self.remaining()?;
        Ok(())
    }

    fn check_probe(&self) -> io::Result<Duration> {
        if self.timeout.is_zero() {
            self.check_cancel()?;
            return Ok(Duration::ZERO);
        }
        self.remaining()
    }

    fn remaining(&self) -> io::Result<Duration> {
        self.check_cancel()?;
        self.timeout
            .checked_sub(self.start.elapsed())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| ErrorKind::TimedOut.into())
    }

    fn context(&self, path: &str, e: io::Error) -> io::Error {
        crate::io_error(
            e.kind(),
            format!(
                "{path} after {}ms: {e}",
                self.start.elapsed().as_millis() as u64
            ),
        )
    }
}

fn escape_ascii_bounded(raw: &str, limit: usize) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(limit);
    for b in raw.bytes() {
        let mut tmp = [0u8; 4];
        let piece: &[u8] = match b {
            b'\t' => b"\\t",
            b'\r' => b"\\r",
            b'\n' => b"\\n",
            b'\\' => b"\\\\",
            b'\'' => b"\\'",
            b'"' => b"\\\"",
            0x20..=0x7e => {
                tmp[0] = b;
                &tmp[..1]
            }
            _ => {
                tmp[0] = b'\\';
                tmp[1] = b'x';
                tmp[2] = HEX[(b >> 4) as usize];
                tmp[3] = HEX[(b & 0xf) as usize];
                &tmp[..4]
            }
        };
        for &c in piece {
            if out.len() >= limit {
                return out;
            }
            out.push(c as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_counter_reports_elapsed_ms_and_bounded_escaped_value() {
        let counters = crate::test_hooks::Counters::default();
        counters.set("bad\n\t012345678901234567890123456789\n");
        let rng = counters.legacy(true);
        let error = rng
            .check_entropy_readiness_with(Duration::ZERO, None)
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
        let message = error.to_string();
        let (prefix, value) = message.split_once("ms: invalid value ").unwrap();
        let (_, elapsed) = prefix.rsplit_once(" after ").unwrap();
        assert!(elapsed.parse::<u128>().is_ok());
        assert_eq!(value, r#""bad\n\t0123456789012345678901234""#);
    }

    #[test]
    fn wrong_device_cannot_latch_readiness() {
        let mut rng = Rng::system();
        rng.syscall = |_, _| Err(io::Error::from_raw_os_error(libc::ENOSYS));
        for (random, urandom) in [
            ("/dev/urandom", "/dev/urandom"),
            ("/dev/random", "/dev/zero"),
        ] {
            rng.random = random.into();
            rng.urandom = urandom.into();
            let err = rng
                .check_entropy_readiness_with(Duration::ZERO, None)
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidData);
            assert!(!rng.ready.load(Ordering::Acquire));
        }
        rng.random = "/dev/random".into();
        rng.urandom = "/dev/urandom".into();
        rng.fill_bytes_with(&mut [0; 32]).unwrap();
        assert!(rng.ready.load(Ordering::Acquire));
    }

    #[test]
    fn fill_rechecks_urandom_after_readiness() {
        let mut rng = Rng::system();
        rng.syscall = |_, _| Err(io::Error::from_raw_os_error(libc::ENOSYS));
        rng.check_entropy_readiness_with(Duration::ZERO, None)
            .unwrap();
        rng.urandom = "/dev/zero".into();
        let mut buf = [42; 32];
        let err = rng.fill_bytes_with(&mut buf).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        assert_eq!(buf, [42; 32]);
        rng.urandom = "/dev/urandom".into();
        rng.fill_bytes_with(&mut buf).unwrap();
    }

    #[test]
    fn legacy_requires_explicit_opt_in() {
        let rng = Rng::system();
        for (value, expected) in [
            (None, false),
            (Some("1"), true),
            (Some("0"), false),
            (Some("true"), false),
        ] {
            assert_eq!(
                rng.allow_legacy(|name| {
                    assert_eq!(name, "ZERONAT_ALLOW_LEGACY_URANDOM");
                    value.map(Into::into)
                }),
                expected
            );
        }
        for allow in [true, false] {
            rng.set_allow_legacy_urandom(allow);
            assert_eq!(rng.allow_legacy(|_| panic!("unexpected lookup")), allow);
        }
    }

    #[test]
    fn legacy_entropy_completes_with_stalled_regular_stderr() {
        use std::io::{Seek, SeekFrom};
        use std::process::Command;

        if std::env::var_os("ZERONAT_TEST_LEGACY_STDERR").is_some() {
            let counters = crate::test_hooks::Counters::default();
            counters.set("128");
            let rng = counters.legacy(true);
            let limit = libc::rlimit {
                rlim_cur: 4096,
                rlim_max: 4096,
            };
            extern "C" fn stall(_: libc::c_int) {
                // SAFETY: raise is signal-safe.
                unsafe { libc::raise(libc::SIGSTOP) };
            }
            // SAFETY: only the isolated child changes its limit and handler.
            unsafe {
                assert_ne!(
                    libc::signal(libc::SIGXFSZ, stall as *const () as _),
                    libc::SIG_ERR
                );
                assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &limit), 0);
            }
            rng.check_entropy_readiness_with(Duration::from_millis(500), None)
                .unwrap();
            return;
        }

        let dir = crate::test_hooks::Counters::default();
        let mut file = File::create_new(dir.dir.join("stderr")).unwrap();
        file.seek(SeekFrom::Start(4096)).unwrap();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", thread::current().name().unwrap()])
            .env("ZERONAT_TEST_LEGACY_STDERR", "1")
            .stderr(file.try_clone().unwrap())
            .spawn()
            .unwrap();
        let start = Instant::now();
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                assert!(status.success(), "{status}");
                break;
            }
            if start.elapsed() > Duration::from_secs(2) {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("legacy warning blocked entropy selection");
            }
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(file.metadata().unwrap().len(), 0);
    }

    #[test]
    fn legacy_warning_ignores_write_errors() {
        let full = File::options().write(true).open("/dev/full").unwrap();
        warn_legacy(full.as_raw_fd());
    }

    #[test]
    fn legacy_warning_skips_full_blocking_pipe() {
        use std::io::Write;
        use std::os::fd::FromRawFd;
        use std::sync::mpsc;

        let mut fds = [-1; 2];
        // SAFETY: fds has room for both descriptors.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        // SAFETY: pipe returned two distinct, owned descriptors.
        let (mut reader, mut writer) =
            unsafe { (File::from_raw_fd(fds[0]), File::from_raw_fd(fds[1])) };
        let fd = writer.as_raw_fd();
        // SAFETY: writer owns fd and F_SETFL takes an integer flag mask.
        assert_eq!(
            unsafe { libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) },
            0
        );
        let mut filled = 0;
        loop {
            match writer.write(&[0; libc::PIPE_BUF]) {
                Ok(n) => filled += n,
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) => panic!("{e}"),
            }
        }
        // SAFETY: clear O_NONBLOCK on the test pipe before checking the warning.
        assert_eq!(unsafe { libc::fcntl(fd, libc::F_SETFL, 0) }, 0);

        thread::scope(|scope| {
            let (done, result) = mpsc::channel();
            scope.spawn(move || {
                let start = Instant::now();
                warn_legacy(fd);
                let _ = done.send(start.elapsed());
            });
            let elapsed = result.recv_timeout(Duration::from_secs(1));
            // Release a blocked writer before joining it on failure.
            reader.read_exact(&mut vec![0; filled]).unwrap();
            assert!(elapsed.unwrap() < Duration::from_millis(50));
        });
        // SAFETY: writer still owns fd and F_GETFL takes no argument.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        assert_eq!(flags & libc::O_NONBLOCK, 0);
        warn_legacy(fd);
        drop(writer);
        let mut message = Vec::new();
        reader.read_to_end(&mut message).unwrap();
        assert_eq!(message, format!("{LEGACY_WARNING}\n").as_bytes());
    }
}
