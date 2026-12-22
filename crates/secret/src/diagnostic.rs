//! Best-effort Unix diagnostics shared by startup and runtime logging.

use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

fn kind(fd: RawFd) -> Option<libc::mode_t> {
    let mut stat = std::mem::MaybeUninit::uninit();
    // SAFETY: fstat initializes stat on success.
    unsafe {
        (libc::fstat(fd, stat.as_mut_ptr()) == 0).then(|| stat.assume_init().st_mode & libc::S_IFMT)
    }
}

fn send(fd: RawFd, bytes: &[u8]) {
    // SAFETY: send only borrows bytes for this call.
    unsafe {
        libc::send(
            fd,
            bytes.as_ptr().cast(),
            bytes.len(),
            libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
        );
    }
}

pub fn write(fd: RawFd, args: std::fmt::Arguments<'_>) {
    write_with(fd, args, write_once);
}

#[cfg(target_os = "linux")]
pub(crate) fn write_bounded(fd: RawFd, args: std::fmt::Arguments<'_>) {
    write_with(fd, args, |fd, bytes| {
        if let Some(sink) = FileSink::start(fd) {
            send(sink.writer.as_raw_fd(), bytes);
        }
    });
}

fn write_with(fd: RawFd, args: std::fmt::Arguments<'_>, regular: fn(RawFd, &[u8])) {
    if fd == libc::STDERR_FILENO {
        let sink = SERVER_LOG
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .upgrade();
        if let Some(sink) = sink {
            send(sink.writer.as_raw_fd(), format!("{args}\n").as_bytes());
            return;
        }
    }
    let Some(kind) = kind(fd) else { return };
    let line = format!("{args}\n");
    match kind {
        libc::S_IFSOCK => send(fd, line.as_bytes()),
        libc::S_IFIFO | libc::S_IFCHR => write_stream(fd, line.as_bytes()),
        libc::S_IFREG if SERVER_ACTIVE.load(Ordering::Acquire) == 0 => regular(fd, line.as_bytes()),
        _ => {}
    }
}

fn write_stream(fd: RawFd, bytes: &[u8]) {
    // SAFETY: F_GETFL takes no additional argument.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return;
    }
    if flags & libc::O_NONBLOCK != 0 {
        write_once(fd, bytes);
        return;
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // A separate open file description keeps the parent's flags intact.
        if let Ok(file) = std::fs::File::options()
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC)
            .open(format!("/proc/self/fd/{fd}"))
        {
            let out = file.as_raw_fd();
            // SAFETY: file owns out for the duration of the call.
            let flags = unsafe { libc::fcntl(out, libc::F_GETFL) };
            if flags >= 0 && flags & libc::O_NONBLOCK != 0 {
                write_once(out, bytes);
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    write_ready(fd, bytes);
}

#[cfg(any(test, not(target_os = "linux")))]
fn write_ready(fd: RawFd, bytes: &[u8]) {
    // Another writer can fill a blocking pipe between poll and write.
    if SERVER_ACTIVE.load(Ordering::Acquire) != 0 {
        return;
    }
    let mut pollfd = libc::pollfd {
        fd,
        events: libc::POLLOUT,
        revents: 0,
    };
    // SAFETY: pollfd has space for one result.
    if unsafe { libc::poll(&mut pollfd, 1, 0) } == 1 && pollfd.revents == libc::POLLOUT {
        // POSIX guarantees at least 512 bytes of atomic pipe capacity.
        write_once(fd, &bytes[..bytes.len().min(512)]);
    }
}

fn write_once(fd: RawFd, bytes: &[u8]) {
    // SAFETY: bytes stays live for the write.
    unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
}

static SERVER_LOG: Mutex<Weak<FileSink>> = Mutex::new(Weak::new());

static SERVER_ACTIVE: AtomicUsize = AtomicUsize::new(0);

#[must_use]
pub struct ServerLogGuard {
    _sink: Option<Arc<FileSink>>,
}

impl Drop for ServerLogGuard {
    fn drop(&mut self) {
        SERVER_ACTIVE.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Keep diagnostics bounded until the last server and its tasks exit.
pub fn server_log() -> ServerLogGuard {
    let mut slot = SERVER_LOG.lock().unwrap_or_else(|e| e.into_inner());
    let active = SERVER_ACTIVE.fetch_add(1, Ordering::AcqRel);
    let mut sink = slot.upgrade();
    if active == 0 && sink.is_none() && kind(libc::STDERR_FILENO) == Some(libc::S_IFREG) {
        sink = FileSink::start(libc::STDERR_FILENO).map(Arc::new);
        if let Some(writer) = &sink {
            *slot = Arc::downgrade(writer);
        }
    }
    ServerLogGuard { _sink: sink }
}

// Regular files can stall even with O_NONBLOCK. A separate process can
// block in write without tying up a runtime thread or holding server fds.
struct FileSink {
    writer: UnixStream,
    pid: libc::pid_t,
}

impl FileSink {
    fn start(fd: RawFd) -> Option<Self> {
        let (reader, writer) = UnixStream::pair().ok()?;
        let input = reader.as_raw_fd();
        let spare = writer.as_raw_fd();
        // SAFETY: sigaction fills the supplied buffer on success. Keep a
        // waitable child until cleanup to prevent signalling a reused pid.
        unsafe {
            let mut action = std::mem::MaybeUninit::uninit();
            if libc::sigaction(libc::SIGCHLD, std::ptr::null(), action.as_mut_ptr()) != 0 {
                return None;
            }
            let action = action.assume_init();
            if action.sa_sigaction == libc::SIG_IGN || action.sa_flags & libc::SA_NOCLDWAIT != 0 {
                return None;
            }
        }
        // SAFETY: sysconf takes a constant selector. After fork the child
        // calls only async-signal-safe functions and exits with _exit.
        unsafe {
            let limit = libc::sysconf(libc::_SC_OPEN_MAX);
            if limit < 0 {
                return None;
            }
            let pid = libc::fork();
            if pid < 0 {
                return None;
            }
            if pid == 0 {
                libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
                libc::signal(libc::SIGTERM, libc::SIG_DFL);
                libc::signal(libc::SIGINT, libc::SIG_DFL);
                // Save stdin on the unused socket end if it is the destination.
                // The reader may already occupy stdout.
                let output = if fd == 0 { libc::dup2(fd, spare) } else { fd };
                if output < 0 || libc::dup2(input, 0) < 0 || libc::dup2(output, 1) < 0 {
                    libc::_exit(1);
                }
                #[cfg(target_os = "linux")]
                let closed = libc::syscall(libc::SYS_close_range, 2u32, u32::MAX, 0u32) == 0;
                #[cfg(target_os = "freebsd")]
                let closed = {
                    libc::closefrom(2);
                    true
                };
                #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
                let closed = false;
                if !closed {
                    for other in 2..limit as RawFd {
                        libc::close(other);
                    }
                }
                let mut buf = [0u8; 4096];
                loop {
                    let n = libc::read(0, buf.as_mut_ptr().cast(), buf.len());
                    if n <= 0 {
                        libc::_exit(0);
                    }
                    let mut offset = 0;
                    while offset < n {
                        let wrote = libc::write(
                            1,
                            buf.as_ptr().offset(offset).cast(),
                            (n - offset) as usize,
                        );
                        if wrote <= 0 {
                            libc::_exit(1);
                        }
                        offset += wrote;
                    }
                }
            }
            Some(Self { writer, pid })
        }
    }

    fn reaped(&self) -> bool {
        let until = Instant::now() + Duration::from_millis(50);
        loop {
            // SAFETY: wait only for this writer. No status buffer is needed.
            let rc = unsafe { libc::waitpid(self.pid, std::ptr::null_mut(), libc::WNOHANG) };
            if rc == self.pid
                || (rc < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD))
            {
                return true;
            }
            if Instant::now() >= until {
                return false;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

impl Drop for FileSink {
    fn drop(&mut self) {
        let _ = self.writer.shutdown(std::net::Shutdown::Write);
        if !self.reaped() {
            // SAFETY: the unreaped child still owns its pid.
            unsafe { libc::kill(self.pid, libc::SIGKILL) };
            self.reaped();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[cfg(target_os = "linux")]
    #[test]
    fn regular_stderr_works_without_a_file_sink() {
        use std::process::Command;

        if std::env::var_os("ZERONAT_TEST_DIRECT_STDERR").is_some() {
            write_bounded(libc::STDIN_FILENO, format_args!("bounded"));
            // FileSink cannot start when the kernel reaps children automatically.
            // SAFETY: only this subprocess changes its signal disposition.
            unsafe {
                assert_ne!(libc::signal(libc::SIGCHLD, libc::SIG_IGN), libc::SIG_ERR);
            }
            let first = server_log();
            let second = server_log();
            drop(first);
            write(libc::STDERR_FILENO, format_args!("suppressed"));
            drop(second);
            write(libc::STDERR_FILENO, format_args!("direct"));
            write_bounded(libc::STDERR_FILENO, format_args!("undeliverable"));
            return;
        }

        let dir = crate::test_hooks::Counters::default();
        let path = dir.dir.join("stderr");
        let file = std::fs::File::create_new(&path).unwrap();
        let status = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", std::thread::current().name().unwrap()])
            .env("ZERONAT_TEST_DIRECT_STDERR", "1")
            .stdin(file.try_clone().unwrap())
            .stderr(file)
            .status()
            .unwrap();
        assert!(status.success());
        assert_eq!(std::fs::read_to_string(path).unwrap(), "bounded\ndirect\n");
    }

    #[test]
    fn pipe_and_poll_fallback_preserve_blocking_flags() {
        let (mut reader, writer) = std::io::pipe().unwrap();
        let fd = writer.as_raw_fd();
        write(fd, format_args!("pipe"));
        write_ready(fd, b"poll\n");
        // SAFETY: writer owns fd throughout the test.
        assert_eq!(
            unsafe { libc::fcntl(fd, libc::F_GETFL) } & libc::O_NONBLOCK,
            0
        );
        drop(writer);
        let mut text = String::new();
        reader.read_to_string(&mut text).unwrap();
        assert_eq!(text, "pipe\npoll\n");
    }

    #[test]
    fn concurrent_server_writers_skip_blocking_pipe() {
        use std::io::{ErrorKind, Write};
        use std::sync::{mpsc, Barrier};
        use std::thread;

        // Isolate the process-wide logger from the ordinary CLI tests.
        if std::env::var_os("ZERONAT_PIPE_RACE").is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", thread::current().name().unwrap()])
                .env("ZERONAT_PIPE_RACE", "1")
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }
        let _server = server_log();
        let (mut reader, mut writer) = std::io::pipe().unwrap();
        let fd = writer.as_raw_fd();
        // SAFETY: writer owns this descriptor throughout the test.
        assert_eq!(
            unsafe { libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) },
            0
        );
        loop {
            match writer.write(&[0; libc::PIPE_BUF]) {
                Ok(n) => assert_ne!(n, 0),
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) => panic!("{e}"),
            }
        }
        // SAFETY: restore blocking mode before racing the writers.
        assert_eq!(unsafe { libc::fcntl(fd, libc::F_SETFL, 0) }, 0);
        reader.read_exact(&mut [0; libc::PIPE_BUF]).unwrap();
        let start = Barrier::new(16);
        let (done, completed) = mpsc::channel();
        thread::scope(|scope| {
            for _ in 0..16 {
                let done = done.clone();
                let start = &start;
                scope.spawn(move || {
                    start.wait();
                    write_ready(fd, &[1; 512]);
                    write(fd, format_args!("{:0511}", 2));
                    let _ = done.send(());
                });
            }
            let deadline = Instant::now() + Duration::from_secs(2);
            let finished = (0..16).all(|_| {
                completed
                    .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                    .is_ok()
            });
            drop(reader);
            assert!(finished);
        });
        // SAFETY: writer is still open.
        assert_eq!(
            unsafe { libc::fcntl(fd, libc::F_GETFL) } & libc::O_NONBLOCK,
            0
        );
    }

    #[test]
    fn socket_diagnostics_survive_reader_disconnect() {
        let (mut reader, writer) = UnixStream::pair().unwrap();
        reader
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        write(writer.as_raw_fd(), format_args!("socket"));
        let mut bytes = [0; 7];
        reader.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"socket\n");
        drop(reader);
        write(writer.as_raw_fd(), format_args!("closed"));
    }

    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    #[test]
    fn terminal_receives_diagnostics() {
        use std::os::fd::FromRawFd;

        let (mut master, mut slave) = (-1, -1);
        // SAFETY: openpty writes two owned descriptors on success. Optional
        // name and configuration pointers are null.
        let (mut master, slave) = unsafe {
            assert_eq!(
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut()
                ),
                0
            );
            (
                std::fs::File::from_raw_fd(master),
                std::fs::File::from_raw_fd(slave),
            )
        };
        write(slave.as_raw_fd(), format_args!("terminal"));
        write_ready(slave.as_raw_fd(), b"ready\n");
        drop(slave);
        let mut bytes = [0; 17];
        master.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"terminal\r\nready\r\n");
    }
}
