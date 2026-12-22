//! Child processes over `posix_spawnp`, with the same defaults as
//! `std::process::Command`: the environment is inherited, `SIGPIPE` is reset
//! to its default in the child, stdio is inherited unless set, and PATH lookup
//! follows the libc rules.

use std::ffi::{c_char, c_int, CString, OsString};
use std::fs::File;
use std::io::{self, Read};
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::process::ExitStatusExt;
use std::process::{ExitStatus, Output};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

extern "C" {
    static mut environ: *const *const c_char;
}

/// Where one of the child's standard streams comes from.
pub enum Stdio {
    Inherit,
    Null,
    Piped,
    Fd(File),
}

impl Stdio {
    #[cfg(target_os = "linux")]
    pub fn null() -> Stdio {
        Stdio::Null
    }

    #[cfg(target_os = "linux")]
    pub fn piped() -> Stdio {
        Stdio::Piped
    }
}

impl From<File> for Stdio {
    fn from(file: File) -> Stdio {
        Stdio::Fd(file)
    }
}

pub struct Command {
    argv: Vec<CString>,
    env_remove: Vec<OsString>,
    keep_fd: Option<RawFd>,
    saw_nul: bool,
    stdin: Option<Stdio>,
    stdout: Option<Stdio>,
    stderr: Option<Stdio>,
}

pub struct Child {
    pid: libc::pid_t,
    pub stdin: Option<File>,
    pub stdout: Option<File>,
    pub stderr: Option<File>,
}

pub const MIN_TERMINATION_BUDGET: Duration = Duration::from_millis(300);
const TERM_GRACE: Duration = Duration::from_millis(200);
const REAP_BUDGET: Duration = Duration::from_millis(100);

#[cfg_attr(
    not(any(test, target_os = "linux")),
    expect(dead_code, reason = "deadline capture is used on Linux and in tests")
)]
#[derive(Debug)]
pub struct DeadlineOutput {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

#[derive(Clone, Copy)]
struct Deadline<'a> {
    at: Instant,
    cancel: Option<&'a AtomicBool>,
}

impl Deadline<'_> {
    fn remaining(self) -> io::Result<Duration> {
        if self.cancel.is_some_and(|flag| flag.load(Ordering::Acquire)) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        self.at
            .checked_duration_since(Instant::now())
            .ok_or_else(|| io::ErrorKind::TimedOut.into())
    }

    fn check_spawn(self) -> io::Result<()> {
        if self.remaining()? < MIN_TERMINATION_BUDGET {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(())
    }
}

enum Their {
    Inherit,
    Owned(File),
    Explicit(RawFd),
}

impl Their {
    fn explicit(fd: RawFd) -> io::Result<Self> {
        if fd > libc::STDERR_FILENO {
            return Ok(Self::Explicit(fd));
        }
        // SAFETY: a successful duplication returns a new descriptor owned here.
        unsafe {
            let dup = cvt(libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3))?;
            Ok(Self::Owned(owned(dup)))
        }
    }

    fn fd(&self) -> Option<RawFd> {
        match self {
            Their::Inherit => None,
            Their::Owned(f) => Some(f.as_raw_fd()),
            Their::Explicit(fd) => Some(*fd),
        }
    }
}

fn cvt(ret: c_int) -> io::Result<c_int> {
    if ret == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(ret)
    }
}

fn cvt_nz(err: c_int) -> io::Result<()> {
    if err == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(err))
    }
}

/// An owned file for a descriptor this module created.
unsafe fn owned(fd: c_int) -> File {
    File::from_raw_fd(fd)
}

fn set_nonblocking(f: &File, on: bool) -> io::Result<()> {
    let v: c_int = on as c_int;
    // SAFETY: FIONBIO reads one int through the pointer.
    cvt(unsafe { libc::ioctl(f.as_raw_fd(), libc::FIONBIO, &v) }).map(drop)
}

fn to_child(io: &Stdio, readable: bool) -> io::Result<(Their, Option<File>)> {
    // SAFETY: plain descriptor syscalls; every descriptor created here is
    // close-on-exec and owned by a File.
    unsafe {
        match *io {
            Stdio::Inherit => Ok((Their::Inherit, None)),
            Stdio::Fd(ref f) => Ok((Their::explicit(f.as_raw_fd())?, None)),
            Stdio::Piped => {
                let mut fds = [0 as c_int; 2];
                cvt(libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC))?;
                let (reader, writer) = (owned(fds[0]), owned(fds[1]));
                let (ours, theirs) = if readable {
                    (writer, reader)
                } else {
                    (reader, writer)
                };
                Ok((Their::Owned(theirs), Some(ours)))
            }
            Stdio::Null => {
                let flags = if readable {
                    libc::O_RDONLY
                } else {
                    libc::O_WRONLY
                } | libc::O_CLOEXEC;
                let fd = cvt(libc::open(c"/dev/null".as_ptr(), flags, 0o666))?;
                Ok((Their::Owned(owned(fd)), None))
            }
        }
    }
}

impl Command {
    pub fn new(program: &str) -> Command {
        let mut c = Command {
            argv: Vec::new(),
            env_remove: Vec::new(),
            keep_fd: None,
            saw_nul: false,
            stdin: None,
            stdout: None,
            stderr: None,
        };
        c.arg(program);
        c
    }

    pub fn arg(&mut self, arg: &str) -> &mut Command {
        self.argv.push(CString::new(arg).unwrap_or_else(|_| {
            self.saw_nul = true;
            CString::default()
        }));
        self
    }

    pub fn args(&mut self, args: &[&str]) -> &mut Command {
        for a in args {
            self.arg(a);
        }
        self
    }

    #[cfg(target_os = "linux")]
    pub fn env_remove(&mut self, key: &str) -> &mut Command {
        self.env_remove.push(key.into());
        self
    }

    /// Keep a duplicate in the child. The caller holds fd open through spawn.
    #[cfg(target_os = "linux")]
    pub fn keep_fd(&mut self, fd: RawFd) -> &mut Command {
        self.keep_fd = Some(fd);
        self
    }

    pub fn stdin(&mut self, io: Stdio) -> &mut Command {
        self.stdin = Some(io);
        self
    }

    pub fn stdout(&mut self, io: Stdio) -> &mut Command {
        self.stdout = Some(io);
        self
    }

    #[cfg(target_os = "linux")]
    pub fn stderr(&mut self, io: Stdio) -> &mut Command {
        self.stderr = Some(io);
        self
    }

    #[cfg(target_os = "linux")]
    /// Start the child; unset streams are inherited.
    pub fn spawn(&mut self) -> io::Result<Child> {
        self.spawn_with(&Stdio::Inherit, None)
    }

    /// Run to completion with inherited stdio.
    pub fn status(&mut self) -> io::Result<ExitStatus> {
        self.spawn_with(&Stdio::Inherit, None)?.wait()
    }

    /// Run to completion capturing stdout and stderr; stdin reads EOF.
    pub fn output(&mut self) -> io::Result<Output> {
        self.spawn_with(&Stdio::Piped, None)?.wait_with_output()
    }

    /// Capture up to `max_output_bytes` per stream.
    ///
    /// The deadline bounds I/O and process group termination after spawn.
    /// With less than `MIN_TERMINATION_BUDGET` left, the command refuses to
    /// spawn. Executable lookup and launch in `posix_spawnp` are synchronous
    /// and can run past the deadline before capture starts.
    ///
    /// The caller must leave the child waitable and let this method reap it.
    /// Keep `SIGCHLD` at its default or use a handler that leaves this child
    /// alone. `SIG_IGN` and `SA_NOCLDWAIT` prevent tracking the process group.
    #[cfg_attr(
        not(any(test, target_os = "linux")),
        expect(dead_code, reason = "deadline capture is used on Linux and in tests")
    )]
    pub fn output_deadline(
        &mut self,
        deadline: Instant,
        cancel: Option<&AtomicBool>,
        max_output_bytes: usize,
    ) -> io::Result<DeadlineOutput> {
        let limit = Deadline {
            at: deadline,
            cancel,
        };
        let child = self.spawn_with(&Stdio::Piped, Some(limit))?;
        child.wait_with_deadline(limit, max_output_bytes)
    }

    fn spawn_with(&mut self, default: &Stdio, limit: Option<Deadline<'_>>) -> io::Result<Child> {
        if self.saw_nul {
            return Err(crate::secret::io_error(
                io::ErrorKind::InvalidInput,
                "nul byte found in provided data",
            ));
        }
        if let Some(limit) = limit {
            limit.check_spawn()?;
        }
        let default_stdin = match default {
            Stdio::Piped => &Stdio::Null,
            _ => default,
        };
        let (their_stdin, our_stdin) =
            to_child(self.stdin.as_ref().unwrap_or(default_stdin), true)?;
        let (their_stdout, our_stdout) = to_child(self.stdout.as_ref().unwrap_or(default), false)?;
        let (their_stderr, our_stderr) = to_child(self.stderr.as_ref().unwrap_or(default), false)?;
        let keep = self.keep_fd.map(Their::explicit).transpose()?;

        let mut argv: Vec<*const c_char> = self.argv.iter().map(|a| a.as_ptr()).collect();
        argv.push(std::ptr::null());

        let mut environment = Vec::new();
        let mut envp = Vec::new();
        if !self.env_remove.is_empty() {
            for (mut key, value) in std::env::vars_os() {
                if !self.env_remove.contains(&key) {
                    key.push("=");
                    key.push(value);
                    environment.push(CString::new(key.as_bytes())?);
                }
            }
            envp.extend(environment.iter().map(|s| s.as_ptr().cast_mut()));
            envp.push(std::ptr::null_mut());
        }

        // SAFETY: the spawn attribute and file action objects are initialised
        // before use and destroyed after posix_spawnp returns. argv, envp and the
        // descriptors it duplicates stay alive across the call.
        let pid = unsafe {
            let mut attrs = MaybeUninit::<libc::posix_spawnattr_t>::uninit();
            cvt_nz(libc::posix_spawnattr_init(attrs.as_mut_ptr()))?;
            let mut actions = MaybeUninit::<libc::posix_spawn_file_actions_t>::uninit();
            cvt_nz(libc::posix_spawn_file_actions_init(actions.as_mut_ptr()))?;
            let res = (|| -> io::Result<libc::pid_t> {
                for (their, target) in [
                    (&their_stdin, libc::STDIN_FILENO),
                    (&their_stdout, libc::STDOUT_FILENO),
                    (&their_stderr, libc::STDERR_FILENO),
                ] {
                    if let Some(fd) = their.fd() {
                        cvt_nz(libc::posix_spawn_file_actions_adddup2(
                            actions.as_mut_ptr(),
                            fd,
                            target,
                        ))?;
                    }
                }
                // Stdio may use the target as a source. Duplicate last and
                // use a distinct target to clear CLOEXEC only in the child.
                if let Some(fd) = keep.as_ref().and_then(Their::fd) {
                    let target = if fd == 3 { 4 } else { 3 };
                    cvt_nz(libc::posix_spawn_file_actions_adddup2(
                        actions.as_mut_ptr(),
                        fd,
                        target,
                    ))?;
                }
                let mut default_set = MaybeUninit::<libc::sigset_t>::uninit();
                cvt(libc::sigemptyset(default_set.as_mut_ptr()))?;
                cvt(libc::sigaddset(default_set.as_mut_ptr(), libc::SIGPIPE))?;
                cvt_nz(libc::posix_spawnattr_setsigdefault(
                    attrs.as_mut_ptr(),
                    default_set.as_ptr(),
                ))?;
                let mut flags = libc::POSIX_SPAWN_SETSIGDEF;
                if limit.is_some() {
                    cvt_nz(libc::posix_spawnattr_setpgroup(attrs.as_mut_ptr(), 0))?;
                    flags |= libc::POSIX_SPAWN_SETPGROUP;
                }
                cvt_nz(libc::posix_spawnattr_setflags(
                    attrs.as_mut_ptr(),
                    flags as _,
                ))?;
                if let Some(limit) = limit {
                    // A waitable leader reserves the group id until the final signal.
                    let mut old = MaybeUninit::<libc::sigaction>::uninit();
                    cvt(libc::sigaction(
                        libc::SIGCHLD,
                        std::ptr::null(),
                        old.as_mut_ptr(),
                    ))?;
                    // SAFETY: the successful query initialized old.
                    let old = old.assume_init();
                    if old.sa_sigaction == libc::SIG_IGN || old.sa_flags & libc::SA_NOCLDWAIT != 0 {
                        return Err(crate::secret::io_error(
                            io::ErrorKind::Unsupported,
                            "cannot track process-group lifetime while SIGCHLD auto-reaps children",
                        ));
                    }
                    limit.check_spawn()?;
                }
                let mut pid: libc::pid_t = 0;
                cvt_nz(libc::posix_spawnp(
                    &mut pid,
                    self.argv[0].as_ptr(),
                    actions.as_ptr(),
                    attrs.as_ptr(),
                    argv.as_ptr() as *const *mut c_char,
                    if envp.is_empty() {
                        environ as *const *mut c_char
                    } else {
                        envp.as_ptr()
                    },
                ))?;
                Ok(pid)
            })();
            libc::posix_spawn_file_actions_destroy(actions.as_mut_ptr());
            libc::posix_spawnattr_destroy(attrs.as_mut_ptr());
            res?
        };
        Ok(Child {
            pid,
            stdin: our_stdin,
            stdout: our_stdout,
            stderr: our_stderr,
        })
    }
}

impl Child {
    fn wait_with_deadline(self, limit: Deadline<'_>, cap: usize) -> io::Result<DeadlineOutput> {
        self.wait_with_deadline_using(limit, cap, terminate_pgroup)
    }

    fn wait_with_deadline_using(
        self,
        limit: Deadline<'_>,
        cap: usize,
        terminate: fn(libc::pid_t, Instant) -> io::Result<ExitStatus>,
    ) -> io::Result<DeadlineOutput> {
        let pid = self.pid;
        let io_limit = Deadline {
            at: limit.at - MIN_TERMINATION_BUDGET,
            ..limit
        };
        // Consuming the child closes every pipe before the first signal.
        let err = match self.capture_until(io_limit, cap) {
            Ok(output) => return Ok(output),
            Err(err) if err.raw_os_error() == Some(libc::ECHILD) => return Err(err),
            Err(err) => err,
        };
        match terminate(pid, limit.at) {
            Ok(_) => Err(err),
            Err(e) if e.raw_os_error() == Some(libc::ECHILD) => Err(err),
            Err(reap_err) => {
                let kind = if err.kind() == io::ErrorKind::Interrupted {
                    io::ErrorKind::Interrupted
                } else {
                    io::ErrorKind::TimedOut
                };
                Err(crate::secret::io_error(
                    kind,
                    format!("failed to reap child {pid} after {err}: {reap_err}"),
                ))
            }
        }
    }

    fn capture_until(mut self, limit: Deadline<'_>, cap: usize) -> io::Result<DeadlineOutput> {
        drop(self.stdin.take());
        let mut streams = [self.stdout, self.stderr];
        let mut fds = streams.each_ref().map(|file| libc::pollfd {
            fd: file.as_ref().map_or(-1, AsRawFd::as_raw_fd),
            events: libc::POLLIN,
            revents: 0,
        });
        for file in streams.iter().flatten() {
            set_nonblocking(file, true)?;
        }
        let mut captured = [(Vec::new(), false), (Vec::new(), false)];
        let mut scratch = [0; 4096];
        while streams.iter().any(Option::is_some) {
            let timeout = limit.remaining()?.as_millis().min(50) as c_int;
            // SAFETY: both pollfd entries are initialized and live for the call.
            match cvt(unsafe { libc::poll(fds.as_mut_ptr(), 2, timeout) }) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
            // One read per ready stream keeps a busy writer from starving the other
            // stream or the deadline. A hangup can still have buffered data.
            for (i, fd) in fds.iter_mut().enumerate() {
                if fd.revents == 0 {
                    continue;
                }
                if fd.revents & libc::POLLNVAL != 0 {
                    return Err(io::Error::from_raw_os_error(libc::EBADF));
                }
                let Some(file) = &mut streams[i] else {
                    continue;
                };
                match file.read(&mut scratch) {
                    Ok(0) => {
                        streams[i] = None;
                        fd.fd = -1;
                    }
                    Ok(n) => {
                        let (bytes, truncated) = &mut captured[i];
                        let keep = n.min(cap - bytes.len());
                        bytes.extend_from_slice(&scratch[..keep]);
                        *truncated |= keep < n;
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        let [(stdout, stdout_truncated), (stderr, stderr_truncated)] = captured;
        Ok(DeadlineOutput {
            status: wait_until(self.pid, limit)?,
            stdout,
            stderr,
            stdout_truncated,
            stderr_truncated,
        })
    }

    /// Close stdin, then wait for the child to exit.
    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        drop(self.stdin.take());
        let mut status: c_int = 0;
        loop {
            // SAFETY: status is a valid out-pointer for the call.
            match cvt(unsafe { libc::waitpid(self.pid, &mut status, 0) }) {
                Ok(_) => return Ok(ExitStatus::from_raw(status)),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
    }

    /// Close stdin, drain the captured streams, then wait for the child.
    pub fn wait_with_output(mut self) -> io::Result<Output> {
        drop(self.stdin.take());
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        match (self.stdout.take(), self.stderr.take()) {
            (None, None) => {}
            (Some(out), None) => {
                (&out).read_to_end(&mut stdout)?;
            }
            (None, Some(err)) => {
                (&err).read_to_end(&mut stderr)?;
            }
            (Some(out), Some(err)) => read_output(&out, &mut stdout, &err, &mut stderr)?,
        }
        let status = self.wait()?;
        Ok(Output {
            status,
            stdout,
            stderr,
        })
    }
}

fn wait_until(pid: libc::pid_t, limit: Deadline<'_>) -> io::Result<ExitStatus> {
    loop {
        limit.remaining()?;
        let mut status = 0;
        // SAFETY: status is writable and pid identifies the spawned child.
        match cvt(unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) }) {
            Ok(0) => std::thread::sleep(limit.remaining()?.min(Duration::from_millis(10))),
            Ok(_) => return Ok(ExitStatus::from_raw(status)),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

fn reap_bounded(pid: libc::pid_t, deadline: Instant) -> io::Result<ExitStatus> {
    let end = deadline.min(Instant::now() + REAP_BUDGET);
    loop {
        let mut status = 0;
        // SAFETY: status is writable and pid identifies the spawned child.
        match cvt(unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) }) {
            Ok(0) => {}
            Ok(_) => return Ok(ExitStatus::from_raw(status)),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
        let remaining = end.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        std::thread::sleep(remaining.min(Duration::from_millis(10)));
    }
}

fn terminate_pgroup(pid: libc::pid_t, deadline: Instant) -> io::Result<ExitStatus> {
    // SAFETY: POSIX_SPAWN_SETPGROUP assigned the child's positive pid as its pgid.
    unsafe { libc::kill(-pid, libc::SIGTERM) };
    // Descendants need the grace period even if the leader has exited.
    let grace = deadline
        .saturating_duration_since(Instant::now())
        .saturating_sub(REAP_BUDGET)
        .min(TERM_GRACE);
    if !grace.is_zero() {
        std::thread::sleep(grace);
    }
    // SAFETY: keeping the leader unreaped prevents reuse of the group id.
    unsafe { libc::kill(-pid, libc::SIGKILL) };
    reap_bounded(pid, deadline)
}

/// Drain two pipes together so neither fills up while the other is read.
fn read_output(
    out: &File,
    stdout: &mut Vec<u8>,
    err: &File,
    stderr: &mut Vec<u8>,
) -> io::Result<()> {
    set_nonblocking(out, true)?;
    set_nonblocking(err, true)?;
    let mut fds = [
        libc::pollfd {
            fd: out.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: err.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    loop {
        // SAFETY: fds holds two initialised pollfd entries.
        match cvt(unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) }) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
        if fds[0].revents != 0 && drain(out, stdout)? {
            set_nonblocking(err, false)?;
            return (&*err).read_to_end(stderr).map(drop);
        }
        if fds[1].revents != 0 && drain(err, stderr)? {
            set_nonblocking(out, false)?;
            return (&*out).read_to_end(stdout).map(drop);
        }
    }
}

/// Read everything currently available; true at end of file.
fn drain(f: &File, dst: &mut Vec<u8>) -> io::Result<bool> {
    match (&*f).read_to_end(dst) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(false),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
pub(crate) mod faults {
    use super::Command;
    use std::path::Path;

    #[derive(Debug, Clone, Copy)]
    pub(crate) enum Fault {
        Hung,
        IgnoreTerm,
        AfterEof,
        PipeHolder,
        Orphan,
        CleanupOrphan,
    }

    impl Fault {
        /// The marker records the leader pid followed by any pipe holder's pid.
        pub(crate) fn command(self, marker: &Path) -> Command {
            let script = match self {
                Self::Hung => r#"echo $$ > "$1"; exec sleep 30"#,
                Self::IgnoreTerm => {
                    r#"
                    trap 'echo TERM > "$1.term"; trap "" TERM; exec sleep 30' TERM
                    sleep 30 &
                    echo $$ > "$1"
                    wait
                "#
                }
                Self::AfterEof => r#"exec >&- 2>&-; echo $$ > "$1"; exec sleep 30"#,
                Self::PipeHolder => r#"(trap '' TERM; exec sleep 30) & echo $$ $! > "$1"; wait"#,
                Self::Orphan => r#"(trap '' TERM; exec sleep 30) & echo $$ $! > "$1"; exit 0"#,
                Self::CleanupOrphan => {
                    r#"
                    (
                        trap 'sleep 0.1; echo done > "$1.cleaned"; exit 0' TERM
                        sleep 30 &
                        wait
                    ) &
                    echo $$ $! > "$1"
                    exit 0
                "#
                }
            };
            let mut command = Command::new("sh");
            command.args(&["-c", script, "sh", marker.to_str().unwrap()]);
            command
        }
    }
}

#[cfg(test)]
mod tests {
    use super::faults::Fault;
    use super::*;
    use std::fs;
    use std::os::unix::fs::DirBuilderExt;
    use std::path::Path;
    use std::thread;

    fn assert_gone(marker: &Path, expected: usize) {
        let pids: Vec<libc::pid_t> = fs::read_to_string(marker)
            .unwrap()
            .split_whitespace()
            .map(|pid| pid.parse().unwrap())
            .collect();
        assert_eq!(pids.len(), expected);
        let until = Instant::now() + Duration::from_secs(1);
        for pid in pids {
            // An orphan's new parent may need a scheduling turn to reap it.
            loop {
                // SAFETY: signal zero only checks whether the recorded pid exists.
                if unsafe { libc::kill(pid, 0) } == -1 {
                    assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::ESRCH));
                    break;
                }
                assert!(Instant::now() < until, "pid {pid} survived");
                thread::sleep(Duration::from_millis(5));
            }
        }
    }

    fn check_spawn_refusal(marker: &Path) {
        let cancel = AtomicBool::new(true);
        let mut command = Command::new("sh");
        command.args(&["-c", r#"echo $$ > "$1""#, "sh", marker.to_str().unwrap()]);
        let start = Instant::now();
        let short = start + Duration::from_millis(299);
        let long = start + Duration::from_secs(3);
        assert_eq!(
            command.output_deadline(short, None, 0).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(
            command
                .output_deadline(long, Some(&cancel), 0)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Interrupted
        );
        assert_eq!(
            command
                .arg("\0")
                .output_deadline(short, Some(&cancel), 0)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(start.elapsed() < Duration::from_millis(100));
        assert!(!marker.try_exists().unwrap());
    }

    fn check_timeout(fault: Fault, marker: &Path, expected: usize) {
        let mut command = fault.command(marker);
        let start = Instant::now();
        let deadline = start + Duration::from_millis(550);
        let err = command.output_deadline(deadline, None, 0).unwrap_err();
        let end = Instant::now();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{fault:?}");
        assert!(
            end >= deadline - MIN_TERMINATION_BUDGET && end < deadline,
            "{fault:?} took {:?}",
            end - start
        );
        if matches!(fault, Fault::IgnoreTerm) {
            assert!(end >= deadline - REAP_BUDGET);
            assert!(marker.with_extension("term").exists());
        }
        assert_gone(marker, expected);
        if matches!(fault, Fault::CleanupOrphan) {
            assert!(marker.with_extension("cleaned").exists());
        }
    }

    fn check_reap(marker: &Path) {
        let limit = Deadline {
            at: Instant::now() + Duration::from_secs(3),
            cancel: None,
        };
        let child = Fault::IgnoreTerm
            .command(marker)
            .spawn_with(&Stdio::Piped, Some(limit))
            .unwrap();
        let pid = child.pid;
        drop(child);
        // The live child keeps waitpid returning zero for the whole reap window.
        let start = Instant::now();
        let result = reap_bounded(pid, limit.at);
        let elapsed = start.elapsed();
        let status = terminate_pgroup(pid, limit.at).unwrap();
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(
            (REAP_BUDGET..Duration::from_millis(200)).contains(&elapsed),
            "{elapsed:?}"
        );
        assert!(marker.with_extension("term").exists());
        assert_eq!(status.signal(), Some(libc::SIGKILL));
        assert_gone(marker, 1);
    }

    fn check_cancel(marker: &Path) {
        let cancel = AtomicBool::new(false);
        let deadline = Instant::now() + Duration::from_secs(3);
        thread::scope(|scope| {
            let worker = scope.spawn(|| {
                Fault::PipeHolder
                    .command(marker)
                    .output_deadline(deadline, Some(&cancel), 0)
            });
            while !fs::read_to_string(marker).is_ok_and(|s| s.ends_with('\n')) {
                assert!(Instant::now() < deadline);
                thread::sleep(Duration::from_millis(5));
            }
            let start = Instant::now();
            cancel.store(true, Ordering::Release);
            let err = worker.join().unwrap().unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::Interrupted);
            assert!(start.elapsed() < Duration::from_millis(400));
        });
        assert_gone(marker, 2);
    }

    fn check_capture() {
        let out = Command::new("sh")
            .args(&[
                "-c",
                "printf a; printf de >&2; printf b; printf f >&2; exit 7",
            ])
            .output_deadline(Instant::now() + Duration::from_secs(3), None, 2)
            .unwrap();
        assert_eq!(out.status.code(), Some(7));
        assert_eq!(out.stdout, b"ab");
        assert_eq!(out.stderr, b"de");
        assert!(!out.stdout_truncated);
        assert!(out.stderr_truncated);

        for (size, cap) in [(262144, 65536), (65536, 65536), (1, 0)] {
            let out = Command::new("sh")
                .args(&[
                    "-c",
                    r#"
                    if read -r line; then exit 1; fi
                    head -c "$1" /dev/zero
                    head -c "$1" /dev/zero >&2
                "#,
                    "sh",
                    &size.to_string(),
                ])
                .output_deadline(Instant::now() + Duration::from_secs(3), None, cap)
                .unwrap();
            assert!(out.status.success());
            assert_eq!(out.stdout, vec![0; cap]);
            assert_eq!(out.stderr, vec![0; cap]);
            assert_eq!(out.stdout_truncated, size > cap);
            assert_eq!(out.stderr_truncated, size > cap);
        }
    }

    #[test]
    fn output_deadline_kills_pgroup_descendants_post_eof_and_bounded_reap() {
        let dir = std::env::temp_dir().join(format!("zeronat-spawn-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        check_spawn_refusal(&dir.join("refused"));
        check_timeout(Fault::Hung, &dir.join("hung"), 1);
        check_timeout(Fault::IgnoreTerm, &dir.join("ignore"), 1);
        check_timeout(Fault::PipeHolder, &dir.join("holder"), 2);
        check_timeout(Fault::Orphan, &dir.join("orphan"), 2);
        check_timeout(Fault::CleanupOrphan, &dir.join("cleanup"), 2);
        check_timeout(Fault::AfterEof, &dir.join("eof"), 1);
        check_reap(&dir.join("reap"));
        check_cancel(&dir.join("cancel"));
        fs::remove_dir_all(dir).unwrap();
        check_capture();
    }

    #[test]
    fn lost_child_ownership_leaves_the_group_alone() {
        use std::os::unix::process::CommandExt;

        let limit = Deadline {
            at: Instant::now() + Duration::from_secs(3),
            cancel: None,
        };
        // The peer keeps the group alive after the leader is reaped.
        let mut leader = Command::new("cat")
            .stdin(Stdio::Piped)
            .spawn_with(&Stdio::Null, Some(limit))
            .unwrap();
        let mut peer = std::process::Command::new("cat")
            .process_group(leader.pid)
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        assert!(leader.wait().unwrap().success());
        let result = leader.wait_with_deadline(limit, 0);
        let status = peer.wait().unwrap();
        assert_eq!(result.unwrap_err().raw_os_error(), Some(libc::ECHILD));
        assert!(status.success(), "{status}");
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn reap_collects_waitable_leader() {
        let limit = Deadline {
            at: Instant::now() + Duration::from_secs(3),
            cancel: None,
        };
        let child = Command::new("true")
            .spawn_with(&Stdio::Null, Some(limit))
            .unwrap();
        let pid = child.pid;
        let mut info = MaybeUninit::<libc::siginfo_t>::uninit();
        // SAFETY: info is writable and WNOWAIT leaves the child's status available.
        cvt(unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                info.as_mut_ptr(),
                libc::WEXITED | libc::WNOWAIT,
            )
        })
        .unwrap();
        let result = reap_bounded(pid, Instant::now());
        // SAFETY: a null status pointer discards any uncollected exit status.
        let follow_up = cvt(unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG) });
        assert!(result.unwrap().success());
        assert_eq!(follow_up.unwrap_err().raw_os_error(), Some(libc::ECHILD));
    }

    #[test]
    fn tight_deadline_reaps_live_group_leader() {
        let limit = Deadline {
            at: Instant::now() + Duration::from_secs(3),
            cancel: None,
        };
        // Wait for SIGTERM to be ignored before racing the two signals.
        let mut child = Command::new("sh")
            .args(&["-c", "trap '' TERM; printf x; exec sleep 30"])
            .spawn_with(&Stdio::Piped, Some(limit))
            .unwrap();
        child.stdout.as_mut().unwrap().read_exact(&mut [0]).unwrap();
        let pid = child.pid;
        let deadline = Instant::now() + Duration::from_millis(120);
        let result = terminate_pgroup(pid, deadline);
        let end = Instant::now();
        let mut status = 0;
        // SAFETY: status is writable and pid identifies the spawned child.
        let follow_up = cvt(unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) });
        assert_eq!(result.unwrap().signal(), Some(libc::SIGKILL));
        assert_eq!(follow_up.unwrap_err().raw_os_error(), Some(libc::ECHILD));
        assert!(end <= deadline + Duration::from_millis(30));
    }

    #[test]
    fn expired_deadline_does_not_wait_for_live_child() {
        let mut command = std::process::Command::new("sleep");
        let mut child = command.arg("30").spawn().unwrap();
        let pid = child.id() as libc::pid_t;
        let start = Instant::now();
        let result = reap_bounded(pid, start);
        let elapsed = start.elapsed();
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(elapsed < REAP_BUDGET / 2, "{elapsed:?}");
    }

    #[test]
    fn deadline_refuses_sigchld_auto_reap() {
        const MODE: &str = "ZERONAT_SPAWN_SIGCHLD_HELPER";
        let Some(mode) = std::env::var_os(MODE) else {
            for mode in ["ignore", "nocldwait"] {
                let status = std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", thread::current().name().unwrap(), "--nocapture"])
                    .env(MODE, mode)
                    .status()
                    .unwrap();
                assert!(status.success(), "{mode}: {status}");
            }
            return;
        };

        // SAFETY: only this test runs in the subprocess. The mask is initialized
        // before sigaction installs the disposition.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            cvt(libc::sigemptyset(&mut action.sa_mask)).unwrap();
            if mode == "ignore" {
                action.sa_sigaction = libc::SIG_IGN;
            } else {
                action.sa_sigaction = libc::SIG_DFL;
                action.sa_flags = libc::SA_NOCLDWAIT;
            }
            cvt(libc::sigaction(
                libc::SIGCHLD,
                &action,
                std::ptr::null_mut(),
            ))
            .unwrap();
        }
        let dir = std::env::temp_dir().join(format!("zeronat-sigchld-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let marker = dir.join("started");
        let result = Command::new("touch")
            .arg(marker.to_str().unwrap())
            .output_deadline(Instant::now() + Duration::from_secs(3), None, 0);
        let started = marker.try_exists().unwrap();
        fs::remove_dir_all(dir).unwrap();
        assert!(!started, "{mode:?} allowed the child to start");
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Unsupported);
    }

    #[test]
    fn failed_reap_preserves_timeout_and_cancellation() {
        for (cancelled, kind) in [
            (false, io::ErrorKind::TimedOut),
            (true, io::ErrorKind::Interrupted),
        ] {
            let cancel = AtomicBool::new(false);
            let mut limit = Deadline {
                at: Instant::now() + Duration::from_secs(3),
                cancel: Some(&cancel),
            };
            let mut child = Command::new("cat")
                .stdin(Stdio::Piped)
                .spawn_with(&Stdio::Piped, Some(limit))
                .unwrap();
            let pid = child.pid;
            // Keep cat blocked on stdin until the failed reap returns.
            let input = child.stdin.take().unwrap();
            cancel.store(cancelled, Ordering::Release);
            let start = Instant::now();
            limit.at = start;
            let result = child.wait_with_deadline_using(limit, 0, reap_bounded);
            let elapsed = start.elapsed();
            drop(input);
            let status = reap_bounded(pid, Instant::now() + REAP_BUDGET).unwrap();
            assert!(status.success());
            let err = result.unwrap_err();
            assert!(elapsed < REAP_BUDGET / 2, "{elapsed:?}");
            assert_eq!(err.kind(), kind);
            assert!(err
                .to_string()
                .contains(&format!("failed to reap child {pid} after ")));
        }
    }

    #[cfg(target_os = "linux")]
    fn check_pipe_error(file: File, expected: i32) {
        let limit = Deadline {
            at: Instant::now() + Duration::from_secs(3),
            cancel: None,
        };
        let mut child = Command::new("sleep")
            .arg("30")
            .spawn_with(&Stdio::Piped, Some(limit))
            .unwrap();
        let pid = child.pid;
        child.stderr = Some(file);
        let err = child.wait_with_deadline(limit, 1).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(expected));
        // SAFETY: signal zero checks existence without sending a signal.
        assert_eq!(unsafe { libc::kill(pid, 0) }, -1);
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::ESRCH));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn output_deadline_reaps_after_pipe_error() {
        use std::os::unix::fs::OpenOptionsExt;

        let dir = std::env::temp_dir();
        // O_PATH rejects FIONBIO. A readable directory accepts FIONBIO but fails read.
        let path = File::options()
            .read(true)
            .custom_flags(libc::O_PATH)
            .open(&dir)
            .unwrap();
        check_pipe_error(path, libc::EBADF);
        check_pipe_error(File::open(dir).unwrap(), libc::EISDIR);
    }
}
