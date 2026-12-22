//! Exclusive raw interface ownership and bridge forwarding rules.

use std::collections::HashSet;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::{bpf::MAX_RAW_WAN_MACS, validate_iface_name};
use crate::spawn::{Command, DeadlineOutput, MIN_TERMINATION_BUDGET};
use crate::Result;

const INSTALL_DEADLINE: Duration = Duration::from_secs(15);
const CLEANUP_DEADLINE: Duration = Duration::from_secs(8);
const CMD_DEADLINE: Duration = Duration::from_secs(2);
const MAX_EBTABLES_OUTPUT: usize = 64 * 1024;

fn listing_growth(chain: &str, iface: &str) -> usize {
    let header = "\nBridge chain: , entries: 32, policy: RETURN\n".len() + chain.len();
    let rule = "-i  -d ff:ff:ff:ff:ff:ff -j DROP\n".len() + iface.len();
    let jump = "-j \n".len() + chain.len();
    // Allow for legacy and nft formatting and growth of the FORWARD entry count.
    header + MAX_RAW_WAN_MACS * rule + jump + 2048
}

fn iface_hash(iface: &str, bytes: usize) -> String {
    crate::secret::hex(&crate::hash::blake2s(&[iface.as_bytes()])[..bytes])
}

pub fn chain_name(iface: &str) -> Result<String> {
    validate_iface_name(iface)?;
    let prefix: String = iface
        .chars()
        .take(8)
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    Ok(format!("ZN_{prefix}_{}", iface_hash(iface, 6)))
}

#[derive(Debug)]
pub struct RawIfaceLock {
    fd: OwnedFd,
    iface: String,
    path: PathBuf,
    in_use: Arc<AtomicBool>,
}

fn is_directory(path: &Path) -> io::Result<bool> {
    match fs::metadata(path) {
        Ok(meta) => Ok(meta.is_dir()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

impl RawIfaceLock {
    pub fn iface(&self) -> &str {
        &self.iface
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn acquire(iface: &str, lock_dir: Option<&Path>) -> Result<Self> {
        Self::acquire_with_roots(
            iface,
            lock_dir,
            Path::new("/run"),
            Path::new("/var/run"),
            Path::new("/tmp/zeronat-locks"),
        )
    }

    fn acquire_with_roots(
        iface: &str,
        lock_dir: Option<&Path>,
        run: &Path,
        var_run: &Path,
        tmp: &Path,
    ) -> Result<Self> {
        validate_iface_name(iface)?;
        let dir = if let Some(dir) = lock_dir {
            dir.to_owned()
        } else if is_directory(run)? {
            run.join("zeronat")
        } else if is_directory(var_run)? {
            var_run.join("zeronat")
        } else {
            tmp.to_owned()
        };
        match DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                let meta = fs::symlink_metadata(&dir)?;
                if !meta.is_dir() {
                    return Err(errf!("raw lock path is not a directory"));
                }
                // A different user could replace the inode in a shared temporary directory.
                // SAFETY: geteuid takes no arguments.
                let uid = unsafe { libc::geteuid() };
                if dir == tmp && (meta.uid() != uid || meta.mode() & 0o022 != 0) {
                    return Err(errf!("unsafe raw lock directory"));
                }
            }
            Err(e) => return Err(e.into()),
        }
        let path = dir.join(format!("raw-{}.lock", iface_hash(iface, 8)));
        // Keep the inode in place across close and reacquisition.
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(&path)?;
        if !file.metadata()?.is_file() {
            return Err(errf!("raw interface lock must be a regular file"));
        }
        loop {
            // SAFETY: file owns the descriptor throughout the call.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                break;
            }
            let e = io::Error::last_os_error();
            match e.kind() {
                io::ErrorKind::Interrupted => continue,
                io::ErrorKind::WouldBlock => {
                    return Err(errf!(
                        "raw interface {iface} is already owned by another zeronat instance"
                    ));
                }
                _ => return Err(e.into()),
            }
        }
        Ok(Self {
            fd: file.into(),
            iface: iface.to_owned(),
            path,
            in_use: Arc::new(AtomicBool::new(false)),
        })
    }
}

fn local_unicast(mac: &[u8; 6]) -> bool {
    mac[0] & 3 == 2
}

fn owned_drop(tokens: &[&str], iface: &str) -> bool {
    let (name, mac) = match tokens {
        ["-d", mac, "-i", name, "-j", "DROP"] | ["-i", name, "-d", mac, "-j", "DROP"] => {
            (*name, *mac)
        }
        _ => return false,
    };
    if name != iface {
        return false;
    }
    let mut parts = mac.split(':');
    let mut bytes = [0; 6];
    for byte in &mut bytes {
        let Some(part) = parts.next() else {
            return false;
        };
        if !(1..=2).contains(&part.len()) || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        let Ok(value) = u8::from_str_radix(part, 16) else {
            return false;
        };
        *byte = value;
    }
    parts.next().is_none() && local_unicast(&bytes)
}

fn inspect_chain(
    table: &str,
    chain: &str,
    iface: &str,
    allow_empty: bool,
) -> Result<Option<ChainState>> {
    parse_listing(table, chain, Some((iface, allow_empty)))
}

struct ChainState {
    entries: usize,
    refs: usize,
    listing_bytes: usize,
}

// Read-only observations also need to describe empty and foreign chains.
fn parse_listing(
    table: &str,
    chain: &str,
    owner: Option<(&str, bool)>,
) -> Result<Option<ChainState>> {
    let malformed = || errf!("incomplete or invalid ebtables filter listing");
    let mut lines = table
        .split_inclusive('\n')
        .map(|line| (line.trim(), line.len()))
        .filter(|(line, _)| !line.is_empty())
        .peekable();
    let _ = lines.next_if(|(line, _)| *line == "Bridge table: filter");
    let mut seen = HashSet::new();
    let mut chain_entries = None;
    let mut refs = 0;
    let mut listing_bytes = 0;
    while let Some((header, header_bytes)) = lines.next() {
        let (name, rest) = header
            .strip_prefix("Bridge chain: ")
            .and_then(|s| s.split_once(", entries: "))
            .ok_or_else(malformed)?;
        let (count, policy) = rest.split_once(", policy: ").ok_or_else(malformed)?;
        let entries = count.parse::<usize>().map_err(|_| malformed())?;
        if !count.bytes().all(|b| b.is_ascii_digit())
            || name.is_empty()
            || name.contains('\0')
            || name.contains(char::is_whitespace)
            || !seen.insert(name)
            || !matches!(policy, "ACCEPT" | "DROP" | "RETURN" | "CONTINUE")
        {
            return Err(malformed());
        }
        if name == chain {
            listing_bytes += header_bytes;
            chain_entries = Some(entries);
            if let Some((_, allow_empty)) = owner {
                let valid_count = entries <= MAX_RAW_WAN_MACS && (allow_empty || entries > 0);
                if policy != "RETURN" || !valid_count {
                    return Err(errf!("cannot verify ownership of ebtables chain {chain}"));
                }
            }
        }
        for _ in 0..entries {
            let (rule, rule_bytes) = lines.next().ok_or_else(malformed)?;
            if !rule.starts_with('-') || rule.contains('\0') {
                return Err(malformed());
            }
            let tokens: Vec<_> = rule.split_ascii_whitespace().collect();
            if tokens.len() < 2 || tokens.last() == Some(&"-j") {
                return Err(malformed());
            }
            if name == chain && owner.is_some_and(|(iface, _)| !owned_drop(&tokens, iface)) {
                return Err(errf!("foreign rule in ebtables chain {chain}"));
            }
            let references_chain = tokens.contains(&chain);
            if references_chain {
                if owner.is_some() && (name != "FORWARD" || tokens != ["-j", chain]) {
                    return Err(errf!("foreign reference to ebtables chain {chain}"));
                }
                refs += 1;
            }
            if name == chain || references_chain {
                listing_bytes += rule_bytes;
            }
        }
    }
    for builtin in ["INPUT", "FORWARD", "OUTPUT"] {
        if !seen.contains(builtin) {
            return Err(malformed());
        }
    }
    if let Some(entries) = chain_entries {
        Ok(Some(ChainState {
            entries,
            refs,
            listing_bytes,
        }))
    } else if refs == 0 {
        Ok(None)
    } else {
        Err(errf!("reference to missing ebtables chain {chain}"))
    }
}

#[derive(Debug)]
pub struct EbtablesGuard {
    program: String,
    iface: String,
    chain: String,
    cleanup_deadline: Duration,
    cmd_deadline: Duration,
    active: bool,
    // Keep the flock through cleanup even if the caller releases its descriptor.
    lock: OwnedFd,
    in_use: Arc<AtomicBool>,
}

impl EbtablesGuard {
    pub fn chain(&self) -> &str {
        &self.chain
    }

    pub fn install(
        iface: &str,
        pool: &[[u8; 6]],
        lock: &RawIfaceLock,
        cancel: Option<&AtomicBool>,
    ) -> Result<Self> {
        Self::install_with(
            "ebtables",
            iface,
            pool,
            lock,
            cancel,
            INSTALL_DEADLINE,
            CLEANUP_DEADLINE,
            CMD_DEADLINE,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "independent command and lifecycle deadlines"
    )]
    fn install_with(
        program: &str,
        iface: &str,
        pool: &[[u8; 6]],
        lock: &RawIfaceLock,
        cancel: Option<&AtomicBool>,
        install_budget: Duration,
        cleanup_budget: Duration,
        cmd_budget: Duration,
    ) -> Result<Self> {
        let deadline = Instant::now() + install_budget;
        let chain = chain_name(iface)?;
        if lock.iface() != iface {
            return Err(errf!("raw interface lock does not cover {iface}"));
        }
        if !(1..=MAX_RAW_WAN_MACS).contains(&pool.len()) || !pool.iter().all(local_unicast) {
            return Err(errf!("invalid WAN MAC pool for {iface}"));
        }
        let fd = lock.fd.try_clone()?;
        if lock.in_use.swap(true, Ordering::AcqRel) {
            return Err(errf!("ebtables guard already in use for {iface}"));
        }
        let mut guard = Self {
            program: program.to_owned(),
            iface: iface.to_owned(),
            chain,
            cleanup_deadline: cleanup_budget,
            cmd_deadline: cmd_budget,
            active: false,
            lock: fd,
            in_use: Arc::clone(&lock.in_use),
        };
        let chain = guard.chain();
        let table = guard.listing(deadline, cancel)?;
        let orphan = inspect_chain(&table, chain, iface, false)?;
        let retained = table.len() - orphan.as_ref().map_or(0, |s| s.listing_bytes);
        if retained + listing_growth(chain, iface) >= MAX_EBTABLES_OUTPUT {
            return Err(errf!("insufficient space in ebtables listing for cleanup"));
        }
        if let Some(ChainState { refs, .. }) = orphan {
            guard.remove(refs, refs.max(1) + 1, deadline, cancel)?;
        }

        let mut chain_created = false;
        let mut link_attempted = false;
        let result = (|| -> Result<()> {
            guard
                .checked(&["-N", chain, "-P", "RETURN"], deadline, cancel)
                .map_err(|e| {
                    let state = guard.observe_residual_state(deadline, cancel);
                    errf!("ebtables -N {chain} failed or was interrupted ({e}), {state}")
                })?;
            chain_created = true;
            for [a, b, c, d, e, f] in pool {
                let mac = format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}");
                guard.checked(
                    &["-A", chain, "-i", iface, "-d", &mac, "-j", "DROP"],
                    deadline,
                    cancel,
                )?;
            }
            // A lost reply can leave a jump even when insertion reports an error.
            link_attempted = true;
            guard.checked(&["-I", "FORWARD", "1", "-j", chain], deadline, cancel)?;
            Ok(())
        })();
        if let Err(e) = result {
            if chain_created {
                guard.cleanup(true, link_attempted);
            }
            return Err(e);
        }
        guard.active = true;
        Ok(guard)
    }

    fn run(
        &self,
        args: &[&str],
        deadline: Instant,
        cancel: Option<&AtomicBool>,
    ) -> Result<DeadlineOutput> {
        Command::new(&self.program)
            .keep_fd(self.lock.as_raw_fd())
            .env_remove("EBTABLES_ATOMIC_FILE")
            .args(&["-t", "filter"])
            .args(args)
            .output_deadline(
                (Instant::now() + self.cmd_deadline).min(deadline),
                cancel,
                MAX_EBTABLES_OUTPUT,
            )
            .map_err(|e| errf!("ebtables {} failed: {e}", args[0]))
    }

    fn checked(
        &self,
        args: &[&str],
        deadline: Instant,
        cancel: Option<&AtomicBool>,
    ) -> Result<DeadlineOutput> {
        let output = self.run(args, deadline, cancel)?;
        if !output.status.success() {
            return Err(Self::command_error(args[0], &output));
        }
        Ok(output)
    }

    fn command_error(op: &str, output: &DeadlineOutput) -> crate::Error {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let suffix = if output.stderr_truncated { "..." } else { "" };
        errf!(
            "ebtables {op} failed ({}): {}{suffix}",
            output.status,
            stderr.trim()
        )
    }

    fn listing(&self, deadline: Instant, cancel: Option<&AtomicBool>) -> Result<String> {
        let output = self.checked(&["-L"], deadline, cancel)?;
        if output.stdout_truncated {
            return Err(errf!("truncated ebtables filter listing"));
        }
        Ok(String::from_utf8(output.stdout)?)
    }

    fn observe(
        &self,
        deadline: Instant,
        cancel: Option<&AtomicBool>,
    ) -> Result<Option<ChainState>> {
        parse_listing(&self.listing(deadline, cancel)?, self.chain(), None)
    }

    fn observe_residual_state(&self, deadline: Instant, cancel: Option<&AtomicBool>) -> String {
        const UNKNOWN: &str = "residual state unknown (left untouched)";
        if cancel.is_some_and(|flag| flag.load(Ordering::Acquire))
            || deadline.saturating_duration_since(Instant::now()) < MIN_TERMINATION_BUDGET
        {
            return UNKNOWN.to_owned();
        }
        let chain = self.chain();
        match self.observe(deadline, cancel) {
            Ok(None) => format!("residual state: chain {chain} absent"),
            Ok(Some(ChainState { entries: 0, .. })) => {
                format!("residual state: empty chain {chain} present (left untouched)")
            }
            Ok(Some(ChainState { entries, .. })) => format!(
                "residual state: chain {chain} present with {entries} entries (left untouched)"
            ),
            Err(_) => UNKNOWN.to_owned(),
        }
    }

    fn verify_unreferenced(&self, deadline: Instant, cancel: Option<&AtomicBool>) -> Result<()> {
        if self.observe(deadline, cancel)?.is_some_and(|s| s.refs != 0) {
            return Err(errf!("ebtables chain {} is still referenced", self.chain));
        }
        Ok(())
    }

    fn remove(
        &self,
        expected_refs: usize,
        max_attempts: usize,
        deadline: Instant,
        cancel: Option<&AtomicBool>,
    ) -> Result<()> {
        let chain = self.chain();
        let mut removed = 0;
        while removed < max_attempts {
            let output = self.run(&["-D", "FORWARD", "-j", chain], deadline, cancel)?;
            match output.status.code() {
                Some(0) => removed += 1,
                Some(_) => {
                    let premature = removed < expected_refs;
                    if premature && self.verify_unreferenced(deadline, cancel).is_err() {
                        return Err(Self::command_error("-D", &output));
                    }
                    break;
                }
                None => return Err(errf!("ebtables -D interrupted ({})", output.status)),
            }
        }
        if max_attempts != 0 && removed == max_attempts {
            self.verify_unreferenced(deadline, cancel)?;
        }
        let cancelled = || cancel.is_some_and(|flag| flag.load(Ordering::Acquire));
        if cancelled() {
            return Err(io::Error::from(io::ErrorKind::Interrupted).into());
        }
        if deadline.saturating_duration_since(Instant::now()) < 2 * MIN_TERMINATION_BUDGET {
            return Err(io::Error::from(io::ErrorKind::TimedOut).into());
        }
        // An empty chain cannot prove ownership on the next startup.
        self.checked(&["-F", chain], deadline, None)?;
        self.checked(&["-X", chain], deadline, None)
            .map_err(|e| errf!("empty chain {chain} may remain after flush ({e})"))?;
        if cancelled() {
            return Err(io::Error::from(io::ErrorKind::Interrupted).into());
        }
        Ok(())
    }

    fn cleanup(&self, allow_empty: bool, unlink_hint: bool) {
        let deadline = Instant::now() + self.cleanup_deadline;
        let ownership = self
            .listing(deadline, None)
            .and_then(|table| inspect_chain(&table, self.chain(), &self.iface, allow_empty));
        let result = match ownership {
            Ok(None) => return,
            Ok(Some(ChainState { refs, .. })) => {
                let attempts = if refs > 0 || unlink_hint {
                    refs.max(1) + 1
                } else {
                    0
                };
                self.remove(refs, attempts, deadline, None)
            }
            Err(e) => Err(e),
        };
        if let Err(e) = result {
            write_cleanup_error(self.chain(), &e);
        }
    }
}

fn write_cleanup_error(chain: &str, err: &dyn std::fmt::Display) {
    use std::io::Write;

    let mut stderr = libc::pollfd {
        fd: libc::STDERR_FILENO,
        events: libc::POLLOUT,
        revents: 0,
    };
    const CAP: usize = 512;
    let mut buf = [0; CAP];
    let mut remaining = &mut buf[..];
    let _ = writeln!(
        remaining,
        "failed to clean up ebtables chain {chain}: {err}"
    );
    let len = CAP - remaining.len();
    // SAFETY: stderr and the initialized message are live across both calls.
    unsafe {
        if libc::poll(&mut stderr, 1, 0) == 1 && stderr.revents == libc::POLLOUT {
            libc::write(stderr.fd, buf.as_ptr().cast(), len);
        }
    }
}

impl Drop for EbtablesGuard {
    fn drop(&mut self) {
        if self.active {
            self.active = false;
            self.cleanup(false, true);
        }
        self.in_use.store(false, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::ExitStatusExt;
    use std::process::{self, Stdio};
    use std::thread;

    const IFACE: &str = "wan.1";
    const HOLDER: &str = "ZERONAT_TEST_EBTABLES_HOLDER";
    const TWO: [[u8; 6]; 2] = [[2, 0, 5, 10, 0, 1], [2, 0, 5, 10, 0, 2]];
    const BASE: &str = "\
Bridge table: filter
Bridge chain: INPUT, entries: 0, policy: ACCEPT
Bridge chain: FORWARD, entries: 0, policy: ACCEPT
Bridge chain: OUTPUT, entries: 0, policy: ACCEPT
";
    const MOCK: &str = r#"#!/bin/sh
set -eu
cd "${0%/*}"
if test "${EBTABLES_ATOMIC_FILE+x}" = x; then
    touch redirected
    exit 2
fi
echo "$*" >> calls
test "$1 $2" = "-t filter"
shift 2
fault=$(cat fault)
case "$fault:$1" in
    fail-L:-L|fail-N:-N|fail-A:-A|fail-I:-I|fail-D:-D|lost-I:-D|fail-X:-X) exit 2 ;;
    foreign-A:-A) echo '-j ACCEPT' >> rules; exit 2 ;;
    keep-jump:-D) exit 0 ;;
    bad-list:-D) echo invalid > listing; exit 2 ;;
    hang-D:-D|hang-F:-F|hang-X:-X|hang-L:-L) exec sleep 30 ;;
esac
case "$1" in
    -L)
        if test -f listing; then
            cat listing
            exit 0
        fi
        echo 'Bridge table: filter'
        echo 'Bridge chain: INPUT, entries: 0, policy: ACCEPT'
        echo "Bridge chain: FORWARD, entries: $(wc -l < jumps), policy: ACCEPT"
        cat jumps
        echo 'Bridge chain: OUTPUT, entries: 0, policy: ACCEPT'
        if test -f foreign; then cat foreign; fi
        if test -f rules; then
            echo "Bridge chain: $(cat chain), entries: $(wc -l < rules), policy: RETURN"
            cat rules
        fi ;;
    -N)
        test "$3 $4" = "-P RETURN"
        test ! -f rules
        if test "$fault" = foreign-N; then
            (echo "$2" > chain; echo '-j ACCEPT' > rules) &
            exec sleep 30
        fi
        echo "$2" > chain
        : > rules
        case "$fault" in
            lost-N|hang-N) touch pending; exec sleep 30 ;;
        esac ;;
    -A)
        test -f rules && test "$2" = "$(cat chain)" || exit 2
        shift 2
        echo "$*" >> rules
        case "$fault" in
            slow-A) sleep 0.1 ;;
            hang-A) touch pending; exec sleep 30 ;;
        esac ;;
    -I)
        test "$2 $3 $4 $5" = "FORWARD 1 -j $(cat chain)"
        echo "-j $5" >> jumps
        if test "$fault" = lost-I; then exit 2; fi
        if test "$fault" = hang-I; then touch pending; exec sleep 30; fi ;;
    -D)
        test "$2 $3 $4" = "FORWARD -j $(cat chain)"
        test -s jumps || exit 1
        sed '1d' jumps > rest
        mv rest jumps ;;
    -F)
        test -f rules && test "$2" = "$(cat chain)" || exit 2
        if test "$fault" = gate-F; then
            touch paused
            n=0
            until test -f gate; do
                n=$((n + 1))
                test "$n" -lt 500 || exit 2
                sleep 0.01
            done
            test "$(cat gate)" = flush || exit 2
        fi
        : > rules
        if test "$fault" = cancel-after-F; then
            touch flushed
            until test -f resume; do sleep 0.01; done
            sleep 0.1
        fi ;;
    -X)
        test "$2" = "$(cat chain)"
        test ! -s rules && test ! -s jumps || exit 2
        rm rules chain ;;
    *) exit 2 ;;
esac
"#;

    struct Fixture {
        dir: PathBuf,
        program: String,
    }

    impl Fixture {
        fn new(real: bool) -> Self {
            let dir = std::env::temp_dir().join(crate::secret::generate().unwrap());
            DirBuilder::new().mode(0o700).create(&dir).unwrap();
            let program = if real {
                "ebtables".to_owned()
            } else {
                let script = dir.join("mock");
                fs::write(&script, MOCK).unwrap();
                fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
                for file in ["jumps", "fault", "calls"] {
                    fs::write(dir.join(file), "").unwrap();
                }
                script.to_str().unwrap().to_owned()
            };
            Self { dir, program }
        }

        fn read(&self, file: &str) -> String {
            fs::read_to_string(self.dir.join(file)).unwrap()
        }

        fn fault(&self, fault: &str) {
            fs::write(self.dir.join("fault"), fault).unwrap();
            fs::write(self.dir.join("calls"), "").unwrap();
        }

        fn lock(&self) -> Result<RawIfaceLock> {
            RawIfaceLock::acquire(IFACE, Some(&self.dir))
        }

        fn install(&self, lock: &RawIfaceLock) -> Result<EbtablesGuard> {
            EbtablesGuard::install_with(
                &self.program,
                IFACE,
                &TWO,
                lock,
                None,
                INSTALL_DEADLINE,
                CLEANUP_DEADLINE,
                CMD_DEADLINE,
            )
        }

        fn command(&self, args: &[&str]) -> String {
            let output = Command::new(&self.program)
                .env_remove("EBTABLES_ATOMIC_FILE")
                .args(&["-t", "filter"])
                .args(args)
                .output_deadline(Instant::now() + CMD_DEADLINE, None, MAX_EBTABLES_OUTPUT)
                .unwrap();
            assert!(output.status.success(), "{args:?}: {output:?}");
            assert!(!output.stdout_truncated);
            String::from_utf8(output.stdout).unwrap()
        }

        fn assert_clean(&self) {
            assert!(!self.dir.join("rules").try_exists().unwrap());
            assert!(!self.dir.join("chain").try_exists().unwrap());
            assert_eq!(self.read("jumps"), "");
        }

        fn refuse(&self, lock: &RawIfaceLock, table: &[u8]) {
            self.fault("");
            let listing = self.dir.join("listing");
            fs::write(&listing, table).unwrap();
            assert!(self.install(lock).is_err());
            assert_eq!(self.read("calls"), "-t filter -L\n");
            fs::remove_file(listing).unwrap();
        }

        fn holder(&self, real: bool) -> process::Command {
            let mut command = process::Command::new(std::env::current_exe().unwrap());
            if real {
                command.arg("--ignored");
            }
            command
                .args(["--exact", thread::current().name().unwrap(), "--nocapture"])
                .env(HOLDER, &self.dir)
                .stdin(Stdio::piped());
            command
        }

        fn wait_for(&self, child: &mut process::Child, marker: &str) {
            let deadline = Instant::now() + INSTALL_DEADLINE + CMD_DEADLINE;
            while !self.dir.join(marker).exists() {
                assert_eq!(child.try_wait().unwrap(), None, "holder exited early");
                if Instant::now() >= deadline {
                    child.kill().unwrap();
                    child.wait().unwrap();
                    panic!("holder failed to reach {marker}");
                }
                thread::sleep(Duration::from_millis(5));
            }
        }

        fn kill_holder(&self, real: bool) -> RawIfaceLock {
            let mut child = self.holder(real).spawn().unwrap();
            self.wait_for(&mut child, "ready");
            let blocked = self.lock();
            child.kill().unwrap();
            assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGKILL));
            assert_eq!(
                blocked.unwrap_err().to_string(),
                "raw interface wan.1 is already owned by another zeronat instance"
            );
            self.lock().unwrap()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn full_pool() -> [[u8; 6]; MAX_RAW_WAN_MACS] {
        std::array::from_fn(|i| [2, 0, 0, 0, 0, i as u8])
    }

    fn hold_until_killed(dir: PathBuf, real: bool) {
        use std::io::Read;

        let lock = RawIfaceLock::acquire(IFACE, Some(&dir)).unwrap();
        let atomic = std::env::var_os("EBTABLES_ATOMIC_FILE");
        let guard = if real {
            EbtablesGuard::install(IFACE, &full_pool(), &lock, None)
        } else {
            EbtablesGuard::install_with(
                dir.join("mock").to_str().unwrap(),
                IFACE,
                &TWO,
                &lock,
                None,
                INSTALL_DEADLINE,
                CLEANUP_DEADLINE,
                CMD_DEADLINE,
            )
        }
        .unwrap();
        for fd in [&lock.fd, &guard.lock] {
            // SAFETY: both owners remain live throughout the query.
            let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
            assert!(flags >= 0 && flags & libc::FD_CLOEXEC != 0);
        }
        assert!(std::env::var_os("EBTABLES_ATOMIC_FILE") == atomic);
        fs::write(dir.join("ready"), "").unwrap();
        // EOF also releases the child if its parent exits before sending SIGKILL.
        let _ = io::stdin().read_exact(&mut [0]);
        drop(guard);
        assert!(std::env::var_os("EBTABLES_ATOMIC_FILE") == atomic);
    }

    fn wait_for_cleanup(mut child: process::Child) {
        let deadline = Instant::now() + CLEANUP_DEADLINE;
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                assert_eq!(status.code(), Some(0));
                return;
            }
            if Instant::now() >= deadline {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("cleanup stalled");
            }
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn check_atomic_file(chain: &str) {
        let f = Fixture::new(false);
        let mut child = f
            .holder(false)
            .env("EBTABLES_ATOMIC_FILE", f.dir.join("atomic"))
            .spawn()
            .unwrap();
        f.wait_for(&mut child, "ready");
        assert_eq!(f.read("rules").lines().count(), TWO.len());
        assert_eq!(f.read("jumps"), format!("-j {chain}\n"));
        drop(child.stdin.take());
        wait_for_cleanup(child);
        assert!(!f.dir.join("redirected").exists());
        f.assert_clean();
    }

    fn check_cleanup_stderr() {
        use std::io::Write;

        for full in [false, true] {
            let f = Fixture::new(false);
            f.fault("fail-D");
            let (reader, mut writer) = io::pipe().unwrap();
            let reader = full.then_some(reader);
            if full {
                // SAFETY: writer owns the pipe throughout the query.
                let size = unsafe { libc::fcntl(writer.as_raw_fd(), libc::F_GETPIPE_SZ) };
                assert!(size > 0);
                writer.write_all(&vec![0; size as usize]).unwrap();
            }
            let mut child = f.holder(false).stderr(writer).spawn().unwrap();
            f.wait_for(&mut child, "ready");
            drop(child.stdin.take());
            wait_for_cleanup(child);
            drop(reader);
            assert!(f.read("calls").contains("-D FORWARD"));
            assert_eq!(f.read("rules").lines().count(), TWO.len());
            let lock = f.lock().unwrap();
            f.fault("");
            drop(f.install(&lock).unwrap());
            f.assert_clean();
        }
    }

    fn check_orphan_flush(chain: &str) {
        for outcome in ["fail", "flush"] {
            let f = Fixture::new(false);
            f.fault("gate-F");
            let mut child = f.holder(false).stdin(Stdio::null()).spawn().unwrap();
            f.wait_for(&mut child, "paused");
            child.kill().unwrap();
            assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGKILL));
            let blocked = f.lock();
            assert_eq!(f.read("rules").lines().count(), TWO.len());
            fs::write(f.dir.join("outcome"), outcome).unwrap();
            fs::rename(f.dir.join("outcome"), f.dir.join("gate")).unwrap();
            assert!(blocked.unwrap_err().to_string().contains("already owned"));
            let deadline = Instant::now() + CMD_DEADLINE;
            let lock = loop {
                match f.lock() {
                    Ok(lock) => break lock,
                    Err(e) => assert!(Instant::now() < deadline, "{e}"),
                }
                thread::sleep(Duration::from_millis(5));
            };
            f.fault("");
            if outcome == "flush" {
                // The killed holder cannot run -X. Empty chains require explicit removal.
                assert_eq!(f.read("rules"), "");
                assert!(f.install(&lock).is_err());
                assert_eq!(f.read("calls"), "-t filter -L\n");
                f.command(&["-X", chain]);
            }
            let guard = f.install(&lock).unwrap();
            assert_eq!(f.read("rules").lines().count(), TWO.len());
            assert_eq!(f.read("jumps"), format!("-j {chain}\n"));
            drop(guard);
            f.assert_clean();
        }
    }

    fn check_lock_roots(dir: &Path) {
        let run = dir.join("run");
        let var = dir.join("var-run");
        let tmp = dir.join("tmp");
        for path in [&run, &var, &tmp] {
            DirBuilder::new().mode(0o700).create(path).unwrap();
        }
        let acquire = || RawIfaceLock::acquire_with_roots(IFACE, None, &run, &var, &tmp);
        fs::set_permissions(&run, fs::Permissions::from_mode(0o555)).unwrap();
        let err = acquire().unwrap_err();
        assert_eq!(
            err.downcast_ref::<io::Error>().unwrap().kind(),
            io::ErrorKind::PermissionDenied
        );
        for path in [&run, &var, &tmp] {
            assert_eq!(fs::read_dir(path).unwrap().count(), 0);
        }
        fs::set_permissions(&run, fs::Permissions::from_mode(0o700)).unwrap();
        let selected = run.join("zeronat");
        fs::write(&selected, "").unwrap();
        assert!(acquire().is_err());
        fs::remove_file(&selected).unwrap();
        let lock = acquire().unwrap();
        assert_eq!(lock.path().parent(), Some(selected.as_path()));
        assert_eq!(fs::metadata(&selected).unwrap().mode() & 0o777, 0o700);
        let path = lock.path().to_owned();
        let inode = fs::metadata(&path).unwrap().ino();
        drop(lock);
        assert_eq!(fs::metadata(&path).unwrap().ino(), inode);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        assert!(acquire().is_err());
        assert_eq!(fs::read_dir(&var).unwrap().count(), 0);
        assert_eq!(fs::read_dir(&tmp).unwrap().count(), 0);
        fs::remove_dir_all(run.as_path()).unwrap();
        assert!(acquire().unwrap().path().starts_with(var.join("zeronat")));
        fs::remove_dir_all(var.as_path()).unwrap();
        assert!(acquire().unwrap().path().starts_with(&tmp));
    }

    fn check_names(f: &Fixture, lock: &RawIfaceLock) {
        let other = RawIfaceLock::acquire("wan_1", Some(&f.dir)).unwrap();
        assert_ne!(lock.path(), other.path());
        assert_ne!(chain_name(IFACE).unwrap(), chain_name("wan_1").unwrap());
        for name in [IFACE, "wan_1", "abcd-ef:gh.ijkl"] {
            let chain = chain_name(name).unwrap();
            assert!(chain.len() <= 24);
            assert!(chain
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_'));
            assert_eq!(chain.rsplit('_').next().unwrap().len(), 12);
        }
        for bad in [
            "wan0+",
            "+",
            "eth0+",
            ".",
            "..",
            "",
            "/",
            "\0",
            "1234567890123456",
        ] {
            assert!(RawIfaceLock::acquire(bad, Some(&f.dir)).is_err());
            assert!(chain_name(bad).is_err());
            let e = EbtablesGuard::install(bad, &TWO, lock, None).unwrap_err();
            assert!(e.to_string().contains("invalid interface name"));
        }
        assert!(f.install(&other).is_err());
        for pool in [
            &[][..],
            &[[0; 6]][..],
            &[[3; 6]][..],
            &[[2; 6]; MAX_RAW_WAN_MACS + 1][..],
        ] {
            let e = EbtablesGuard::install(IFACE, pool, lock, None).unwrap_err();
            assert!(e.to_string().contains("invalid WAN MAC pool"));
        }
        assert_eq!(f.read("calls"), "");
    }

    fn check_foreign(f: &Fixture, lock: &RawIfaceLock, chain: &str) {
        let header = format!("Bridge chain: {chain}, entries: 1, policy: RETURN");
        let rule = "-i wan.1 -d 2:0:5:a:0:1 -j DROP";
        let owned = format!("{header}\n{rule}\n");
        let table = format!("{BASE}{owned}");
        for bad in [
            table.replace("RETURN", "DROP"),
            table.replace(rule, "-j ACCEPT"),
            table.replace("wan.1", "wan_1"),
            table.replace("2:0:", "0:0:"),
            table.replace("2:0:", "3:0:"),
            table.replace("2:0:", "+2:0:"),
            table.replace("2:0:", "002:0:"),
            table.replace("2:0:", "2:"),
            table.replace("-j DROP", "-p 0x8864 -j DROP"),
            table.replace("-j DROP", "-j DROP --log"),
            table.replace("1, policy: RETURN", "2, policy: RETURN"),
            format!("{table}-j ACCEPT\n"),
            format!("{BASE}Bridge chain: {chain}, entries: 0, policy: RETURN\n"),
            format!("{BASE}Bridge chain: other, entries: 1, policy: RETURN\n-j {chain}\n{owned}"),
            format!("{table}Bridge chain: other, entries: 1, policy: RETURN\n-j {chain}\n"),
            format!("{BASE}{owned}{owned}"),
            format!("{BASE}Bridge chain: {chain}, entries: 33, policy: RETURN\n")
                + &format!("{rule}\n").repeat(33),
        ] {
            f.refuse(lock, bad.as_bytes());
        }
        for (parent, jump, target) in [
            ("INPUT", format!("-j {chain}"), owned.as_str()),
            ("OUTPUT", format!("-j {chain}"), owned.as_str()),
            ("FORWARD", format!("-i eth0 -j {chain}"), owned.as_str()),
            ("FORWARD", format!("-j {chain}"), ""),
        ] {
            let table = BASE.replace(
                &format!("{parent}, entries: 0, policy: ACCEPT"),
                &format!("{parent}, entries: 1, policy: ACCEPT\n{jump}"),
            ) + target;
            f.refuse(lock, table.as_bytes());
        }
        f.refuse(lock, b"");
        f.refuse(lock, &[BASE.as_bytes(), b"\xff"].concat());
        let oversized = format!("{BASE}{}", " ".repeat(MAX_EBTABLES_OUTPUT));
        f.refuse(lock, oversized.as_bytes());
    }

    fn check_create_failures(f: &Fixture, lock: &RawIfaceLock, chain: &str) {
        let create = format!("-t filter -L\n-t filter -N {chain} -P RETURN\n");
        for fault in [
            "fail-L",
            "hang-L",
            "fail-N",
            "lost-N",
            "foreign-N",
            "hang-N",
        ] {
            f.fault(fault);
            let short = Duration::from_millis(700);
            let budget = if fault == "hang-N" {
                short
            } else {
                INSTALL_DEADLINE
            };
            let err = EbtablesGuard::install_with(
                &f.program,
                IFACE,
                &TWO,
                lock,
                None,
                budget,
                CLEANUP_DEADLINE,
                short,
            )
            .unwrap_err();
            if fault.ends_with("-L") {
                assert_eq!(f.read("calls"), "-t filter -L\n");
                continue;
            }
            let state = match fault {
                "fail-N" => format!("residual state: chain {chain} absent"),
                "lost-N" => format!("residual state: empty chain {chain} present (left untouched)"),
                "foreign-N" => {
                    format!("residual state: chain {chain} present with 1 entries (left untouched)")
                }
                "hang-N" => "residual state unknown (left untouched)".to_owned(),
                _ => unreachable!(),
            };
            assert!(err.to_string().ends_with(&state), "{err}");
            if fault == "hang-N" {
                assert_eq!(f.read("calls"), create);
            } else {
                assert_eq!(f.read("calls"), format!("{create}-t filter -L\n"));
            }
            if fault != "fail-N" {
                let rules = if fault == "foreign-N" {
                    "-j ACCEPT\n"
                } else {
                    ""
                };
                assert_eq!(f.read("chain"), format!("{chain}\n"));
                assert_eq!(f.read("rules"), rules);
                f.fault("");
                assert!(f.install(lock).is_err());
                assert_eq!(f.read("calls"), "-t filter -L\n");
                fs::remove_file(f.dir.join("rules")).unwrap();
                fs::remove_file(f.dir.join("chain")).unwrap();
            }
            f.assert_clean();
        }
    }

    #[test]
    fn lock_foreign_ref_empty_chain_ambiguous_create_and_sigkill_recovery() {
        if let Some(dir) = std::env::var_os(HOLDER) {
            return hold_until_killed(dir.into(), false);
        }
        const PERMISSIONS: &str = "ZERONAT_TEST_LOCK_PERMISSIONS";
        // SAFETY: geteuid takes no arguments.
        let root = unsafe { libc::geteuid() } == 0;
        if root && std::env::var_os(PERMISSIONS).is_some() {
            // SAFETY: only this test runs in the re-executed process.
            assert_eq!(unsafe { libc::setuid(65534) }, 0);
            return check_lock_roots(&Fixture::new(false).dir);
        }
        let f = Fixture::new(false);
        let chain = chain_name(IFACE).unwrap();
        if root {
            let status = process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", thread::current().name().unwrap(), "--nocapture"])
                .env(PERMISSIONS, "1")
                .status()
                .unwrap();
            assert!(status.success());
        } else {
            check_lock_roots(&f.dir);
        }
        let lock = f.lock().unwrap();
        check_names(&f, &lock);
        check_foreign(&f, &lock, &chain);
        check_create_failures(&f, &lock, &chain);
        drop(lock);
        check_atomic_file(&chain);
        check_cleanup_stderr();
        check_orphan_flush(&chain);

        let lock = f.kill_holder(false);
        let rules = f.read("rules");
        assert_eq!(
            rules,
            "-i wan.1 -d 02:00:05:0a:00:01 -j DROP\n-i wan.1 -d 02:00:05:0a:00:02 -j DROP\n"
        );
        assert_eq!(f.read("jumps"), format!("-j {chain}\n"));
        let legacy = rules.replace("-i wan.1 -d 02:00:05:0a:00:01", "-d 2:0:5:a:0:1 -i wan.1");
        fs::write(f.dir.join("rules"), &legacy).unwrap();
        fs::write(f.dir.join("jumps"), format!("-j {chain}\n-j {chain}\n")).unwrap();
        f.fault("hang-D");
        let delete = format!("-t filter -D FORWARD -j {chain}\n");
        assert!(EbtablesGuard::install_with(
            &f.program,
            IFACE,
            &TWO,
            &lock,
            None,
            INSTALL_DEADLINE,
            CLEANUP_DEADLINE,
            Duration::from_millis(700),
        )
        .is_err());
        assert_eq!(f.read("calls"), format!("-t filter -L\n{delete}"));
        assert_eq!(f.read("rules"), legacy);
        for fault in ["fail-D", "bad-list"] {
            f.fault(fault);
            let err = f.install(&lock).unwrap_err();
            assert!(err.to_string().contains("ebtables -D failed"), "{err}");
            let expected = format!("-t filter -L\n{delete}-t filter -L\n");
            assert_eq!(f.read("calls"), expected);
            assert_eq!(f.read("rules"), legacy);
            assert_eq!(f.read("jumps"), format!("-j {chain}\n-j {chain}\n"));
        }
        fs::remove_file(f.dir.join("listing")).unwrap();
        f.fault("");
        let guard = f.install(&lock).unwrap();
        assert!(f.read("calls").starts_with(&format!(
            "-t filter -L\n{}-t filter -F {chain}\n-t filter -X {chain}\n\
             -t filter -N {chain} -P RETURN\n",
            delete.repeat(3)
        )));
        assert_eq!(f.read("rules"), rules);
        assert_eq!(f.read("jumps"), format!("-j {chain}\n"));
        assert!(f.install(&lock).is_err());
        drop(lock);
        assert!(f.lock().is_err());
        drop(guard);
        f.assert_clean();
        let lock = f.lock().unwrap();
        fs::write(f.dir.join("chain"), &chain).unwrap();
        fs::write(f.dir.join("rules"), rules).unwrap();
        drop(f.install(&lock).unwrap());
        f.assert_clean();
    }

    #[test]
    fn cleanup_preserves_foreign_and_unverified_chains() {
        let f = Fixture::new(false);
        let lock = f.lock().unwrap();
        f.fault("foreign-A");
        assert!(f.install(&lock).is_err());
        assert_eq!(f.read("rules"), "-j ACCEPT\n");
        assert!(f.read("calls").ends_with("-t filter -L\n"));

        for fault in ["foreign", "empty", "fail-L", "absent"] {
            let f = Fixture::new(false);
            let lock = f.lock().unwrap();
            let guard = f.install(&lock).unwrap();
            let chain = guard.chain();
            match fault {
                "foreign" => {
                    f.command(&["-A", chain, "-j", "ACCEPT"]);
                }
                "empty" => {
                    f.command(&["-F", chain]);
                }
                "absent" => {
                    f.command(&["-D", "FORWARD", "-j", chain]);
                    f.command(&["-F", chain]);
                    f.command(&["-X", chain]);
                }
                _ => {}
            }
            let before = f.command(&["-L"]);
            f.fault(fault);
            drop(guard);
            assert_eq!(f.read("calls"), "-t filter -L\n");
            f.fault("");
            assert_eq!(f.command(&["-L"]), before);
        }
    }

    #[test]
    fn failed_unlink_after_insert_and_exhausted_deletes_preserve_rules() {
        let f = Fixture::new(false);
        let lock = f.lock().unwrap();
        let chain = chain_name(IFACE).unwrap();
        let jump = format!("-j {chain}\n");
        f.fault("lost-I");
        assert!(f.install(&lock).is_err());
        let rules = f.read("rules");
        assert_eq!(rules.lines().count(), TWO.len());
        assert_eq!(f.read("jumps"), jump);
        let calls = f.read("calls");
        let delete = format!("-t filter -D FORWARD -j {chain}\n");
        assert!(calls.ends_with(&format!("-t filter -L\n{delete}-t filter -L\n")));
        assert!(!calls.contains("-t filter -F"));
        assert!(!calls.contains("-t filter -X"));

        f.fault("");
        let guard = f.install(&lock).unwrap();
        f.fault("keep-jump");
        drop(guard);
        let calls = f.read("calls");
        let expected = format!("-t filter -L\n{delete}{delete}-t filter -L\n");
        assert_eq!(calls, expected);
        assert_eq!(f.read("rules"), rules);
        assert_eq!(f.read("jumps"), jump);
        f.fault("");
        let guard = f.install(&lock).unwrap();
        fs::write(f.dir.join("jumps"), jump.repeat(33)).unwrap();
        f.fault("");
        drop(guard);
        assert_eq!(f.read("calls").matches(&delete).count(), 34);
        f.assert_clean();
    }

    #[test]
    fn install_reserves_listing_space_for_cleanup() {
        let f = Fixture::new(false);
        let lock = f.lock().unwrap();
        let chain = chain_name(IFACE).unwrap();
        let limit = MAX_EBTABLES_OUTPUT - listing_growth(&chain, IFACE);
        let install = || {
            EbtablesGuard::install_with(
                &f.program,
                IFACE,
                &full_pool(),
                &lock,
                None,
                INSTALL_DEADLINE,
                CLEANUP_DEADLINE,
                CMD_DEADLINE,
            )
        };
        let fill = |size: usize| {
            let header = "Bridge chain: other, entries: 1500, policy: RETURN\n";
            let rules = "-i eth0 -d 02:00:00:00:00:01 -j DROP\n".repeat(1500);
            let padding = " ".repeat(size - BASE.len() - header.len() - rules.len());
            fs::write(f.dir.join("foreign"), format!("{header}{padding}{rules}")).unwrap();
            let before = f.command(&["-L"]);
            assert_eq!(before.len(), size);
            before
        };
        let refuse = |before: &str| {
            f.fault("");
            assert!(install().is_err());
            assert_eq!(f.read("calls"), "-t filter -L\n");
            assert_eq!(f.command(&["-L"]), before);
        };
        for size in [MAX_EBTABLES_OUTPUT - 100, limit] {
            refuse(&fill(size));
            f.assert_clean();
        }
        let before = fill(limit - 1);
        let guard = install().unwrap();
        let expanded = f.command(&["-L"]);
        assert!(expanded.len() > before.len() && expanded.len() < MAX_EBTABLES_OUTPUT);
        assert_eq!(f.read("rules").lines().count(), MAX_RAW_WAN_MACS);
        assert_eq!(f.read("jumps"), format!("-j {chain}\n"));
        drop(guard);
        f.assert_clean();
        assert_eq!(f.command(&["-L"]), before);

        // A verified orphan only frees its own lines and unconditional jumps.
        f.command(&["-N", &chain, "-P", "RETURN"]);
        f.command(&["-A", &chain, "-i", IFACE, "-d", "2:0:0:0:0:1", "-j", "DROP"]);
        f.command(&["-I", "FORWARD", "1", "-j", &chain]);
        let foreign = f.read("foreign");
        fs::write(f.dir.join("foreign"), format!(" {foreign}")).unwrap();
        refuse(&f.command(&["-L"]));
        fs::write(f.dir.join("foreign"), foreign).unwrap();
        drop(install().unwrap());
        f.assert_clean();
        assert_eq!(f.command(&["-L"]), before);
    }

    #[test]
    fn orphan_removal_preserves_rules_or_finishes_delete_before_cancelling() {
        check_cancelled_orphan_removal(false);
        check_cancelled_orphan_removal(true);
    }

    fn check_cancelled_orphan_removal(fail_delete: bool) {
        let f = Fixture::new(false);
        let lock = f.lock().unwrap();
        let chain = chain_name(IFACE).unwrap();
        f.command(&["-N", &chain, "-P", "RETURN"]);
        f.command(&[
            "-A",
            &chain,
            "-i",
            IFACE,
            "-d",
            "02:00:00:00:00:01",
            "-j",
            "DROP",
        ]);
        let rules = f.read("rules");
        let cancel = AtomicBool::new(false);
        let recover = |budget| {
            EbtablesGuard::install_with(
                &f.program,
                IFACE,
                &TWO,
                &lock,
                Some(&cancel),
                budget,
                CLEANUP_DEADLINE,
                CMD_DEADLINE,
            )
        };
        f.fault("");
        let short = 2 * MIN_TERMINATION_BUDGET - Duration::from_millis(1);
        let err = recover(short).unwrap_err();
        assert_eq!(
            err.downcast::<io::Error>().unwrap().kind(),
            io::ErrorKind::TimedOut
        );
        let unlink = format!("-t filter -L\n-t filter -D FORWARD -j {chain}\n");
        assert_eq!(f.read("calls"), unlink);
        assert_eq!(f.read("rules"), rules);

        f.fault("cancel-after-F");
        let err = thread::scope(|scope| {
            let worker = scope.spawn(|| recover(INSTALL_DEADLINE));
            let until = Instant::now() + CMD_DEADLINE;
            while !f.dir.join("flushed").exists() {
                assert!(Instant::now() < until);
                thread::sleep(Duration::from_millis(5));
            }
            assert_eq!(f.read("rules"), "");
            cancel.store(true, Ordering::Release);
            if fail_delete {
                fs::write(f.dir.join("fault"), "fail-X").unwrap();
            }
            fs::write(f.dir.join("resume"), "").unwrap();
            worker.join().unwrap().unwrap_err()
        });
        assert_eq!(
            f.read("calls"),
            format!("{unlink}-t filter -F {chain}\n-t filter -X {chain}\n")
        );
        f.fault("");
        cancel.store(false, Ordering::Release);
        if fail_delete {
            assert_ne!(
                err.downcast_ref::<io::Error>().map(io::Error::kind),
                Some(io::ErrorKind::Interrupted),
                "{err}"
            );
            assert!(err.to_string().contains("ebtables -X failed"), "{err}");
            assert!(
                err.to_string().contains(&format!("empty chain {chain}")),
                "{err}"
            );
            let listing = f.command(&["-L"]);
            assert_eq!(
                listing,
                format!("{BASE}Bridge chain: {chain}, entries: 0, policy: RETURN\n")
            );
            f.fault("");
            let err = recover(INSTALL_DEADLINE).unwrap_err();
            assert_eq!(
                err.to_string(),
                format!("cannot verify ownership of ebtables chain {chain}")
            );
            assert_eq!(f.read("calls"), "-t filter -L\n");
            assert_eq!(f.command(&["-L"]), listing);
            f.command(&["-X", &chain]);
        } else {
            assert_eq!(
                err.downcast::<io::Error>().unwrap().kind(),
                io::ErrorKind::Interrupted
            );
        }
        f.assert_clean();
        drop(recover(INSTALL_DEADLINE).unwrap());
        f.assert_clean();
    }

    #[test]
    fn aggregate_deadline_budget_exhausted_and_cancel_rollback() {
        let f = Fixture::new(false);
        let lock = f.lock().unwrap();
        let chain = chain_name(IFACE).unwrap();
        let rollback = format!("-t filter -F {chain}\n-t filter -X {chain}\n");
        let unlink = format!("-t filter -D FORWARD -j {chain}\n");
        let rollback_calls = |n| format!("-t filter -L\n{}{rollback}", unlink.repeat(n));
        let install = |budget, cancel| {
            EbtablesGuard::install_with(
                &f.program,
                IFACE,
                &full_pool(),
                &lock,
                cancel,
                budget,
                CLEANUP_DEADLINE,
                CMD_DEADLINE,
            )
        };
        let short = crate::spawn::MIN_TERMINATION_BUDGET - Duration::from_millis(1);
        assert!(install(short, None).is_err());
        assert_eq!(f.read("calls"), "");

        let budget = Duration::from_millis(900);
        f.fault("slow-A");
        let start = Instant::now();
        assert!(install(budget, None).is_err());
        assert!(start.elapsed() < budget + Duration::from_millis(500));
        let calls = f.read("calls");
        assert!((1..MAX_RAW_WAN_MACS).contains(&calls.matches("-t filter -A ").count()));
        assert!(!calls.contains("-t filter -I "));
        assert!(calls.ends_with(&rollback_calls(0)));
        f.assert_clean();

        for fault in ["fail-A", "fail-I"] {
            f.fault(fault);
            assert!(f.install(&lock).is_err());
            let deletes = usize::from(fault == "fail-I");
            assert!(f.read("calls").ends_with(&rollback_calls(deletes)));
            f.assert_clean();
        }

        for fault in ["hang-N", "hang-A", "hang-I"] {
            f.fault(fault);
            let cancel = AtomicBool::new(false);
            let pending = f.dir.join("pending");
            thread::scope(|scope| {
                let worker = scope.spawn(|| {
                    EbtablesGuard::install_with(
                        &f.program,
                        IFACE,
                        &TWO,
                        &lock,
                        Some(&cancel),
                        INSTALL_DEADLINE,
                        CLEANUP_DEADLINE,
                        CMD_DEADLINE,
                    )
                });
                let until = Instant::now() + CMD_DEADLINE;
                while !pending.exists() {
                    assert!(Instant::now() < until);
                    thread::sleep(Duration::from_millis(5));
                }
                if fault == "hang-I" {
                    assert_eq!(f.read("jumps"), format!("-j {chain}\n"));
                }
                let start = Instant::now();
                cancel.store(true, Ordering::Release);
                let err = worker.join().unwrap().unwrap_err();
                if fault == "hang-N" {
                    let unknown = "residual state unknown (left untouched)";
                    assert!(err.to_string().ends_with(unknown), "{err}");
                }
                assert!(start.elapsed() < Duration::from_secs(1));
            });
            let calls = f.read("calls");
            fs::remove_file(pending).unwrap();
            if fault == "hang-N" {
                let expected = format!("-t filter -L\n-t filter -N {chain} -P RETURN\n");
                assert_eq!(calls, expected);
                assert_eq!(f.read("rules"), "");
                f.command(&["-X", &chain]);
                f.assert_clean();
                continue;
            }
            let deletes = if fault == "hang-I" { 2 } else { 0 };
            assert!(calls.ends_with(&rollback_calls(deletes)));
            f.assert_clean();
        }

        for fault in ["hang-D", "hang-F", "hang-X"] {
            let f = Fixture::new(false);
            let lock = f.lock().unwrap();
            let budget = Duration::from_secs(1);
            let guard = EbtablesGuard::install_with(
                &f.program,
                IFACE,
                &TWO,
                &lock,
                None,
                INSTALL_DEADLINE,
                budget,
                CMD_DEADLINE,
            )
            .unwrap();
            f.fault(fault);
            let start = Instant::now();
            drop(guard);
            let elapsed = start.elapsed();
            assert!(elapsed >= budget - crate::spawn::MIN_TERMINATION_BUDGET);
            assert!(elapsed < budget + Duration::from_millis(200));
            let calls = f.read("calls");
            assert!(calls.starts_with("-t filter -L\n"));
            assert!(calls.contains(&fault[4..]));
        }
    }

    #[test]
    #[ignore = "requires root netns"]
    fn real_ebtables_install_verify_orphan_recovery_and_foreign_refusal() {
        crate::tap::netns_test::assert_root_netns();
        if let Some(dir) = std::env::var_os(HOLDER) {
            return hold_until_killed(dir.into(), true);
        }
        let f = Fixture::new(true);
        let chain = chain_name(IFACE).unwrap();
        let listing = || f.command(&["-L"]);
        let inspect = |table: &str| {
            inspect_chain(table, &chain, IFACE, false)
                .unwrap()
                .map(|s| s.refs)
        };
        let initial = listing();
        assert_eq!(inspect(&initial), None);
        let verify = || {
            let table = listing();
            assert_eq!(inspect(&table), Some(1));
            let header = format!("Bridge chain: {chain}, entries: 32, policy: RETURN");
            assert!(table.contains(&header));
        };
        let lock = f.lock().unwrap();
        let guard = EbtablesGuard::install(IFACE, &full_pool(), &lock, None).unwrap();
        assert_eq!(guard.chain(), chain);
        verify();
        drop(guard);
        assert_eq!(listing(), initial);

        let guard = EbtablesGuard::install(IFACE, &TWO, &lock, None).unwrap();
        f.command(&["-A", &chain, "-j", "ACCEPT"]);
        f.command(&["-A", "INPUT", "-j", &chain]);
        let modified = listing();
        drop(guard);
        let after = listing();
        assert_eq!(after, modified);
        let has_rule = |name: &str, rule: &str| {
            let header = format!("{name}, entries: ");
            after.split("Bridge chain: ").any(|section| {
                section.starts_with(&header) && section.lines().any(|line| line.trim() == rule)
            })
        };
        assert!(has_rule(&chain, "-j ACCEPT"));
        assert!(has_rule("INPUT", &format!("-j {chain}")));
        f.command(&["-D", "INPUT", "-j", &chain]);
        f.command(&["-D", &chain, "-j", "ACCEPT"]);
        drop(EbtablesGuard::install(IFACE, &TWO, &lock, None).unwrap());
        assert_eq!(listing(), initial);
        drop(lock);

        let lock = f.kill_holder(true);
        verify();
        let mut fresh = full_pool();
        for mac in &mut fresh {
            mac[1] = 1;
        }
        let orphan = listing();
        let guard = EbtablesGuard::install(IFACE, &fresh, &lock, None).unwrap();
        verify();
        assert_ne!(listing(), orphan);
        drop(guard);
        assert_eq!(listing(), initial);

        let refuse = || {
            let before = listing();
            assert!(EbtablesGuard::install(IFACE, &full_pool(), &lock, None).is_err());
            assert_eq!(listing(), before);
        };
        f.command(&["-N", &chain, "-P", "RETURN"]);
        refuse();
        f.command(&["-A", &chain, "-j", "ACCEPT"]);
        refuse();
        f.command(&["-F", &chain]);
        f.command(&[
            "-A",
            &chain,
            "-i",
            IFACE,
            "-d",
            "02:00:00:00:00:01",
            "-j",
            "DROP",
        ]);
        f.command(&["-A", "INPUT", "-j", &chain]);
        refuse();
        f.command(&["-D", "INPUT", "-j", &chain]);
        f.command(&["-F", &chain]);
        f.command(&["-X", &chain]);
        assert_eq!(listing(), initial);
    }
}
