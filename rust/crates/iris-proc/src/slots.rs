//! Box-wide browser slots (`iris/slots.py`, P7-19): K `flock` files that bound how many one-shot browsers run at once, shared with
//! the frozen Python (SPEC C-5). A Rust browser and a Python browser on one box count against the same pool, so the format is
//! the Python's to the byte: `slots/` beside the sessions state file, `slot-0` to `slot-(K-1)`, mode 0600 in a 0700 directory, a
//! slot taken by `flock(LOCK_EX|LOCK_NB)` on a descriptor the holder keeps open, no data in any file.
//!
//! **THE KERNEL IS THE LEDGER.** A `flock` belongs to an open file description and is released the instant the last descriptor on
//! it closes, so a holder that was killed frees its slot with no record, no pid and nothing to pattern-match (SPEC I-3). A pid read
//! from `/proc/locks` is DISPLAYED (the refusal sentence, doctor) and never trusted: nothing in this module signals, and
//! `tests/census.rs` fails a source file that does.
//!
//! **The directory is user-writable state**, so every step assumes something was planted in it: the directory is opened
//! `O_DIRECTORY|O_NOFOLLOW` and must be this user's with no group or other bit; each slot file is looked at with `fstatat(NOFOLLOW)`
//! BEFORE it is opened (a FIFO or a device is skipped without an open), opened relative to the directory descriptor with
//! `O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK`, and checked again with `fstat`. Nothing is `chmod`ed: a path iris only meant to lock is not a
//! path it repairs. A pool with no usable file is `Unavailable`, never an endless wait.
//!
//! **Handle inheritance.** Every descriptor here is close-on-exec, so a browser started afterwards never holds a slot after iris
//! died, and every descriptor is moved to 5 or above (`F_DUPFD_CLOEXEC`), as the Python does (`slots._high`), so a later row that
//! places the CDP pipe at 3 and 4 never finds a lock descriptor there.
//!
//! The wording of the notes and of `status` is the doctor row's; what is kept here is the pool's behaviour.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const SLOTS_ENV: &str = "IRIS_BROWSER_SLOTS";
pub const WAIT_ENV: &str = "IRIS_BROWSER_SLOT_WAIT";
/// The one value of `IRIS_BROWSER_SLOTS` that is not a number: the explicit opt-out.
pub const OFF: &str = "off";
/// The sanity ceiling on K.
pub const SLOTS_MAX: usize = 64;
pub const DEFAULT_WAIT: f64 = 30.0;
pub const WAIT_MAX: f64 = 300.0;
const POLL: Duration = Duration::from_millis(100);
const HOLDERS_MAX: usize = 16;

/// The environment as the pool reads it, so a test never touches the process's.
pub trait Env {
    fn get(&self, name: &str) -> Option<String>;
}

/// The process environment.
pub struct ProcessEnv;

impl Env for ProcessEnv {
    fn get(&self, name: &str) -> Option<String> {
        std::env::var(name).ok()
    }
}

/// `slots.default_slots`: `max(2, cpu_count // 4)`, with the CPU count `os.cpu_count()` reports (all online CPUs).
#[must_use]
pub fn default_slots() -> usize {
    // SAFETY: `sysconf` takes an integer name and returns a number.
    let cpus = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) };
    usize::try_from(cpus).ok().filter(|n| *n >= 1).map_or(2, |n| (n / 4).max(2))
}

/// `slots.disabled`: the caller opted out with `IRIS_BROWSER_SLOTS=off` (any ASCII case, nothing around it).
#[must_use]
pub fn disabled(env: &dyn Env) -> bool {
    env.get(SLOTS_ENV).is_some_and(|raw| raw.is_ascii() && raw.eq_ignore_ascii_case(OFF))
}

/// `slots.slot_count`: K, and what decided it (an empty note is a clean value). A plain decimal whole number clamped to
/// `1..=SLOTS_MAX`; anything else (empty, `inf`, `nan`, `-1`, `2.5`, `1e3`, a word) is not a number the caller chose and means
/// `default`; `0` is below the minimum and means 1. Never zero and never unlimited by accident.
#[must_use]
pub fn slot_count(env: &dyn Env, default: usize) -> (usize, String) {
    let Some(raw) = env.get(SLOTS_ENV).filter(|r| !r.is_empty()) else { return (default, String::new()) };
    if disabled(env) {
        return (default, String::new());
    }
    if !(raw.is_ascii() && raw.bytes().all(|b| b.is_ascii_digit())) {
        return (default, format!("{SLOTS_ENV} is not a whole number, so the default {default} applies"));
    }
    let digits = raw.trim_start_matches('0');
    let n = if digits.is_empty() { 0 } else if digits.len() <= 6 { digits.parse::<usize>().unwrap_or(SLOTS_MAX + 1) } else { SLOTS_MAX + 1 };
    if n < 1 {
        return (1, format!("{SLOTS_ENV} is below 1, so 1 applies"));
    }
    if n > SLOTS_MAX {
        return (SLOTS_MAX, format!("{SLOTS_ENV} is above {SLOTS_MAX}, so {SLOTS_MAX} applies"));
    }
    (n, String::new())
}

/// `slots.slot_wait`: how long a start waits for a free slot. A plain decimal `0..=WAIT_MAX` (`\d{1,6}(\.\d{1,6})?`), anything
/// else the default.
#[must_use]
pub fn slot_wait(env: &dyn Env) -> (f64, String) {
    let Some(raw) = env.get(WAIT_ENV).filter(|r| !r.is_empty()) else { return (DEFAULT_WAIT, String::new()) };
    let digits = |s: &str, max: usize| !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_digit());
    let plain = match raw.split_once('.') {
        None => digits(&raw, 6),
        Some((whole, frac)) => digits(whole, 6) && digits(frac, 6),
    };
    if !(raw.is_ascii() && plain) {
        return (DEFAULT_WAIT, format!("{WAIT_ENV} is not a plain number of seconds, so the default {DEFAULT_WAIT} applies"));
    }
    let value: f64 = raw.parse().unwrap_or(DEFAULT_WAIT);
    if value > WAIT_MAX { (WAIT_MAX, format!("{WAIT_ENV} is above {WAIT_MAX}s, so {WAIT_MAX}s applies")) } else { (value, String::new()) }
}

/// A slot someone holds, as `/proc/locks` shows it. The pid is DISPLAYED and never trusted or signalled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Holder {
    pub slot: usize,
    pub pid: u32,
}

/// Why no slot was given.
#[derive(Debug)]
pub enum NoSlot {
    /// Every usable slot is held and the wait ran out.
    Busy { slots: usize, waited: Duration, holders: Vec<Holder> },
    /// The pool cannot be used: the directory cannot be made or is not safe, or no slot file in it is usable.
    Unavailable { slots: usize, dir: PathBuf, reason: String },
}

impl std::fmt::Display for NoSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NoSlot::Busy { slots, waited, holders } => {
                let who: Vec<String> = holders.iter().map(|h| format!("pid {}", h.pid)).collect();
                let who = if who.is_empty() { String::new() } else { format!(" (holders: {})", who.join(", ")) };
                write!(f, "refused:busy: iris already runs {slots} browser(s) at once on this box{who}; waited {:.1}s for a free slot", waited.as_secs_f64())
            }
            NoSlot::Unavailable { reason, .. } => write!(f, "refused:slots-unavailable: no browser was started, because iris cannot use its box-wide browser slot pool: {reason}"),
        }
    }
}

impl std::error::Error for NoSlot {}

/// One held slot: a descriptor on a slot file with the `flock` on it. Released by [`Slot::release`] or by being dropped.
#[derive(Debug)]
pub struct Slot {
    fd: Option<OwnedFd>,
    index: usize,
    path: PathBuf,
}

impl Slot {
    #[must_use]
    pub fn index(&self) -> usize {
        self.index
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The raw descriptor number (at least 5), for a test that checks what a child inherits.
    #[must_use]
    pub fn raw_fd(&self) -> Option<i32> {
        self.fd.as_ref().map(AsRawFd::as_raw_fd)
    }

    /// Give the slot back (idempotent): the last descriptor on the description closes and the kernel drops the lock.
    pub fn release(&mut self) {
        self.fd = None;
    }
}

fn last_os_error_text(e: &io::Error) -> String {
    match e.raw_os_error() {
        // strerror text of the common ones, as the Python prints them
        Some(libc::ENOENT) => "No such file or directory".to_string(),
        Some(libc::EACCES) => "Permission denied".to_string(),
        Some(libc::EROFS) => "Read-only file system".to_string(),
        _ => e.to_string(),
    }
}

/// `slots._high`: the descriptor moved to 5 or above (same open file description, so a lock stays), the original closed.
fn high(fd: OwnedFd) -> io::Result<OwnedFd> {
    if fd.as_raw_fd() >= 5 {
        return Ok(fd);
    }
    // SAFETY: `fcntl(F_DUPFD_CLOEXEC, 5)` on a descriptor this function owns; it returns a new descriptor or -1.
    let moved = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 5) };
    if moved < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `moved` is a descriptor the kernel just made and nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(moved) })
}

fn geteuid() -> u32 {
    // SAFETY: `geteuid` takes nothing and cannot fail.
    unsafe { libc::geteuid() }
}

/// `slots._open_dir`: `Ok(Some(fd))` for the slot directory opened without following a symlink and found safe, `Ok(None)` when it
/// does not exist and `create` is false, `Err(why)` when it cannot be used. `create` is true only on the start path.
fn open_dir(path: &Path, create: bool) -> Result<Option<OwnedFd>, String> {
    let open = || -> io::Result<OwnedFd> {
        let c = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
        // SAFETY: `c` is a NUL-terminated path that outlives the call.
        let fd = unsafe { libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a descriptor the kernel just made.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    };
    let fd = match open() {
        Ok(fd) => fd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if !create {
                return Ok(None);
            }
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).map_err(|e| format!("{} cannot be created: {}", path.display(), last_os_error_text(&e)))?;
            }
            match fs::DirBuilder::new().mode(0o700).create(path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(format!("{} cannot be created: {}", path.display(), last_os_error_text(&e))),
            }
            open().map_err(|e| open_failure(path, &e))?
        }
        Err(e) => return Err(open_failure(path, &e)),
    };
    let fd = high(fd).map_err(|e| open_failure(path, &e))?;
    // SAFETY: borrowing the raw descriptor as a `File` only to `fstat` it; `ManuallyDrop` keeps it from being closed twice.
    let file = std::mem::ManuallyDrop::new(unsafe { File::from_raw_fd(fd.as_raw_fd()) });
    let meta = file.metadata().map_err(|e| open_failure(path, &e))?;
    if meta.uid() != geteuid() {
        return Err(format!("{} is not owned by this user (uid {})", path.display(), meta.uid()));
    }
    if meta.mode() & 0o077 != 0 {
        return Err(format!("{} grants access to its group or to others (mode {:o}), so another user could hold every slot; chmod 700 it", path.display(), meta.mode() & 0o777));
    }
    Ok(Some(fd))
}

fn open_failure(path: &Path, e: &io::Error) -> String {
    match e.raw_os_error() {
        Some(libc::ELOOP | libc::ENOTDIR) => format!("{} is a symlink or not a directory, and iris will not follow it", path.display()),
        _ => format!("{} cannot be opened: {}", path.display(), last_os_error_text(e)),
    }
}

/// What `fstatat(NOFOLLOW)` says of a slot name BEFORE any open: `Ok(None)` absent, `Ok(Some(()))` a private plain file of ours,
/// `Err(why)` anything else.
fn lstat_slot(dfd: &OwnedFd, name: &str) -> Result<Option<()>, String> {
    let c = std::ffi::CString::new(name).map_err(|_| "bad name".to_string())?;
    // SAFETY: `st` is zeroed memory of the right type and `c` a NUL-terminated name, both live across the call.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let r = unsafe { libc::fstatat(dfd.as_raw_fd(), c.as_ptr(), &raw mut st, libc::AT_SYMLINK_NOFOLLOW) };
    if r < 0 {
        let e = io::Error::last_os_error();
        return if e.kind() == io::ErrorKind::NotFound { Ok(None) } else { Err(format!("cannot stat it: {}", last_os_error_text(&e))) };
    }
    let kind = st.st_mode & libc::S_IFMT;
    if kind != libc::S_IFREG {
        let what = match kind {
            libc::S_IFLNK => "a symlink",
            libc::S_IFDIR => "a directory",
            libc::S_IFIFO => "a FIFO",
            _ => "not a regular file",
        };
        return Err(format!("it is {what}"));
    }
    if st.st_uid != geteuid() {
        return Err(format!("it is owned by uid {}, not this user", st.st_uid));
    }
    if st.st_mode & 0o077 != 0 {
        return Err(format!("it grants access to its group or to others (mode {:o}), so another user could hold the slot; chmod 600 it", st.st_mode & 0o777));
    }
    Ok(Some(()))
}

/// `slots._open_slot`: a slot file opened (and created) safely, or why not.
fn open_slot(dfd: &OwnedFd, name: &str) -> Result<OwnedFd, String> {
    lstat_slot(dfd, name)?;
    let c = std::ffi::CString::new(name).map_err(|_| "bad name".to_string())?;
    // SAFETY: `c` is a NUL-terminated name and `dfd` a live directory descriptor.
    let fd = unsafe { libc::openat(dfd.as_raw_fd(), c.as_ptr(), libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK, 0o600 as libc::c_uint) };
    if fd < 0 {
        return Err(format!("cannot open it: {}", last_os_error_text(&io::Error::last_os_error())));
    }
    // SAFETY: a descriptor the kernel just made.
    let fd = high(unsafe { OwnedFd::from_raw_fd(fd) }).map_err(|e| format!("cannot open it: {}", last_os_error_text(&e)))?;
    // SAFETY: borrowed as a `File` to `fstat`, never closed through it.
    let file = std::mem::ManuallyDrop::new(unsafe { File::from_raw_fd(fd.as_raw_fd()) });
    match file.metadata() {
        Ok(m) if m.is_file() && m.uid() == geteuid() && m.mode() & 0o077 == 0 => Ok(fd),
        Ok(_) => Err("it changed under us and is no longer a private plain file of this user".to_string()),
        Err(_) => Err("cannot stat it after opening".to_string()),
    }
}

fn try_flock(fd: &OwnedFd) -> io::Result<bool> {
    // SAFETY: `flock` on a live descriptor with two flags.
    if unsafe { libc::flock(fd.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(true);
    }
    let e = io::Error::last_os_error();
    match e.raw_os_error() {
        Some(libc::EWOULDBLOCK | libc::EINTR) => Ok(false),
        _ => Err(e),
    }
}

/// `/proc/locks` FLOCK rows as `(major, minor, inode, pid)`; empty when it cannot be read. A row starting `->` is a blocked
/// waiter, and `LOCK_NB` never waits, so those are not holders.
fn flock_table() -> Vec<(u64, u64, u64, u32)> {
    let Ok(text) = fs::read_to_string("/proc/locks") else { return Vec::new() };
    text.lines()
        .filter_map(|line| {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 6 || parts[1] == "->" || parts[1] != "FLOCK" {
                return None;
            }
            let mut dev = parts[5].split(':');
            let (maj, mnr, ino) = (dev.next()?, dev.next()?, dev.next()?);
            Some((u64::from_str_radix(maj, 16).ok()?, u64::from_str_radix(mnr, 16).ok()?, ino.parse().ok()?, parts[4].parse().ok()?))
        })
        .collect()
}

fn dev_parts(dev: u64) -> (u64, u64) {
    (libc::major(dev).into(), libc::minor(dev).into())
}

/// `slots.acquire`: take one slot of the first `k`, waiting up to `wait`. Creates the directory (0700) and the files on first use.
/// Every descriptor opened here is closed on every path out except the one inside the returned [`Slot`].
pub fn acquire(dir: &Path, k: usize, wait: Duration) -> Result<Slot, NoSlot> {
    let unavailable = |reason: String| NoSlot::Unavailable { slots: k, dir: dir.to_path_buf(), reason };
    let dfd = match open_dir(dir, true) {
        Ok(Some(fd)) => fd,
        Ok(None) => return Err(unavailable(format!("{} cannot be opened", dir.display()))),
        Err(why) => return Err(unavailable(why)),
    };
    let mut opened: BTreeMap<usize, OwnedFd> = BTreeMap::new();
    let mut unusable: BTreeMap<usize, String> = BTreeMap::new();
    let start = Instant::now();
    let deadline = start + wait;
    loop {
        for i in 0..k {
            if unusable.contains_key(&i) {
                continue;
            }
            if !opened.contains_key(&i) {
                match open_slot(&dfd, &format!("slot-{i}")) {
                    Ok(fd) => {
                        opened.insert(i, fd);
                    }
                    Err(why) => {
                        unusable.insert(i, why);
                        continue;
                    }
                }
            }
            let got = try_flock(&opened[&i]).map_err(|e| unavailable(format!("slot-{i}: cannot lock it: {}", last_os_error_text(&e))))?;
            if got {
                let fd = opened.remove(&i).expect("opened above");
                return Ok(Slot { fd: Some(fd), index: i, path: dir.join(format!("slot-{i}")) });
            }
        }
        if unusable.len() == k {
            let shown: Vec<String> = unusable.iter().take(4).map(|(i, w)| format!("slot-{i}: {w}")).collect();
            return Err(unavailable(format!("every slot file in {} is unusable ({})", dir.display(), shown.join("; "))));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        // jittered, so a burst of waiters does not wake in step
        let jitter = 0.75 + f64::from(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.subsec_nanos()) % 1000) / 2000.0;
        std::thread::sleep(POLL.mul_f64(jitter).min(remaining));
    }
    Err(NoSlot::Busy { slots: k, waited: start.elapsed(), holders: holders_of(&opened) })
}

/// The holders of the slot files this call has open, one row per slot (the kernel's table can show a lock being handed over as two
/// rows for the same file in one snapshot).
fn holders_of(held: &BTreeMap<usize, OwnedFd>) -> Vec<Holder> {
    let mut inodes = BTreeMap::new();
    for (i, fd) in held {
        // SAFETY: borrowed as a `File` to `fstat`, never closed through it.
        let file = std::mem::ManuallyDrop::new(unsafe { File::from_raw_fd(fd.as_raw_fd()) });
        if let Ok(m) = file.metadata() {
            let (maj, mnr) = dev_parts(m.dev());
            inodes.insert((maj, mnr, m.ino()), *i);
        }
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for (maj, mnr, ino, pid) in flock_table() {
        if let Some(&slot) = inodes.get(&(maj, mnr, ino)) {
            if seen.insert(slot) && out.len() < HOLDERS_MAX {
                out.push(Holder { slot, pid });
            }
        }
    }
    out.sort_by_key(|h| h.slot);
    out
}

/// The pool as it stands, READ ONLY.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    pub slots: usize,
    pub state: State,
    /// Holders of a slot below K.
    pub holders: Vec<Holder>,
    /// Holders of a slot at or above K (a caller started with a larger K).
    pub beyond_k: Vec<Holder>,
    /// Slot files that are not private plain files of this user, by name (`slots.status`'s `unusable`), with why.
    pub unusable: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    /// The directory does not exist: no slot was ever taken here.
    NotCreated,
    Ok,
    /// A start would refuse (`refused:slots-unavailable`), and why.
    Unavailable(String),
    /// `/proc/locks` could not be read, so what is held is not known (never zero).
    Unreadable,
}

/// `slots.status`: nothing is created, no lock is taken (a probe that locked could make a concurrent start see a spurious `busy`)
/// and it never panics. Only `lstat`s and reads `/proc/locks`.
#[must_use]
pub fn status(dir: &Path, k: usize) -> Status {
    let out = |state| Status { slots: k, state, holders: Vec::new(), beyond_k: Vec::new(), unusable: BTreeMap::new() };
    match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return out(State::NotCreated),
        Err(e) => return out(State::Unavailable(format!("{} cannot be read: {}", dir.display(), last_os_error_text(&e)))),
        Ok(m) if !m.is_dir() => return out(State::Unavailable(format!("{} is a symlink or not a directory, and iris will not follow it", dir.display()))),
        Ok(_) => {}
    }
    let dfd = match open_dir(dir, false) {
        Ok(Some(fd)) => fd,
        Ok(None) => return out(State::NotCreated),
        Err(why) => return out(State::Unavailable(why)),
    };
    let Ok(names) = fs::read_dir(format!("/proc/self/fd/{}", dfd.as_raw_fd())) else { return out(State::Unavailable(format!("{} cannot be listed", dir.display()))) };
    let mut files = BTreeMap::new();
    let mut unusable = BTreeMap::new();
    for entry in names.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some(index) = name.strip_prefix("slot-").filter(|n| n.parse::<usize>().is_ok_and(|v| v.to_string() == *n && v < 100)).and_then(|n| n.parse::<usize>().ok()) else { continue };
        match lstat_slot(&dfd, name) {
            Ok(Some(())) => {
                let c = std::ffi::CString::new(name).expect("no NUL in a name read from a directory");
                // SAFETY: zeroed `stat` and a NUL-terminated name, live across the call.
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe { libc::fstatat(dfd.as_raw_fd(), c.as_ptr(), &raw mut st, libc::AT_SYMLINK_NOFOLLOW) } == 0 {
                    let (maj, mnr) = dev_parts(st.st_dev);
                    files.insert((maj, mnr, st.st_ino), index);
                }
            }
            Ok(None) => {}
            Err(why) => {
                unusable.insert(name.to_string(), why);
            }
        }
    }
    if fs::File::open("/proc/locks").is_err() {
        return out(State::Unreadable);
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut status = out(State::Ok);
    status.unusable = unusable;
    let mut rows = 0;
    for (maj, mnr, ino, pid) in flock_table() {
        let Some(&slot) = files.get(&(maj, mnr, ino)) else { continue };
        if !seen.insert(slot) || rows >= HOLDERS_MAX {
            continue;
        }
        rows += 1;
        (if slot < k { &mut status.holders } else { &mut status.beyond_k }).push(Holder { slot, pid });
    }
    status.holders.sort_by_key(|h| h.slot);
    status.beyond_k.sort_by_key(|h| h.slot);
    status
}

/// `slots.slot_dir`: `slots/` beside the sessions state file.
#[must_use]
pub fn slot_dir(sessions_file: &Path) -> PathBuf {
    sessions_file.parent().map_or_else(|| PathBuf::from("slots"), |p| p.join("slots"))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixed(Vec<(&'static str, &'static str)>);

    impl Env for Fixed {
        fn get(&self, name: &str) -> Option<String> {
            self.0.iter().find(|(k, _)| *k == name).map(|(_, v)| (*v).to_string())
        }
    }

    #[test]
    fn k_is_a_plain_whole_number_clamped_and_anything_else_is_the_default() {
        let k = |v: &'static str| slot_count(&Fixed(vec![(SLOTS_ENV, v)]), 7).0;
        assert_eq!(slot_count(&Fixed(vec![]), 7), (7, String::new()));
        for (raw, want) in [("3", 3), ("03", 3), ("0", 1), ("00", 1), ("64", 64), ("65", 64), ("999999", 64), ("1000000000", 64)] {
            assert_eq!(k(raw), want, "{raw}");
        }
        for odd in ["", " 3", "3 ", "inf", "nan", "-1", "2.5", "1e3", "three", "٣", "+3"] {
            assert_eq!(k(odd), 7, "{odd:?} is not a number the caller chose");
        }
        assert!(disabled(&Fixed(vec![(SLOTS_ENV, "OFF")])) && disabled(&Fixed(vec![(SLOTS_ENV, "off")])));
        for not_off in [" off", "off ", "0", "no", "false", "оff"] {
            assert!(!disabled(&Fixed(vec![(SLOTS_ENV, not_off)])), "{not_off:?} is a typo, never the opt-out");
        }
    }

    #[test]
    fn the_wait_is_a_plain_decimal_and_clamped() {
        let w = |v: &'static str| slot_wait(&Fixed(vec![(WAIT_ENV, v)])).0;
        assert_eq!((w("2"), w("0"), w("1.5"), w("300"), w("301"), w("999999")), (2.0, 0.0, 1.5, 300.0, 300.0, 300.0));
        for odd in ["inf", "nan", "-1", "1e3", ".5", "5.", "1.2.3", "1234567", "", " 1"] {
            assert_eq!(w(odd), DEFAULT_WAIT, "{odd:?}");
        }
    }
}
