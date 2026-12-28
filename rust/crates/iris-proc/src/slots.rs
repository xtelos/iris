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
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use iris_os::account::effective_uid;
use iris_os::files::{self, Denial, EntryKind, HeldDir};
use iris_os::flock::{self, FileKey};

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
    iris_os::sys::online_cpus().map_or(2, |n| (n / 4).max(2))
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
    fd: Option<File>,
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
        self.fd.as_ref().map(flock::handle_number)
    }

    /// Give the slot back (idempotent): the last descriptor on the description closes and the kernel drops the lock.
    pub fn release(&mut self) {
        self.fd = None;
    }
}

fn last_os_error_text(e: &io::Error) -> String {
    match files::denial(e) {
        // strerror text of the common ones, as the Python prints them
        Some(Denial::Missing) => "No such file or directory".to_string(),
        Some(Denial::AccessDenied) => "Permission denied".to_string(),
        Some(Denial::ReadOnly) => "Read-only file system".to_string(),
        None => e.to_string(),
    }
}

/// `slots._open_dir`: `Ok(Some(fd))` for the slot directory opened without following a symlink and found safe, `Ok(None)` when it
/// does not exist and `create` is false, `Err(why)` when it cannot be used. `create` is true only on the start path.
fn open_dir(path: &Path, create: bool) -> Result<Option<HeldDir>, String> {
    let open = || HeldDir::open(path);
    let dir = match open() {
        Ok(dir) => dir,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if !create {
                return Ok(None);
            }
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).map_err(|e| format!("{} cannot be created: {}", path.display(), last_os_error_text(&e)))?;
            }
            match files::dir_builder(0o700).create(path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(format!("{} cannot be created: {}", path.display(), last_os_error_text(&e))),
            }
            open().map_err(|e| open_failure(path, &e))?
        }
        Err(e) => return Err(open_failure(path, &e)),
    };
    let dir = dir.clear_of_child_descriptors().map_err(|e| open_failure(path, &e))?;
    let meta = dir.metadata().map_err(|e| open_failure(path, &e))?;
    if files::owner_uid(&meta) != effective_uid() {
        return Err(format!("{} is not owned by this user (uid {})", path.display(), files::owner_uid(&meta)));
    }
    if files::permission_bits(&meta) & 0o077 != 0 {
        return Err(format!("{} grants access to its group or to others (mode {:o}), so another user could hold every slot; chmod 700 it", path.display(), files::permission_bits(&meta) & 0o777));
    }
    Ok(Some(dir))
}

fn open_failure(path: &Path, e: &io::Error) -> String {
    if files::is_link_or_not_directory(e) {
        format!("{} is a symlink or not a directory, and iris will not follow it", path.display())
    } else {
        format!("{} cannot be opened: {}", path.display(), last_os_error_text(e))
    }
}

/// What a look at a slot name that follows no link says BEFORE any open: `Ok(None)` absent, `Ok(Some(()))` a private plain file of ours,
/// `Err(why)` anything else.
fn lstat_slot(dir: &HeldDir, name: &str) -> Result<Option<()>, String> {
    if name.contains('\0') {
        return Err("bad name".to_string());
    }
    let entry = match dir.entry(name) {
        Ok(entry) => entry,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot stat it: {}", last_os_error_text(&e))),
    };
    if entry.kind != EntryKind::Regular {
        let what = match entry.kind {
            EntryKind::Symlink => "a symlink",
            EntryKind::Directory => "a directory",
            EntryKind::Fifo => "a FIFO",
            _ => "not a regular file",
        };
        return Err(format!("it is {what}"));
    }
    if entry.uid != effective_uid() {
        return Err(format!("it is owned by uid {}, not this user", entry.uid));
    }
    if entry.permission_bits & 0o077 != 0 {
        return Err(format!("it grants access to its group or to others (mode {:o}), so another user could hold the slot; chmod 600 it", entry.permission_bits & 0o777));
    }
    Ok(Some(()))
}

/// `slots._open_slot`: a slot file opened (and created) safely, or why not.
fn open_slot(dir: &HeldDir, name: &str) -> Result<File, String> {
    lstat_slot(dir, name)?;
    let file = dir.open_lock_file(name).map_err(|e| format!("cannot open it: {}", last_os_error_text(&e)))?;
    let file = flock::clear_of_child_descriptors(file).map_err(|e| format!("cannot open it: {}", last_os_error_text(&e)))?;
    match file.metadata() {
        Ok(m) if m.is_file() && files::owner_uid(&m) == effective_uid() && files::permission_bits(&m) & 0o077 == 0 => Ok(file),
        Ok(_) => Err("it changed under us and is no longer a private plain file of this user".to_string()),
        Err(_) => Err("cannot stat it after opening".to_string()),
    }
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
    let mut opened: BTreeMap<usize, File> = BTreeMap::new();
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
            let got = flock::try_lock_exclusive(&opened[&i]).map_err(|e| unavailable(format!("slot-{i}: cannot lock it: {}", last_os_error_text(&e))))?;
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
fn holders_of(held: &BTreeMap<usize, File>) -> Vec<Holder> {
    let mut keys = BTreeMap::new();
    for (i, file) in held {
        if let Ok(m) = file.metadata() {
            keys.insert(FileKey::of(&m), *i);
        }
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for (key, pid) in flock::holders() {
        if let Some(&slot) = keys.get(&key) {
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
/// and it never panics. Only looks at names without following them and reads the table of held locks.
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
    let Ok(names) = dfd.read_dir() else { return out(State::Unavailable(format!("{} cannot be listed", dir.display()))) };
    let mut slot_keys = BTreeMap::new();
    let mut unusable = BTreeMap::new();
    for entry in names.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some(index) = name.strip_prefix("slot-").filter(|n| n.parse::<usize>().is_ok_and(|v| v.to_string() == *n && v < 100)).and_then(|n| n.parse::<usize>().ok()) else { continue };
        match lstat_slot(&dfd, name) {
            Ok(Some(())) => {
                if let Ok(entry) = dfd.entry(name) {
                    slot_keys.insert(entry.key, index);
                }
            }
            Ok(None) => {}
            Err(why) => {
                unusable.insert(name.to_string(), why);
            }
        }
    }
    if !flock::holders_readable() {
        return out(State::Unreadable);
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut status = out(State::Ok);
    status.unusable = unusable;
    let mut rows = 0;
    for (key, pid) in flock::holders() {
        let Some(&slot) = slot_keys.get(&key) else { continue };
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
