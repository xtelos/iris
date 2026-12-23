//! Shared test helpers: a private scratch directory, the frozen Python as a peer, and a fake process table.
//!
//! EVERY test here works inside a directory it made (`Scratch`) and never reads or writes the box's own state or config
//! directories: nothing resolves `~/.local/state`, `~/.config` or the real `sessions.json`, the Python peer runs with a cleared
//! environment whose `HOME` and `TMPDIR` are the scratch directory, and no test signals a process it did not start.
#![allow(dead_code)]

use std::cell::RefCell;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

use iris_state::identity::Procs;
use iris_state::teardown::{SignalError, Signals};

static COUNTER: AtomicU32 = AtomicU32::new(0);

/// A directory under the system temp directory, removed when it drops.
pub struct Scratch {
    pub dir: PathBuf,
}

impl Scratch {
    pub fn new(name: &str) -> Scratch {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("iris-state-test-{}-{n}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("scratch directory");
        Scratch { dir }
    }

    pub fn path(&self, rel: &str) -> PathBuf {
        self.dir.join(rel)
    }

    pub fn text(&self, rel: &str) -> String {
        self.path(rel).to_string_lossy().into_owned()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// The repository root (`rust/crates/iris-state` is three levels down).
pub fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..").canonicalize().expect("repository root")
}

/// The peer's input text at a call, normalised: the file at the path argument, or every file of the directory (name and bytes), with this run's scratch directory as `$S` and the boot id as `$BOOT`.
fn peer_input(home: &Path, args: &[&str]) -> String {
    let (h, boot) = (home.to_string_lossy().into_owned(), iris_state::identity::LinuxProc::default().boot_id().unwrap_or_default());
    let mut text = String::new();
    if let Some(p) = args.get(2).map(Path::new) {
        if p.is_dir() {
            let mut names: Vec<String> = fs::read_dir(p).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
            names.sort();
            for n in names {
                text.push_str(&format!("{n}\u{0}{}\u{0}", String::from_utf8_lossy(&fs::read(p.join(&n)).unwrap_or_default())));
            }
        } else if p.is_file() && args[0] != "write" {
            text = String::from_utf8_lossy(&fs::read(p).unwrap_or_default()).into_owned();
        }
    }
    text.replace(&h, "$S").replace(&boot, "$BOOT")
}

thread_local!(static PEER_CALLS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) });

fn peer_key() -> String {
    let n = PEER_CALLS.with(|c| {
        c.set(c.get() + 1);
        c.get()
    });
    format!("{}#{n}", std::thread::current().name().unwrap_or("?"))
}

/// The frozen Python's answer to a peer command (`tests/py/registry_peer.py`), RECORDED from the frozen tree at the cutover (`tests/data/frozen/registry_peer.json`, keyed `<test name>#<nth call>`): no
/// Python runs here. A call is answered only when it is the recorded one (the same command, kind and path with `$S` this run's scratch directory and `$BOOT` this box's boot id, and the same
/// input text for a command that reads a file): a test whose calls changed FAILS until the recording is made again. A `write` (or `old-update`) leaves the file the Python left. A missing recording fails.
pub fn peer(home: &Path, args: &[&str]) -> String {
    let key = peer_key();
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/frozen/registry_peer.json");
    let doc = iris_state::json::loads(&fs::read(&path).unwrap_or_else(|e| panic!("the frozen Python's recorded answers {} are missing: {e}", path.display()))).expect("the recording parses");
    let Some(iris_verdict::Value::List(row)) = doc.get("calls").and_then(|c| c.get(&key)) else { panic!("the frozen Python's recording has no call {key}") };
    let (h, boot) = (home.to_string_lossy().into_owned(), iris_state::identity::LinuxProc::default().boot_id().expect("a boot id"));
    let norm = |t: &str| t.replace(&h, "$S").replace(&boot, "$BOOT");
    let denorm = |t: &str| t.replace("$S", &h).replace("$BOOT", &boot);
    let want_args: Vec<String> = match &row[0] {
        iris_verdict::Value::List(l) => l.iter().map(|v| v.as_str().expect("an argument").to_string()).collect(),
        other => panic!("{other:?}"),
    };
    let got_args: Vec<String> = args.iter().map(|a| norm(a)).collect();
    assert_eq!(got_args, want_args, "{key}: the call is not the recorded one");
    assert_eq!(peer_input(home, args), row[1].as_str().expect("input"), "{key}: the file the peer read is not the one the recording was made over");
    if let Some(after) = row[3].as_str() {
        fs::write(args[2], denorm(after)).expect("the file the frozen Python left");
    }
    denorm(row[2].as_str().expect("stdout"))
}

/// `/proc/locks`, parsed: `(is_waiter, pid, inode)` for each FLOCK line. A waiter is the line the kernel marks `->`: a request
/// that is BLOCKED behind a holder, which is how a test sees "it is waiting" with no sleep and no race.
pub fn proc_locks() -> Vec<(bool, u32, u64)> {
    let text = fs::read_to_string("/proc/locks").expect("/proc/locks");
    text.lines()
        .filter(|l| l.contains("FLOCK"))
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let waiter = f.get(1) == Some(&"->");
            let at = f.iter().position(|w| *w == "READ" || *w == "WRITE")?;
            let pid = f.get(at + 1)?.parse().ok()?;
            let inode = f.get(at + 2)?.rsplit(':').next()?.parse().ok()?;
            Some((waiter, pid, inode))
        })
        .collect()
}

pub fn inode_of(path: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(path).expect("stat").ino()
}

/// A fake process table: what `/proc` would answer, with no process behind it.
#[derive(Default)]
pub struct FakeProcs {
    pub boot: Option<String>,
    pub table: RefCell<HashMap<u32, FakeProc>>,
}

#[derive(Clone, Debug, Default)]
pub struct FakeProc {
    pub exe: Option<String>,
    pub start: Option<u64>,
    pub pgid: u32,
    pub zombie: bool,
    /// The process's own command line (P8-18): `None` is "could not be read", which never confirms a browser.
    pub cmdline: Option<Vec<u8>>,
}

impl FakeProcs {
    pub fn with_boot(boot: &str) -> FakeProcs {
        FakeProcs { boot: Some(boot.to_string()), table: RefCell::default() }
    }

    pub fn add(&self, pid: u32, exe: &str, start: u64, pgid: u32) {
        self.table.borrow_mut().insert(pid, FakeProc { exe: Some(exe.to_string()), start: Some(start), pgid, zombie: false, cmdline: None });
    }

    /// A browser as the real one reports itself: its command line is ONE space-joined string with the profile directory in it.
    pub fn add_browser(&self, pid: u32, exe: &str, start: u64, pgid: u32, profile_dir: &str) {
        self.add(pid, exe, start, pgid);
        self.set_cmdline(pid, format!("{exe} --headless --no-sandbox --remote-debugging-pipe --user-data-dir={profile_dir} --window-size=1280,800 about:blank\0").as_bytes());
    }

    /// A dev server as `Popen(cmd, shell=True)` leaves it: its command line is `/bin/sh -c <cmd>`, NUL-separated.
    pub fn add_server(&self, pid: u32, exe: &str, start: u64, pgid: u32, cmd: &str) {
        self.add(pid, exe, start, pgid);
        self.set_cmdline(pid, format!("/bin/sh\0-c\0{cmd}\0").as_bytes());
    }

    pub fn set_cmdline(&self, pid: u32, line: &[u8]) {
        self.table.borrow_mut().get_mut(&pid).expect("a process in the table").cmdline = Some(line.to_vec());
    }

    pub fn remove(&self, pid: u32) {
        self.table.borrow_mut().remove(&pid);
    }
}

impl Procs for FakeProcs {
    fn observe(&self, pid: u32) -> Option<iris_state::identity::Observed> {
        let t = self.table.borrow();
        let p = t.get(&pid)?;
        Some(iris_state::identity::Observed { running: !p.zombie, exe: p.exe.clone(), starttime: p.start, pgid: Some(p.pgid), cmdline: p.cmdline.clone() })
    }

    fn exe_of(&self, pid: u32) -> Option<String> {
        self.table.borrow().get(&pid)?.exe.clone()
    }

    fn starttime_of(&self, pid: u32) -> Option<u64> {
        self.table.borrow().get(&pid)?.start
    }

    fn is_alive(&self, pid: u32) -> bool {
        self.table.borrow().get(&pid).is_some_and(|p| !p.zombie)
    }

    fn getpgid(&self, pid: u32) -> Option<u32> {
        self.table.borrow().get(&pid).map(|p| p.pgid)
    }

    fn group_alive(&self, pgid: u32) -> bool {
        self.table.borrow().values().any(|p| p.pgid == pgid && !p.zombie)
    }

    fn boot_id(&self) -> Option<String> {
        self.boot.clone()
    }
}

/// A signaller that records every request and, when `kills` is set, removes the target (and its group) from the fake table.
pub struct RecordingSignals<'a> {
    pub procs: &'a FakeProcs,
    pub log: RefCell<Vec<(String, u32, Option<u32>)>>,
    pub kills: bool,
    /// Whether SIGTERM alone ends the group (else only SIGKILL does).
    pub term_is_enough: bool,
}

impl<'a> RecordingSignals<'a> {
    pub fn new(procs: &'a FakeProcs, kills: bool, term_is_enough: bool) -> RecordingSignals<'a> {
        RecordingSignals { procs, log: RefCell::default(), kills, term_is_enough }
    }

    fn act(&self, what: &str, pid: u32, group: Option<u32>) -> Result<(), SignalError> {
        self.log.borrow_mut().push((what.to_string(), pid, group));
        if self.kills && (what == "kill" || self.term_is_enough) {
            let mut t = self.procs.table.borrow_mut();
            match group {
                Some(g) => t.retain(|_, p| p.pgid != g),
                None => {
                    t.remove(&pid);
                }
            }
        }
        Ok(())
    }
}

impl Signals for RecordingSignals<'_> {
    fn term(&self, pid: u32, group: Option<u32>) -> Result<(), SignalError> {
        self.act("term", pid, group)
    }

    fn kill(&self, pid: u32, group: Option<u32>) -> Result<(), SignalError> {
        self.act("kill", pid, group)
    }
}

// ---------------------------------------------------------------------------------------------------------------------------
// P8-18: a private root a real browser stand-in can run in, and the doors binary pointed at it
// ---------------------------------------------------------------------------------------------------------------------------

/// A private root laid out as the doors binary demands (`home`, `config`, `state`, `tmp` inside one directory under the system temp
/// directory) with a copy of `iris-canary` named `chrome-headless-shell`, so a record naming it passes the basename check and only its
/// identity and its own command line stand between it and a signal.
pub struct Root {
    pub s: Scratch,
    pub canary: PathBuf,
}

impl Root {
    pub fn new(name: &str) -> Root {
        let s = Scratch::new(name);
        for d in ["home", "config", "state", "tmp", "bin"] {
            fs::create_dir_all(s.path(d)).unwrap();
        }
        let canary = s.path("bin/chrome-headless-shell");
        fs::copy(env!("CARGO_BIN_EXE_iris-canary"), &canary).expect("a copy of the canary");
        exec_ready(&canary, &[]);
        Root { s, canary }
    }

    pub fn tmp(&self) -> PathBuf {
        self.s.path("tmp")
    }

    pub fn sessions(&self) -> PathBuf {
        self.s.path("sessions.json")
    }

    /// Run `iris-state-doors <args>` in this root: `(exit code, stdout, stderr)`.
    pub fn doors(&self, args: &[&str]) -> (i32, String, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_iris-state-doors"))
            .args(args)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", self.s.path("home"))
            .env("TMPDIR", self.tmp())
            .env("XDG_CONFIG_HOME", self.s.path("config"))
            .env("XDG_STATE_HOME", self.s.path("state"))
            .env("IRIS_SESSIONS", self.sessions())
            .env("IRIS_STATE", self.s.path("servers.json"))
            .output()
            .expect("the doors binary");
        (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
    }
}

/// Run a file that was JUST copied once, to its end, retrying while the kernel says `ETXTBSY`. Copying an executable and exec'ing it
/// races with any other thread's fork (the forked child inherits the copy's write descriptor until it execs: the P8-17 review measured
/// two of three tests failing `Text file busy`), and this binary's tests run in parallel. A probe that execs once has proved no
/// writer is left, and nothing can open the file for writing afterwards.
pub fn exec_ready(path: &Path, args: &[&str]) {
    let end = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        match Command::new(path).args(args).env("IRIS_CANARY_LIFETIME_MS", "0").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn() {
            Ok(mut c) => {
                let _ = c.wait();
                return;
            }
            Err(e) if e.raw_os_error() == Some(26) && std::time::Instant::now() < end => std::thread::sleep(std::time::Duration::from_millis(5)),
            Err(e) => panic!("{} cannot be run: {e}", path.display()),
        }
    }
}

/// Is a process with this `(pid, start time)` still running? One observation, never a signal.
pub fn running(pid: u32, start: u64) -> bool {
    iris_proc::snapshot::read(pid).is_some_and(|s| s.is_running() && s.starttime == start)
}

pub fn start_of(pid: u32) -> Option<u64> {
    iris_proc::snapshot::read(pid).map(|s| s.starttime)
}

/// Wait (bounded) for a condition, polling.
pub fn wait_until(what: &str, mut f: impl FnMut() -> bool) {
    let end = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !f() {
        assert!(std::time::Instant::now() < end, "timed out waiting for: {what}");
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}
