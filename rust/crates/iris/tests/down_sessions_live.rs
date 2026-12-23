//! `iris down --sessions` over a CONFIRMED live session, held to what the frozen Python answered (P8-32, owed from the slice B checkpoint; the Python's answers are RECORDED, `tests/data/frozen/down_sessions_live.json`,
//! one run of the frozen tree at the cutover, the `iris/` tree `c1b1bc7e`, not `f22224b` (`frozen_said::PROVENANCE`), read through `frozen_said`: a missing recording FAILS the test).
//!
//! The earlier draft of this check was vacuous: neither implementation confirmed its record, both said `closed 0 session(s)`. This one starts a REAL
//! session with the front's own `session open --url URL --hold` (a recorded child process: its browser, its registry record, its
//! holder; it was the frozen Python's, which is how the recorded answers were made), puts a bystander beside it (a stranger process that nothing recorded, and a forged registry record that names the stranger's pid with
//! the wrong start time), and runs `down --sessions` by the Rust front, in the human form and `--json`, and holds its answer to the one the Python gave in the same scenario.
//!
//! What is measured, per scenario: the answer says `closed 1 session(s)` with the session's own `terminated` row (so the record WAS confirmed and
//! signalled, which the vacuous draft never reached); the browser the record named is gone and its profile directory removed; the registry is empty
//! afterwards (the forged record is dropped, never signalled); the holder CLI ended; the stranger is alive; and the Rust answer, the Python answer, their
//! exit codes and the holder's exit code are equal once the session id, the holder pid, the page's port and the root are named. The browser is the pinned
//! `chrome-headless-shell` (`IRIS_CHROME`, else the Playwright cache): a box without one FAILS, it never skips.
#![cfg(unix)]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

static SERIAL: Mutex<()> = Mutex::new(());

mod frozen_said;

fn front() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_iris"))
}

/// The pinned browser, found as `iris/paths.py` finds it, or a panic that says what to do.
fn chrome() -> PathBuf {
    if let Some(over) = std::env::var_os("IRIS_CHROME").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(over);
        assert!(p.exists(), "IRIS_CHROME names {} and nothing is there: a browser test never falls back to another binary", p.display());
        return p;
    }
    let home = std::env::var_os("HOME").map(PathBuf::from).expect("HOME is not set");
    let cache = home.join(".cache/ms-playwright");
    let mut hits: Vec<PathBuf> = std::fs::read_dir(&cache)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("chromium_headless_shell-")))
        .map(|p| p.join("chrome-headless-shell-linux64/chrome-headless-shell"))
        .filter(|p| p.exists())
        .collect();
    hits.sort();
    hits.pop().unwrap_or_else(|| panic!("no chrome-headless-shell under {}: install the pinned build (or set IRIS_CHROME); this test never skips", cache.display()))
}

/// The first `"key": <digits>` of a registry or answer document.
fn json_num(text: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\": ");
    let at = text.find(&needle)? + needle.len();
    let digits: String = text[at..].chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

/// The first `"key": "<string>"` (no escapes: every value read here is a plain path or word).
fn json_str(text: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\": \"");
    let at = text.find(&needle)? + needle.len();
    Some(text[at..at + text[at..].find('"')?].to_string())
}

/// `/proc/<pid>/stat` field 22, the process's start time in clock ticks: the half of a process identity a pid alone does not give.
fn starttime(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after = &stat[stat.rfind(')')? + 2..];
    after.split(' ').nth(19)?.parse().ok()
}

/// A page on 127.0.0.1 (an ephemeral port) that answers every request with one small document, until it is dropped.
struct Page {
    port: u16,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Page {
    fn start() -> Page {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind a port for the page");
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let thread = std::thread::spawn(move || {
            while !flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut conn, _)) => {
                        let _ = conn.set_nonblocking(false);
                        let _ = conn.set_read_timeout(Some(Duration::from_millis(500)));
                        let mut buf = [0u8; 2048];
                        let _ = conn.read(&mut buf);
                        let body = "<!doctype html><meta charset=utf-8><title>held</title><h1>A held session</h1>";
                        let _ = write!(conn, "HTTP/1.0 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(20)),
                }
            }
        });
        Page { port, stop, thread: Some(thread) }
    }
}

impl Drop for Page {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// One scenario's world: a private root, a page, the Python's held session (the recorded child) and the bystander.
struct Live {
    root: PathBuf,
    _page: Page,
    holder: Option<Child>,
    stranger: Child,
    sid: String,
    browser_pid: u32,
    browser_start: u64,
    profile_dir: PathBuf,
}

impl Live {
    fn env(&self, c: &mut Command) {
        let at = |p: &str| self.root.join(p).to_string_lossy().into_owned();
        c.env_clear()
            .env("HOME", at("home"))
            .env("TMPDIR", at("tmp"))
            .env("XDG_STATE_HOME", at("state"))
            .env("XDG_CONFIG_HOME", at("config"))
            .env("IRIS_STATE", at("state/servers.json"))
            .env("IRIS_SESSIONS", at("state/sessions.json"))
            .env("IRIS_CHROME", chrome())
            .env("IRIS_BROWSER_SLOTS", "2")
            .env("PATH", "/usr/local/bin:/usr/bin:/bin")
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .current_dir(&self.root)
            .stdin(Stdio::null());
    }

    fn sessions_file(&self) -> String {
        std::fs::read_to_string(self.root.join("state/sessions.json")).unwrap_or_default()
    }

    fn start(tag: &str) -> Live {
        let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
        let root = std::env::temp_dir().join(format!("iris-dsl-{tag}-{}-{n:08x}", std::process::id()));
        for d in ["home", "tmp", "state", "config/iris/profiles"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        let page = Page::start();
        let stranger = Command::new("sleep").arg("600").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("sleep");
        // built at once so a failed assertion below still ends the children (Drop)
        let mut me = Live { root: root.clone(), _page: page, holder: None, stranger, sid: String::new(), browser_pid: 0, browser_start: 0, profile_dir: PathBuf::new() };
        // the recorded child: the front's own `session open --hold`, its stdout kept in a file the test reads
        let url = format!("http://127.0.0.1:{}/", me._page.port);
        let out = std::fs::File::create(root.join("holder.out")).unwrap();
        let mut c = Command::new(front());
        c.args(["session", "open", "--url", &url, "--hold", "--json"]);
        me.env(&mut c);
        me.holder = Some(c.stdout(out).stderr(Stdio::null()).spawn().expect("the front's session open --hold"));
        let end = Instant::now() + Duration::from_secs(40);
        let opened = loop {
            let text = std::fs::read_to_string(root.join("holder.out")).unwrap_or_default();
            if text.contains("\"state\": \"opened\"") {
                break text;
            }
            assert!(Instant::now() < end, "the held session never opened: {text:?}");
            std::thread::sleep(Duration::from_millis(100));
        };
        me.sid = json_str(&opened, "session").expect("the opened answer names its session");
        let registry = me.sessions_file();
        let record = &registry[registry.find(&format!("\"{}\": {{", me.sid)).expect("the registry holds the session")..];
        me.browser_pid = u32::try_from(json_num(record, "pid").expect("the record names the browser")).unwrap();
        me.browser_start = json_num(record, "starttime").expect("the record names the browser's start time");
        me.profile_dir = PathBuf::from(json_str(record, "user_data_dir").expect("the record names the profile directory"));
        assert_eq!(starttime(me.browser_pid), Some(me.browser_start), "the recorded browser is alive and is the process the record names");
        assert!(me.profile_dir.is_dir(), "the profile directory exists while the session is open: {}", me.profile_dir.display());
        // the bystander's second half: a forged record that names the stranger's pid with the wrong start time. It must be dropped, never signalled.
        let forged = format!(
            "\"s999999\": {{\"pid\": {p}, \"pgid\": {p}, \"exe\": \"/usr/bin/sleep\", \"starttime\": 1, \"url\": \"http://127.0.0.1:1/\", \"user_data_dir\": \"{r}/tmp/iris-session-forged\", \"artifact_dir\": \"{r}/state/artifacts/s999999\", \"opened_at\": 1.0, \"deadline\": 9999999999.0, \"ttl\": 600.0, \"blackhole\": true, \"holder\": null}}, ",
            p = me.stranger.id(),
            r = root.display()
        );
        let patched = registry.replacen("\"sessions\": {", &format!("\"sessions\": {{{forged}"), 1);
        assert_ne!(patched, registry, "the registry has a sessions table to forge into");
        std::fs::write(root.join("state/sessions.json"), patched).unwrap();
        me
    }

    /// `iris down --sessions [--json]` by the Rust front, with the names this scenario owns turned into tokens.
    fn down(&self, json: bool) -> (String, String, i32) {
        let mut c = Command::new(front());
        c.args(["down", "--sessions"]);
        if json {
            c.arg("--json");
        }
        self.env(&mut c);
        let out = c.output().expect("run down --sessions");
        let norm = |b: &[u8]| {
            String::from_utf8_lossy(b)
                .replace(self.root.to_string_lossy().as_ref(), "$ROOT")
                .replace(&self.sid, "$SID")
                .replace(&format!("127.0.0.1:{}", self._page.port), "127.0.0.1:$PORT")
                .replace(&format!("cli pid {}", self.holder.as_ref().map_or(0, Child::id)), "cli pid $HOLDER")
        };
        (norm(&out.stdout), norm(&out.stderr), out.status.code().unwrap_or(-1))
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        // a safety net for a failed scenario: the front closes what the registry still holds (by recorded identity), then this test's own children go
        let mut c = Command::new(front());
        c.args(["down", "--sessions", "--json"]);
        self.env(&mut c);
        let _ = c.stdout(Stdio::null()).stderr(Stdio::null()).status();
        if starttime(self.browser_pid) == Some(self.browser_start) && self.browser_pid != 0 {
            let _ = Command::new("kill").arg(self.browser_pid.to_string()).status();
        }
        if let Some(h) = self.holder.as_mut() {
            let _ = h.kill();
            let _ = h.wait();
        }
        let _ = self.stranger.kill();
        let _ = self.stranger.wait();
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn wait_for(what: &str, limit: Duration, mut done: impl FnMut() -> bool) {
    let end = Instant::now() + limit;
    while Instant::now() < end {
        if done() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("{what}: not true after {limit:?}");
}

/// One scenario: a live session, the bystander, `down --sessions` by the front in `json` or human form. Returns the normalised answer and the
/// holder's exit code after asserting everything that holds of one scenario alone.
fn scenario(json: bool) -> ((String, String, i32), Option<i32>) {
    let tag = if json { "rj" } else { "rh" };
    let mut live = Live::start(tag);
    let stranger_pid = live.stranger.id();
    let answer = live.down(json);
    assert!(answer.0.contains("closed 1 session(s)"), "{tag}: the record was confirmed and closed: {answer:?}");
    assert!(answer.0.contains("terminated"), "{tag}: the session's own row says `terminated`: {answer:?}");
    assert_eq!(answer.2, 0, "{tag}: {answer:?}");
    let gone = |pid: u32, start: u64| starttime(pid) != Some(start);
    wait_for(&format!("{tag}: the recorded browser is gone"), Duration::from_secs(15), || gone(live.browser_pid, live.browser_start));
    wait_for(&format!("{tag}: the profile directory is removed"), Duration::from_secs(15), || !live.profile_dir.exists());
    let registry = live.sessions_file();
    assert!(!registry.contains(&live.sid) && !registry.contains("s999999"), "{tag}: the registry still holds a record: {registry}");
    assert!(Path::new(&format!("/proc/{stranger_pid}")).exists(), "{tag}: the stranger, which no record named, was ended");
    // the holder CLI ended by itself (its session was closed under it)
    let mut holder_code = None;
    wait_for(&format!("{tag}: the holder CLI ends"), Duration::from_secs(30), || match live.holder.as_mut().expect("the holder was started").try_wait().expect("wait for the holder") {
        Some(status) => {
            holder_code = Some(status.code().unwrap_or(-1));
            true
        }
        None => false,
    });
    (answer, holder_code)
}

#[test]
fn down_sessions_ends_a_confirmed_live_session_as_the_frozen_python_did_and_leaves_the_bystander() {
    let _every = frozen_said::every("down_sessions_live");
    let _guard = SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    for json in [true, false] {
        let (rust, rust_holder) = scenario(json);
        let python = frozen_said::said("down_sessions_live", &[]);
        let python_holder = frozen_said::said("down_sessions_live", &[]).code;
        assert_eq!(rust, (python.stdout, python.stderr, python.code.expect("an exit code")), "json={json}: the Rust answer is the Python's, byte for byte once the session, the holder, the page's port and the root are named");
        assert_eq!(rust_holder, python_holder, "json={json}: the holder CLI ends the same way whichever implementation closed its session");
    }
}
