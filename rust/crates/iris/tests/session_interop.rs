//! P8-34 Done-when, with real browsers and two real processes: two Rust processes on ONE box each list the other's sessions, and neither
//! reaps or closes the other's live session. (It was a Rust process and a Python process in BOTH directions until the cutover: the tests that needed the live frozen Python on the other side
//! are listed in `docs/phase8/CUTOVER-TEST-AUDIT.md`, and the answers the Python gave to what remains are RECORDED, `tests/data/frozen/session_interop.json`, the `iris/` tree `c1b1bc7e`, not `f22224b` (`frozen_said::PROVENANCE`), read through `frozen_said`.)
//!
//! The holder is a recorded child process: `iris session open --url URL --hold --json` by the Rust front, its stdout kept in a
//! file the test reads. Its browser, its registry record and its holder (`cli`, a pid, a start time) are real, in a private root both processes share
//! (`sessions.json` is one file for the box, SPEC C-5). The OTHER process then does everything it does to a session it does not hold:
//!
//! * it LISTS it: `session list`, `sessions` and `doctor` show it, with the holder's own pid, `live_here: false` (the pipe is the holder's) and `mine: false`;
//! * it REAPS on the way in (every verb does) and finds nothing due: the session is alive, recorded, unchanged;
//! * `session close --all` and `session close --all --owner TAG` (what an `iris mcp` would call "mine") take NOTHING of a LIVE peer's, and say so;
//! * a verb that needs the browser says it is not live here (`snap --session SID`: `refused:not-live-here`), whichever implementation answers;
//! * only a close that NAMES the session takes it (`session close SID`), by identity, and the holder then ends by itself, its handle closed, exit 0.
//!
//! **Without a browser these tests FAIL and never skip.**
#![cfg(unix)]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

static SERIAL: Mutex<()> = Mutex::new(());

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Impl {
    Rust,
}

mod frozen_said;

fn front() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_iris"))
}

fn bin(which: Impl) -> PathBuf {
    match which {
        Impl::Rust => front(),
    }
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

fn json_num(text: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\": ");
    let at = text.find(&needle)? + needle.len();
    let digits: String = text[at..].chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

fn json_str(text: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\": \"");
    let at = text.find(&needle)? + needle.len();
    Some(text[at..at + text[at..].find('"')?].to_string())
}

fn starttime(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after = &stat[stat.rfind(')')? + 2..];
    after.split(' ').nth(19)?.parse().ok()
}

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

/// One scenario's world: a private root both implementations share, a page, and the held session of one of them.
struct Live {
    root: PathBuf,
    page: Page,
    holder: Option<Child>,
    sid: String,
    holder_pid: u32,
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
            .env("IRIS_IMPL_LOG", at("impl.log"))
            .env("PATH", "/usr/local/bin:/usr/bin:/bin")
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .current_dir(&self.root)
            .stdin(Stdio::null());
    }

    fn registry(&self) -> String {
        std::fs::read_to_string(self.root.join("state/sessions.json")).unwrap_or_default()
    }

    fn start(tag: &str, holder: Impl) -> Live {
        let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
        let root = std::env::temp_dir().join(format!("iris-interop-{tag}-{}-{n:08x}", std::process::id()));
        for d in ["home", "tmp", "state", "config/iris/profiles"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        let mut me = Live { root: root.clone(), page: Page::start(), holder: None, sid: String::new(), holder_pid: 0, browser_pid: 0, browser_start: 0, profile_dir: PathBuf::new() };
        let url = format!("http://127.0.0.1:{}/", me.page.port);
        let out = std::fs::File::create(root.join("holder.out")).unwrap();
        let mut c = Command::new(bin(holder));
        c.args(["session", "open", "--url", &url, "--hold", "--json"]);
        me.env(&mut c);
        let child = c.stdout(out).stderr(Stdio::null()).spawn().expect("the holder's session open --hold");
        me.holder_pid = child.id();
        me.holder = Some(child);
        let end = Instant::now() + Duration::from_secs(40);
        let opened = loop {
            let text = std::fs::read_to_string(root.join("holder.out")).unwrap_or_default();
            if text.contains("\"state\": \"opened\"") {
                break text;
            }
            assert!(Instant::now() < end, "the held session never opened ({holder:?} holds): {text:?}");
            std::thread::sleep(Duration::from_millis(100));
        };
        me.sid = json_str(&opened, "session").expect("the opened answer names its session");
        let registry = me.registry();
        let record = &registry[registry.find(&format!("\"{}\": {{", me.sid)).expect("the registry holds the session")..];
        me.browser_pid = u32::try_from(json_num(record, "pid").expect("the record names the browser")).unwrap();
        me.browser_start = json_num(record, "starttime").expect("the record names the browser's start time");
        me.profile_dir = PathBuf::from(json_str(record, "user_data_dir").expect("the record names the profile directory"));
        assert_eq!(starttime(me.browser_pid), Some(me.browser_start), "the recorded browser is alive and is the process the record names");
        me
    }

    /// Run `iris ARGS` by `who` over this root; stdout, stderr and the exit code.
    fn run(&self, who: Impl, args: &[&str]) -> (String, String, i32) {
        let mut c = Command::new(bin(who));
        c.args(args);
        self.env(&mut c);
        let out = c.output().expect("run iris");
        (String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned(), out.status.code().unwrap_or(-1))
    }

    fn browser_alive(&self) -> bool {
        starttime(self.browser_pid) == Some(self.browser_start)
    }

    fn holder_running(&mut self) -> bool {
        matches!(self.holder.as_mut().expect("the holder").try_wait(), Ok(None))
    }

    /// Everything that must hold of a session nobody has named: alive, recorded, its holder still holding.
    fn assert_untouched(&mut self, why: &str) {
        assert!(self.browser_alive(), "{why}: the browser {} was ended", self.browser_pid);
        assert!(self.registry().contains(&format!("\"{}\": {{", self.sid)), "{why}: the record was dropped: {}", self.registry());
        assert!(self.profile_dir.is_dir(), "{why}: the profile directory {} was removed", self.profile_dir.display());
        assert!(self.holder_running(), "{why}: the holder ended");
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        // a safety net for a failed scenario: the front closes what the registry still holds (by recorded identity), then this test's own children go
        let mut c = Command::new(front());
        c.args(["down", "--sessions", "--json"]);
        self.env(&mut c);
        let _ = c.stdout(Stdio::null()).stderr(Stdio::null()).status();
        if self.browser_pid != 0 && starttime(self.browser_pid) == Some(self.browser_start) {
            let _ = Command::new("kill").arg(self.browser_pid.to_string()).status();
        }
        if let Some(h) = self.holder.as_mut() {
            let _ = h.kill();
            let _ = h.wait();
        }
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

/// The row a listing gives the session, as text, with the two fields that read the clock turned into a token.
fn row_of(listing: &str, sid: &str) -> String {
    let at = listing.find(&format!("\"session\": \"{sid}\"")).unwrap_or_else(|| panic!("the listing does not show {sid}: {listing}"));
    let start = listing[..at].rfind('{').unwrap();
    let end = at + listing[at..].find('}').unwrap();
    let mut out = String::new();
    for line in listing[start..=end].lines() {
        let key = line.trim_start();
        if key.starts_with("\"age\"") || key.starts_with("\"expires_in\"") {
            out.push_str("<clock>\n");
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

fn scenario(holder: Impl, observer: Impl) {
    let tag = format!("{holder:?}-{observer:?}").to_lowercase();
    let mut live = Live::start(&tag, holder);
    let sid = live.sid.clone();

    // 1. THE OBSERVER LISTS IT, and says whose it is and that it cannot drive it
    let (list, _, code) = live.run(observer, &["session", "list", "--json"]);
    assert_eq!(code, 0, "{tag}: {list}");
    let row = row_of(&list, &sid);
    assert!(row.contains(&format!("\"holder\": \"cli pid {}\"", live.holder_pid)), "{tag}: the row names the HOLDER's pid, not the observer's: {row}");
    assert!(row.contains("\"live_here\": false"), "{tag}: the observer holds no handle: {row}");
    assert!(row.contains("\"mine\": false"), "{tag}: `--all` from the observer must not take a live peer's session: {row}");
    assert!(list.contains("\"count\": 1"), "{tag}: {list}");
    live.assert_untouched(&format!("{tag}: after session list"));
    // a second listing by the same process says the same (the frozen Python's listing of a Rust-held row, run beside it, was equal: that cross-listing is in the audit)
    let (other_list, _, _) = live.run(observer, &["session", "list", "--json"]);
    assert_eq!(row_of(&other_list, &sid), row, "{tag}: two listings of one registry are equal for this row");
    let (sessions, _, _) = live.run(observer, &["sessions", "--json"]);
    assert_eq!(row_of(&sessions, &sid), row, "{tag}: `sessions` is `session list`");
    let (doctor, _, _) = live.run(observer, &["doctor", "--json"]);
    assert!(doctor.contains(&format!("\"session\": \"{sid}\"")) && doctor.contains("\"sessions_open\": 1"), "{tag}: doctor lists it: {doctor}");
    live.assert_untouched(&format!("{tag}: after sessions and doctor (every verb reaps on the way in, and nothing was due)"));

    // 2. `--all` MEANS MINE: the observer holds nothing, and a live peer's session is nobody's to take, tagged or not
    for args in [&["session", "close", "--all", "--json"][..], &["session", "close", "--all", "--owner", "x", "--json"]] {
        let (closed, _, code) = live.run(observer, args);
        assert_eq!(code, 0, "{tag} {args:?}: {closed}");
        assert!(closed.contains("closed 0 session(s)"), "{tag} {args:?}: it took nothing: {closed}");
        live.assert_untouched(&format!("{tag}: after {args:?}"));
    }

    // 3. A VERB THAT NEEDS THE BROWSER: the session is recorded but another process holds the pipe, whoever opened it
    let (snap, _, code) = live.run(observer, &["snap", "--session", &sid, "--json"]);
    assert_eq!(code, 1, "{tag}: {snap}");
    assert!(snap.contains("refused:not-live-here"), "{tag}: {snap}");
    live.assert_untouched(&format!("{tag}: after snap"));

    // 4. ONLY A CLOSE THAT NAMES IT takes it, by identity; the holder's handle then closes and it ends by itself
    let (closed, _, code) = live.run(observer, &["session", "close", &sid, "--json"]);
    assert_eq!(code, 0, "{tag}: {closed}");
    assert!(closed.contains("\"state\": \"terminated\""), "{tag}: the record was confirmed and its group ended: {closed}");
    wait_for(&format!("{tag}: the browser is gone"), Duration::from_secs(15), || !live.browser_alive());
    wait_for(&format!("{tag}: the profile directory is removed"), Duration::from_secs(15), || !live.profile_dir.exists());
    assert!(!live.registry().contains(&sid), "{tag}: the record is gone: {}", live.registry());
    let mut holder_code = None;
    wait_for(&format!("{tag}: the holder ends"), Duration::from_secs(30), || match live.holder.as_mut().unwrap().try_wait().unwrap() {
        Some(status) => {
            holder_code = Some(status.code().unwrap_or(-1));
            true
        }
        None => false,
    });
    assert_eq!(holder_code, Some(0), "{tag}: the holder closed its own handle on a session closed under it, and exits with the close verdict");
    let out = std::fs::read_to_string(live.root.join("holder.out")).unwrap();
    assert!(out.contains("a live session that was no longer in the state file"), "{tag}: the holder said what it did: {out}");
    // THE STAMP (C-17): every invocation the Rust front answered says `rust`, none handed the run to the Python, so what was held and what was listed were the
    // Rust's and not a transparent hand-over (the Python writes no stamp). One line per Rust invocation: the holder, if it is the Rust, and each observer run
    let stamped: Vec<String> = std::fs::read_to_string(live.root.join("impl.log")).unwrap_or_default().lines().map(str::to_string).collect();
    assert!(stamped.iter().all(|l| l == "rust"), "{tag}: a Rust invocation was handed to the Python: {stamped:?}");
    let rust_runs = usize::from(holder == Impl::Rust) + 8 * usize::from(observer == Impl::Rust);
    assert_eq!(stamped.len(), rust_runs, "{tag}: one stamp per Rust invocation: {stamped:?}");
}

#[test]
fn a_rust_held_session_is_listed_and_left_alone_by_another_rust_process() {
    // the control: the same invariants between two processes of ONE implementation (the real shape of two Claude sessions, each with its own server)
    let _g = SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    scenario(Impl::Rust, Impl::Rust);
}

#[test]
fn a_past_deadline_session_of_one_process_is_reaped_by_another_on_the_way_in() {
    // the TTL is a deadline, not a suggestion, and the reaper is box-wide and holder-blind: a session past ITS OWN deadline is closed by whoever runs next, whichever
    // process held it. The holder is FROZEN (SIGSTOP, by the pid its own record names) from before the deadline until after the observer has run, so its hold
    // loop cannot close the session itself: only the observer's reaper can end it, and a reaper that does nothing leaves it listed. Then the holder is thawed, finds its
    // record gone and ends, exit 0.
    let _g = SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    for (holder, observer) in [(Impl::Rust, Impl::Rust)] {
        let tag = format!("ttl-{holder:?}-{observer:?}");
        let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
        let root = std::env::temp_dir().join(format!("iris-interop-{tag}-{}-{n:08x}", std::process::id()));
        for d in ["home", "tmp", "state", "config/iris/profiles"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        let mut live = Live { root: root.clone(), page: Page::start(), holder: None, sid: String::new(), holder_pid: 0, browser_pid: 0, browser_start: 0, profile_dir: PathBuf::new() };
        let url = format!("http://127.0.0.1:{}/", live.page.port);
        let out = std::fs::File::create(root.join("holder.out")).unwrap();
        let mut c = Command::new(bin(holder));
        c.args(["session", "open", "--url", &url, "--ttl", "2", "--hold", "--json"]);
        live.env(&mut c);
        let child = c.stdout(out).stderr(Stdio::null()).spawn().unwrap();
        live.holder = Some(child);
        wait_for(&format!("{tag}: opened"), Duration::from_secs(40), || std::fs::read_to_string(root.join("holder.out")).unwrap_or_default().contains("\"state\": \"opened\""));
        let opened = std::fs::read_to_string(root.join("holder.out")).unwrap();
        live.sid = json_str(&opened, "session").unwrap();
        let registry = live.registry();
        let record = &registry[registry.find(&format!("\"{}\": {{", live.sid)).unwrap()..];
        live.browser_pid = u32::try_from(json_num(record, "pid").unwrap()).unwrap();
        live.browser_start = json_num(record, "starttime").unwrap();
        live.profile_dir = PathBuf::from(json_str(record, "user_data_dir").unwrap());
        // the pid the RECORD names as holder (a wrapper script's pid is not the process that holds the pipe)
        let holder_pid = u32::try_from(json_num(&record[record.find("\"holder\"").expect("the record names its holder")..], "pid").unwrap()).unwrap();
        let signal = |sig: &str| assert!(Command::new("kill").args([sig, &holder_pid.to_string()]).status().unwrap().success(), "{tag}: kill {sig} {holder_pid}");
        signal("-STOP");
        assert!(live.registry().contains(&format!("\"{}\": {{", live.sid)), "{tag}: the holder closed its session before it was frozen (slow box): {}", live.registry());
        // past the deadline (2 s from the open), with the holder frozen
        std::thread::sleep(Duration::from_millis(2800));
        assert!(live.registry().contains(&format!("\"{}\": {{", live.sid)) && live.browser_alive(), "{tag}: the frozen holder cannot have closed it");
        let (list, _, code) = live.run(observer, &["session", "list", "--json"]);
        assert_eq!(code, 0, "{tag}: {list}");
        assert!(list.contains("\"count\": 0"), "{tag}: a session past its deadline whose holder is frozen is closed by the OBSERVER's reaper and not listed: {list}");
        // ended, not necessarily reaped: the frozen holder is its parent and cannot `wait` for it, so the browser sits as a zombie until the thaw
        let (pid, start) = (live.browser_pid, live.browser_start);
        wait_for(&format!("{tag}: the browser is ended by the observer"), Duration::from_secs(15), || {
            starttime(pid) != Some(start) || std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|t| t[t.rfind(')').unwrap() + 2..].starts_with('Z'))
        });
        assert!(!Path::new(&live.profile_dir).exists(), "{tag}: the profile directory is removed by the observer's reap");
        assert!(!live.registry().contains(&live.sid), "{tag}: the record is gone: {}", live.registry());
        assert!(live.holder_running(), "{tag}: the frozen holder is still there, it did none of this");
        signal("-CONT");
        wait_for(&format!("{tag}: the thawed holder ends"), Duration::from_secs(30), || live.holder.as_mut().unwrap().try_wait().unwrap().is_some());
        assert_eq!(live.holder.as_mut().unwrap().try_wait().unwrap().and_then(|s| s.code()), Some(0), "{tag}");
    }
}

#[test]
fn an_interrupt_ends_the_hold_closes_the_session_and_exits_with_the_close_verdict_as_the_frozen_python_did() {
    let _every = frozen_said::every("session_interop");
    // `cli._hold_session`: Ctrl-C ends the HOLD, not the process by the signal: the session is closed in the `finally`, the close result is printed, and the exit code is the
    // close verdict (0 for a clean close). The Rust's hold reads a flag between its one-second steps, as the Python's `sleep(min(1.0, remaining))` lets the interrupt land
    let _g = SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut seen = Vec::new();
    for who in [Impl::Rust] {
        let mut live = Live::start(&format!("int-{who:?}"), who);
        let sid = live.sid.clone();
        assert!(live.holder_running());
        let status = Command::new("kill").args(["-INT", &live.holder_pid.to_string()]).status().unwrap();
        assert!(status.success());
        let mut code = None;
        wait_for(&format!("{who:?}: the holder ends on the interrupt"), Duration::from_secs(20), || match live.holder.as_mut().unwrap().try_wait().unwrap() {
            Some(s) => {
                code = Some((s.code(), std::os::unix::process::ExitStatusExt::signal(&s)));
                true
            }
            None => false,
        });
        assert_eq!(code, Some((Some(0), None)), "{who:?}: exit 0, not death by SIGINT");
        let out = std::fs::read_to_string(live.root.join("holder.out")).unwrap();
        assert_eq!(out.matches("\"state\": ").count(), 2 * (out.matches("\"state\": \"opened\"").count()), "{who:?}: two documents, the open and the close: {out}");
        assert!(out.contains("\"state\": \"closed\"") && out.contains("closed the session this process opened"), "{who:?}: {out}");
        wait_for(&format!("{who:?}: the browser is gone"), Duration::from_secs(15), || !live.browser_alive());
        assert!(!live.profile_dir.exists(), "{who:?}: the profile directory is removed");
        assert!(!live.registry().contains(&sid), "{who:?}: the record is gone");
        seen.push(out.replace(&sid, "$SID").lines().filter(|l| !l.contains("pid") && !l.contains("deadline") && !l.contains("artifact_dir") && !l.contains("127.0.0.1")).collect::<Vec<_>>().join("\n"));
    }
    // the frozen Python's two documents for the same interrupt, recorded
    assert_eq!(seen[0], frozen_said::said("session_interop", &[]).stdout, "the holder printed the same two documents as the frozen Python (the process fields aside)");
}

#[test]
fn a_keep_open_from_a_shell_leaves_no_session_behind() {
    // `--keep-open` is for a caller whose process OUTLIVES the call (the MCP server). From a shell the browser dies with the command (its pipe closes), so the next listing
    // shows nothing and no profile directory is left, whichever implementation ran it (the Python left a dead record for the next reaper; the Rust takes its record out)
    let _g = SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    for who in [Impl::Rust] {
        let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
        let root = std::env::temp_dir().join(format!("iris-interop-ko-{who:?}-{}-{n:08x}", std::process::id()));
        for d in ["home", "tmp", "state", "config"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        let live = Live { root: root.clone(), page: Page::start(), holder: None, sid: String::new(), holder_pid: 0, browser_pid: 0, browser_start: 0, profile_dir: PathBuf::new() };
        let url = format!("http://127.0.0.1:{}/", live.page.port);
        let (opened, _, code) = live.run(who, &["session", "open", "--url", &url, "--keep-open", "--json"]);
        assert_eq!(code, 0, "{who:?}: {opened}");
        assert!(opened.contains("\"state\": \"opened\""), "{who:?}: {opened}");
        let (list, _, _) = live.run(Impl::Rust, &["session", "list", "--json"]);
        assert!(list.contains("\"count\": 0"), "{who:?}: nothing is held once the opening process is gone: {list}");
        let left: Vec<_> = std::fs::read_dir(root.join("tmp")).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with("iris-session")).collect();
        assert!(left.is_empty(), "{who:?}: no profile directory is left: {left:?}");
    }
}

/// One `session open --hold --json` whose reader has already left: the pipe's read end is closed right after the spawn, long before the browser is up, so the
/// write of the `opened` document fails. What the process did: how long it ran, how it ended, what it said on stderr, and what it left behind.
struct Orphaned {
    ended: Option<(Option<i32>, Option<i32>)>,
    ran: Duration,
    stderr: String,
    browser_alive: bool,
    registry: String,
    profiles_left: Vec<String>,
}

fn hold_with_a_reader_that_left(who: Impl) -> Orphaned {
    let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
    let root = std::env::temp_dir().join(format!("iris-interop-bp-{who:?}-{}-{n:08x}", std::process::id()));
    for d in ["home", "tmp", "state", "config/iris/profiles"] {
        std::fs::create_dir_all(root.join(d)).unwrap();
    }
    let live = Live { root: root.clone(), page: Page::start(), holder: None, sid: String::new(), holder_pid: 0, browser_pid: 0, browser_start: 0, profile_dir: PathBuf::new() };
    let url = format!("http://127.0.0.1:{}/", live.page.port);
    let mut c = Command::new(bin(who));
    c.args(["session", "open", "--url", &url, "--hold", "--json"]);
    live.env(&mut c);
    let mut child = c.stdout(Stdio::piped()).stderr(std::fs::File::create(root.join("holder.err")).unwrap()).spawn().expect("the holder");
    drop(child.stdout.take()); // THE READER LEAVES
    let begun = Instant::now();
    let mut ended = None;
    while begun.elapsed() < Duration::from_secs(25) {
        if let Some(status) = child.try_wait().unwrap() {
            ended = Some((status.code(), std::os::unix::process::ExitStatusExt::signal(&status)));
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let ran = begun.elapsed();
    let registry = live.registry();
    let browser_alive = registry.find("\"pid\": ").and_then(|_| json_num(&registry, "pid")).is_some_and(|p| std::path::Path::new(&format!("/proc/{p}")).exists());
    if ended.is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
    let stderr = std::fs::read_to_string(root.join("holder.err")).unwrap_or_default();
    let profiles_left: Vec<String> = std::fs::read_dir(root.join("tmp")).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with("iris-session")).collect();
    // whatever the holder left, the front's reaper closes it by recorded identity
    let (_, _, _) = live.run(Impl::Rust, &["down", "--sessions", "--json"]);
    let out = Orphaned { ended, ran, stderr, browser_alive, registry, profiles_left };
    let _ = std::fs::remove_dir_all(&root);
    out
}

#[test]
fn a_hold_whose_reader_left_before_the_opened_document_ends_with_it_as_the_frozen_python_did() {
    let _every = frozen_said::every("session_interop");
    // `cli._emit` flushes the `opened` document, a broken pipe raises there, and the browser dies with the process: no hold that keeps a browser up to its TTL for
    // nobody to read. The Rust's write of the same document used to be ignored, so it held to the idle TTL (600 s) and exited 0
    let _g = SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let rs = hold_with_a_reader_that_left(Impl::Rust);
    // what the frozen Python did here, recorded: it died of the broken pipe, exit 120, with a `BrokenPipeError` on stderr
    let python = frozen_said::said("session_interop", &[]);
    assert_eq!((python.code, python.stdout.as_str()), (Some(120), "BrokenPipeError"), "the recording of the frozen Python's own ending");
    let py_ended = (python.code, None::<i32>);
    assert!(rs.ended.is_some(), "the Rust ended on its own, not at the idle TTL (still holding after {:?})", rs.ran);
    assert_eq!(rs.ended, Some(py_ended), "the same ending as the frozen Python: exit 120, not exit 0 after the TTL\n{}", rs.stderr);
    assert!(rs.ran < Duration::from_secs(20), "{:?}", rs.ran);
    // and the Rust leaves nothing behind it: the browser is closed (the Python's dies with its process and leaves a record for the next reaper)
    assert!(!rs.browser_alive, "the browser of a hold nobody can read was closed");
    assert!(rs.profiles_left.is_empty(), "no profile directory: {:?}", rs.profiles_left);
    assert!(!rs.registry.contains("user_data_dir"), "no record: {}", rs.registry);
}
