//! The four seams the P8-40 done-when names, against the REAL Rust server (the conformance build of the front, `iris mcp`, a real browser behind it), over its own pipes. The same four are
//! held with a fake backend in `iris-mcp/tests/server.rs`; these are the ones that need a session, a page and a browser, and each has its recorded case:
//!
//! * write-free: the five read-only tools (`iris_doctor`, `iris_flow_validate`, `iris_ports`, `iris_profiles`, `iris_sessions`) leave the private tree byte for byte as it was
//!   (cases `sec-ro-writes-nothing-*`);
//! * a `ping` is answered inside 100 ms while another session runs a long call, and a call on that other session is not behind it either (case
//!   `st-mcp-ping-while-another-session-runs-a-long-call`; the frozen server is serial, so its ping waits, C-20);
//! * a CANCELLED running call returns and its session is still usable (the frozen server ignores a cancel of a running call and answers it at its end, so the running form has no case, only
//!   this test, and the difference is listed in `conformance/ALLOWED-DIFFERENCES.md` under C-20; the queued form is the case `st-mcp-cancel-of-a-queued-call-leaves-the-session-usable`);
//! * one failing call does not end the server: a refused call, a tool error and a bad request leave it answering (cases `bt-mcp-loop-survives-a-bad-call` and its neighbours).
//!
//! A fifth, from P8-44 stage 6: `iris_act` with `humanize` and no offtree is a humanised act over the session's own pointer (the glide is native), not the named refusal
//! `refused:not-native` it answered before: the answer says `humanize: true` and carries the glide's keys, and a second act glides from where the first one left the hand.
//!
//! The server is the conformance build because the panic test needs a seam only that build reads (`IRIS_CONFORMANCE_FORCED`); since the D-16 switch (P8-46) it serves `mcp` from the
//! SHIPPED table, and the one test that names a routing table (`IRIS_ROUTE_TABLE`) is the `look` one (P8-48c review L3: a table that keeps `look` on the Python is answered by the Python). **Without a browser the tests that need one FAIL and never skip.**
#![cfg(unix)]

mod support;

use std::ffi::OsString;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use iris_verdict::Value;
use support::{base_env, executable, sentinel_ran, stamps, tree, with, Tree};

static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A nested `cargo build` must see the environment the gate's own build of the conformance front saw, or it finds that build stale. A test process inherits `CARGO_MANIFEST_DIR` and the
/// `CARGO_PKG_*` of its OWN crate, and `ring`'s build script tracks them, so a nested build that kept them rebuilt `ring` and everything above it (about 22 s, every other test of the
/// group waiting on cargo's lock) even though the gate had built the very same front into the very same directory a few seconds before.
fn cargo_env_of_a_plain_build(cmd: &mut Command) -> &mut Command {
    for (name, _) in std::env::vars_os() {
        let text = name.to_string_lossy();
        if text.starts_with("CARGO_PKG_") || text.starts_with("CARGO_BIN_EXE_") || matches!(text.as_ref(), "CARGO_MANIFEST_DIR" | "CARGO_CRATE_NAME" | "CARGO_BIN_NAME" | "CARGO_PRIMARY_PACKAGE" | "CARGO_TARGET_TMPDIR") {
            cmd.env_remove(&name);
        }
    }
    cmd
}

/// The conformance binary, built once for this test binary (the directory `mcp_sigint.rs` builds into, so a second test binary finds it built).
fn conformance_binary() -> &'static PathBuf {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT.get_or_init(|| {
        let workspace = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let target = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("conformance-build");
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let mut build = Command::new(cargo);
        build.current_dir(&workspace).args(["build", "-p", "iris", "--bin", "iris", "--features", "conformance", "--locked", "--offline"]).env("CARGO_TARGET_DIR", &target);
        let out = cargo_env_of_a_plain_build(&mut build).output().expect("cargo did not start");
        assert!(out.status.success(), "the conformance build failed:\n{}", String::from_utf8_lossy(&out.stderr));
        let bin = target.join("debug/iris");
        assert!(bin.is_file(), "no binary at {}", bin.display());
        bin
    })
}

fn chrome() -> PathBuf {
    if let Some(over) = std::env::var_os("IRIS_CHROME").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(over);
        assert!(p.exists(), "IRIS_CHROME names {} and nothing is there: a browser test never falls back to another binary", p.display());
        return p;
    }
    let cache = std::env::var_os("HOME").map(PathBuf::from).expect("HOME is not set").join(".cache/ms-playwright");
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
    hits.pop().unwrap_or_else(|| panic!("no chrome-headless-shell under {}: install the pinned build (or set IRIS_CHROME); these tests never skip", cache.display()))
}

/// A page on 127.0.0.1, served by a thread of this test that the drop ends.
struct Page {
    port: u16,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Page {
    fn start() -> Page {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let thread = std::thread::spawn(move || {
            let body = "<!doctype html><meta charset=utf-8><title>Seam</title><button id=a>Save</button><p>Some words on the page.</p>";
            while !flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut s, _)) => {
                        let _ = s.set_nonblocking(false);
                        let mut buf = [0u8; 2048];
                        let _ = s.read(&mut buf);
                        let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(10)),
                }
            }
        });
        Page { port, stop, thread: Some(thread) }
    }
    fn url(&self) -> String {
        format!("http://127.0.0.1:{}/index.html", self.port)
    }
}

impl Drop for Page {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// `iris mcp` over its own pipes: a reader thread turns every line it writes into a message, so a reply can be waited for with a bound.
struct Server {
    t: Tree,
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<String>,
    held: Vec<Value>,
    next: i64,
}

impl Server {
    fn start(name: &str, browser: Option<&Path>) -> Server {
        Server::start_with(name, browser, &[])
    }

    /// [`Server::start`], with more of the environment handed to the server (a conformance seam).
    fn start_with(name: &str, browser: Option<&Path>, extra: &[(&'static str, &str)]) -> Server {
        let t = tree(name, conformance_binary());
        let home = t.root.join("home");
        std::fs::create_dir_all(home.join("c/iris/flows")).unwrap();
        std::fs::write(home.join("c/iris/flows/ro.json"), r#"{"format": 3, "header": {}, "steps": [{"kind": "pause", "seconds": 0.1}]}"#).unwrap();
        // iris ships no profile: the one a repo-naming call resolves is a profile FILE here
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::create_dir_all(home.join("c/iris/profiles")).unwrap();
            std::fs::set_permissions(home.join("c/iris/profiles"), std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::write(home.join("c/iris/profiles/demo.json"), r#"{"format": 1, "name": "demo", "port": 43020, "routes": ["/"]}"#).unwrap();
            std::fs::set_permissions(home.join("c/iris/profiles/demo.json"), std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let chrome_env: OsString = browser.map_or_else(|| OsString::from("/nonexistent"), |p| p.as_os_str().to_os_string());
        let mut env = base_env(&t);
        for (k, v) in [
            ("HOME", home.clone().into_os_string()),
            ("XDG_CONFIG_HOME", home.join("c").into_os_string()),
            ("XDG_STATE_HOME", home.join("s").into_os_string()),
            ("XDG_CACHE_HOME", home.join("k").into_os_string()),
            ("TMPDIR", t.root.clone().into_os_string()),
            ("IRIS_SESSIONS", t.root.join("sessions.json").into_os_string()),
            ("IRIS_STATE", t.root.join("state").into_os_string()),
            ("IRIS_IMPL_LOG", t.log.clone().into_os_string()),
            ("IRIS_CHROME", chrome_env),
            ("IRIS_BROWSER_SLOTS", OsString::from("4")),
        ] {
            env = with(env, k, v);
        }
        for (k, v) in extra {
            env = with(env, k, OsString::from(v));
        }
        let mut command = Command::new(&t.front);
        command.arg("mcp").current_dir(&t.cwd).env_clear().stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
        for (k, v) in &env {
            command.env(k, v);
        }
        let mut child = support::spawn(&mut command);
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().unwrap();
        let (tx, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        let mut s = Server { t, child, stdin, lines, held: Vec::new(), next: 1 };
        let id = s.request("initialize", r#"{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"seams","version":"1"}}"#);
        assert!(s.reply(id, Duration::from_secs(20)).is_some(), "the server answered initialize");
        s
    }

    fn send(&mut self, line: &str) {
        let stdin = self.stdin.as_mut().expect("stdin is open");
        stdin.write_all(line.as_bytes()).unwrap();
        stdin.write_all(b"\n").unwrap();
        stdin.flush().unwrap();
    }

    fn request(&mut self, method: &str, params: &str) -> i64 {
        let id = self.next;
        self.next += 1;
        self.send(&format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"{method}\",\"params\":{params}}}"));
        id
    }

    fn ping(&mut self) -> i64 {
        let id = self.next;
        self.next += 1;
        self.send(&format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"ping\"}}"));
        id
    }

    fn call(&mut self, tool: &str, args: &str) -> i64 {
        self.request("tools/call", &format!("{{\"name\":\"{tool}\",\"arguments\":{args}}}"))
    }

    fn notify(&mut self, method: &str, params: &str) {
        self.send(&format!("{{\"jsonrpc\":\"2.0\",\"method\":\"{method}\",\"params\":{params}}}"));
    }

    /// The answer to request `id`, or `None` once `within` has passed; an answer to another id is held for its own wait.
    fn reply(&mut self, id: i64, within: Duration) -> Option<Value> {
        let end = Instant::now() + within;
        loop {
            if let Some(at) = self.held.iter().position(|d| d.get("id") == Some(&Value::Int(id))) {
                return Some(self.held.remove(at));
            }
            let left = end.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(left) {
                Ok(line) => self.held.push(iris_state::json::loads(line.as_bytes()).expect("the server wrote JSON")),
                Err(RecvTimeoutError::Timeout) => return None,
                Err(RecvTimeoutError::Disconnected) => return self.held.iter().position(|d| d.get("id") == Some(&Value::Int(id))).map(|at| self.held.remove(at)),
            }
        }
    }

    /// A tool call's answer: `(is_error, the text, the text parsed as JSON when it is)`.
    fn answer(&mut self, id: i64, within: Duration) -> (bool, String, Option<Value>) {
        let doc = self.reply(id, within).unwrap_or_else(|| panic!("no answer to request {id} within {within:?}"));
        let result = doc.get("result").unwrap_or_else(|| panic!("an error and not a result: {doc:?}"));
        let is_error = result.get("isError") == Some(&Value::Bool(true));
        let Some(Value::List(blocks)) = result.get("content") else { panic!("no content: {result:?}") };
        let text = blocks.first().and_then(|b| b.get("text")).and_then(Value::as_str).unwrap_or("").to_string();
        let parsed = iris_state::json::loads(text.as_bytes()).ok();
        (is_error, text, parsed)
    }

    fn open(&mut self, url: &str) -> String {
        let id = self.call("iris_open", &format!("{{\"url\":\"{url}\",\"ttl\":120}}"));
        let (bad, text, parsed) = self.answer(id, Duration::from_secs(60));
        let p = parsed.unwrap_or_else(|| panic!("iris_open said {text}"));
        assert!(!bad && p.get("state").and_then(Value::as_str) == Some("opened"), "{text}");
        p.get("session").and_then(Value::as_str).unwrap().to_string()
    }

    fn alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }
}

impl Drop for Server {
    /// EOF ends the server (it closes every session it holds); the child is this test's own, so a hung one is killed by the handle.
    fn drop(&mut self) {
        self.stdin = None;
        let end = Instant::now() + Duration::from_secs(20);
        while Instant::now() < end {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Every file and directory under `root` (but the install tree, the stamp log and the working directory this test made): its kind, mode, size, mtime and bytes.
fn snapshot(root: &Path) -> Vec<(String, String)> {
    fn walk(dir: &Path, root: &Path, out: &mut Vec<(String, String)>) {
        let mut names: Vec<_> = std::fs::read_dir(dir).unwrap().flatten().map(|e| e.path()).collect();
        names.sort();
        for p in names {
            let rel = p.strip_prefix(root).unwrap().to_string_lossy().into_owned();
            if matches!(rel.as_str(), "rust" | "bin" | "iris" | "cwd" | "impl.log") {
                continue;
            }
            let meta = std::fs::symlink_metadata(&p).unwrap();
            let kind = if meta.is_dir() { "dir" } else { "file" };
            let bytes = if meta.is_file() { format!("{:x?}", std::fs::read(&p).unwrap()) } else { String::new() };
            out.push((rel, format!("{kind} mode={:o} size={} mtime={}.{} {bytes}", meta.mode(), meta.len(), meta.mtime(), meta.mtime_nsec())));
            if meta.is_dir() {
                walk(&p, root, out);
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out
}

#[test]
fn the_five_read_only_tools_write_nothing() {
    let _g = serial();
    let mut s = Server::start("mcp-seam-readonly", None);
    let before = snapshot(&s.t.root);
    assert!(before.iter().any(|(n, _)| n == "home/c/iris/flows/ro.json"), "the seeded flow is in the snapshot: {before:?}");
    for (tool, args) in [
        ("iris_doctor", "{}"),
        ("iris_flow_validate", r#"{"path":"ro.json"}"#),
        ("iris_ports", r#"{"port":1}"#),
        ("iris_profiles", "{}"),
        ("iris_sessions", "{}"),
        ("iris_sessions", "{}"),
    ] {
        let id = s.call(tool, args);
        let (bad, text, parsed) = s.answer(id, Duration::from_secs(30));
        assert!(!bad, "{tool}: {text}");
        assert!(parsed.is_some(), "{tool} answered JSON: {text}");
    }
    let after = snapshot(&s.t.root);
    assert_eq!(before, after, "a read-only tool wrote, created or touched something under the private tree");
    assert!(!s.t.root.join("sessions.json").exists(), "the registry file is not created by a read");
    // the control: the same snapshot sees a write of one byte, so the equality above is a finding and not a blind comparison
    std::fs::write(s.t.root.join("home/c/iris/flows/ro.json"), "x").unwrap();
    assert_ne!(before, snapshot(&s.t.root), "the snapshot cannot see a rewritten file");
}

/// P8-48 stage 3: `iris doctor --media` LAUNCHES a browser, so it is a CLI flag and never an `iris_doctor` property (the frozen `tests/test_doctor_media.py::TestIrisDoctorIsUnchanged`, over the Rust server):
/// a call that says `{"media": true}` runs the PLAIN doctor, a stand-in browser that logs every start is run for `--version` and for nothing else, no `iris-media-*` directory is made, and the tool's
/// schema (and no other tool's) carries a `media` property.
#[test]
fn iris_doctor_with_media_true_runs_the_plain_doctor_starts_no_browser_and_its_schema_has_no_such_property() {
    let _g = serial();
    let stand_in_dir = std::env::temp_dir().join(format!("iris-mcp-doctor-media-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&stand_in_dir);
    std::fs::create_dir_all(&stand_in_dir).unwrap();
    let log = stand_in_dir.join("starts.log");
    let stand_in = stand_in_dir.join("chrome-headless-shell");
    std::fs::write(&stand_in, format!("#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\ncase \"$*\" in *--version*) echo 'Stub Chrome 1.2.3'; exit 0;; esac\nexit 3\n", log.display())).unwrap();
    support::executable(&stand_in);
    {
        let mut s = Server::start("mcp-doctor-media", Some(&stand_in));
        let id = s.call("iris_doctor", r#"{"media": true}"#);
        let (bad, text, parsed) = s.answer(id, Duration::from_secs(30));
        assert!(!bad, "{text}");
        let doc = parsed.unwrap_or_else(|| panic!("not JSON: {text}"));
        assert_eq!(doc.get("chrome_shell_state").and_then(Value::as_str), Some("ok"), "the plain doctor's own report: {text}");
        for media_key in ["browser", "ffmpeg", "webcodecs", "video_encoder", "media_recorder"] {
            assert!(doc.get(media_key).is_none(), "a media key `{media_key}` in the MCP doctor: {text}");
        }
        let starts = std::fs::read_to_string(&log).unwrap_or_default();
        assert!(!starts.is_empty() && starts.lines().all(|l| l == "--version"), "the stand-in was run for its version and for nothing else (no browser was started): {starts:?}");
        let made: Vec<String> = std::fs::read_dir(&s.t.root).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with("iris-media")).collect();
        assert!(made.is_empty(), "no media check directory: {made:?}");
        // the schema: no property on `iris_doctor`, no tool anywhere that names media, ffmpeg or remux
        let id = s.request("tools/list", "{}");
        let listed = s.reply(id, Duration::from_secs(10)).expect("tools/list answered");
        let Some(Value::List(tools)) = listed.get("result").and_then(|r| r.get("tools")) else { panic!("no tool list: {listed:?}") };
        let doctor = tools.iter().find(|t| t.get("name").and_then(Value::as_str) == Some("iris_doctor")).expect("iris_doctor is listed");
        assert_eq!(doctor.get("inputSchema").and_then(|i| i.get("properties")), Some(&Value::Dict(vec![])), "iris_doctor takes no property: {doctor:?}");
        assert_eq!(doctor.get("annotations").and_then(|a| a.get("readOnlyHint")), Some(&Value::Bool(true)), "it keeps its read-only claim");
        assert!(!iris_script::pyrepr::dumps_indent2(doctor).to_lowercase().replace("media-", "").contains("media"), "the schema names no media: {doctor:?}");
        for tool in tools {
            let name = tool.get("name").and_then(Value::as_str).unwrap_or("");
            let body = iris_script::pyrepr::dumps_indent2(tool).to_lowercase();
            assert!(!name.contains("media") && !name.contains("remux") && !body.contains("ffmpeg"), "{name} exposes the media side: {body}");
        }
    }
    let _ = std::fs::remove_dir_all(&stand_in_dir);
}

#[test]
fn a_ping_is_answered_inside_100_ms_while_another_session_runs_a_long_call() {
    let _g = serial();
    let page = Page::start();
    let mut s = Server::start("mcp-seam-ping", Some(&chrome()));
    let (one, two) = (s.open(&page.url()), s.open(&page.url()));
    let long_started = Instant::now();
    let long = s.call("iris_pause", &format!("{{\"session\":\"{one}\",\"seconds\":4}}"));
    std::thread::sleep(Duration::from_millis(300));
    for _ in 0..5 {
        let started = Instant::now();
        let id = s.ping();
        assert!(s.reply(id, Duration::from_secs(3)).is_some(), "a ping was answered");
        assert!(started.elapsed() < Duration::from_millis(100), "a ping waited {:?} behind another session's long call", started.elapsed());
    }
    // a call on the OTHER session is not behind the long one either
    let id = s.call("iris_observe", &format!("{{\"session\":\"{two}\",\"settle\":0}}"));
    let (bad, text, _) = s.answer(id, Duration::from_secs(3));
    assert!(!bad && text.contains("observed"), "{text}");
    assert!(long_started.elapsed() < Duration::from_millis(3800), "the other session's call waited out the long one ({:?})", long_started.elapsed());
    assert!(s.reply(long, Duration::from_millis(1)).is_none(), "the long call is still running");
    let (bad, text, _) = s.answer(long, Duration::from_secs(10));
    assert!(!bad && text.contains("paused"), "the long call answers when it is done: {text}");
    for sid in [one, two] {
        let id = s.call("iris_close", &format!("{{\"session\":\"{sid}\"}}"));
        s.answer(id, Duration::from_secs(30));
    }
}

#[test]
fn a_cancelled_running_call_returns_and_its_session_is_still_usable() {
    let _g = serial();
    let page = Page::start();
    let mut s = Server::start("mcp-seam-cancel", Some(&chrome()));
    let one = s.open(&page.url());
    let long = s.call("iris_pause", &format!("{{\"session\":\"{one}\",\"seconds\":60}}"));
    std::thread::sleep(Duration::from_millis(400));
    let sent = Instant::now();
    s.notify("notifications/cancelled", &format!("{{\"requestId\":{long},\"reason\":\"test\"}}"));
    // the very next call on the SAME session runs as soon as the cancelled one has returned, and it is a real read of the page
    let next = s.call("iris_observe", &format!("{{\"session\":\"{one}\",\"settle\":0}}"));
    let (bad, text, parsed) = s.answer(next, Duration::from_secs(20));
    assert!(sent.elapsed() < Duration::from_secs(10), "the cancelled call took {:?} to give the session back", sent.elapsed());
    assert!(!bad && text.contains("observed"), "{text}");
    assert!(parsed.is_some_and(|p| p.get("listing").and_then(Value::as_str).is_some_and(|l| l.contains("Save"))), "the session still reads its page: {text}");
    assert!(s.reply(long, Duration::from_millis(500)).is_none(), "a cancelled call is never answered");
    // a cancel for an id that finished, never existed, or is not a request id changes nothing
    s.notify("notifications/cancelled", &format!("{{\"requestId\":{next}}}"));
    s.notify("notifications/cancelled", r#"{"requestId":9999}"#);
    s.notify("notifications/cancelled", r#"{"requestId":true}"#);
    let id = s.ping();
    assert!(s.reply(id, Duration::from_secs(5)).is_some());
    let id = s.call("iris_close", &format!("{{\"session\":\"{one}\"}}"));
    let (bad, text, _) = s.answer(id, Duration::from_secs(30));
    assert!(!bad && text.contains("closed"), "{text}");
}

#[test]
fn one_failing_call_does_not_end_the_server() {
    let _g = serial();
    let mut s = Server::start("mcp-seam-fault", None);
    // a tool error (a repo that looks like a flag), a call for a session nobody holds, an unknown tool and a line that is not a request: each is answered or refused by name ...
    let id = s.call("iris_down", r#"{"repo":"--all"}"#);
    let (bad, text, _) = s.answer(id, Duration::from_secs(20));
    assert!(bad || text.contains("refused"), "{text}");
    assert!(s.alive());
    let id = s.call("iris_observe", r#"{"session":"s999","settle":0}"#);
    let (_, text, _) = s.answer(id, Duration::from_secs(20));
    assert!(text.contains("no-such-session") || text.contains("refused"), "{text}");
    let id = s.call("iris_no_such_tool", "{}");
    let doc = s.reply(id, Duration::from_secs(20)).expect("an unknown tool is answered");
    assert!(doc.get("error").is_some() || doc.get("result").and_then(|r| r.get("isError")) == Some(&Value::Bool(true)), "{doc:?}");
    s.send("{this is not json");
    assert!(s.alive(), "a line that is not JSON does not end the server");
    // ... and the server answers the next ping and the next real call as if nothing had happened
    let id = s.ping();
    assert!(s.reply(id, Duration::from_secs(10)).is_some());
    let id = s.call("iris_ports", r#"{"port":1}"#);
    let (bad, text, parsed) = s.answer(id, Duration::from_secs(30));
    assert!(!bad && parsed.is_some(), "{text}");
    assert!(s.alive());
}

/// P8-48c review L3: the native refusal of an `iris_look` of a repo that resolves with no route follows the routing table. The SHIPPED table has `look` native, so the front answers the tool error
/// itself and stamps `rust` (the control); a conformance table that keeps `look` on the Python (`look=python`) sends the call to the child, whose answer is the answer and whose stamp is `python`.
/// (`*=python` cannot be tried here: it moves `mcp` itself to the Python, and then there is no Rust server to ask.) The child is the install tree's `bin/iris`, here a script that prints JSON.
#[test]
fn a_look_the_table_keeps_on_the_python_is_the_pythons_answer_and_stamped_python() {
    let _g = serial();
    let call = r#"{"repo":"demo"}"#;
    // the control: the shipped table, `look` native
    let mut native = Server::start("mcp-seam-look-native", None);
    let id = native.call("iris_look", call);
    let (bad, text, _) = native.answer(id, Duration::from_secs(30));
    assert!(bad && text.contains("unverified:no-target"), "the front's own tool error: {text}");
    assert_eq!(stamps(&native.t).as_deref().map(|l| l.lines().last().unwrap_or("")), Some("rust"), "{:?}", stamps(&native.t));
    assert!(!sentinel_ran(&native.t), "the Python was not asked");
    drop(native);
    // the table that sends `look` to the Python
    let mut py = Server::start_with("mcp-seam-look-python", None, &[("IRIS_ROUTE_TABLE", "look=python")]);
    std::fs::write(&py.t.sentinel, "#!/bin/sh\n[ -z \"$SENTINEL_RAN\" ] || echo ran >> \"$SENTINEL_RAN\"\necho '{\"state\": \"looked-by-the-python\"}'\n").unwrap();
    executable(&py.t.sentinel);
    let id = py.call("iris_look", call);
    let (bad, text, parsed) = py.answer(id, Duration::from_secs(30));
    assert!(!bad && !text.contains("no-target"), "the child's answer, not the front's refusal: {text}");
    assert_eq!(parsed.and_then(|p| p.get("state").and_then(Value::as_str).map(str::to_string)).as_deref(), Some("looked-by-the-python"), "{text}");
    assert!(sentinel_ran(&py.t), "the Python was asked");
    assert_eq!(stamps(&py.t).as_deref().map(|l| l.lines().last().unwrap_or("")), Some("python"), "{:?}", stamps(&py.t));
}

#[test]
fn a_humanize_act_with_no_offtree_is_a_humanised_act_and_never_refused_not_native() {
    let _g = serial();
    let page = Page::start();
    let mut s = Server::start("mcp-seam-humanize", Some(&chrome()));
    let one = s.open(&page.url());
    let id = s.call("iris_act", &format!("{{\"session\":\"{one}\",\"verb\":\"click\",\"role\":\"button\",\"name\":\"Save\",\"humanize\":true}}"));
    let (bad, text, parsed) = s.answer(id, Duration::from_secs(30));
    assert!(!bad && !text.contains("refused:not-native"), "a humanised act is native now, never the old refusal: {text}");
    let first = parsed.expect("an act answers JSON");
    assert_eq!(first.get("humanize"), Some(&Value::Bool(true)), "the answer says the hand was asked: {text}");
    assert!(first.get("glide_adjusted").is_some(), "the glide's keys are on the answer: {text}");
    // a first act of a session has no origin to glide from: the glide's seconds are null, the second act's are a measured number
    assert_eq!(first.get("glide_seconds"), Some(&Value::Null), "the first act of a session has nowhere to glide from: {text}");
    let id = s.call("iris_act", &format!("{{\"session\":\"{one}\",\"verb\":\"click\",\"role\":\"button\",\"name\":\"Save\",\"humanize\":true,\"speed\":2}}"));
    let (bad, text, parsed) = s.answer(id, Duration::from_secs(30));
    assert!(!bad && !text.contains("refused:not-native"), "{text}");
    let second = parsed.expect("an act answers JSON");
    assert_eq!(second.get("humanize"), Some(&Value::Bool(true)), "{text}");
    // the session is usable and the page is as it was
    let id = s.call("iris_observe", &format!("{{\"session\":\"{one}\",\"settle\":0}}"));
    let (bad, text, parsed) = s.answer(id, Duration::from_secs(30));
    assert!(!bad && text.contains("observed"), "{text}");
    let p = parsed.expect("observe answers JSON");
    assert!(p.get("listing").and_then(Value::as_str).is_some_and(|l| l.contains("Save")), "{text}");
    // the same act without `humanize` carries `humanize: false`: the hand is the caller's choice, never the session's
    let id = s.call("iris_act", &format!("{{\"session\":\"{one}\",\"verb\":\"click\",\"role\":\"button\",\"name\":\"Save\"}}"));
    let (bad, text, parsed) = s.answer(id, Duration::from_secs(30));
    assert!(!bad && !text.contains("refused:not-native"), "{text}");
    assert_eq!(parsed.expect("an act answers JSON").get("humanize"), Some(&Value::Bool(false)), "{text}");
    let id = s.call("iris_close", &format!("{{\"session\":\"{one}\"}}"));
    s.answer(id, Duration::from_secs(30));
}

/// The record of session `sid` in the private registry, or `None`.
fn record_of(s: &Server, sid: &str) -> Option<Value> {
    let bytes = std::fs::read(s.t.root.join("sessions.json")).ok()?;
    iris_state::json::loads(&bytes).ok()?.get("sessions")?.get(sid).cloned()
}

#[test]
fn a_call_that_panics_ends_its_lease_and_its_session_is_usable() {
    // P8-40 audit, Lead C: the frozen server ends a call's lease in a `finally`; the Rust server took it, ran the verb and ended it with no guard, so a panic (which the server
    // catches and answers -32603) left the record leased and the box-wide reaper off it for the lease bound (900 s). The seam panics inside a leased call of ONE tool, after the lease
    // landed and before the verb ran. Control: a call that does not panic is leased while it runs and not after, and a read of the same session still works after the panic.
    let _g = serial();
    let page = Page::start();
    let mut s = Server::start_with("mcp-seam-panic-lease", Some(&chrome()), &[("IRIS_CONFORMANCE_FORCED", "mcp.call=panic:iris_observe")]);
    let one = s.open(&page.url());
    let rec = record_of(&s, &one).expect("the open recorded the session");
    assert!(rec.get("lease").is_none(), "no call is running, so nothing is leased: {rec:?}");
    // a tool the seam does not name runs, and its lease is gone when it returns
    let id = s.call("iris_tabs", &format!("{{\"session\":\"{one}\"}}"));
    let (bad, text, _) = s.answer(id, Duration::from_secs(30));
    assert!(!bad, "{text}");
    assert!(record_of(&s, &one).expect("still recorded").get("lease").is_none(), "an ordinary call ends its lease");
    // the named tool panics: the server answers -32603 naming the type and nothing else, and goes on
    let id = s.call("iris_observe", &format!("{{\"session\":\"{one}\",\"settle\":0}}"));
    let doc = s.reply(id, Duration::from_secs(30)).expect("a panicking call is answered");
    let code = doc.get("error").and_then(|e| e.get("code")).cloned();
    assert_eq!(code, Some(Value::Int(-32603)), "{doc:?}");
    assert!(s.alive(), "a panic in a call does not end the server");
    let rec = record_of(&s, &one).expect("the panic did not close the session");
    assert!(rec.get("lease").is_none(), "the panicking call left its lease on the record (the reaper stays off it for the lease bound): {rec:?}");
    // the session is usable: another tool reads it, and it is reapable again (a deadline in the past would be claimed; here the deadline is the idle window from the panic)
    let id = s.call("iris_tabs", &format!("{{\"session\":\"{one}\"}}"));
    let (bad, text, _) = s.answer(id, Duration::from_secs(30));
    assert!(!bad, "{text}");
    let id = s.call("iris_close", &format!("{{\"session\":\"{one}\"}}"));
    let (bad, text, _) = s.answer(id, Duration::from_secs(30));
    assert!(!bad && text.contains("closed"), "{text}");
}

#[test]
fn a_call_that_panics_under_a_live_take_is_closed_and_the_wall_cap_still_ends_the_take() {
    // P8-46 review round 1, MED: the frozen server ends a noted call in a `finally` (`mcp_server._call`: `live_take.end_call`). The Rust server noted the call, ran the verb and ended it with
    // no guard, so a panic (which the server catches and answers -32603) left the take's `inflight` above 0 for good: the server's timer returns early while a call of the take's own session
    // runs, and the boundary check needs `inflight == 0`, so no cap could end the take again. The seam panics in a call of the take's own session AFTER the call was noted. The take is a
    // 2 s wall cap; the panic comes first, the cap is due while nothing runs, and the take must end ITSELF at a tick: the stop that follows is handed the finished log, `ended_by` `wall-cap`
    // (a take the cap never ended is stopped by the caller, `ended_by` `stop`).
    let _g = serial();
    let page = Page::start();
    let mut s = Server::start_with(
        "mcp-seam-panic-live-take",
        Some(&chrome()),
        &[("IRIS_CONFORMANCE_FORCED", "mcp.call=panic:iris_observe"), ("IRIS_LIVE_RECORDING", "1"), ("IRIS_LIVE_WALL_CAP_S", "2")],
    );
    let one = s.open(&page.url());
    let id = s.call("iris_record_start", &format!("{{\"session\":\"{one}\",\"out\":\"film.mp4\"}}"));
    let (bad, text, parsed) = s.answer(id, Duration::from_secs(60));
    assert!(!bad && parsed.as_ref().and_then(|p| p.get("state")).and_then(Value::as_str) == Some("take-started"), "{text}");
    // the named tool panics inside the take's own session: -32603, and the server goes on
    let id = s.call("iris_observe", &format!("{{\"session\":\"{one}\",\"settle\":0}}"));
    let doc = s.reply(id, Duration::from_secs(30)).expect("a panicking call is answered");
    assert_eq!(doc.get("error").and_then(|e| e.get("code")).cloned(), Some(Value::Int(-32603)), "{doc:?}");
    assert!(s.alive(), "a panic in a call does not end the server");
    // nothing runs now: the wall cap (2 s from the start) falls due at a tick of the server's timer
    std::thread::sleep(Duration::from_secs(5));
    let id = s.call("iris_record_stop", &format!("{{\"session\":\"{one}\"}}"));
    let (bad, text, parsed) = s.answer(id, Duration::from_secs(60));
    let p = parsed.unwrap_or_else(|| panic!("iris_record_stop said {text}"));
    assert!(!bad, "{text}");
    assert_eq!(p.get("ended_by").and_then(Value::as_str), Some("wall-cap"), "the panicked call was never closed, so the cap could not end the take: {text}");
    let id = s.call("iris_close", &format!("{{\"session\":\"{one}\"}}"));
    let (bad, text, _) = s.answer(id, Duration::from_secs(30));
    assert!(!bad && text.contains("closed"), "{text}");
}

// ---------------------------------------------------------------------------------------------------------------------
// the window of an open that signs in (the audit's Lead B)
// ---------------------------------------------------------------------------------------------------------------------

const SANDBOX_HOST: &str = "remote-demo.example.test";

/// A loopback HTTPS server for the shared remote host's NAME under a certificate this test makes (the technique of `sandbox_pin_doors.rs`: a short `python3 -I` script, the `openssl` tool for
/// the certificate). Its sign-in page starts a request that never finishes, so the sign-in flow's `network-idle` wait runs to its 5 s timeout: a sign-in that FAILS SLOWLY, which is the
/// window under test. **Without `python3` or `openssl` the test FAILS and never skips.**
struct TlsSite {
    dir: PathBuf,
    server: Child,
    port: u16,
    spki: String,
    cert: PathBuf,
}

const TLS_SERVER: &str = r#"
import json, ssl, sys, time, socketserver, http.server
cfg = json.load(open(sys.argv[1]))
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cfg["cert"], cfg["key"])
class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def setup(self):
        self.request.do_handshake()
        super().setup()
    def log_message(self, *a):
        pass
    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/hang":
            time.sleep(20)
        body = cfg["pages"].get(path)
        code = 200
        if body is None:
            code, body = 404, "<!doctype html><title>nope</title><p>nope</p>"
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)
        self.close_connection = True
class Srv(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True
    def get_request(self):
        sock, addr = self.socket.accept()
        return ctx.wrap_socket(sock, server_side=True, do_handshake_on_connect=False), addr
    def handle_error(self, request, client_address):
        pass
srv = Srv(("127.0.0.1", 0), Handler)
open(cfg["portfile"], "w").write(str(srv.server_address[1]))
srv.serve_forever()
"#;

fn openssl(args: &[&str]) -> String {
    let out = Command::new("openssl").args(args).output().expect("`openssl` must run: this test never skips");
    assert!(out.status.success(), "openssl {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn json_text(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

impl TlsSite {
    fn start(name: &str) -> TlsSite {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
        let dir = std::env::temp_dir().join(format!("iris-seam-tls-{name}-{}-{nanos:08x}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (cert, key) = (dir.join("site.pem"), dir.join("site.key"));
        openssl(&[
            "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "3650", "-subj", &format!("/CN={SANDBOX_HOST}"), "-addext",
            &format!("subjectAltName=DNS:{SANDBOX_HOST}"), "-keyout", key.to_str().unwrap(), "-out", cert.to_str().unwrap(),
        ]);
        let spki = {
            let out = Command::new("sh")
                .arg("-c")
                .arg(format!("openssl x509 -in {} -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl base64", cert.display()))
                .output()
                .expect("openssl pipeline");
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
            String::from_utf8(out.stdout).unwrap().trim().to_string()
        };
        let page = "<!doctype html><meta charset=utf-8><title>sandbox</title><h1>Dashboard</h1><p>Real content that renders every time.</p><button>Open the ledger</button>";
        let login = "<!doctype html><meta charset=utf-8><title>Sign in</title><h1>Sign in</h1><input type=text aria-label=Username><input type=password aria-label=Password><button onclick=\"go()\">Sign in</button><div id=out></div><script>fetch('/hang').catch(function(){});function go(){var u=document.querySelector('[aria-label=Username]').value,p=document.querySelector('[aria-label=Password]').value,out=document.getElementById('out');if(p==='the-right-one'){out.innerHTML='<button>Sign out</button> hello '+u}else{out.textContent='denied'}}</script>";
        let portfile = dir.join("port");
        let config = format!(
            "{{\"cert\": {}, \"key\": {}, \"portfile\": {}, \"pages\": {{\"/p.html\": {}, \"/signin/\": {}}}}}",
            json_text(&cert.to_string_lossy()),
            json_text(&key.to_string_lossy()),
            json_text(&portfile.to_string_lossy()),
            json_text(page),
            json_text(login)
        );
        std::fs::write(dir.join("server.json"), config).unwrap();
        std::fs::write(dir.join("server.py"), TLS_SERVER).unwrap();
        let server = Command::new("python3")
            .arg("-I")
            .arg(dir.join("server.py"))
            .arg(dir.join("server.json"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("`python3` must run: this test never skips");
        let t0 = Instant::now();
        let port = loop {
            if let Some(p) = std::fs::read_to_string(&portfile).ok().and_then(|t| t.trim().parse::<u16>().ok()) {
                break p;
            }
            assert!(t0.elapsed() < Duration::from_secs(20), "the test server never said which port it listens on");
            std::thread::sleep(Duration::from_millis(50));
        };
        TlsSite { dir, server, port, spki, cert }
    }

    /// The private configuration a `remote-demo@p5` sign-in reads: the remote profile FILE that names the login (iris ships no profile), the sandbox (mode 0600), a credential that is NOT the one the page accepts, and the flow the profile names.
    fn install(&self, config: &Path) {
        use std::os::unix::fs::PermissionsExt;
        let write = |name: &str, text: String, mode: u32| {
            let path = config.join(name);
            std::fs::write(&path, text).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        std::fs::create_dir_all(config.join("profiles")).unwrap();
        std::fs::set_permissions(config.join("profiles"), std::fs::Permissions::from_mode(0o700)).unwrap();
        write(
            "profiles/remote-demo.json",
            format!(r#"{{"format": 2, "name": "remote-demo", "port": 443, "routes": ["/p.html"], "scheme": "https", "host": "{SANDBOX_HOST}", "remote": true, "login": {{"route": "/signin/", "flow": "remote-demo-login.json", "cred": "remote-demo-dev"}}}}"#),
            0o600,
        );
        write("sandboxes.json", format!("{{\"p5\": {{\"base\": \"remote-demo\", \"port\": {}, \"connect\": \"127.0.0.1\", \"ca_file\": {}, \"spki\": \"{}\"}}}}", self.port, json_text(&self.cert.to_string_lossy()), self.spki), 0o600);
        write("credentials.json", r#"{"remote-demo-dev": {"user": "ann", "password": "the-wrong-one"}}"#.to_string(), 0o600);
        std::fs::create_dir_all(config.join("flows")).unwrap();
        write(
            "flows/remote-demo-login.json",
            r#"{"format": 3, "header": null, "steps": [
 {"kind": "act", "verb": "type", "locator": {"role": "textbox", "name": "Username", "nth": null}, "value": "{{user}}", "fast": true},
 {"kind": "act", "verb": "type", "locator": {"role": "textbox", "name": "Password", "nth": null}, "value": "{{pass}}", "fast": true},
 {"kind": "act", "verb": "click", "locator": {"role": "button", "name": "Sign in", "nth": null}, "value": null, "fast": false},
 {"kind": "wait", "until": "network-idle", "idle_ms": 200, "timeout": 5},
 {"kind": "check", "check": "visible", "locator": {"role": "button", "name": "Sign out", "nth": null}, "expected": null}]}"#
                .to_string(),
            0o644,
        );
    }
}

impl Drop for TlsSite {
    fn drop(&mut self) {
        // the child was started by this test and its handle is the only thing killed
        let _ = self.server.kill();
        let _ = self.server.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn a_session_whose_sign_in_is_still_running_is_not_drivable_by_another_call() {
    // P8-40 audit, Lead B: the frozen server runs an open and its sign-in as one serial call, so no other call can see the id before the open answers. The Rust server published the handle
    // as soon as the browser was up and signed in afterwards, and `iris_sessions` (read-only, ungated) lists the id at once: a call that names it was queued behind the sign-in on the
    // session's own lock, and when a FAILED sign-in let go of it, the call raced the close for it. The sign-in here fails slowly (5 s) and the calls are pipelined: every call that names
    // the id while the open is unanswered is answered AT ONCE as for an id nobody holds, never queued, never served.
    let _g = serial();
    let site = TlsSite::start("window");
    let mut s = Server::start("mcp-seam-window", Some(&chrome()));
    site.install(&s.t.root.join("home/c/iris"));
    let open = s.call("iris_open", r#"{"repo":"remote-demo@p5","route":"/p.html","login":true,"ttl":120,"settle":0}"#);
    let started = Instant::now();
    // the id, from `iris_sessions`, polled until the registry lists it
    let sid = loop {
        assert!(started.elapsed() < Duration::from_secs(30), "no session was ever listed");
        let id = s.call("iris_sessions", "{}");
        let (bad, text, parsed) = s.answer(id, Duration::from_secs(10));
        assert!(!bad, "{text}");
        let listed = parsed.and_then(|p| match p.get("sessions") {
            Some(Value::List(rows)) => rows.first().and_then(|r| r.get("session")).and_then(Value::as_str).map(str::to_string),
            _ => None,
        });
        if let Some(sid) = listed {
            break sid;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let listed_at = started.elapsed();
    assert!(s.held.iter().all(|d| d.get("id") != Some(&Value::Int(open))), "the open answered before the id was listed: the sign-in is not running");
    // four calls on the id, pipelined, one of each shape (a read, an act, a check, a read again)
    let sent = Instant::now();
    let calls = [
        s.call("iris_observe", &format!("{{\"session\":\"{sid}\",\"settle\":0}}")),
        s.call("iris_act", &format!("{{\"session\":\"{sid}\",\"verb\":\"click\",\"role\":\"button\",\"name\":\"Sign in\"}}")),
        s.call("iris_check", &format!("{{\"session\":\"{sid}\",\"check\":\"console_clean\",\"deadline\":0.3}}")),
        s.call("iris_observe", &format!("{{\"session\":\"{sid}\",\"settle\":0}}")),
    ];
    for (n, id) in calls.iter().enumerate() {
        let (_, text, parsed) = s.answer(*id, Duration::from_secs(30));
        let state = parsed.as_ref().and_then(|p| p.get("state")).and_then(Value::as_str).unwrap_or("").to_string();
        assert_eq!(state, "no-such-session", "call {n} on a session whose open has not answered was served or refused another way: {text}");
        assert!(!text.contains("Sign in") && !text.contains("Username"), "call {n} read the sign-in page: {text}");
    }
    assert!(
        sent.elapsed() < Duration::from_secs(3),
        "the four calls took {:?} to be refused: they were queued behind the sign-in (the id was listed {listed_at:?} into a sign-in that takes about 5 s)",
        sent.elapsed()
    );
    assert!(s.held.iter().all(|d| d.get("id") != Some(&Value::Int(open))), "the open answered before the calls were refused: the window was not open, so the test proved nothing");
    // the open fails (a wrong credential), the session is closed, and the id is nobody's afterwards
    let (_, text, parsed) = s.answer(open, Duration::from_secs(60));
    let state = parsed.as_ref().and_then(|p| p.get("state")).and_then(Value::as_str).unwrap_or("");
    assert_eq!(state, "refused:login", "{text}");
    let id = s.call("iris_sessions", "{}");
    let (_, text, parsed) = s.answer(id, Duration::from_secs(10));
    assert!(parsed.is_some_and(|p| matches!(p.get("sessions"), Some(Value::List(rows)) if rows.is_empty())), "the refused open left a session behind: {text}");
}
