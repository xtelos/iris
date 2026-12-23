//! Shared by the real-browser tests of `iris-ritual` (P8-27): finding the browser, a private world to run in, and a tiny web server that
//! remembers what it was asked.
//!
//! **Without a browser these tests FAIL and never skip** (the reason is `iris-cdp/tests/common/mod.rs`'s: the Rust leg of `bin/gate` counts the
//! tests that RAN, so a box with no `chrome-headless-shell` that quietly passed over them would pass a gate that tested nothing).

#![allow(dead_code)]

use std::collections::HashMap;
use std::ffi::OsString;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use iris_browser::discover::Mode;
use iris_browser::pin::Target;
use iris_ritual::oneshot::{Hooks, Launched, Outcome, Request, World};
use iris_state::dirs::Platform;
use iris_verdict::Value;

static SERIAL: Mutex<()> = Mutex::new(());

/// Hold this for the whole test: the browser tests of one binary run one at a time.
pub fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The browser binary, or a panic that says what to do (found as `iris/paths.py` finds it).
pub fn chrome() -> PathBuf {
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
    hits.pop().unwrap_or_else(|| panic!("no chrome-headless-shell under {}: install the pinned build (or set IRIS_CHROME); these tests never skip", cache.display()))
}

/// A private root: `HOME`, `TMPDIR`, the XDG directories and both registries live inside it.
pub struct Private {
    pub root: PathBuf,
    pub env: HashMap<String, String>,
}

impl Private {
    pub fn new(name: &str) -> Private {
        let root = std::env::temp_dir().join(format!("iris-ritual-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["home", "tmp", "home/.config", "home/.local/state"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        let p = |s: &str| root.join(s).to_string_lossy().into_owned();
        let mut env = HashMap::new();
        for (k, v) in [
            ("HOME", p("home")),
            ("TMPDIR", p("tmp")),
            ("XDG_CONFIG_HOME", p("home/.config")),
            ("XDG_STATE_HOME", p("home/.local/state")),
            ("IRIS_SESSIONS", p("sessions.json")),
            ("IRIS_STATE", p("servers.json")),
        ] {
            env.insert(k.to_string(), v);
        }
        Private { root, env }
    }

    pub fn tmp(&self) -> PathBuf {
        self.root.join("tmp")
    }

    pub fn set(&mut self, k: &str, v: &str) {
        self.env.insert(k.to_string(), v.to_string());
    }

    /// The `iris-session-*` directories in the private temporary directory right now.
    pub fn profile_dirs(&self) -> Vec<PathBuf> {
        std::fs::read_dir(self.tmp()).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("iris-"))).collect()
    }

    /// Run one shoot in this world with the real browser, and say what was launched.
    pub fn shoot(&self, req: &Request) -> (Outcome, Vec<Launched>) {
        self.shoot_with(req, Some(chrome().into_os_string()))
    }

    pub fn shoot_with(&self, req: &Request, chrome: Option<OsString>) -> (Outcome, Vec<Launched>) {
        let launched: Mutex<Vec<Launched>> = Mutex::new(Vec::new());
        let note = |l: &Launched| launched.lock().unwrap().push(l.clone());
        let world = World { env: &self.env, chrome_override: chrome, platform: Platform::Linux, target: Target::current(), discovery: Mode::PythonParity, scheme_env: None };
        let out = iris_ritual::oneshot::shoot(req, &world, &Hooks { launched: Some(&note), ..Hooks::default() });
        (out, launched.into_inner().unwrap())
    }
}

impl Drop for Private {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

pub fn request(url: &str) -> Request {
    Request { url: url.to_string(), dpr: 1, ..Request::default() }
}

/// The result dict of an answer, or a panic.
pub fn result(out: &Outcome) -> &Value {
    match out {
        Outcome::Result(v) => v,
        Outcome::Reached(r) => panic!("the page was reached ({r:?}) where a result was expected"),
    }
}

pub fn str_of<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or_else(|| panic!("no string {key} in {v:?}"))
}

/// What a server was asked.
#[derive(Clone, Debug)]
pub struct Seen {
    pub path: String,
    pub host: String,
    pub cookie: Option<String>,
    /// The request carried a `User-Agent` (a browser's does, the preflight probe's does not).
    pub browser: bool,
}

/// What it answers.
pub struct Reply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn html(body: &str) -> Reply {
        Reply { status: 200, headers: vec![("Content-Type".into(), "text/html; charset=utf-8".into())], body: body.as_bytes().to_vec() }
    }
}

/// A web server on 127.0.0.1 that records every request head it reads.
pub struct Fixture {
    pub port: u16,
    pub seen: Arc<Mutex<Vec<Seen>>>,
    stop: Arc<AtomicBool>,
}

impl Fixture {
    pub fn start(handler: impl Fn(&Seen, usize) -> Reply + Send + Sync + 'static) -> Fixture {
        Fixture::start_on(0, handler)
    }

    /// As [`Fixture::start`] on a port the test names (a shipped profile serves ONE origin, and a test of its scope needs that origin). A taken
    /// port is a loud panic that says so, never a skip: a skipped test would pass a gate that tested nothing.
    pub fn start_on(port: u16, handler: impl Fn(&Seen, usize) -> Reply + Send + Sync + 'static) -> Fixture {
        let listener = TcpListener::bind(("127.0.0.1", port)).unwrap_or_else(|e| panic!("this test needs 127.0.0.1:{port} (a shipped profile's origin) and could not bind it: {e}; free the port and run it again"));
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let handler = Arc::new(handler);
        let (seen2, stop2) = (Arc::clone(&seen), Arc::clone(&stop));
        std::thread::spawn(move || {
            while !stop2.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((conn, _)) => {
                        let (seen, handler) = (Arc::clone(&seen2), Arc::clone(&handler));
                        std::thread::spawn(move || serve(conn, &seen, &*handler));
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(10)),
                }
            }
        });
        Fixture { port, seen, stop }
    }

    pub fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }

    pub fn requests(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

fn serve(mut conn: TcpStream, seen: &Mutex<Vec<Seen>>, handler: &dyn Fn(&Seen, usize) -> Reply) {
    let _ = conn.set_read_timeout(Some(Duration::from_secs(5)));
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match conn.read(&mut byte) {
            Ok(1) => head.push(byte[0]),
            _ => return,
        }
    }
    let text = String::from_utf8_lossy(&head).into_owned();
    let mut lines = text.split("\r\n");
    let path = lines.next().unwrap_or("").split(' ').nth(1).unwrap_or("/").to_string();
    let (mut host, mut cookie, mut browser) = (String::new(), None, false);
    for l in lines {
        let lower = l.to_ascii_lowercase();
        if let Some(v) = lower.strip_prefix("host:") {
            host = v.trim().to_string();
        } else if lower.starts_with("cookie:") {
            cookie = Some(l[7..].trim().to_string());
        } else if lower.starts_with("user-agent:") {
            browser = true;
        }
    }
    let this = Seen { path, host, cookie, browser };
    let n = {
        let mut all = seen.lock().unwrap();
        all.push(this.clone());
        all.len()
    };
    let reply = handler(&this, n);
    let mut out = format!("HTTP/1.1 {} X\r\nContent-Length: {}\r\nConnection: close\r\n", reply.status, reply.body.len());
    // `X-Fixture-Trickle-Ms: N` is not sent: it makes the body arrive in two halves with N ms between them, so a download (or any fetch) stays in progress for that long.
    let mut trickle = None;
    for (k, v) in &reply.headers {
        if k.eq_ignore_ascii_case("x-fixture-trickle-ms") {
            trickle = v.parse::<u64>().ok();
            continue;
        }
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str("\r\n");
    let _ = conn.write_all(out.as_bytes());
    match trickle {
        Some(ms) => {
            let (first, rest) = reply.body.split_at(reply.body.len() / 2);
            let _ = conn.write_all(first);
            let _ = conn.flush();
            std::thread::sleep(Duration::from_millis(ms));
            let _ = conn.write_all(rest);
        }
        None => {
            let _ = conn.write_all(&reply.body);
        }
    }
}

pub fn pid_gone(pid: u32) -> bool {
    !Path::new(&format!("/proc/{pid}")).exists()
}

/// What the frozen Python answered, as RECORDED from the frozen tree at the cutover (`tests/data/frozen/<name>.json`, one run of its `tests/*_worker.py` over the same cases): no Python runs here.
/// The recording holds the run's own spellings as placeholders (`$URL`, `$PORT`, `$DIR`, ...), and `subs` turns each into this run's. A recording that is not there FAILS the test: a differential with
/// nothing to differ from must never pass.
pub fn frozen(name: &str, subs: &[(&str, &str)]) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/frozen").join(format!("{name}.json"));
    let mut text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("the frozen Python's recorded answers {} are missing: {e}", path.display()));
    for (placeholder, actual) in subs {
        text = text.replace(placeholder, actual);
    }
    text.into_bytes()
}

/// The port of a `http://127.0.0.1:PORT/` url.
pub fn port_of(url: &str) -> String {
    url.trim_end_matches('/').rsplit(':').next().unwrap_or_default().to_string()
}
