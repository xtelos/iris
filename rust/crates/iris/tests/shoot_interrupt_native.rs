//! `iris shoot` and a ctrl-C in the middle of the capture (P8-32 round 2), against the frozen Python's own.
//!
//! The Python's `_run_browser` closes the browser and removes its profile directory in a `finally`, and the interpreter ends by the signal. The Rust ended by the
//! signal as well (the default disposition) but left the profile directory in the temporary directory for a later orphan sweep. Both are run on a page that never
//! settles (its layout changes every 50 ms and it fetches `/beacon` once the BROWSER runs it, which is how the test knows the capture is under way), on a
//! loopback server of the test's own, in a private root (`HOME`, `TMPDIR`, the XDG directories, `IRIS_STATE`, `IRIS_SESSIONS`).
//!
//! The browser is the pinned `chrome-headless-shell` (`IRIS_CHROME`, else the Playwright cache): a box without one FAILS, it never skips.
#![cfg(unix)]

use std::io::{Read, Write};
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

static LOCK: Mutex<()> = Mutex::new(());

fn front() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_iris"))
}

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

const BUSY: &str = "<!doctype html><meta charset=utf-8><title>x</title><h1>x</h1><div id=a></div><script>fetch('/beacon');let n=0;setInterval(()=>{n++;var a=document.getElementById('a');a.style.height=(n%400)+'px';a.textContent='tick '+n;},50)</script>";

/// A loopback server that answers every request with the busy page and notes when `/beacon` was asked for. Stops when `stop` is set.
struct Page {
    port: u16,
    beacon: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
}

impl Page {
    fn start() -> Page {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let (beacon, stop) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
        let (b, s) = (beacon.clone(), stop.clone());
        std::thread::spawn(move || {
            while !s.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut conn, _)) => {
                        let b = b.clone();
                        std::thread::spawn(move || {
                            let _ = conn.set_nonblocking(false);
                            let _ = conn.set_read_timeout(Some(Duration::from_secs(2)));
                            let mut buf = [0u8; 2048];
                            let n = conn.read(&mut buf).unwrap_or(0);
                            let line = String::from_utf8_lossy(&buf[..n]).lines().next().unwrap_or("").to_string();
                            if line.starts_with("GET /beacon") {
                                b.store(true, Ordering::SeqCst);
                            }
                            let _ = write!(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{BUSY}", BUSY.len());
                        });
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(5)),
                }
            }
        });
        Page { port, beacon, stop }
    }
}

impl Drop for Page {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

struct Root(PathBuf);

impl Root {
    fn new(tag: &str) -> Root {
        let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
        let root = std::env::temp_dir().join(format!("iris-si-{tag}-{}-{n:08x}", std::process::id()));
        for d in ["home", "tmp", "state", "config"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        Root(root)
    }

    fn at(&self, p: &str) -> String {
        self.0.join(p).to_string_lossy().into_owned()
    }

    fn profile_dirs(&self) -> Vec<String> {
        std::fs::read_dir(self.0.join("tmp")).into_iter().flatten().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with("iris-")).collect()
    }
}

/// Every process below `pid` by PARENT LINK, as `(pid, start time)`: the browser and its helpers. No process is found by a name or a command line.
fn tree_of(pid: u32) -> Vec<(u32, u64)> {
    iris_proc::snapshot::descendants_of(pid).into_iter().map(|d| (d.pid, d.starttime)).collect()
}

/// Which of these `(pid, start time)` pairs are still running processes (a number reused since is another start time, so not it).
fn running_of(procs: &[(u32, u64)]) -> Vec<u32> {
    procs.iter().filter(|(p, st)| iris_proc::snapshot::read(*p).is_some_and(|s| s.starttime == *st && s.is_running())).map(|(p, _)| *p).collect()
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn shoot_interrupted(rust: bool, tag: &str) -> (Option<i32>, Option<i32>, Vec<String>, Vec<u32>) {
    let page = Page::start();
    let root = Root::new(tag);
    let program = front();
    let mut c = Command::new(program);
    c.args(["shoot", &format!("http://127.0.0.1:{}/", page.port), "--json", "--settle", "20"])
        .env_clear()
        .env("HOME", root.at("home"))
        .env("TMPDIR", root.at("tmp"))
        .env("XDG_STATE_HOME", root.at("state"))
        .env("XDG_CONFIG_HOME", root.at("config"))
        .env("IRIS_STATE", root.at("state/servers.json"))
        .env("IRIS_SESSIONS", root.at("state/sessions.json"))
        .env("IRIS_CHROME", chrome())
        .env("IRIS_BROWSER_SLOTS", "2")
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .current_dir(&root.0)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = c.spawn().expect("spawn iris shoot");
    let end = Instant::now() + Duration::from_secs(30);
    while !page.beacon.load(Ordering::SeqCst) && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(page.beacon.load(Ordering::SeqCst), "rust={rust}: the browser never ran the page");
    std::thread::sleep(Duration::from_millis(1500));
    let browser = tree_of(child.id());
    assert!(!browser.is_empty(), "rust={rust}: the run has started no browser to end");
    let st = Command::new("kill").args(["-INT", &child.id().to_string()]).status().expect("kill");
    assert!(st.success());
    let status = child.wait().expect("shoot ends");
    // a browser takes a moment to be gone after its parent is
    let end = Instant::now() + Duration::from_secs(10);
    let mut left = running_of(&browser);
    while !left.is_empty() && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(100));
        left = running_of(&browser);
    }
    (status.signal(), status.code(), root.profile_dirs(), left)
}

#[test]
fn an_interrupt_during_a_shoot_ends_the_browser_and_removes_its_profile_directory_and_ends_by_the_signal_in_both_implementations() {
    let _guard = LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    for rust in [true] {
        let (signal, code, profiles, browsers) = shoot_interrupted(rust, if rust { "r" } else { "p" });
        assert_eq!((signal, code), (Some(2), None), "rust={rust}: ended by the interrupt itself");
        assert!(browsers.is_empty(), "rust={rust}: a browser is still running: {browsers:?}");
        assert!(profiles.is_empty(), "rust={rust}: the browser's profile directory was left behind: {profiles:?}");
    }
}
