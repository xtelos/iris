//! Shared by the real-browser tests of `iris-cdp` (P8-19): finding the browser, a launched page, and a tiny local web server.
//!
//! **How these tests behave without a browser (decided and justified).** They FAIL, with a message that names what is missing,
//! and never skip. The Rust leg of `bin/gate` runs in every mode and its floor counts the tests that RAN, so a box with no
//! `chrome-headless-shell` that quietly passed over twenty browser tests would pass a gate that checked nothing about the CDP layer:
//! the false green this project exists to refuse, and the reason the Python full leg fails on a box with no browser rather than
//! passing over skips. The browser is found as the frozen Python finds it (`iris/paths.py chrome_shell`): `IRIS_CHROME` if set
//! (an explicit override that names a file that does not exist FAILS the test: it is never read as "use the default"), else the last
//! `~/.cache/ms-playwright/chromium_headless_shell-*/chrome-headless-shell-linux64/chrome-headless-shell`. The gate's Rust leg runs
//! under `env -i` with `HOME` kept and sets `IRIS_CHROME` itself: to the build `PIN.json` names for the browser, quiet and smoke groups.
//!
//! The tests of a binary share one lock: several launch a Chrome and measure time, and a dozen of them on one box at once would
//! make a frame-count threshold a test of the machine's load.

#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use iris_cdp::{Browser, Deadline, LaunchOptions, Page, DialogPolicy};
use iris_proc::profile::ProfileDir;

static SERIAL: Mutex<()> = Mutex::new(());

/// Hold this for the whole test: the browser tests of one binary run one at a time.
pub fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The browser binary, or a panic that says what to do.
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
    hits.pop().unwrap_or_else(|| panic!("no chrome-headless-shell under {}: install the pinned build (or set IRIS_CHROME); these tests never skip, because the gate's Rust leg would then pass without testing the CDP layer", cache.display()))
}

pub fn within(secs: u64) -> Deadline {
    Deadline::after(Duration::from_secs(secs))
}

/// A launched browser with one attached page, and the profile directory it runs in (removed after the browser ends).
pub struct Rig {
    // declaration order is drop order: the browser ends before its profile directory is removed
    pub browser: Browser,
    pub page: Page,
    _profile: ProfileDir,
}

impl Rig {
    pub fn new() -> Rig {
        Rig::with(DialogPolicy::Dismiss, |_| {})
    }

    pub fn with(dialogs: DialogPolicy, tweak: impl FnOnce(&mut LaunchOptions)) -> Rig {
        let profile = ProfileDir::create(&std::env::temp_dir()).expect("profile dir");
        let mut opts = LaunchOptions::new(chrome(), profile.path());
        opts.dialogs = dialogs;
        opts.trace_sent = true;
        tweak(&mut opts);
        let browser = Browser::launch(&opts).unwrap_or_else(|e| panic!("launch: {e}"));
        let page = browser.attach_page(within(15)).unwrap_or_else(|e| panic!("attach: {e}"));
        Rig { browser, page, _profile: profile }
    }

    pub fn s(&self) -> &str {
        &self.page.session
    }

    /// Navigate to `url` and wait for the document to complete.
    pub fn go(&self, url: &str) {
        self.browser.navigate(&self.page, url, within(20)).unwrap_or_else(|e| panic!("navigate {url}: {e}"));
    }
}

type Handler = dyn Fn(&str) -> Reply + Send + Sync;

/// What a route answers.
pub struct Reply {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
    /// Wait this long after the request line before answering.
    pub delay: Duration,
    /// Accept and never answer: the socket is held open until the server is dropped.
    pub hang: bool,
}

impl Reply {
    pub fn html(body: &str) -> Reply {
        Reply { status: 200, content_type: "text/html; charset=utf-8", body: body.as_bytes().to_vec(), delay: Duration::ZERO, hang: false }
    }

    pub fn delayed(mut self, d: Duration) -> Reply {
        self.delay = d;
        self
    }

    pub fn hang() -> Reply {
        Reply { status: 200, content_type: "text/plain", body: Vec::new(), delay: Duration::ZERO, hang: true }
    }

    pub fn status(code: u16) -> Reply {
        Reply { status: code, content_type: "text/plain", body: Vec::new(), delay: Duration::ZERO, hang: false }
    }

    pub fn png() -> Reply {
        // a 1x1 transparent PNG
        const PNG: &[u8] = &[
            0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4, 0x89,
            0x00, 0x00, 0x00, 0x0d, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0xf8, 0xff, 0xff, 0x3f, 0x00, 0x05, 0xfe, 0x02, 0xfe, 0xa7, 0x35, 0x81, 0x84, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae,
            0x42, 0x60, 0x82,
        ];
        Reply { status: 200, content_type: "image/png", body: PNG.to_vec(), delay: Duration::ZERO, hang: false }
    }
}

/// A local HTTP server on 127.0.0.1, one thread per connection, stopped on drop. `route(path)` says what each path answers.
pub struct Site {
    pub port: u16,
    stop: Arc<AtomicBool>,
    held: Arc<Mutex<Vec<TcpStream>>>,
}

impl Site {
    pub fn start(route: impl Fn(&str) -> Reply + Send + Sync + 'static) -> Site {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let held: Arc<Mutex<Vec<TcpStream>>> = Arc::new(Mutex::new(Vec::new()));
        let handler: Arc<Handler> = Arc::new(route);
        let (stop2, held2) = (Arc::clone(&stop), Arc::clone(&held));
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                if stop2.load(Ordering::SeqCst) {
                    return;
                }
                let Ok(mut conn) = conn else { continue };
                let (handler, held) = (Arc::clone(&handler), Arc::clone(&held2));
                std::thread::spawn(move || {
                    conn.set_read_timeout(Some(Duration::from_secs(5))).ok();
                    let mut buf = [0u8; 4096];
                    let mut req = Vec::new();
                    while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                        match conn.read(&mut buf) {
                            Ok(0) | Err(_) => return,
                            Ok(n) => req.extend_from_slice(&buf[..n]),
                        }
                    }
                    let line = String::from_utf8_lossy(&req).lines().next().unwrap_or("").to_string();
                    let path = line.split(' ').nth(1).unwrap_or("/").to_string();
                    let reply = handler(&path);
                    if reply.hang {
                        held.lock().unwrap().push(conn);
                        return;
                    }
                    std::thread::sleep(reply.delay);
                    let head = format!("HTTP/1.1 {} X\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n", reply.status, reply.content_type, reply.body.len());
                    let _ = conn.write_all(head.as_bytes());
                    let _ = conn.write_all(&reply.body);
                });
            }
        });
        Site { port, stop, held }
    }

    pub fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }
}

impl Drop for Site {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
        self.held.lock().unwrap().clear();
    }
}
