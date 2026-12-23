//! P8-42 done-when: ONE sweep launches EXACTLY ONE browser, however many routes and states it holds (C-11), and the cross-route arm fires on its planted pair.
//!
//! The browser is the pinned `chrome-headless-shell` (`IRIS_CHROME`, else the Playwright cache), reached through a wrapper script that appends one line per launch to a log
//! and then `exec`s the real binary (so `/proc/<pid>/exe` is still the real one). A launch is a line carrying `--remote-debugging-pipe`: the version probe and a child
//! process Chrome itself starts do not. The control runs `iris shoot` twice and wants two launches, so a counter that sees nothing cannot pass the one-browser case. A
//! box without a browser FAILS, it never skips.
//!
//! The mutant that this test exists to kill (recorded in `docs/gotchas/profiles-learn-states.md`, the P8-42 sweep entry): `sweep_cli::answer` opening one browser per plan item
//! (`for _ in 0..plan.items.len() { open_for_prove(..) }`) before the run. Re-measured in a `bin/sweep-copy` with its own `CARGO_TARGET_DIR` (review round 1): it reads 4 launches
//! here (the three it opens, plus the sweep's own), not 1, and both sweep tests fail on it.
#![cfg(unix)]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

mod common;
use common::Json;

static LOCK: Mutex<()> = Mutex::new(());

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

const WORDS: &str = "<!doctype html><meta charset=utf-8><title>t</title><style>body{margin:0;font:16px sans-serif}</style>";

fn page(path: &str, same: bool) -> String {
    let (head, body) = match (path, same) {
        (_, true) => ("Dashboard", "Real content that renders every time."),
        ("/a.html", _) => ("First page", "Alpha words fill this one."),
        ("/b.html", _) => ("Second page", "Different words, a different picture."),
        _ => ("Third page", "Yet other words again, and more of them here."),
    };
    format!("{WORDS}<h1>{head}</h1><p>{body}</p>")
}

/// A fixture server on a free loopback port: every path is a small page; with `same` they are ONE page.
struct Site {
    port: u16,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Site {
    fn new(same: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let thread = std::thread::spawn(move || {
            while !flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut s, _)) => {
                        s.set_nonblocking(false).ok();
                        let mut buf = [0u8; 4096];
                        let n = s.read(&mut buf).unwrap_or(0);
                        let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                        let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                        let body = page(&path, same);
                        let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                    }
                    Err(_) => std::thread::sleep(std::time::Duration::from_millis(10)),
                }
            }
        });
        Site { port, stop, thread: Some(thread) }
    }
}

impl Drop for Site {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

struct World {
    root: PathBuf,
}

impl World {
    fn new(tag: &str, port: u16, routes: &[&str]) -> Self {
        let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
        let root = std::env::temp_dir().join(format!("iris-sob-{tag}-{}-{n:08x}", std::process::id()));
        for d in ["home", "tmp", "state", "cfg/iris/profiles", "bin"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        let list = routes.iter().map(|r| format!("\"{r}\"")).collect::<Vec<_>>().join(",");
        let profile = root.join("cfg/iris/profiles/stfix.json");
        std::fs::write(&profile, format!("{{\"format\": 1, \"name\": \"stfix\", \"port\": {port}, \"routes\": [{list}]}}")).unwrap();
        std::fs::set_permissions(&profile, std::fs::Permissions::from_mode(0o600)).unwrap();
        let wrapper = root.join("bin/chrome");
        let log = root.join("launches.log");
        std::fs::write(&wrapper, format!("#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nexec '{}' \"$@\"\n", log.display(), chrome().display())).unwrap();
        std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();
        World { root }
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    fn run(&self, argv: &[&str]) -> (i32, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_iris"))
            .args(argv)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.p("home"))
            .env("TMPDIR", self.p("tmp"))
            .env("XDG_CONFIG_HOME", self.p("cfg"))
            .env("XDG_STATE_HOME", self.p("state"))
            .env("IRIS_SESSIONS", self.p("state/sessions.json"))
            .env("IRIS_STATE", self.p("state/servers.json"))
            .env("IRIS_CHROME", self.p("bin/chrome"))
            .env("IRIS_BROWSER_SLOTS", "2")
            .output()
            .expect("the front binary runs");
        (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// Launches of a browser in this world: lines of the wrapper's log that carry `--remote-debugging-pipe`.
    fn launches(&self) -> usize {
        std::fs::read_to_string(self.p("launches.log")).unwrap_or_default().lines().filter(|l| l.contains("--remote-debugging-pipe")).count()
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn doc(stdout: &str) -> Json {
    let first = stdout.split("\n}\n").next().map_or(String::new(), |d| format!("{d}\n}}"));
    common::parse(&first)
}

#[test]
fn the_counter_sees_a_launch_per_browser_the_control() {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let site = Site::new(false);
    let w = World::new("control", site.port, &["/a.html"]);
    let url = format!("http://127.0.0.1:{}/a.html", site.port);
    for _ in 0..2 {
        let (code, out) = w.run(&["shoot", &url, "--json", "--out", &w.p("tmp/shot.png").display().to_string()]);
        assert!(code == 0 || code == 1, "shoot ran: {code} {out}");
    }
    assert_eq!(w.launches(), 2, "two `shoot` runs are two browsers, so the counter must read 2 (a counter that reads 0 proves nothing)");
}

#[test]
fn one_sweep_of_three_routes_and_no_state_launches_exactly_one_browser() {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let site = Site::new(false);
    let w = World::new("one", site.port, &["/a.html", "/b.html", "/c.html"]);
    let (code, out) = w.run(&["sweep", "stfix", "--json"]);
    let d = doc(&out);
    assert_eq!(d.get("state").map(|s| s.str()), Some("swept"), "three different pages sweep clean: {out}");
    assert_eq!(code, 0, "{out}");
    assert_eq!(d.get("routes").map(|r| r.arr().len()), Some(3), "{out}");
    assert_eq!(w.launches(), 1, "ONE sweep is ONE browser (C-11), not one per route; the log:\n{}", std::fs::read_to_string(w.p("launches.log")).unwrap_or_default());
}

#[test]
fn the_cross_route_arm_fires_on_its_planted_pair_in_that_one_browser() {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let site = Site::new(true);
    let w = World::new("pair", site.port, &["/a.html", "/b.html", "/c.html"]);
    let (code, out) = w.run(&["sweep", "stfix", "--json"]);
    let d = doc(&out);
    assert_eq!(d.get("state").map(|s| s.str()), Some("unverified"), "three routes of one page are not three passes: {out}");
    assert_eq!(code, 1, "{out}");
    let rows = d.get("routes").expect("routes").arr();
    let arms: Vec<String> = rows.iter().map(|r| r.get("arm").filter(|a| !a.is_null()).map_or_else(|| "none".to_string(), |a| a.str().to_string())).collect();
    assert!(arms.iter().filter(|a| a.as_str() == "unverified:indistinct").count() >= 2, "the planted pair is downgraded by the cross-route arm: {arms:?}\n{out}");
    assert!(d.get("indistinct").is_some_and(|l| !l.arr().is_empty()), "the pair is named: {out}");
    assert_eq!(w.launches(), 1, "the comparison is made over ONE browser's readings");
}
