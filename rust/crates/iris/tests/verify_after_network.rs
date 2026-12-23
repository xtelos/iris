//! P8-39 review, finding 1 (HIGH, a false green): `iris verify --after <flow>` where the flow WAITS for the network to go idle, held to the frozen Python from outside.
//!
//! The network arm reads the requests the Network domain reported. The frozen `netwatch.arm` turns the domain on and tells the browser it did (`note_network_on`, `network_armed`), so a
//! `wait until network-idle` that borrows the domain leaves it ON when the wait ends. The Rust verify never said so, the wait switched the domain OFF, and a request the page made after
//! the wait (here a click that fetches a 404) was never counted: `pass`, exit 0, where the Python says `fail:network`, exit 1.
//!
//! The SHIPPED front binary runs the command against a loopback page in a private root (`HOME`, `TMPDIR`, the XDG directories, `IRIS_SESSIONS`, `IRIS_STATE`), and the verdict, the exit code, the
//! arm and the network block are compared with what the frozen Python read for the same page, RECORDED (`tests/data/frozen/verify_after_network.json`, the `iris/` tree `c1b1bc7e`, not `f22224b` (`frozen_said::PROVENANCE`), the page's port written as
//! `PORT`, read through `frozen_said`: no Python runs here). The server's own log is the control that Chrome made the request
//! and iris did not see it. No part of the box's own iris state or config is read or written. **Without a browser these tests FAIL and never skip.**
#![cfg(unix)]

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

mod common;
mod frozen_said;

static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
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
    hits.pop().unwrap_or_else(|| panic!("no chrome-headless-shell under {}: install the pinned build (or set IRIS_CHROME); these tests never skip", cache.display()))
}

const PAGE: &str = "<!doctype html><meta charset=utf-8><title>t</title><style>body{margin:0;font:16px sans-serif}</style><h1>Dashboard</h1><p>Real content that renders every time.</p>\
<button onclick=\"fetch('/api/broken')\">Load</button>";

/// A loopback server for one test: the page, a 404 for everything else, and a log of the paths it was asked for.
struct Site {
    port: u16,
    stop: Arc<AtomicBool>,
    hits: Arc<Mutex<Vec<String>>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Site {
    fn start() -> Site {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let (stop, hits) = (Arc::new(AtomicBool::new(false)), Arc::new(Mutex::new(Vec::new())));
        let (s, h) = (stop.clone(), hits.clone());
        let thread = std::thread::spawn(move || {
            while !s.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((conn, _)) => {
                        let h = h.clone();
                        std::thread::spawn(move || serve(conn, &h));
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(20)),
                }
            }
        });
        Site { port, stop, hits, thread: Some(thread) }
    }

    fn asked(&self, path: &str) -> usize {
        self.hits.lock().unwrap().iter().filter(|p| p.as_str() == path).count()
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

fn serve(mut conn: TcpStream, hits: &Mutex<Vec<String>>) {
    let _ = conn.set_nonblocking(false);
    let _ = conn.set_read_timeout(Some(Duration::from_secs(5)));
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        match conn.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    let head = String::from_utf8_lossy(&buf).into_owned();
    let path = head.split_whitespace().nth(1).unwrap_or("/").split('?').next().unwrap_or("/").to_string();
    hits.lock().unwrap().push(path.clone());
    let (status, body) = if path == "/a.html" { ("200 OK", PAGE) } else { ("404 Not Found", "<!doctype html><title>nope</title><p>nope</p>") };
    let reply = format!("HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    let _ = conn.write_all(reply.as_bytes());
    let _ = conn.shutdown(Shutdown::Both);
}

/// A private root with the profile `stfix` on the site's port and two `--after` flows.
struct Root {
    path: PathBuf,
}

const WAIT: &str = r#"{"kind": "wait", "until": "network-idle", "idle_ms": 200, "timeout": 5}"#;
const CLICK_LOAD: &str = r#"{"kind": "act", "verb": "click", "locator": {"role": "button", "name": "Load", "nth": null}, "value": null, "fast": false}"#;

impl Root {
    fn new(tag: &str, port: u16) -> Root {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
        let path = std::env::temp_dir().join(format!("iris-afternet-{tag}-{}-{nanos:08x}", std::process::id()));
        for d in ["home", "tmp", "config/iris/profiles", "config/iris/flows", "state", "data"] {
            std::fs::create_dir_all(path.join(d)).unwrap();
        }
        let root = Root { path };
        root.put("config/iris/profiles/stfix.json", &format!("{{\"format\": 1, \"name\": \"stfix\", \"port\": {port}, \"routes\": [\"/a.html\"]}}"));
        root.put("config/iris/flows/netidle.json", &format!("{{\"format\": 3, \"header\": null, \"steps\": [{WAIT}, {CLICK_LOAD}]}}"));
        root.put("config/iris/flows/noidle.json", &format!("{{\"format\": 3, \"header\": null, \"steps\": [{CLICK_LOAD}]}}"));
        root
    }

    fn put(&self, rel: &str, body: &str) {
        let at = self.path.join(rel);
        std::fs::write(&at, body).unwrap();
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn run(&self, bin: &Path, args: &[&str]) -> (i32, String) {
        let p = |rel: &str| self.path.join(rel);
        let out = Command::new(bin)
            .args(args)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", p("home"))
            .env("TMPDIR", p("tmp"))
            .env("XDG_CONFIG_HOME", p("config"))
            .env("XDG_STATE_HOME", p("state"))
            .env("XDG_DATA_HOME", p("data"))
            .env("IRIS_SESSIONS", p("state/sessions.json"))
            .env("IRIS_STATE", p("state/servers.json"))
            .env("IRIS_CHROME", chrome())
            .env("IRIS_BROWSER_SLOTS", "2")
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .output()
            .expect("the binary runs");
        (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).into_owned())
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// What the two sides must agree on: the verdict, the arm that decided it, the network block (its state and its sentence) and whether the `--after` flow opened its state.
fn reading(stdout: &str) -> Vec<(String, String)> {
    let doc = common::parse(stdout);
    let text = |v: Option<&common::Json>| v.map_or_else(|| "<none>".to_string(), |j| if j.is_null() { "null".to_string() } else { j.str().to_string() });
    let net = doc.get("network");
    vec![
        ("verdict".into(), text(doc.get("verdict"))),
        ("arm".into(), text(doc.get("arm"))),
        ("network.state".into(), text(net.and_then(|n| n.get("state")))),
        ("network.reason".into(), text(net.and_then(|n| n.get("reason")))),
        ("after.state".into(), text(doc.get("after").and_then(|a| a.get("state")))),
    ]
}

/// A reading with the page's own port (it changes every run) written as `PORT`, which is how the recording holds it.
fn masked(r: &[(String, String)]) -> Vec<(String, String)> {
    let mask = |s: &str| {
        let mut out = String::new();
        let mut rest = s;
        while let Some(i) = rest.find("localhost:") {
            out.push_str(&rest[..i + "localhost:".len()]);
            rest = &rest[i + "localhost:".len()..];
            let digits = rest.chars().take_while(char::is_ascii_digit).count();
            out.push_str("PORT");
            rest = &rest[digits..];
        }
        out.push_str(rest);
        out
    };
    r.iter().map(|(k, v)| (k.clone(), mask(v))).collect()
}

fn verify_args<'a>(flow: &'a str) -> Vec<&'a str> {
    vec!["verify", "stfix", "/a.html", "--after", flow, "--json"]
}

/// Run `flow` as `--after` on the Rust front against one page (the frozen Python was run beside it until the cutover, as an oracle that agreed on both pages).
fn both(tag: &str, flow: &str) -> (Site, (i32, String)) {
    let site = Site::start();
    let root = Root::new(tag, site.port);
    let args = verify_args(flow);
    let rust = root.run(Path::new(env!("CARGO_BIN_EXE_iris")), &args);
    (site, rust)
}

#[test]
fn a_wait_for_network_idle_in_an_after_flow_does_not_blind_the_network_arm_to_what_the_flow_then_does() {
    let _every = frozen_said::every("verify_after_network");
    let _g = serial();
    let (site, (code, stdout)) = both("netidle", "netidle.json");
    let got = reading(&stdout);
    assert_eq!(format!("{:?} {code}", masked(&got)), frozen_said::text("verify_after_network"), "the frozen Python read this page differently\nRust: {stdout}");
    let verdict = got[0].1.as_str();
    assert_eq!((verdict, code), ("fail:network", 1), "the click after the wait fetched a 404, so the page's network is not clean: {stdout}");
    assert_eq!(got[4].1, "opened", "the --after flow opened its state: {got:?}");
    assert!(got[3].1.contains("/api/broken") && got[3].1.contains("404"), "the failed request is the one the flow's click made: {got:?}");
    // the control that Chrome made the request: one fetch for the run
    assert_eq!(site.asked("/api/broken"), 1, "the click never fetched, or fetched twice: {:?}", site.hits.lock().unwrap());
}

#[test]
fn the_same_flow_without_the_wait_is_the_control_and_reads_the_same_on_both_sides() {
    let _every = frozen_said::every("verify_after_network");
    let _g = serial();
    let (_site, (code, stdout)) = both("noidle", "noidle.json");
    let got = reading(&stdout);
    assert_eq!(format!("{:?} {code}", masked(&got)), frozen_said::text("verify_after_network"), "the frozen Python read this page differently\nRust: {stdout}");
    assert_eq!((got[0].1.as_str(), code), ("fail:network", 1), "{stdout}");
}
