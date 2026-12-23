//! P8-43 done-when: a profile file written by the RUST `iris learn --write` is accepted by the reader of record and read back with the same fields. The reader of record WAS the frozen Python; it is the Rust
//! front's own `profiles --repo NAME --json` now (the Python tree is retired), and the file's keys are held to the closed set the frozen Python's reader accepted (`iris/localprofiles.py` `DATA_KEYS`, the `iris/` tree `c1b1bc7e`, not `f22224b` (`frozen_said::PROVENANCE`)).
//!
//! A profile file is data a later run reads as POLICY (the port a profile names, the routes it judges, the `settle` budget that changes what `pass` means), and the reader of record decides
//! what the bytes the Rust writes mean: the front binary runs `learn --write` against a page on a private
//! loopback server in a private config directory (the box's own `~/.config/iris` is never touched), then `iris profiles --repo NAME --json` (in the same private
//! environment) must LIST the profile, with the port, routes, canvas routes and settle the file carries.
//!
//! The negative control is in the same file because a reader check that cannot fail proves nothing: the same read, over the file with ONE field the frozen schema rejects added to it,
//! must say the profile is not there. A mutant of the writer (`profile_file::document_of` writing an unknown key) is killed by the first test the same way: see the P8-43 entry in
//! `docs/gotchas/profiles-learn-states.md`. A box with no browser FAILS these tests, never skips them.
#![cfg(unix)]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

mod common;
use common::Json;

static LOCK: Mutex<()> = Mutex::new(());

/// The closed set of keys a profile file may carry, as the frozen Python's reader had it (`iris/localprofiles.py` `DATA_KEYS`, the `iris/` tree `c1b1bc7e`, not `f22224b` (`frozen_said::PROVENANCE`)).
const FROZEN_DATA_KEYS: &[&str] = &[
    "format", "name", "port", "routes", "canvas_routes", "settle", "recur", "scrolls_horizontally", "contrast", "a11y", "stay", "optional_requests", "allow_hosts", "aliases", "states", "ready",
    "ready_by_route", "ready_timeout",
];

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

/// The frozen Python's launcher, found by layout above this crate. A stand-alone checkout of the Rust has none, and a test that needs the oracle FAILS then.
const HEAD: &str = "<!doctype html><meta charset=utf-8><title>t</title><style>body{margin:0}</style>";

/// A start page with a canvas and a late paint of text and a block at 0.7 s: a mount to measure, a budget the check can verify, and a canvas route to write.
fn start_page() -> String {
    format!(
        "{HEAD}<h1>Home</h1><canvas id=c width=300 height=200></canvas><script>var g=document.getElementById('c').getContext('2d');g.fillStyle='#a22';g.fillRect(10,10,200,100)</script>\
         <div id=host></div><script>setTimeout(function(){{document.getElementById('host').innerHTML='<p>Late text that arrives.</p><div style=\"background:#204020;height:400px;width:100%\"></div>'}},700);</script>"
    )
}

struct Site {
    port: u16,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Site {
    fn new() -> Self {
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
                        let _ = s.read(&mut buf);
                        let body = start_page();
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

/// One private root: `HOME`, `TMPDIR`, the XDG directories and the registry files all inside it.
struct World {
    root: PathBuf,
}

impl World {
    fn new(tag: &str) -> Self {
        let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
        let root = std::env::temp_dir().join(format!("iris-lwr-{tag}-{}-{n:08x}", std::process::id()));
        for d in ["home", "tmp", "state", "cfg/iris/profiles"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        World { root }
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    fn command(&self, program: &Path) -> Command {
        let mut c = Command::new(program);
        c.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.p("home"))
            .env("TMPDIR", self.p("tmp"))
            .env("XDG_CONFIG_HOME", self.p("cfg"))
            .env("XDG_STATE_HOME", self.p("state"))
            .env("IRIS_SESSIONS", self.p("state/sessions.json"))
            .env("IRIS_STATE", self.p("state/servers.json"))
            .env("IRIS_CHROME", chrome())
            .env("IRIS_BROWSER_SLOTS", "2");
        c
    }

    /// The RUST front binary.
    fn rust(&self, argv: &[&str]) -> (i32, String) {
        let out = self.command(Path::new(env!("CARGO_BIN_EXE_iris"))).args(argv).output().expect("the front binary runs");
        (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// The front's own reader, in the same private environment: the profile NAME as `iris profiles --repo NAME --json` lists it, or `None` when it is not there (a file it refused).
    fn reads(&self, name: &str) -> Option<Json> {
        let out = self.command(Path::new(env!("CARGO_BIN_EXE_iris"))).args(["profiles", "--repo", name, "--json"]).output().expect("the front binary runs");
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        if out.status.code() != Some(0) {
            return None;
        }
        let doc = common::parse(&text);
        let rows = doc.get("profiles")?.arr().to_vec();
        rows.into_iter().find(|r| r.get("name").is_some_and(|n| n.str() == name))
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn strings(v: Option<&Json>) -> Vec<String> {
    v.map_or_else(Vec::new, |j| j.arr().iter().map(|s| s.str().to_string()).collect())
}

#[test]
fn the_reader_of_record_accepts_the_profile_file_the_rust_learn_write_made_and_reads_the_same_fields() {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let site = Site::new();
    let w = World::new("roundtrip");
    let url = format!("http://127.0.0.1:{}/", site.port);
    let (code, out) = w.rust(&["learn", &url, "--depth", "0", "--film-seconds", "3", "--samples", "1", "--write", "--name", "rtrip", "--json"]);
    let learned = common::parse(&out);
    assert_eq!(code, 0, "learn --write ran to the end: {out}");
    assert_eq!(learned.get("state").map(Json::str), Some("learned"), "{out}");
    let written = learned.get("profile_file").expect("profile_file").clone();
    assert_eq!(written.get("state").map(Json::str), Some("written"), "{out}");

    // the file the Rust wrote: a mode-0600 file named for its profile, and the document it holds
    let file = w.p("cfg/iris/profiles/rtrip.json");
    assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
    let doc = common::parse(&std::fs::read_to_string(&file).unwrap());
    assert_eq!(strings(doc.get("routes")), ["/"], "the one sampled route");
    assert_eq!(strings(doc.get("canvas_routes")), ["/"], "the canvas route is written");
    let Some(Json::Num(settle)) = doc.get("settle") else { panic!("a verified budget is written as `settle`: {out}") };
    assert!(settle.parse::<f64>().is_ok_and(|s| s > 0.0), "{settle}");

    // every key the Rust wrote is one the frozen Python's reader accepted (its closed set, recorded)
    let Json::Obj(written_keys) = &doc else { panic!("{doc:?}") };
    for (key, _) in written_keys {
        assert!(FROZEN_DATA_KEYS.contains(&key.as_str()), "{key} is not a key the frozen Python's profile reader accepted");
    }
    // THE READER OF RECORD ACCEPTS IT: it lists the profile (a file it refused is not listed) with the fields the file carries
    let row = w.reads("rtrip").expect("the front did not list the file the Rust wrote: it refused it");
    assert_eq!(row.get("source").map(Json::str), Some("local"));
    assert_eq!(row.get("kind").map(Json::str), Some("local"));
    assert_eq!(row.get("port").map(Json::as_usize), Some(usize::from(site.port)), "the port is the page's own");
    assert_eq!(strings(row.get("routes")), strings(doc.get("routes")));
    assert_eq!(strings(row.get("canvas_routes")), strings(doc.get("canvas_routes")));
    let Some(Json::Num(read_settle)) = row.get("settle") else { panic!("the Python lists the settle: {row:?}") };
    assert_eq!(read_settle.parse::<f64>().unwrap(), settle.parse::<f64>().unwrap(), "the same budget on both sides");
    assert_eq!(row.get("shadows").map(Json::as_bool), Some(false));
}

#[test]
fn a_field_the_closed_schema_rejects_is_not_listed_so_the_check_above_can_fail() {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let site = Site::new();
    let w = World::new("mutant");
    let url = format!("http://127.0.0.1:{}/", site.port);
    let (code, out) = w.rust(&["learn", &url, "--depth", "0", "--film-seconds", "3", "--samples", "1", "--write", "--name", "rtrip", "--json"]);
    assert_eq!(code, 0, "{out}");
    assert!(w.reads("rtrip").is_some(), "the unmutated file is listed (the control)");
    // a writer that added ONE key the closed schema does not know (the mutant this test stands in for) leaves a file the Python refuses
    let file = w.p("cfg/iris/profiles/rtrip.json");
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(text.contains("\"format\": 1,"));
    std::fs::write(&file, text.replacen("\"format\": 1,", "\"format\": 1,\n  \"learned_by\": \"iris\",", 1)).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(!FROZEN_DATA_KEYS.contains(&"learned_by"), "the frozen Python's closed key set does not hold `learned_by`");
    assert!(w.reads("rtrip").is_none(), "the reader must refuse an unknown key, or this round trip proves nothing about the keys the Rust writes");
}
