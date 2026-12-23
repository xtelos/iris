//! P8-45, the last item of the row's Done-when: **a take recorded by Rust is cut by `iris cut`, which reads the take's own sidecar**. It was cut by the frozen Python's `iris cut` until the cutover (the
//! Python is retired: `docs/phase8/CUTOVER-TEST-AUDIT.md`); the take is still the Rust recorder's, and the cut is now the front's own (stage 3 of P8-47 made it native), judged by the same assertions.
//!
//! The front binary is run for real, twice, in one private root and over a REAL browser:
//!
//! 1. `iris record` of a screenplay that uses every part of the camera this row ported (a title card and an end card, a caption placed `auto`, a zoom on a control, `rect_of` regions, a still, a
//!    chapter) answers natively and is stamped `rust` in `IRIS_IMPL_LOG` (C-17);
//! 2. `iris cut TAKE --aspect 1:1 --cursor-style ring --out CUT --json` is run through the front. It must SUCCEED on the
//!    film and the sidecar the Rust recorder wrote, and the sidecar it writes must name the Rust take as its source: `derived_from.take` carries the take's name and the SHA-256 and byte count of the
//!    film Rust wrote, `evidence` is `false`, and `source_span_check` is the Rust sidecar's own `timeline.clock.span_check` (the cut read the Rust take's timeline, not a guess).
//!
//! `cut` is Chrome-native (a second pass by Chrome's recorder): no ffmpeg is needed. **Without a browser this test FAILS and never skips.**
#![cfg(unix)]

mod common;

use std::ffi::OsString;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use common::{parse, Json};

static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn chrome() -> PathBuf {
    if let Some(over) = std::env::var_os("IRIS_CHROME").filter(|v| !v.is_empty()) {
        return PathBuf::from(over);
    }
    let cache = PathBuf::from(std::env::var_os("HOME").expect("HOME")).join(".cache/ms-playwright");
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
    hits.pop().unwrap_or_else(|| panic!("no chrome-headless-shell under {}: this test never skips", cache.display()))
}

const PAGE: &str = "<!doctype html><meta charset=utf-8><title>Cut</title><style>body{margin:0;font:20px sans-serif;background:#fff;color:#222}button{font-size:20px;margin:8px;padding:8px}p{margin:8px}</style>\
<h1>Dashboard</h1><p>Status: <span id=st>ready</span></p><button id=go onclick=\"document.getElementById('st').textContent='done'\">Go</button>";

/// A page served on 127.0.0.1 by a thread that is stopped and joined when the guard drops.
struct Site {
    port: u16,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Site {
    fn start() -> Site {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let thread = std::thread::spawn(move || {
            while !flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut conn, _)) => {
                        conn.set_nonblocking(false).ok();
                        conn.set_read_timeout(Some(std::time::Duration::from_secs(2))).ok();
                        let mut buf = [0u8; 4096];
                        let _ = conn.read(&mut buf);
                        let head = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", PAGE.len());
                        let _ = conn.write_all(head.as_bytes());
                        let _ = conn.write_all(PAGE.as_bytes());
                    }
                    Err(_) => std::thread::sleep(std::time::Duration::from_millis(20)),
                }
            }
        });
        Site { port, stop, thread: Some(thread) }
    }
}

impl Drop for Site {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

struct Root {
    dir: PathBuf,
}

impl Root {
    fn new(name: &str) -> Root {
        let dir = std::env::temp_dir().join(format!("iris-record-then-cut-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for d in ["home/.config", "home/.local/state", "tmp", "artifacts"] {
            std::fs::create_dir_all(dir.join(d)).unwrap();
        }
        Root { dir }
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.dir.join(rel)
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.p("impl.log")).unwrap_or_default()
    }

    /// The front, in place, over a private home, state and sessions file: nothing the box holds is read or written.
    fn run(&self, front: &Path, args: &[OsString]) -> Output {
        Command::new(front)
            .current_dir(&self.dir)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.p("home"))
            .env("TMPDIR", self.p("tmp"))
            .env("XDG_CONFIG_HOME", self.p("home/.config"))
            .env("XDG_STATE_HOME", self.p("home/.local/state"))
            .env("IRIS_SESSIONS", self.p("sessions.json"))
            .env("IRIS_STATE", self.p("servers"))
            .env("IRIS_IMPL_LOG", self.p("impl.log"))
            .env("IRIS_CHROME", chrome())
            .env("IRIS_BROWSER_SLOTS", "2")
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .args(args)
            .output()
            .expect("the front did not start")
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn args(v: &[&str]) -> Vec<OsString> {
    v.iter().map(OsString::from).collect()
}

fn json_of(out: &Output, what: &str) -> Json {
    assert!(!out.stdout.is_empty(), "{what} printed nothing: {}", String::from_utf8_lossy(&out.stderr));
    parse(&String::from_utf8_lossy(&out.stdout))
}

fn path_of<'a>(j: &'a Json, keys: &[&str]) -> &'a Json {
    keys.iter().fold(j, |at, k| at.get(k).unwrap_or_else(|| panic!("no `{k}` in {at:?} (looking for {keys:?})")))
}

/// The SHA-256 of a file by `sha256sum` (coreutils): the crate has no hashing dependency and a test is not the place to add one.
fn sha256_of(path: &Path) -> String {
    let out = Command::new("sha256sum").arg(path).output().expect("sha256sum did not start");
    assert!(out.status.success(), "sha256sum failed");
    String::from_utf8_lossy(&out.stdout).split_whitespace().next().expect("a digest").to_string()
}

const SCREENPLAY: &str = r##"{"format": 3, "header": {"record": {"width": 960, "height": 600, "title": "A tour", "end_card": "Thanks", "card_seconds": 1.2}}, "steps": [
    {"kind": "act", "verb": "click", "locator": {"role": "button", "name": "Go"}, "caption": {"text": "Press Go", "place": "auto"},
     "zoom": {"on": {"role": "button", "name": "Go"}, "factor": 2, "seconds": 0.3}, "rect_of": {"go": {"role": "button", "name": "Go"}, "status": {"text": "done"}},
     "still": true, "chapter": "The click"},
    {"kind": "pause", "seconds": 0.6}]}"##;

#[test]
fn a_take_recorded_by_rust_is_cut_by_rust_and_its_sidecar_names_the_rust_take() {
    let _g = serial();
    let front = PathBuf::from(env!("CARGO_BIN_EXE_iris"));
    let site = Site::start();
    let root = Root::new("tour");
    std::fs::write(root.p("sp.json"), SCREENPLAY).unwrap();
    let film = root.p("artifacts/tour.mp4");
    let url = format!("http://127.0.0.1:{}/", site.port);

    // 1. the take: Rust, stamped `rust`
    let rec = root.run(&front, &args(&["record", &root.p("sp.json").to_string_lossy(), "--url", &url, "--out", &film.to_string_lossy(), "--outside-root", "--json"]));
    let took = json_of(&rec, "record");
    assert_eq!(path_of(&took, &["state"]).str(), "recorded", "{}", String::from_utf8_lossy(&rec.stdout));
    assert_eq!(rec.status.code(), Some(0));
    assert_eq!(root.log(), "rust\n", "the record is the Rust front's own answer and nothing else ran");
    assert!(film.exists() && root.p("artifacts/tour.mp4.json").exists(), "the film and its sidecar");
    let take_sha = sha256_of(&film);
    let take_bytes = std::fs::metadata(&film).unwrap().len();
    // the cards, the caption and the still are in the take the cut is about to read
    assert_eq!(path_of(&took, &["direction", "cards"]).arr().iter().map(|c| c.str().to_string()).collect::<Vec<_>>(), ["A tour", "Thanks"]);
    assert_eq!(path_of(&took, &["timeline", "film", "sha256"]).str(), take_sha);
    let rust_sidecar = parse(&std::fs::read_to_string(root.p("artifacts/tour.mp4.json")).unwrap());

    // 2. the cut: Rust, stamped `rust` (it was the frozen Python's `iris cut` until the cutover; its answer for this take named the same source, size and clock check)
    let python = front.clone();
    let cut_out = root.p("artifacts/tour-square.mp4");
    let cut = root.run(&python, &args(&["cut", &film.to_string_lossy(), "--aspect", "1:1", "--cursor-style", "ring", "--out", &cut_out.to_string_lossy(), "--outside-root", "--json"]));
    let cut_json = json_of(&cut, "cut");
    assert_eq!(cut.status.code(), Some(0), "iris cut refused the Rust take: {}\n{}", String::from_utf8_lossy(&cut.stdout), String::from_utf8_lossy(&cut.stderr));
    assert_eq!(root.log(), "rust\nrust\n", "the record and the cut are each the Rust front's own answer, one stamp each");
    assert!(cut_out.exists() && std::fs::metadata(&cut_out).unwrap().len() > 0, "the cut wrote a film");

    // the cut's own answer and sidecar read the Rust take, and name it as their source
    assert!(matches!(path_of(&cut_json, &["state"]).str(), "cut" | "recorded"), "{}", String::from_utf8_lossy(&cut.stdout));
    let sidecar = parse(&std::fs::read_to_string(root.p("artifacts/tour-square.mp4.json")).expect("the cut's sidecar `<out>.json`"));
    assert_eq!(path_of(&sidecar, &["derived_from", "take", "sha256"]).str(), take_sha, "the cut names the film Rust wrote");
    assert_eq!(path_of(&sidecar, &["derived_from", "take", "bytes"]).as_usize(), take_bytes as usize);
    assert_eq!(path_of(&sidecar, &["derived_from", "take", "name"]).str(), "tour.mp4");
    assert!(!path_of(&sidecar, &["evidence"]).as_bool(), "a cut is never evidence");
    assert_eq!(
        path_of(&sidecar, &["source_span_check", "container_s"]),
        path_of(&rust_sidecar, &["timeline", "clock", "span_check", "container_s"]),
        "the cut read the clock check of the Rust sidecar"
    );
    let size = path_of(&sidecar, &["output_size"]).arr();
    assert!(size.len() == 2 && size[0] == size[1] && size[0].as_usize() > 0, "a 1:1 cut: {size:?}");
}
