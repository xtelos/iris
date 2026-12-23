//! P8-47 stage 3, the row's Done-when: **a take recorded by the frozen Python is cut by the Rust `iris cut` and stamped `rust`**. The take is the one the frozen Python recorded at the cutover (the `iris/` tree `c1b1bc7e`, not `f22224b` (`frozen_said::PROVENANCE`)):
//! its film and its sidecar are kept as `tests/data/frozen/python_take/` (the sidecar with the root it was made in as `$ROOT` and the page's port as `$PORT`), so no Python runs here.
//!
//! One private root, a REAL browser and a loopback page, three invocations:
//!
//! 1. the take the frozen Python's `bin/iris record SCREENPLAY --url ... --out FILM` wrote (recorded, laid down in the private root): the film and its sidecar and no stamp;
//! 2. the front's `iris cut FILM --aspect 1:1 --cursor-style ring --out CUT --json` cuts it natively: state `cut`, exit 0, `IRIS_IMPL_LOG` says exactly one line, `rust`;
//! 3. the cut's sidecar names the PYTHON's take as its source (the take's name, SHA-256 and byte count, `evidence` false, and `source_span_check` is the Python sidecar's own `timeline.clock.span_check`:
//!    the cut read the Python take's timeline), the output reads at the planned size through `iris_ritual::mp4::read`, and the cut's own profile directory is gone.
//!
//! **Without a browser this test FAILS and never skips.** A missing recorded take fails here and is not skipped.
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
        let dir = std::env::temp_dir().join(format!("iris-python-record-then-rust-cut-{}-{name}", std::process::id()));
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
fn a_take_the_frozen_python_recorded_is_cut_by_rust_and_stamped_rust() {
    let _g = serial();
    let front = PathBuf::from(env!("CARGO_BIN_EXE_iris"));
    let site = Site::start();
    let root = Root::new("pytour");
    std::fs::write(root.p("sp.json"), SCREENPLAY).unwrap();
    let film = root.p("artifacts/tour.mp4");

    // 1. the take: the frozen Python's, as it recorded it (the film and the sidecar it wrote), laid down as it left them
    let kept = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/frozen/python_take");
    std::fs::create_dir_all(root.p("artifacts")).unwrap();
    std::fs::copy(kept.join("tour.mp4"), &film).unwrap_or_else(|e| panic!("the frozen Python's recorded take is missing: {e}"));
    let recorded_sidecar = std::fs::read_to_string(kept.join("tour.mp4.json")).unwrap_or_else(|e| panic!("the frozen Python's recorded sidecar is missing: {e}"));
    let sidecar_text = recorded_sidecar.replace("$ROOT", root.p("").to_str().unwrap().trim_end_matches('/')).replace("$PORT", &site.port.to_string());
    std::fs::write(root.p("artifacts/tour.mp4.json"), sidecar_text).unwrap();
    assert_eq!(root.log(), "", "nothing has run yet: the take is laid down, not made");
    let take_sha = sha256_of(&film);
    let take_bytes = std::fs::metadata(&film).unwrap().len();
    let python_sidecar = parse(&std::fs::read_to_string(root.p("artifacts/tour.mp4.json")).unwrap());
    assert_eq!(path_of(&python_sidecar, &["file", "sha256"]).str(), take_sha, "the Python's sidecar names its own film");

    // 2. the cut: the Rust front, natively
    let cut_out = root.p("artifacts/tour-square.mp4");
    let cut = root.run(&front, &args(&["cut", &film.to_string_lossy(), "--aspect", "1:1", "--cursor-style", "ring", "--out", &cut_out.to_string_lossy(), "--outside-root", "--json"]));
    let cut_json = json_of(&cut, "cut");
    assert_eq!(cut.status.code(), Some(0), "the Rust cut refused the Python take: {}\n{}", String::from_utf8_lossy(&cut.stdout), String::from_utf8_lossy(&cut.stderr));
    assert_eq!(path_of(&cut_json, &["state"]).str(), "cut", "{}", String::from_utf8_lossy(&cut.stdout));
    assert_eq!(root.log(), "rust\n", "the cut is the Rust front's own answer, stamped rust (C-17), and the record before it (the frozen Python's, laid down) stamped nothing");
    assert!(cut_out.exists() && std::fs::metadata(&cut_out).unwrap().len() > 0, "the cut wrote a film");

    // 3. the sidecar names the Python's take as its source
    let sidecar = parse(&std::fs::read_to_string(root.p("artifacts/tour-square.mp4.json")).expect("the cut's sidecar `<out>.json`"));
    assert_eq!(path_of(&sidecar, &["derived_from", "take", "sha256"]).str(), take_sha, "the cut names the film Python wrote");
    assert_eq!(path_of(&sidecar, &["derived_from", "take", "bytes"]).as_usize(), take_bytes as usize);
    assert_eq!(path_of(&sidecar, &["derived_from", "take", "name"]).str(), "tour.mp4");
    assert!(!path_of(&sidecar, &["evidence"]).as_bool(), "a cut is never evidence");
    assert_eq!(
        path_of(&sidecar, &["source_span_check", "container_s"]),
        path_of(&python_sidecar, &["timeline", "clock", "span_check", "container_s"]),
        "the cut read the clock check of the Python sidecar"
    );
    let size = path_of(&sidecar, &["output_size"]).arr();
    assert!(size.len() == 2 && size[0] == size[1] && size[0].as_usize() > 0, "a 1:1 cut: {size:?}");
    // the film reads at the planned size, through the same box-tree reader the cut judges its own output with
    let info = iris_ritual::mp4::read(&cut_out.to_string_lossy());
    assert!(info.ok, "{:?}", info.error);
    assert_eq!((info.track_width, info.track_height), (Some(size[0].as_usize() as f64), Some(size[1].as_usize() as f64)), "the output is the planned size");
    // the cut's own browser is gone: no `iris-cut-` directory left in the private temporary directory
    let left: Vec<String> = std::fs::read_dir(root.p("tmp")).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with("iris-cut")).collect();
    assert!(left.is_empty(), "the cut left {left:?}");
}
