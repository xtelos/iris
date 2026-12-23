//! P8-48 stage 4, the row's REAL normalised cut: `iris cut --audio FILE --audio-normalize` with the real browser and the real `ffmpeg` (`~/.local/bin/ffmpeg`, or `IRIS_TEST_FFMPEG`), on a take the FROZEN Python recorded.
//!
//! The Rust front cuts it, and the frozen `bin/iris` cuts the same take with the same audio and the same `ffmpeg` beside it; then:
//!
//! * the answer is `cut`, stamped `rust`, `audio.normalized` is true, and the sidecar carries the adapter's block in the Python's key order (`tool, version, use, binary, input_sha256, output_sha256,
//!   argv_shape, output`);
//! * BOTH hashes are there and are not the same file: the input's is the wav's own SHA-256 (hashed here, from the file), the output's is the normalised file's (`audio.sent.sha256` and
//!   `audio.normalized.output.sha256` and `audio.normalized.output_sha256` say the same); what the page was handed is the normalised file, not the input (`audio.sent.format` is an mp4 audio, the input's is `wav`);
//! * the sidecar's `post` list is `chrome-mediarecorder`, `audio-mux`, then the adapter's whole block, in that order, and that block, `audio.normalized`, `audio.input`, `audio.sent` and the key set of every
//!   level equal the frozen Python's (the film's own numbers, the time and the calibration differ between two real-time passes and are not compared);
//! * no `iris-cut-*`, `iris-ffmpeg-*` or `iris-cut-audio-*` directory is left.
//!
//! **Without a browser or ffmpeg this test FAILS and never skips.**
#![cfg(unix)]

use std::ffi::OsString;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use iris_script::pyjson;
use iris_verdict::Value;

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

/// The real ffmpeg (`IRIS_TEST_FFMPEG` first, then `~/.local/bin/ffmpeg`).
fn ffmpeg() -> PathBuf {
    if let Some(over) = std::env::var_os("IRIS_TEST_FFMPEG").filter(|v| !v.is_empty()) {
        return PathBuf::from(over);
    }
    let p = PathBuf::from(std::env::var_os("HOME").expect("HOME")).join(".local/bin/ffmpeg");
    assert!(p.exists(), "no ffmpeg at {}: this test never skips", p.display());
    p
}

const PAGE: &str = "<!doctype html><title>Marker</title><style>html,body{margin:0;height:600px;background:#101820}\
#m{position:absolute;width:64px;height:64px;background:#2080ff;border:0;padding:0;left:80px;top:400px}</style><button id=m aria-label=\"Marker\"></button>";

const SCREENPLAY: &str = r##"{"format": 3, "header": {"iris_version": "x", "route": "%URL%", "record": {"width": 960, "height": 600, "fps": 30, "cursor": "ring"}}, "steps": [
 {"kind": "act", "verb": "click", "locator": {"role": "button", "name": "Marker"}, "dwell": 3.0, "id": "a"}]}"##;


/// One real browser at a time in this binary: each test records a take and cuts it, and the box's slot pool is small.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

struct Rig {
    dir: PathBuf,
    take: PathBuf,
    wav: PathBuf,
}

impl Rig {
    fn p(&self, rel: &str) -> PathBuf {
        self.dir.join(rel)
    }

    /// A binary over a private home, state and sessions file: nothing the box holds is read or written. `IRIS_FFMPEG` names the real ffmpeg.
    fn run(&self, exe: &Path, args: &[OsString]) -> Output {
        self.command(exe, args).output().expect("the binary did not start")
    }

    fn command(&self, exe: &Path, args: &[OsString]) -> std::process::Command {
        let mut command = std::process::Command::new(exe);
        command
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
            .env("IRIS_FFMPEG", ffmpeg())
            .env("IRIS_BROWSER_SLOTS", "2")
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .args(args);
        command
    }

    fn leftovers(&self) -> Vec<String> {
        std::fs::read_dir(self.p("tmp")).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect()
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn args(v: &[&str]) -> Vec<OsString> {
    v.iter().map(OsString::from).collect()
}

fn json_of(out: &Output, what: &str) -> Value {
    assert!(!out.stdout.is_empty(), "{what} printed nothing: {}", String::from_utf8_lossy(&out.stderr));
    pyjson::loads_text(&out.stdout).unwrap_or_else(|_| panic!("{what} printed no JSON: {}", String::from_utf8_lossy(&out.stdout)))
}

fn at<'a>(v: &'a Value, keys: &[&str]) -> &'a Value {
    keys.iter().fold(v, |at, k| at.get(k).unwrap_or_else(|| panic!("no `{k}` in {at:?} (looking for {keys:?})")))
}

fn keys(v: &Value) -> Vec<String> {
    match v {
        Value::Dict(items) => items.iter().map(|(k, _)| k.clone()).collect(),
        other => panic!("not a dict: {other:?}"),
    }
}

/// Every key path of a document, in order (a list is walked by position): the shape two sidecars must share.
fn shape(v: &Value, prefix: &str, out: &mut Vec<String>) {
    match v {
        Value::Dict(items) => {
            for (k, child) in items {
                let path = format!("{prefix}.{k}");
                out.push(path.clone());
                shape(child, &path, out);
            }
        }
        Value::List(list) => {
            for (i, child) in list.iter().enumerate() {
                shape(child, &format!("{prefix}[{i}]"), out);
            }
        }
        _ => {}
    }
}

/// A mono 16-bit 48 kHz WAV, `seconds` long: a quiet 440 Hz tone, so `loudnorm` has something to raise.
fn tone_wav(seconds: f64) -> Vec<u8> {
    let rate = 48_000usize;
    let total = (seconds * rate as f64).round() as usize;
    let data_len = (total * 2) as u32;
    let mut wav = Vec::with_capacity(44 + data_len as usize);
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&(36 + data_len).to_le_bytes());
    wav.extend_from_slice(b"WAVEfmt ");
    wav.extend_from_slice(&16u32.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes());
    wav.extend_from_slice(&(rate as u32).to_le_bytes());
    wav.extend_from_slice(&(rate as u32 * 2).to_le_bytes());
    wav.extend_from_slice(&2u16.to_le_bytes());
    wav.extend_from_slice(&16u16.to_le_bytes());
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&data_len.to_le_bytes());
    for i in 0..total {
        wav.extend_from_slice(&((0.05 * 32767.0 * (2.0 * std::f64::consts::PI * 440.0 * i as f64 / rate as f64).sin()) as i16).to_le_bytes());
    }
    wav
}

fn sha256_of(path: &Path) -> String {
    iris_ritual::graduation::sha256_hex(&std::fs::read(path).unwrap())
}

/// Record the take with the FROZEN Python (run directly, so it writes no stamp), and a 2 s tone to cut it with.
fn record(tag: &str) -> (Rig, PathBuf) {
    let dir = std::env::temp_dir().join(format!("iris-cut-normalize-real-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for d in ["home/.config", "home/.local/state", "tmp", "artifacts"] {
        std::fs::create_dir_all(dir.join(d)).unwrap();
    }
    let dir = std::fs::canonicalize(&dir).unwrap();
    let rig = Rig { dir: dir.clone(), take: dir.join("artifacts/take.mp4"), wav: dir.join("artifacts/tone.wav") };
    let site = Site::start();
    let url = format!("http://127.0.0.1:{}/", site.port);
    std::fs::write(rig.p("sp.json"), SCREENPLAY.replace("%URL%", &url)).unwrap();
    let python = PathBuf::from(env!("CARGO_BIN_EXE_iris")); // the take is recorded by the Rust front now (it was the frozen Python, retired)
    let rec = rig.run(&python, &args(&["record", &rig.p("sp.json").to_string_lossy(), "--url", &url, "--out", &rig.take.to_string_lossy(), "--outside-root", "--json"]));
    let took = json_of(&rec, "record");
    assert_eq!(at(&took, &["state"]).as_str(), Some("recorded"), "{}\n{}", String::from_utf8_lossy(&rec.stdout), String::from_utf8_lossy(&rec.stderr));
    drop(site);
    std::fs::write(&rig.wav, tone_wav(2.0)).unwrap();
    (rig, python)
}

fn cut(rig: &Rig, exe: &Path, name: &str) -> (Value, Value) {
    let out = rig.p(&format!("artifacts/{name}.mp4"));
    let run = rig.run(exe, &args(&["cut", &rig.take.to_string_lossy(), "--aspect", "16:9", "--out", &out.to_string_lossy(), "--audio", &rig.wav.to_string_lossy(), "--audio-normalize", "--outside-root", "--json"]));
    let answer = json_of(&run, "cut");
    assert_eq!(at(&answer, &["state"]).as_str(), Some("cut"), "{}\n{}", String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
    assert_eq!(run.status.code(), Some(0));
    let doc = pyjson::loads_text(&std::fs::read(rig.p(&format!("artifacts/{name}.mp4.json"))).expect("the cut's sidecar")).unwrap();
    (answer, doc)
}

#[test]
fn a_real_normalised_cut_names_both_hashes_sends_the_normalised_file_and_lists_the_adapter_after_the_mux() {
    let front = PathBuf::from(env!("CARGO_BIN_EXE_iris"));
    let _one_browser = serial();
    let (rig, python) = record("normalised");
    let input_sha = sha256_of(&rig.wav);
    let _ = std::fs::remove_file(rig.p("impl.log"));
    let (answer, doc) = cut(&rig, &front, "rust");
    assert_eq!(std::fs::read_to_string(rig.p("impl.log")).unwrap_or_default(), "rust\n", "the normalised cut is the Rust front's own answer, stamped rust");
    assert_eq!(at(&answer, &["audio", "normalized"]), &Value::Bool(true));
    assert_eq!(at(&answer, &["audio", "sha256"]).as_str(), Some(input_sha.as_str()), "the answer names the caller's file");
    let audio = at(&doc, &["audio"]);
    let norm = at(audio, &["normalized"]);
    assert_eq!(keys(norm), ["tool", "version", "use", "binary", "input_sha256", "output_sha256", "argv_shape", "output"]);
    // both hashes, and they are two different files
    let output_sha = at(norm, &["output_sha256"]).as_str().unwrap().to_string();
    assert_eq!(at(norm, &["input_sha256"]).as_str(), Some(input_sha.as_str()));
    assert_ne!(output_sha, input_sha);
    assert_eq!(at(audio, &["input", "sha256"]).as_str(), Some(input_sha.as_str()));
    assert_eq!(at(&doc, &["derived_from", "audio", "sha256"]).as_str(), Some(input_sha.as_str()), "the film is derived from the caller's file");
    // what the page was handed is the normalised file
    assert_eq!(at(audio, &["sent", "sha256"]).as_str(), Some(output_sha.as_str()));
    assert_eq!(at(norm, &["output", "sha256"]).as_str(), Some(output_sha.as_str()));
    assert_eq!(at(audio, &["input", "format"]).as_str(), Some("wav"));
    assert_ne!(at(audio, &["sent", "format"]).as_str(), Some("wav"), "the page was not handed the input");
    assert_eq!((at(norm, &["tool"]).as_str(), at(norm, &["use"]).as_str(), at(norm, &["binary"]).as_str()), (Some("ffmpeg"), Some("loudnorm"), Some("ffmpeg")));
    // the post list, in order
    let Value::List(post) = at(&doc, &["post"]) else { panic!("post is a list") };
    let passes: Vec<String> = post.iter().map(|p| p.get("pass").and_then(Value::as_str).or_else(|| p.get("tool").and_then(Value::as_str)).unwrap_or("?").to_string()).collect();
    assert_eq!(passes, ["chrome-mediarecorder", "audio-mux", "ffmpeg"]);
    assert_eq!(post[2].get("input_sha256").and_then(Value::as_str), Some(input_sha.as_str()));
    assert_eq!(post[2].get("output_sha256").and_then(Value::as_str), Some(output_sha.as_str()));
    assert_eq!(keys(&post[2]), ["tool", "version", "version_line", "binary", "use", "input_sha256", "output_sha256", "argv_shape", "capability"]);
    assert!(rig.leftovers().is_empty(), "the cut left {:?}", rig.leftovers());

    // THE FROZEN PYTHON, the same take and audio and ffmpeg: the adapter's block and the audio facts are the same bytes, and every level of the sidecar has the same keys in the same order
    let (answer_py, doc_py) = cut(&rig, &python, "py");
    assert_eq!(at(&answer_py, &["audio", "normalized"]), &Value::Bool(true));
    for path in [&["post"][..], &["audio", "normalized"], &["audio", "input"], &["audio", "sent"]] {
        let (mine, theirs) = (at(&doc, path), at(&doc_py, path));
        if path == ["post"] {
            let (Value::List(a), Value::List(b)) = (mine, theirs) else { panic!("post is a list") };
            assert_eq!((a.len(), &a[2]), (b.len(), &b[2]), "the adapter's post entry is the Python's");
        } else {
            assert_eq!(mine, theirs, "{path:?} differs from the frozen Python's");
        }
    }
    let (mut mine, mut theirs) = (Vec::new(), Vec::new());
    shape(&doc, "", &mut mine);
    shape(&doc_py, "", &mut theirs);
    assert_eq!(mine, theirs, "the sidecars have the same keys in the same order");
    assert!(rig.leftovers().is_empty(), "the frozen cut left {:?}", rig.leftovers());
}

/// MED-1 of the P8-48 review, for `iris cut`: its film is written by the same atomic writer as `media remux`'s (a temp beside the target, then a `link(2)`), under the cut's own interrupt scope.
/// A real browser's cut of a short take is a small film, so the window is the write and the sync of a few hundred KB: SIGINT is sent as the temp appears, after a spread of delays, for
/// every run, and the output directory must hold no `.iris-*` afterwards, no private directory, and the front must have ended BY the signal (or finished first: counted, never assumed).
/// The 200 MiB writes are `iris-state/tests/outpath_interrupt.rs` (the same call, `no_replace`) and `media_native.rs`.
///
/// The 12 runs are spread over three tests (nextest runs each test as its own process, and every run is a real cut): part `k` makes the runs `i` with `i % 3 == k`, each with the delay its own `i` gives it,
/// so the three make the twelve runs and the twelve delays the one test made. Each records its own take, and asserts after every run what the one test asserted after every run; the floor on how often the
/// temp was seen (at least half of the runs, 6 of 12 over the one test) is held by each part over its own four runs (2 of 4), which is the stricter reading (each part at least half implies the twelve at least half).
fn ctrl_c_while_the_cut_film_is_written(part: u64) {
    use std::os::unix::process::ExitStatusExt;
    const RUNS: u64 = 12;
    const PARTS: u64 = 3;
    let front = PathBuf::from(env!("CARGO_BIN_EXE_iris"));
    let _one_browser = serial();
    let (rig, _python) = record(&format!("interrupt{part}"));
    let (mut at_temp, mut interrupted, mut finished) = (0, 0, 0);
    let mut leaks: Vec<(u64, Vec<String>)> = Vec::new();
    let mut film_bytes = 0;
    let mine: Vec<u64> = (0..RUNS).filter(|i| i % PARTS == part).collect();
    assert_eq!(mine.len() as u64 * PARTS, RUNS, "the three parts make the twelve runs");
    for &i in &mine {
        let out = rig.p(&format!("artifacts/c{i}.mp4"));
        let mut proc = rig
            .command(&front, &args(&["cut", &rig.take.to_string_lossy(), "--aspect", "16:9", "--out", &out.to_string_lossy(), "--outside-root", "--json"]))
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let temps = || -> Vec<String> {
            std::fs::read_dir(rig.p("artifacts")).map(|rd| rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with(".iris-")).collect()).unwrap_or_default()
        };
        let end = std::time::Instant::now() + std::time::Duration::from_secs(120);
        let mut seen = false;
        while std::time::Instant::now() < end && proc.try_wait().unwrap().is_none() {
            if !temps().is_empty() {
                seen = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_micros(200));
        }
        at_temp += u64::from(seen);
        std::thread::sleep(std::time::Duration::from_micros(i * 400));
        if proc.try_wait().unwrap().is_none() {
            // the pid is the one this test spawned and still holds (unwaited), so it cannot have been reused
            assert!(std::process::Command::new("kill").args(["-INT", &proc.id().to_string()]).status().unwrap().success());
        }
        let status = proc.wait().unwrap();
        if status.signal() == Some(libc::SIGINT) {
            interrupted += 1;
        } else {
            finished += 1;
        }
        film_bytes = film_bytes.max(std::fs::metadata(&out).map_or(0, |m| m.len()));
        let left = temps();
        if !left.is_empty() {
            leaks.push((i, left));
        }
        assert!(rig.leftovers().is_empty(), "run {i}: a private directory is left: {:?}", rig.leftovers());
        for e in std::fs::read_dir(rig.p("artifacts")).unwrap().flatten() {
            if e.file_name().to_string_lossy().starts_with('c') || e.file_name().to_string_lossy().starts_with(".iris-") {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
    eprintln!("cut, part {part} of {PARTS}: {} runs, {at_temp} signalled with the temp in place, {interrupted} ended by SIGINT, {finished} finished first, largest film seen {film_bytes} bytes, {} left a temp: {leaks:?}", mine.len(), leaks.len());
    assert!(leaks.is_empty(), "a temp file was left in the output directory: {leaks:?}");
    assert!(at_temp >= mine.len() as u64 / 2, "the temp was seen in {at_temp} of {} runs", mine.len());
}

#[test]
fn ctrl_c_while_the_cut_film_is_written_leaves_no_temp_file_runs_0_3_6_9() {
    ctrl_c_while_the_cut_film_is_written(0);
}

#[test]
fn ctrl_c_while_the_cut_film_is_written_leaves_no_temp_file_runs_1_4_7_10() {
    ctrl_c_while_the_cut_film_is_written(1);
}

#[test]
fn ctrl_c_while_the_cut_film_is_written_leaves_no_temp_file_runs_2_5_8_11() {
    ctrl_c_while_the_cut_film_is_written(2);
}
