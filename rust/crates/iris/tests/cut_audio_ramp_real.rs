//! P8-47 stage 5, the row's Done-when for `iris cut --audio` and D-12: **a ramp cut applies its audio resync, and the A/V error measured against tone onsets in the decoded film is within the sidecar's
//! reported error; beside 16 busy processes the cut either meets the same check or says `applied: false` with a reason.**
//!
//! The oracle is a PICTURE and a SOUND, never the cut's own arithmetic (the method of `tests/test_cut_ramp_real.py`). The fixture page grows a green bar at 25 CSS pixels per page second from the moment
//! it loads, so a decoded frame says how much page time it shows; a tone (a 20 ms burst at 2 kHz) is laid every 0.73 take seconds in a WAV; the take (two 5 s `ramp` pauses between clicks) is recorded
//! by the FROZEN Python (`bin/iris record`, run directly), and cut by the Rust front with `--audio`. A tone's offset from the picture is the output second its onset sounds at, less the output second the
//! cut's own bar shows the take second it was laid at (a local fit of the take's bar and of the cut's bar, so no flash edge is involved). The audio is moved after a ramp "to the place against the picture
//! it had BEFORE the ramp", so the error of a re-alignment is the shift of the offsets across the ramp: the first four clear tones after it against the last four clear tones before it. ffmpeg is a
//! TEST-ONLY decoder child (`~/.local/bin/ffmpeg`); iris encodes and muxes nothing with it.
//!
//! ONE take is recorded by the Rust front (about 35 real seconds) and cut three times, in one test, `one_recorded_take_is_cut_with_audio_on_a_quiet_box_beside_16_busy_processes_and_under_a_late_load`
//! (nextest runs every test as its own process, so three tests could not share a take: each recorded its own, and the recording was a third of the binary's real time). The three always all run, in this
//! order, and the test fails naming each that failed:
//!
//! * the QUIET-BOX cut asserts both ramps applied (a cut that marked every resync not applied FAILS it), that each shift is within the sidecar's `ramp_resync_error_s` (reported >= measured), and that no
//!   iris-cut directory or process is left;
//! * the LOADED cut starts 16 busy processes INSIDE the test (the wrapper refuses to start at high CPU pressure), each ended by its recorded handle, and asks each ramp: `applied` and within the reported
//!   error, or not applied with a reason in `why`;
//! * the LATE-LOAD cut (review round 1 of P8-47, the second move and the audio clock after a move) starts the 16 busy processes about 1.5 s after the FIRST ramp ends, read live from the cut's own `cut AT / TOTAL s`
//!   lines on stderr, so the load arrives in the second the pass holds the audio after its first move and a re-alignment made on a quiet window meets a box that is no longer quiet: each ramp is `applied` and
//!   within the reported error, or the reported error is null (a term it needs was not measured), or the ramp is not applied with a reason in `why`;
//! * `a_reported_error_that_understates_the_measured_one_fails` holds the comparison itself: a planted sidecar that reports 3 ms against a measured 12 ms is refused.
//!
//! The record's own stamp (`rust`) is read once, right after the record, and each cut's own stamp after that cut.
//!
//! **Without a browser or ffmpeg these tests FAIL and never skip.**
#![cfg(unix)]

use std::ffi::OsString;
use std::io::{BufRead, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use iris_script::pyjson;
use iris_verdict::Value;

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

/// The test-only decoder (`IRIS_TEST_FFMPEG` first, then `~/.local/bin/ffmpeg`).
fn ffmpeg() -> PathBuf {
    if let Some(over) = std::env::var_os("IRIS_TEST_FFMPEG").filter(|v| !v.is_empty()) {
        return PathBuf::from(over);
    }
    let p = PathBuf::from(std::env::var_os("HOME").expect("HOME")).join(".local/bin/ffmpeg");
    assert!(p.exists(), "no ffmpeg at {}: this test never skips", p.display());
    p
}

/// The clock page: a bar that grows at 25 CSS pixels per page second from load, and a button the screenplay clicks.
const PAGE: &str = "<!doctype html><title>Clock</title>\
<style>html,body{margin:0;height:600px;overflow:hidden;background:#101820}\
#bar{position:absolute;left:0;top:250px;height:60px;width:0;background:#00ff00}\
#m{position:absolute;width:64px;height:64px;background:#2080ff;border:0;padding:0;left:80px;top:400px}</style>\
<div id=bar></div><button id=m aria-label=\"Marker\"></button>\
<script>var t0=performance.now(),b=document.getElementById('bar');\
(function tick(){b.style.width=Math.min(960,(performance.now()-t0)*0.025)+'px';requestAnimationFrame(tick);})();</script>";

const BAR_H: f64 = 60.0;
const PX_PER_S: f64 = 50.0;
/// The bar is 25 px per second, so the decode's `count / BAR_H / PX_PER_S` is half the page seconds.
const BAR_SCALE: f64 = 2.0;
const TONE_FIRST_S: f64 = 1.3;
const TONE_EVERY_S: f64 = 0.73;
/// A tone's offset is read from a local fit over +-1 s of output, so it must be clear of a ramp's edges by more than that; after a ramp's end the audio is re-aligned 1.4 s on (and 1 s later again where the
/// picture's pacing stepped), so the tones read there are the ones clear of the first re-alignment too.
const CLEAR_BEFORE_S: f64 = 1.3;
const CLEAR_AFTER_S: f64 = 1.8;
const SAMPLE_RATE: usize = 48_000;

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

/// 16 busy processes, each a child this test spawned and ends by its own handle.
struct Burners(Vec<Child>);

impl Burners {
    fn start(n: usize) -> Burners {
        Burners((0..n).map(|_| Command::new("sh").args(["-c", "while :; do :; done"]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("a busy process")).collect())
    }
}

impl Drop for Burners {
    fn drop(&mut self) {
        for c in &mut self.0 {
            let _ = c.kill();
        }
        for c in &mut self.0 {
            let _ = c.wait();
        }
    }
}

struct Rig {
    dir: PathBuf,
    take: PathBuf,
    wav: PathBuf,
    tones: Vec<f64>,
}

impl Rig {
    fn p(&self, rel: &str) -> PathBuf {
        self.dir.join(rel)
    }

    /// The front, in place, over a private home, state and sessions file: nothing the box holds is read or written.
    fn command(&self, exe: &Path, args: &[OsString]) -> Command {
        let mut command = Command::new(exe);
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
            .env("IRIS_BROWSER_SLOTS", "2")
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .args(args);
        command
    }

    fn run(&self, exe: &Path, args: &[OsString]) -> Output {
        self.command(exe, args).output().expect("the front did not start")
    }

    /// The front, with its stderr read AS IT IS WRITTEN: `watch` is told the take second of each `cut AT / TOTAL s` line (the progress the pass reports, at most one a second).
    fn run_watching(&self, exe: &Path, args: &[OsString], watch: &mut dyn FnMut(f64)) -> Output {
        let mut child = self.command(exe, args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().expect("the front did not start");
        let mut stdout = child.stdout.take().expect("a piped stdout");
        let drain = std::thread::spawn(move || {
            let mut bytes = Vec::new();
            let _ = stdout.read_to_end(&mut bytes);
            bytes
        });
        let mut stderr = Vec::new();
        for line in std::io::BufReader::new(child.stderr.take().expect("a piped stderr")).split(b'\n').map_while(Result::ok) {
            let text = String::from_utf8_lossy(&line).into_owned();
            if let Some(at) = text.strip_prefix("cut ").and_then(|rest| rest.split(" / ").next()).and_then(|x| x.trim().parse::<f64>().ok()) {
                watch(at);
            }
            stderr.extend_from_slice(&line);
            stderr.push(b'\n');
        }
        let status = child.wait().expect("the front was waited for");
        Output { status, stdout: drain.join().expect("stdout was drained"), stderr }
    }

    fn leftovers(&self) -> Vec<String> {
        std::fs::read_dir(self.p("tmp")).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with("iris-cut")).collect()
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

fn num(v: &Value) -> Option<f64> {
    match v {
        Value::Int(i) => Some(*i as f64),
        Value::Float(f) => Some(*f),
        _ => None,
    }
}

fn list(v: &Value) -> &[Value] {
    match v {
        Value::List(l) => l,
        other => panic!("not a list: {other:?}"),
    }
}

/// A mono 16-bit WAV with a 20 ms 2 kHz burst at each of `times`, `seconds` long.
fn click_wav(times: &[f64], seconds: f64) -> Vec<u8> {
    let total = (seconds * SAMPLE_RATE as f64).round() as usize;
    let mut samples = vec![0i16; total];
    for t in times {
        let s = (t * SAMPLE_RATE as f64).round() as usize;
        for i in 0..(0.020 * SAMPLE_RATE as f64) as usize {
            if s + i < total {
                samples[s + i] = (0.8 * 32767.0 * (2.0 * std::f64::consts::PI * 2000.0 * i as f64 / SAMPLE_RATE as f64).sin()) as i16;
            }
        }
    }
    let data_len = (samples.len() * 2) as u32;
    let mut wav = Vec::with_capacity(44 + data_len as usize);
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&(36 + data_len).to_le_bytes());
    wav.extend_from_slice(b"WAVEfmt ");
    wav.extend_from_slice(&16u32.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes()); // PCM
    wav.extend_from_slice(&1u16.to_le_bytes()); // mono
    wav.extend_from_slice(&(SAMPLE_RATE as u32).to_le_bytes());
    wav.extend_from_slice(&(SAMPLE_RATE as u32 * 2).to_le_bytes());
    wav.extend_from_slice(&2u16.to_le_bytes());
    wav.extend_from_slice(&16u16.to_le_bytes());
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&data_len.to_le_bytes());
    for s in samples {
        wav.extend_from_slice(&s.to_le_bytes());
    }
    wav
}

const SCREENPLAY: &str = r##"{"format": 3, "header": {"iris_version": "x", "route": "%URL%", "record": {"width": 960, "height": 600, "fps": 30, "cursor": "ring"}}, "steps": [
 {"kind": "act", "verb": "click", "locator": {"role": "button", "name": "Marker"}, "dwell": 5.5, "id": "a"},
 {"kind": "pause", "seconds": 5.0, "id": "w1", "ramp": true},
 {"kind": "act", "verb": "click", "locator": {"role": "button", "name": "Marker"}, "dwell": 7.5, "id": "b"},
 {"kind": "pause", "seconds": 5.0, "id": "w2", "ramp": true},
 {"kind": "act", "verb": "click", "locator": {"role": "button", "name": "Marker"}, "dwell": 7.5, "id": "c"}]}"##;

/// Record the take with the FROZEN Python (run directly, so it writes no stamp), and lay a tone every 0.73 take seconds in a WAV that ends a second before the film does.
fn record(name: &str) -> Rig {
    let dir = std::env::temp_dir().join(format!("iris-cut-audio-ramp-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for d in ["home/.config", "home/.local/state", "tmp", "artifacts"] {
        std::fs::create_dir_all(dir.join(d)).unwrap();
    }
    let dir = std::fs::canonicalize(&dir).unwrap();
    let mut rig0 = Rig { dir: dir.clone(), take: dir.join("artifacts/take.mp4"), wav: dir.join("artifacts/tones.wav"), tones: Vec::new() };
    let site = Site::start();
    let url = format!("http://127.0.0.1:{}/", site.port);
    std::fs::write(rig0.p("sp.json"), SCREENPLAY.replace("%URL%", &url)).unwrap();
    let python = PathBuf::from(env!("CARGO_BIN_EXE_iris")); // the take is recorded by the Rust front now (it was the frozen Python, retired)
    let rec = rig0.run(&python, &args(&["record", &rig0.p("sp.json").to_string_lossy(), "--url", &url, "--out", &rig0.take.to_string_lossy(), "--outside-root", "--json"]));
    let took = json_of(&rec, "record");
    assert_eq!(at(&took, &["state"]).as_str(), Some("recorded"), "{}\n{}", String::from_utf8_lossy(&rec.stdout), String::from_utf8_lossy(&rec.stderr));
    drop(site);
    // the take was recorded by the Rust front (the frozen Python it was recorded by is retired): its stamp is `rust`, read once here and cleared so that each cut of this take reads its own
    assert_eq!(std::fs::read_to_string(rig0.p("impl.log")).unwrap_or_default(), "rust\n", "the record is the Rust front's own answer, stamped rust");
    let _ = std::fs::remove_file(rig0.p("impl.log"));
    let side = pyjson::loads_text(&std::fs::read(rig0.p("artifacts/take.mp4.json")).unwrap()).unwrap();
    let film = num(at(&side, &["timeline", "film", "seconds"])).expect("the film's length");
    let mut tones = Vec::new();
    let mut k = 0.0;
    while TONE_FIRST_S + TONE_EVERY_S * k < film - 1.6 {
        tones.push(((TONE_FIRST_S + TONE_EVERY_S * k) * 1000.0).round() / 1000.0);
        k += 1.0;
    }
    std::fs::write(&rig0.wav, click_wav(&tones, film - 1.0)).unwrap();
    rig0.tones = tones;
    rig0
}

/// The pixels of an RGB24 frame that are green (`r < 80 && g > 200 && b < 80`), counted by index: the same predicate the iterator form (`chunks_exact(3).filter(..).count()`) had, in a loop a debug build
/// (this test binary is one) runs several times faster, which is most of the time `decode_bar` spends over the thousand frames of a take.
fn green_pixels(frame: &[u8]) -> usize {
    let (mut green, mut at) = (0, 0);
    while at + 2 < frame.len() {
        if frame[at + 1] > 200 && frame[at] < 80 && frame[at + 2] < 80 {
            green += 1;
        }
        at += 3;
    }
    green
}

/// `(pts seconds, page seconds)` of every frame of `film`: the green bar's width over its rate, from the decoded pixels.
fn decode_bar(film: &Path) -> Vec<(f64, f64)> {
    let info = iris_ritual::mp4::read(&film.to_string_lossy());
    assert!(info.ok, "{:?}", info.error);
    let (w, h) = (info.track_width.unwrap() as usize, info.track_height.unwrap() as usize);
    let step = w * h * 3;
    let err = std::env::temp_dir().join(format!("iris-cut-audio-ramp-ff-{}-{}.log", std::process::id(), film.file_name().unwrap().to_string_lossy()));
    let errf = std::fs::File::create(&err).unwrap();
    let mut child = Command::new(ffmpeg())
        .args(["-v", "info", "-nostdin", "-i"])
        .arg(film)
        .args(["-vsync", "passthrough", "-vf", "showinfo", "-f", "rawvideo", "-pix_fmt", "rgb24", "-"])
        .stdout(Stdio::piped())
        .stderr(Stdio::from(errf))
        .spawn()
        .expect("ffmpeg starts");
    let mut out = child.stdout.take().unwrap();
    let mut rows: Vec<f64> = Vec::new();
    let mut frame = vec![0u8; step];
    loop {
        let mut got = 0;
        while got < step {
            match out.read(&mut frame[got..]) {
                Ok(0) => break,
                Ok(n) => got += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => panic!("reading ffmpeg: {e}"),
            }
        }
        if got < step {
            break;
        }
        rows.push(green_pixels(&frame) as f64 / BAR_H / PX_PER_S);
    }
    let status = child.wait().unwrap();
    assert!(status.success(), "ffmpeg could not decode {}", film.display());
    let log = std::fs::read_to_string(&err).unwrap();
    let _ = std::fs::remove_file(&err);
    let pts: Vec<f64> = log.split("pts_time:").skip(1).filter_map(|rest| rest.split_whitespace().next().and_then(|x| x.parse::<f64>().ok())).collect();
    assert!(pts.len() >= rows.len() && !rows.is_empty(), "{} timestamps for {} frames", pts.len(), rows.len());
    rows.iter().enumerate().map(|(i, v)| (pts[i], *v)).collect()
}

/// `[seconds]` of each tone burst's first sample past 10% of full scale in `film`'s AUDIO track, the stream's own start time added.
fn tone_onsets(film: &Path) -> Vec<f64> {
    let probe = Command::new(ffmpeg()).args(["-hide_banner", "-i"]).arg(film).output().expect("ffmpeg starts");
    let info = String::from_utf8_lossy(&probe.stderr).into_owned();
    assert!(info.contains("Audio:"), "the cut has no audio track:\n{info}");
    let start = info.split("start: ").nth(1).and_then(|r| r.split(|c: char| c == ',' || c.is_whitespace()).next()).and_then(|x| x.parse::<f64>().ok()).unwrap_or(0.0);
    let raw = Command::new(ffmpeg())
        .args(["-v", "error", "-nostdin", "-i"])
        .arg(film)
        .args(["-vn", "-map", "0:a:0", "-ac", "1", "-ar", "48000", "-f", "s16le", "-"])
        .output()
        .expect("ffmpeg starts");
    assert!(raw.status.success(), "ffmpeg could not decode the audio");
    let (thr, gap) = (3277i32, (0.4 * SAMPLE_RATE as f64) as i64);
    let mut on = Vec::new();
    let mut last = -1_000_000_000i64;
    for (i, pair) in raw.stdout.chunks_exact(2).enumerate() {
        let v = i32::from(i16::from_le_bytes([pair[0], pair[1]]));
        if v > thr || v < -thr {
            if i as i64 - last > gap {
                on.push(start + i as f64 / SAMPLE_RATE as f64);
            }
            last = i as i64;
        }
    }
    on
}

/// `(slope, intercept)` of page seconds against pts over the frames in `[lo, hi]`, least squares.
fn fit_line(rows: &[(f64, f64)], lo: f64, hi: f64) -> Option<(f64, f64)> {
    let pts: Vec<(f64, f64)> = rows.iter().filter(|(p, _)| lo <= *p && *p <= hi).map(|(p, v)| (*p, v * BAR_SCALE)).collect();
    if pts.len() < 8 {
        return None;
    }
    let n = pts.len() as f64;
    let (mx, my) = (pts.iter().map(|p| p.0).sum::<f64>() / n, pts.iter().map(|p| p.1).sum::<f64>() / n);
    let den: f64 = pts.iter().map(|p| (p.0 - mx).powi(2)).sum();
    if den <= 0.0 {
        return None;
    }
    let a = pts.iter().map(|p| (p.0 - mx) * (p.1 - my)).sum::<f64>() / den;
    Some((a, my - a * mx))
}

/// What a consumer that holds ONLY the sidecar does with a take second: the segment that holds it, then that segment's own speed.
fn to_output(doc: &Value, t: f64) -> Option<f64> {
    for span in list(at(doc, &["output_clock", "spans"])) {
        let segs: Vec<Value> = match span.get("segments") {
            Some(Value::List(l)) if !l.is_empty() => l.clone(),
            _ => {
                let mut s = span.clone();
                s.insert("speed", Value::Float(1.0));
                vec![s]
            }
        };
        for g in &segs {
            let (Some(out0), Some(t0), Some(t1), Some(speed)) = (g.get("out_t0").and_then(num), g.get("t0").and_then(num), g.get("t1").and_then(num), g.get("speed").and_then(num)) else { continue };
            if t0 <= t && t <= t1 {
                return Some(out0 + (t - t0) / speed);
            }
        }
    }
    None
}

/// What the cut was measured to do to the audio against the picture across each of its two ramps (seconds, positive: the tone is later against the picture after the ramp than before it).
struct Measured {
    shifts: [f64; 2],
    groups: [Vec<f64>; 3],
}

/// The tones read before, between and after the ramps, and the shift across EACH ramp where the two groups it compares could be read (`Err` names the group that could not).
struct PerRamp {
    shifts: [Result<f64, String>; 2],
    groups: [Vec<f64>; 3],
}

/// `measure`, ramp by ramp: a ramp's shift needs the tones on both sides of it and nothing else, so a box that starves the tones after the LAST ramp does not hide the shift across the first.
fn measure_each(rig: &Rig, film: &Path, doc: &Value, take_rows: &[(f64, f64)]) -> PerRamp {
    let cut_rows = decode_bar(film);
    let tones = tone_onsets(film);
    let edges: Vec<(f64, f64)> = list(at(doc, &["ramps"])).iter().map(|r| (num(at(r, &["out_t0"])).unwrap(), num(at(r, &["out_t1"])).unwrap())).collect();
    assert_eq!(edges.len(), 2, "two ramps were cut");
    let clear = |o: f64| edges.iter().all(|(o0, o1)| o <= o0 - CLEAR_BEFORE_S || o >= o1 + CLEAR_AFTER_S);
    let mut groups: [Vec<f64>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    for t in &rig.tones {
        let Some(o) = to_output(doc, *t) else { continue };
        if !clear(o) {
            continue;
        }
        let Some(on) = tones.iter().copied().filter(|x| (x - o).abs() <= 0.25).min_by(|a, b| (a - o).abs().total_cmp(&(b - o).abs())) else { continue };
        let (Some(take), Some(cut)) = (fit_line(take_rows, t - 1.0, t + 1.0), fit_line(&cut_rows, on - 1.0, on + 1.0)) else { continue };
        let seen_at = (take.0 * t + take.1 - cut.1) / cut.0;
        let key = if o < edges[0].0 { 0 } else if o < edges[1].0 { 1 } else { 2 };
        groups[key].push(on - seen_at);
    }
    let mean = |xs: &[f64]| xs.iter().sum::<f64>() / xs.len() as f64;
    let across = |before: usize, after: usize| -> Result<f64, String> {
        for (g, name) in [(before, ["pre", "mid", "post"][before]), (after, ["pre", "mid", "post"][after])] {
            if groups[g].len() < 4 {
                return Err(format!("{name}: only {} tones could be read", groups[g].len()));
            }
        }
        Ok(mean(&groups[after][..4]) - mean(&groups[before][groups[before].len() - 4..]))
    };
    let shifts = [across(0, 1), across(1, 2)];
    PerRamp { shifts, groups }
}

fn measure(rig: &Rig, film: &Path, doc: &Value, take_rows: &[(f64, f64)]) -> Result<Measured, String> {
    let each = measure_each(rig, film, doc, take_rows);
    for (name, g) in ["pre", "mid", "post"].iter().zip(&each.groups) {
        if g.len() < 4 {
            return Err(format!("{name}: only {} tones could be read", g.len()));
        }
    }
    let [first, second] = each.shifts;
    Ok(Measured { shifts: [first?, second?], groups: each.groups })
}

/// Is a reported error an upper bound on a measured shift? `Err` names which one it understated.
fn error_covers(reported: f64, shifts: &[f64]) -> Result<(), String> {
    for (i, s) in shifts.iter().enumerate() {
        if reported < s.abs() {
            return Err(format!("the sidecar reports {:.1} ms and the shift measured across ramp {} is {:.1} ms: the report understates the error", reported * 1000.0, i + 1, s.abs() * 1000.0));
        }
    }
    Ok(())
}

struct Cut {
    doc: Value,
    answer: Value,
    out: PathBuf,
}

fn cut(rig: &Rig, front: &Path, name: &str) -> Cut {
    cut_watching(rig, front, name, &mut |_| {})
}

/// `cut`, with `watch` told the take second of each progress line as the pass writes it.
fn cut_watching(rig: &Rig, front: &Path, name: &str, watch: &mut dyn FnMut(f64)) -> Cut {
    let out = rig.p(&format!("artifacts/{name}.mp4"));
    let run = rig.run_watching(front, &args(&["cut", &rig.take.to_string_lossy(), "--aspect", "16:9", "--out", &out.to_string_lossy(), "--audio", &rig.wav.to_string_lossy(), "--outside-root", "--json"]), watch);
    let answer = json_of(&run, "cut");
    assert_eq!(at(&answer, &["state"]).as_str(), Some("cut"), "{}\n{}", String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
    assert_eq!(run.status.code(), Some(0));
    // the take's own stamp was read and removed right after it was recorded (`record`), so the log holds this cut's stamp and no other: it is removed again here, for the next cut of the same take
    assert_eq!(std::fs::read_to_string(rig.p("impl.log")).unwrap_or_default(), "rust\n", "the cut with audio is the Rust front's own answer, stamped rust");
    let _ = std::fs::remove_file(rig.p("impl.log"));
    let doc = pyjson::loads_text(&std::fs::read(rig.p(&format!("artifacts/{name}.mp4.json"))).expect("the cut's sidecar")).unwrap();
    Cut { doc, answer, out }
}

fn row_summary(rows: &[Value]) -> String {
    rows.iter()
        .map(|r| format!("applied={:?} passes={:?} target_lag={:?} jitter={:?} held={:?} correction={:?} why={:?}", r.get("applied"), r.get("passes"), r.get("target_lag_s"), r.get("window_jitter_s"), r.get("held_error_s"), r.get("correction_s"), r.get("why")))
        .collect::<Vec<_>>()
        .join("\n    ")
}

fn on_a_quiet_box_a_ramp_cut_applies_its_resync_and_the_measured_error_is_within_the_reported_one(rig: &Rig, front: &Path, take_rows: &[(f64, f64)]) {
    let c = cut(rig, front, "quiet");
    let audio = at(&c.doc, &["audio"]);
    assert_eq!(at(audio, &["audio_muted_over_ramps"]).as_bool_value(), Some(true));
    let rows = list(at(audio, &["ramp_resyncs"]));
    assert_eq!(rows.len(), 2, "one re-alignment per ramp end: {rows:?}");
    let reported = num(at(audio, &["ramp_resync_error_s"]));
    // what the product claimed is printed BEFORE the measurement, so a red that cannot read its tones still shows the rows and the bound the cut wrote (nothing asserted moved)
    eprintln!("\n[P8-47 s5] quiet: the cut claims ramp_resync_error_s {:?} ms; load average {}; rows before measuring:\n    {}", reported.map(|r| r * 1000.0), std::fs::read_to_string("/proc/loadavg").unwrap_or_default().trim(), row_summary(rows));
    let m = measure(rig, &c.out, &c.doc, take_rows).unwrap_or_else(|why| panic!("on a quiet box the tones can be read: {why}\nthe product's own rows (ramp_resync_error_s {:?} ms):\n    {}", reported.map(|r| r * 1000.0), row_summary(rows)));
    eprintln!(
        "\n[P8-47 s5] quiet: reported ramp_resync_error_s {:?} ms; measured shift at ramp 1 {:.1} ms, at ramp 2 {:.1} ms; offsets (ms) pre {:?} mid {:?} post {:?}; load average {}\n    {}",
        reported.map(|r| r * 1000.0),
        m.shifts[0] * 1000.0,
        m.shifts[1] * 1000.0,
        m.groups[0].iter().map(|x| (x * 1000.0).round()).collect::<Vec<_>>(),
        m.groups[1].iter().map(|x| (x * 1000.0).round()).collect::<Vec<_>>(),
        m.groups[2].iter().map(|x| (x * 1000.0).round()).collect::<Vec<_>>(),
        std::fs::read_to_string("/proc/loadavg").unwrap_or_default().trim(),
        row_summary(rows)
    );
    // a cut that marked every resync not applied would fail here: on a quiet box the audio IS moved
    for (i, r) in rows.iter().enumerate() {
        assert_eq!(at(r, &["applied"]).as_bool_value(), Some(true), "ramp {} was not re-aligned on a quiet box: {r:?}", i + 1);
        assert_eq!(at(r, &["target"]).as_str(), Some("pre-ramp"), "{r:?}");
        assert_eq!(at(r, &["why"]), &Value::Null, "{r:?}");
    }
    let reported = reported.expect("an applied cut reports its error as a number");
    if let Err(why) = error_covers(reported, &m.shifts) {
        panic!("{why}\nthe product's own rows:\n    {}", row_summary(rows));
    }
    assert_eq!(at(&c.answer, &["audio", "source"]).as_str(), at(audio, &["source"]).as_str());
    assert!(rig.leftovers().is_empty(), "the cut left {:?}", rig.leftovers());
}

fn beside_16_busy_processes_every_ramp_is_within_its_reported_error_or_not_applied_with_a_reason(rig: &Rig, front: &Path, take_rows: &[(f64, f64)]) {
    // the burners start HERE, after the take, and end with this scope (each by its own handle)
    let c = {
        let _burners = Burners::start(16);
        cut(rig, front, "loaded")
    };
    let audio = at(&c.doc, &["audio"]);
    let rows = list(at(audio, &["ramp_resyncs"]));
    assert_eq!(rows.len(), 2, "{rows:?}");
    let reported = num(at(audio, &["ramp_resync_error_s"]));
    eprintln!("\n[P8-47 s5] loaded: reported {:?} ms; load average {}\n    {}", reported.map(|r| r * 1000.0), std::fs::read_to_string("/proc/loadavg").unwrap_or_default().trim(), row_summary(rows));
    let applied: Vec<usize> = (0..rows.len()).filter(|i| at(&rows[*i], &["applied"]).as_bool_value() == Some(true)).collect();
    for (i, r) in rows.iter().enumerate() {
        if !applied.contains(&i) {
            let why = at(r, &["why"]).as_str().unwrap_or("");
            assert!(!why.is_empty(), "ramp {} is not applied and says nothing why: {r:?}", i + 1);
        }
    }
    // the measurement is made best-effort (beside 16 busy processes the tones themselves can drift out of reach); a re-alignment that WAS made must be measurable and covered by the report
    let measured = measure(rig, &c.out, &c.doc, take_rows);
    match &measured {
        Ok(m) => eprintln!("[P8-47 s5] loaded: measured shift at ramp 1 {:.1} ms, at ramp 2 {:.1} ms", m.shifts[0] * 1000.0, m.shifts[1] * 1000.0),
        Err(why) => eprintln!("[P8-47 s5] loaded: nothing measurable ({why})"),
    }
    if !applied.is_empty() {
        let m = measured.unwrap_or_else(|why| panic!("a re-alignment was made beside 16 busy processes and its error cannot be read: {why}"));
        let reported = reported.expect("an applied re-alignment is reported, or the bound is unknown and the field is null");
        let shifts: Vec<f64> = applied.iter().map(|i| m.shifts[*i]).collect();
        if let Err(why) = error_covers(reported, &shifts) {
            panic!("{why}\nthe product's own rows:\n    {}", row_summary(rows));
        }
    }
    assert!(rig.leftovers().is_empty(), "the cut left {:?}", rig.leftovers());
}

/// The take second the first ramp's pause (`w1`) ends at, from the take's own sidecar.
fn first_ramp_end(rig: &Rig) -> f64 {
    let side = pyjson::loads_text(&std::fs::read(rig.p("artifacts/take.mp4.json")).unwrap()).unwrap();
    let step = list(at(&side, &["timeline", "steps"])).iter().find(|s| s.get("id").and_then(Value::as_str) == Some("w1")).expect("the take's pause step w1");
    num(at(step, &["end"])).expect("the pause's end")
}

/// The take second, after the first ramp's end, the load is started at: the page reads its first window 0.6 to 1.4 s after the ramp and then holds the audio for a second (1.4 to 2.4 s), and the load must land in
/// that held second, after the move has been made on a quiet window. A progress line is printed at most once a second and its time is the take's at that line, so the test takes the first line past 0.3 s after the ramp
/// (the take is back at its own speed, so the take's clock and the wall's run together from there) and waits out the rest of this figure before it starts the burners.
const LATE_LOAD_AFTER_RAMP_S: f64 = 1.5;
const LATE_LOAD_FIRST_LINE_S: f64 = 0.3;

fn load_that_starts_after_the_first_move_is_covered_by_the_reported_error_or_the_error_is_null_or_the_ramp_is_not_applied(rig: &Rig, front: &Path, take_rows: &[(f64, f64)]) {
    let ramp_end = first_ramp_end(rig);
    let mut burners: Option<Burners> = None;
    let mut started_at: Option<(f64, f64, String)> = None;
    let c = cut_watching(rig, front, "late", &mut |at| {
        if burners.is_none() && at >= ramp_end + LATE_LOAD_FIRST_LINE_S {
            let wait = (ramp_end + LATE_LOAD_AFTER_RAMP_S - at).max(0.0);
            std::thread::sleep(std::time::Duration::from_secs_f64(wait));
            started_at = Some((at, wait, std::fs::read_to_string("/proc/loadavg").unwrap_or_default().trim().to_string()));
            burners = Some(Burners::start(16));
        }
    });
    let load_started = burners.is_some();
    drop(burners);
    let audio = at(&c.doc, &["audio"]);
    let rows = list(at(audio, &["ramp_resyncs"]));
    assert_eq!(rows.len(), 2, "{rows:?}");
    let reported = num(at(audio, &["ramp_resync_error_s"]));
    eprintln!(
        "\n[P8-47 s5] late load: ramp 1 ended at take second {ramp_end:.2}, burners started {:?} (line at take second, then waited s, load average before them); reported {:?} ms; load average after {}\n    {}",
        started_at,
        reported.map(|r| r * 1000.0),
        std::fs::read_to_string("/proc/loadavg").unwrap_or_default().trim(),
        row_summary(rows)
    );
    assert!(load_started, "the pass never reported reaching {:.1} s of the take, so the load was never started and nothing was tested", ramp_end + LATE_LOAD_FIRST_LINE_S);
    let applied: Vec<usize> = (0..rows.len()).filter(|i| at(&rows[*i], &["applied"]).as_bool_value() == Some(true)).collect();
    for (i, r) in rows.iter().enumerate() {
        if !applied.contains(&i) {
            let why = at(r, &["why"]).as_str().unwrap_or("");
            assert!(!why.is_empty(), "ramp {} is not applied and says nothing why: {r:?}", i + 1);
        }
    }
    let measured = measure_each(rig, &c.out, &c.doc, take_rows);
    let show = |r: &Result<f64, String>| r.as_ref().map_or_else(|why| format!("not measurable ({why})"), |s| format!("{:.1} ms", s * 1000.0));
    eprintln!("[P8-47 s5] late load: measured shift at ramp 1 {}, at ramp 2 {}", show(&measured.shifts[0]), show(&measured.shifts[1]));
    // a null bound claims nothing; a number is checked against the measured shift of EVERY applied ramp (the field is the worst row, so each applied row is within it); a ramp that is not applied is not asked
    if let (false, Some(reported)) = (applied.is_empty(), reported) {
        let shifts: Vec<f64> = applied
            .iter()
            .map(|i| measured.shifts[*i].clone().unwrap_or_else(|why| panic!("a bound of {:.1} ms was reported and ramp {} was re-aligned, but its shift cannot be read back: {why}", reported * 1000.0, i + 1)))
            .collect();
        if let Err(why) = error_covers(reported, &shifts) {
            panic!("{why}\nthe product's own rows:\n    {}", row_summary(rows));
        }
    }
    assert!(rig.leftovers().is_empty(), "the cut left {:?}", rig.leftovers());
}

/// The three real cuts of ONE take. The take (two 5 s `ramp` pauses between clicks, about 35 real seconds) is recorded once by the Rust front, its picture is decoded once, and the same take is cut
/// three times: on a quiet box, beside 16 busy processes, and with a load that starts a second after the first ramp's end. nextest runs every test as its own process, so three tests could not share the
/// take (each recorded its own, which was a third of the binary's real time each); one test runs the three in order and every assertion each of them made is still made against the real recorder's output.
/// The three always all run, even when one fails (a flake of the quiet cut must not hide what the loaded ones say), and the test fails naming each that did.
#[test]
fn one_recorded_take_is_cut_with_audio_on_a_quiet_box_beside_16_busy_processes_and_under_a_late_load() {
    let _g = serial();
    let front = PathBuf::from(env!("CARGO_BIN_EXE_iris"));
    let t0 = std::time::Instant::now();
    let rig = record("ramp");
    let recorded = t0.elapsed();
    let take_rows = decode_bar(&rig.take);
    eprintln!("[P8-47 s5] the take was recorded in {:.1} s and its picture decoded in {:.1} s", recorded.as_secs_f64(), (t0.elapsed() - recorded).as_secs_f64());
    type Phase = fn(&Rig, &Path, &[(f64, f64)]);
    let phases: [(&str, Phase); 3] = [
        ("on a quiet box", on_a_quiet_box_a_ramp_cut_applies_its_resync_and_the_measured_error_is_within_the_reported_one),
        ("beside 16 busy processes", beside_16_busy_processes_every_ramp_is_within_its_reported_error_or_not_applied_with_a_reason),
        ("with a late load", load_that_starts_after_the_first_move_is_covered_by_the_reported_error_or_the_error_is_null_or_the_ramp_is_not_applied),
    ];
    let mut failed: Vec<String> = Vec::new();
    for (name, phase) in phases {
        let began = std::time::Instant::now();
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| phase(&rig, &front, &take_rows)));
        eprintln!("[P8-47 s5] the cut {name} took {:.1} s: {}", began.elapsed().as_secs_f64(), if outcome.is_ok() { "ok" } else { "FAILED" });
        if let Err(why) = outcome {
            let text = why.downcast_ref::<String>().cloned().or_else(|| why.downcast_ref::<&str>().map(|s| (*s).to_string())).unwrap_or_else(|| "a panic with no text".to_string());
            failed.push(format!("the cut {name}: {text}"));
        }
    }
    assert!(failed.is_empty(), "{} of the 3 cuts of the take failed:\n{}", failed.len(), failed.join("\n"));
}

#[test]
fn a_reported_error_that_understates_the_measured_one_fails() {
    // a planted sidecar: 3 ms reported, a shift of 12 ms measured across the first ramp
    assert!(error_covers(0.003, &[0.012, 0.001]).is_err());
    assert!(error_covers(0.003, &[0.001, -0.012]).is_err(), "a shift the other way is as large");
    assert!(error_covers(0.0182, &[0.0023, -0.0043]).is_ok());
    assert!(error_covers(0.012, &[0.012]).is_ok(), "a shift equal to the report is covered");
}

trait BoolValue {
    fn as_bool_value(&self) -> Option<bool>;
}

impl BoolValue for Value {
    fn as_bool_value(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }
}
