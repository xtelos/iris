//! P8-47 stage 4: the GIF pass of `iris cut --gif` against a REAL browser, through the library, with a private environment per test.
//!
//! What each test holds, none of which a conformance case can say:
//!
//! * `the_real_encoder_*`: the cut's own frame loop (`GIF_JS`) and the vendored encoder, loaded the way the cut loads them, run in the cut's own scratch browser over three frames the page builds from
//!   integer arithmetic (a solid, a gradient and a glyph pattern; the stand-in `<video>` is a canvas that paints frame `round(t / 0.1)` when its `currentTime` is set). The output is the SAME bytes the
//!   frozen Python's own real test pins (`GOLDEN_SHA256` of `tests/test_cut_gif_real.py`), pixel (0,0) of the solid frame is the colour that went in (`rgb444`; gifenc's default `rgb565` makes
//!   (245,246,248) come out (240,239,253)), and the rule is READ BACK from the running browser's own command line;
//! * the network monitor sees what the page asks for: a control `fetch` of an `.invalid` host is blocked and seen, a `WebSocket` to `ws://127.0.0.1` (which never sends `requestWillBeSent`) is never
//!   connected, is in `left_the_page`, and a listener bound by the test, which does accept a connection from the test, was never offered one by the page; `file:` URLs other than the page are not local;
//! * `a_gif_cut_*`: the whole GIF run (`front::judge`, the Chrome pass, the GIF pass, `_finish`) writes the GIF and its sidecar, leaves no `iris-cut-*` directory and no process, and the encoder is
//!   RE-HASHED before every run: a file replaced between two runs is `refused:vendor-mismatch` on the second, before a take is read or a browser exists.
//!
//! **Without a browser these tests FAIL and never skip.** Each runs in its own private root (home, state, sessions file, temporary directory). The film is
//! `conformance/fixtures/takes/real-two-frames.mp4` (1920x1080, 3.5 s), the one the conformance cases cut.
#![cfg(unix)]

use std::collections::HashMap;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use iris_cdp::codec;
use iris_media::cut::chrome::{pull_output, World, BLACKHOLE_RULE};
use iris_media::cut::front::{self, Ask, Stop};
use iris_media::cut::gif::{gif_page_config, is_local_url, network_urls, read_gif, resolver_rules_in, rule_in_process, GifReq};
use iris_media::cut::run::{run_mp4, Run};
use iris_media::cut::vendor::load_gifenc;
use iris_ritual::pagejs;
use iris_script::pyjson;
use iris_state::dirs::Platform;
use iris_state::outpath::Door;
use iris_verdict::Value;

mod procs_support;

const GIFENC_LOAD_JS: &str = include_str!("../../iris-js/assets/cut/GIFENC_LOAD_JS.js");
const GIF_JS: &str = include_str!("../../iris-js/assets/cut/GIF_JS.js");
const PROTOCOL_JS: &str = include_str!("../../iris-js/assets/cut/gif_pass.1.js");
const STATE_JS: &str = include_str!("../../iris-js/assets/cut/gif_pass.2.js");

/// The sha256 and size of the GIF gifenc 1.0.3 writes for the three frames below at `rgb444`, 64x64, delay 10 cs: the literal `tests/test_cut_gif_real.py` pins (MEASURED on the frozen Python's own run).
const GOLDEN_SHA256: &str = "200d38e1d0b09cee3c61f24a768e354d80a4a6cea428aa313b5bc4c131dcad17";
const GOLDEN_BYTES: usize = 1311;

/// The three frames, in the page: integer arithmetic only, so no font, no antialiasing and no `fillText` can move a pixel.
const FRAMES_JS: &str = r#"(function () {
  const W = 64, H = 64;
  const c = document.createElement('canvas'); c.width = W; c.height = H;
  const g = c.getContext('2d');
  function paint(k) {
    const img = g.createImageData(W, H), d = img.data;
    for (let y = 0; y < H; y++) { for (let x = 0; x < W; x++) {
      let r, gg, b;
      if (k === 0) { r = 245; gg = 246; b = 248; }
      else if (k === 1) { r = x * 4; gg = 128; b = 255 - x * 4; }
      else { const on = (((x >> 1) ^ (y >> 1)) & 3) === 0 && (y % 16) >= 4 && (y % 16) < 12;
             r = on ? 20 : 255; gg = r; b = r; }
      const i = (y * W + x) * 4; d[i] = r; d[i + 1] = gg; d[i + 2] = b; d[i + 3] = 255;
    } }
    g.putImageData(img, 0, 0);
  }
  let cur = 0;
  c.pause = function () {};
  Object.defineProperty(c, 'currentTime', {get: function () { return cur; }, set: function (t) {
    cur = t; paint(Math.round(t / 0.1));
    setTimeout(function () { if (c.onseeked) { c.onseeked(); } }, 0);
  }});
  window.__iris_v = c;
  return 'ready';
})()"#;

const CONTROL_FETCH_JS: &str = r#"(async function () {
  try { await fetch('http://p847-control.example.invalid/x'); return 'fetched'; }
  catch (e) { return 'blocked'; }
})()"#;

/// `%PORT%` is a port on 127.0.0.1 with a listener bound by the TEST: an IP literal is what a `MAP * ~NOTFOUND` rule is least obviously good for, so the proof is that nothing ever connected.
const CONTROL_WS_JS: &str = r#"(function () { return new Promise(function (resolve) {
  var done = false;
  function end(v) { if (!done) { done = true; resolve(v); } }
  try {
    var w = new WebSocket('ws://127.0.0.1:%PORT%/');
    w.onopen = function () { end('opened'); };
    w.onerror = function () { end('failed'); };
    w.onclose = function () { end('failed'); };
  } catch (e) { end('threw'); }
  setTimeout(function () { end('timeout'); }, 15000);
}); })()"#;

const CONTROL_FILE_JS: &str = r#"(function () { return new Promise(function (resolve) {
  var out = [], want = 2;
  function done(tag) { out.push(tag); if (out.length === want) { resolve(out.join(',')); } }
  var img = new Image();
  img.onload = function () { done('img:load'); };
  img.onerror = function () { done('img:error'); };
  img.src = 'file:///etc/hostname';
  var fr = document.createElement('iframe');
  fr.onload = function () { done('iframe:load'); };
  fr.onerror = function () { done('iframe:error'); };
  fr.src = 'file:///etc/';
  document.body.appendChild(fr);
  setTimeout(function () { resolve(out.join(',') + ',timeout'); }, 8000);
}); })()"#;

/// The GIF decoded BY CHROME (a probe decoder: never on a verdict path): the first frame drawn on a canvas and its pixel (0,0) and whether every pixel is that one.
const DECODE_JS: &str = r#"(function () { return new Promise(function (resolve) {
  var img = new Image();
  img.onload = function () {
    var c = document.createElement('canvas'); c.width = img.naturalWidth; c.height = img.naturalHeight;
    var g = c.getContext('2d'); g.drawImage(img, 0, 0);
    var d = g.getImageData(0, 0, c.width, c.height).data, same = true;
    for (var i = 4; i < d.length; i += 4) { if (d[i] !== d[0] || d[i + 1] !== d[1] || d[i + 2] !== d[2]) { same = false; break; } }
    resolve(JSON.stringify({w: c.width, h: c.height, p: [d[0], d[1], d[2], d[3]], same: same}));
  };
  img.onerror = function () { resolve('error'); };
  img.src = 'data:image/gif;base64,%B64%';
}); })()"#;

/// One browser pass at a time in this binary: each is real time and the box has a small slot pool.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..").canonicalize().expect("the repository root")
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

struct Root {
    dir: PathBuf,
    env: HashMap<String, String>,
}

static NEXT: AtomicU32 = AtomicU32::new(0);

impl Root {
    fn new(name: &str) -> Root {
        procs_support::adopt_orphans();
        let dir = std::env::temp_dir().join(format!("iris-gif-pass-{}-{}-{name}", std::process::id(), NEXT.fetch_add(1, Ordering::SeqCst)));
        let _ = std::fs::remove_dir_all(&dir);
        for d in ["home", "tmp", "state", "w", "artifacts"] {
            std::fs::create_dir_all(dir.join(d)).unwrap();
        }
        let dir = std::fs::canonicalize(&dir).unwrap();
        let mut env = HashMap::new();
        env.insert("HOME".to_string(), dir.join("home").to_string_lossy().into_owned());
        env.insert("TMPDIR".to_string(), dir.join("tmp").to_string_lossy().into_owned());
        env.insert("IRIS_SESSIONS".to_string(), dir.join("state/sessions.json").to_string_lossy().into_owned());
        env.insert("IRIS_STATE".to_string(), dir.join("state/servers.json").to_string_lossy().into_owned());
        env.insert("IRIS_ARTIFACT_ROOT".to_string(), dir.join("artifacts").to_string_lossy().into_owned());
        env.insert("IRIS_BROWSER_SLOTS".to_string(), "2".to_string());
        Root { dir, env }
    }

    fn tmp(&self) -> PathBuf {
        self.dir.join("tmp")
    }

    fn leftovers(&self) -> Vec<String> {
        std::fs::read_dir(self.tmp()).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with("iris-cut")).collect()
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn world<'a>(root: &'a Root, exe: &'a Path) -> World<'a> {
    World { env: &root.env, platform: Platform::current(), exe, recheck: &|| Ok(()) }
}

fn assert_nothing_left(root: &Root) {
    assert_eq!(root.leftovers(), Vec::<String>::new(), "the run left a directory behind");
    // no descendant of this test process (a browser, its helpers, an orphan of one that died, which the test adopts) carries the root's private temporary directory in its command line
    procs_support::assert_no_descendant_left(&root.tmp(), 5);
}

fn sha256(bytes: &[u8]) -> String {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    ctx.update(bytes);
    ctx.finish().as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

fn b64(bytes: &[u8]) -> String {
    iris_ritual::visual::b64_encode(bytes)
}

fn real_vendor() -> PathBuf {
    repo().join("rust/crates/iris-js/assets")
}

/// Everything one run of the frame loop gave back.
struct Run3 {
    bytes: Vec<u8>,
    state: Value,
    urls: Vec<String>,
    page: String,
    pid: u32,
    rule_value: Option<bool>,
    cmdline: Vec<u8>,
    control: Option<Control>,
}

struct Control {
    fetched: Value,
    ws_result: Value,
    ws_connected: bool,
    listener_accepts: bool,
    ws_port: u16,
    files: Value,
    decoded: Value,
}

/// `three_frames` of the frozen real test: the cut's own `GIF_JS` over three synthetic frames in a fresh blackholed Chrome.
fn three_frames(root: &Root, control: bool) -> Run3 {
    let loaded = load_gifenc(&real_vendor()).expect("the real encoder is the pinned file");
    let exe = chrome();
    let sb = iris_media::cut::chrome::ScratchBrowser::open(&world(root, &exe)).expect("the scratch browser");
    sb.browser().evidence_arm();
    let pid = sb.pid();
    // the identity recorded at spawn (the pid and the start time the supervisor read), and the command line read through iris-proc for exactly that process
    let started = sb.starttime().expect("the start time recorded at spawn");
    let rule_value = rule_in_process(pid, started);
    let seen = iris_proc::pin::pin(pid).expect("the browser is running").snapshot().filter(|s| s.starttime == started).expect("the browser is still the process recorded at spawn");
    let cmdline = seen.cmdline.expect("the browser's own command line");
    let scratch = sb.open_scratch().expect("the scratch target");
    scratch.call("Network.enable", codec::dict(vec![]), 10.0).expect("Network.enable");
    let deadline = Instant::now() + Duration::from_secs(30);
    while scratch.eval(PROTOCOL_JS, false, 10.0, false).ok() != Some(Value::Str("file:".to_string())) {
        assert!(Instant::now() < deadline, "the scratch page did not load");
        std::thread::sleep(Duration::from_millis(50));
    }
    scratch.eval(&pagejs::pct(GIFENC_LOAD_JS, std::slice::from_ref(&loaded.source)), false, 30.0, false).expect("the encoder loads");
    scratch.eval(FRAMES_JS, false, 30.0, false).expect("the frames are built");
    let mut ctl = None;
    if control {
        let fetched = scratch.eval(CONTROL_FETCH_JS, true, 30.0, false).expect("the control fetch answers");
        // opened AFTER the browser exists: a socket made before it can take the descriptor the CDP pipe needs
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let ws_result = scratch.eval(&CONTROL_WS_JS.replace("%PORT%", &port.to_string()), true, 30.0, false).expect("the websocket answers");
        let ws_connected = listener.accept().is_ok();
        // the listener itself works: a connection from here is accepted
        let probe = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        std::thread::sleep(Duration::from_millis(200));
        let listener_accepts = listener.accept().is_ok();
        drop(probe);
        let files = scratch.eval(CONTROL_FILE_JS, true, 30.0, false).expect("the file controls answer");
        ctl = Some(Control { fetched, ws_result, ws_connected, listener_accepts, ws_port: port, files, decoded: Value::Null });
    }
    let cfg = gif_page_config(&GifReq { frames: 3, width: 64, height: 64, delay_cs: 10 }, 0.3);
    assert_eq!(scratch.eval(&pagejs::pct(GIF_JS, &[pagejs::dumps(&cfg)]), false, 30.0, false).unwrap(), Value::Str("started".to_string()));
    let mut state = Value::Null;
    for _ in 0..300 {
        let raw = scratch.eval(STATE_JS, false, 30.0, false).unwrap();
        let Value::Str(text) = raw else { panic!("{raw:?}") };
        state = pyjson::loads_text(text.as_bytes()).unwrap();
        if matches!(state.get("state").and_then(Value::as_str), Some("done" | "failed")) {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let size = match state.get("size") {
        Some(Value::Int(i)) => *i,
        _ => 0,
    };
    let bytes = if state.get("state").and_then(Value::as_str) == Some("done") { pull_output(&scratch, size).expect("the GIF is pulled") } else { Vec::new() };
    if let Some(c) = ctl.as_mut() {
        let raw = scratch.eval(&DECODE_JS.replace("%B64%", &b64(&bytes)), true, 30.0, false).expect("Chrome decodes the GIF");
        let Value::Str(text) = raw else { panic!("{raw:?}") };
        c.decoded = pyjson::loads_text(text.as_bytes()).expect("the decoded reading");
    }
    let events: Vec<Value> = sb.browser().evidence().0.iter().map(|e| Value::dict(vec![("method".to_string(), Value::Str(e.method.clone())), ("params".to_string(), e.params.clone())])).collect();
    let urls = network_urls(&events);
    let page = sb.page_uri().to_string();
    drop(scratch);
    assert!(sb.reaped(), "the scratch browser is reaped");
    Run3 { bytes, state, urls, page, pid, rule_value, cmdline, control: ctl }
}

#[test]
fn the_real_encoder_writes_the_golden_gif_at_rgb444_in_a_browser_whose_rule_is_read_back_from_the_process() {
    let _g = serial();
    let root = Root::new("loop");
    let runs = [three_frames(&root, true), three_frames(&root, false)];
    for r in &runs {
        assert_eq!(r.state.get("state").and_then(Value::as_str), Some("done"), "{:?}", r.state);
        assert_eq!((r.state.get("done"), r.state.get("total"), r.state.get("stalls")), (Some(&Value::Int(3)), Some(&Value::Int(3)), Some(&Value::Int(0))));
        // every call into the encoder named rgb444, and the page counted them
        let want = Value::dict(vec![("rgb444".to_string(), Value::Int(3))]);
        assert_eq!(r.state.get("fmt_quantize"), Some(&want));
        assert_eq!(r.state.get("fmt_apply"), Some(&want));
        // the SAME bytes the frozen Python's real test pins, in two fresh browsers
        assert_eq!((sha256(&r.bytes).as_str(), r.bytes.len()), (GOLDEN_SHA256, GOLDEN_BYTES));
        let got = read_gif(&r.bytes);
        assert!(got.ok, "{got:?}");
        assert_eq!((got.width, got.height, got.frames, got.delays_cs.clone(), got.loop_count, got.global_table, got.local_tables), (Some(64), Some(64), 3, vec![10, 10, 10], Some(0), true, 2));
        // THE RULE IS READ BACK FROM THE RUNNING PROCESS: the one string Chrome rewrote its command line into, from its flag to the next ` --` (the page it opens trails it)
        assert_eq!(r.rule_value, Some(true), "the running browser carries exactly the blackhole");
        assert_eq!(resolver_rules_in(&r.cmdline), vec![BLACKHOLE_RULE.to_string()]);
        let line = r.cmdline.split(|b| *b == 0).map(|a| String::from_utf8_lossy(a).into_owned()).collect::<Vec<_>>().join(" ");
        let from: Vec<usize> = line.match_indices("--host-resolver-rules=").map(|(i, _)| i).collect();
        assert_eq!(from.len(), 1, "exactly one rule flag: {line}");
        let value = line[from[0] + "--host-resolver-rules=".len()..].split(" --").next().unwrap().trim_end().trim_end_matches("about:blank").trim_end();
        assert_eq!(value, BLACKHOLE_RULE, "{line}");
        assert!(!line.contains("--remote-debugging-port") && line.contains("--remote-debugging-pipe"), "{line}");
        assert!(r.pid > 0);
    }
    assert_eq!(runs[0].bytes, runs[1].bytes, "two fresh browsers write the same bytes");
    assert_nothing_left(&root);
}

#[test]
fn pixel_zero_zero_of_the_solid_frame_is_the_rgb444_value_the_page_put_in() {
    let _g = serial();
    let root = Root::new("pixel");
    let run = three_frames(&root, true);
    let c = run.control.as_ref().expect("the control run");
    // the first frame is the solid (245,246,248): under gifenc's default rgb565 it decodes as (240,239,253), so exactly this pixel says the format is rgb444, independently of what the page recorded
    assert_eq!(c.decoded.get("w"), Some(&Value::Int(64)));
    assert_eq!(c.decoded.get("p"), Some(&Value::List(vec![Value::Int(245), Value::Int(246), Value::Int(248), Value::Int(255)])), "{:?}", c.decoded);
    assert_eq!(c.decoded.get("same"), Some(&Value::Bool(true)), "every pixel of the solid frame is the one colour");
    assert_nothing_left(&root);
}

#[test]
fn a_websocket_and_a_fetch_the_page_makes_are_seen_by_the_monitor_and_never_connected() {
    let _g = serial();
    let root = Root::new("monitor");
    let run = three_frames(&root, true);
    let c = run.control.as_ref().expect("the control run");
    // the control fetch of an `.invalid` host is blocked, and the monitor saw it (a measurement of the monitor, not an absence of looking)
    assert_eq!(c.fetched, Value::Str("blocked".to_string()));
    let left: Vec<&String> = run.urls.iter().filter(|u| !is_local_url(&Value::Str((*u).clone()), Some(&run.page))).collect();
    assert!(left.iter().any(|u| u.starts_with("http://p847-control.example.invalid/")), "the control fetch is in left_the_page: {left:?}");
    // a WebSocket never sends `requestWillBeSent`: it is read from `webSocketCreated`, it never opens, and the test's listener (which does accept a connection from the test) was never offered one
    assert_eq!(c.ws_result, Value::Str("failed".to_string()));
    assert!(!c.ws_connected, "the page's WebSocket reached a loopback listener");
    assert!(c.listener_accepts, "the listener accepts, so a zero above is the rule's doing");
    assert!(left.iter().any(|u| **u == format!("ws://127.0.0.1:{}/", c.ws_port)), "the WebSocket is in left_the_page: {left:?}");
    // a `file:` URL other than the scratch page is not local, and the page's own address is
    for u in ["file:///etc/hostname", "file:///etc/"] {
        assert!(run.urls.iter().any(|x| x == u), "{u} is among the requests: {:?}", run.urls);
        assert!(!is_local_url(&Value::Str(u.to_string()), Some(&run.page)), "{u}");
    }
    assert!(!c.files.as_str().unwrap_or("").contains("timeout"), "{:?}", c.files);
    assert!(is_local_url(&Value::Str(run.page.clone()), Some(&run.page)));
    assert_nothing_left(&root);
}

fn ask(root: &Root) -> Ask {
    Ask {
        take: root.dir.join("w/take.mp4").to_string_lossy().into_owned(),
        out: root.dir.join("artifacts/cut.gif").to_string_lossy().into_owned(),
        aspect: "16:9".to_string(),
        timeline: None,
        outside_root: false,
        cursor_style: None,
        zoom_fit: false,
        audio: None,
        audio_offset_ms: None,
        audio_normalize: false,
        gif: true,
        gif_fps: Some(Value::Int(5)),
        gif_width: Some(Value::Int(240)),
        ramps: true,
        ramp_badge: true,
        trim_idle: false,
    }
}

/// A private copy of `iris/vendor` (the encoder and its manifest, the only two files the loader reads).
fn vendor_copy(root: &Root) -> PathBuf {
    let v = root.dir.join("vendor");
    std::fs::create_dir_all(v.join("gifenc")).unwrap();
    std::fs::copy(real_vendor().join("gifenc/gifenc.js"), v.join("gifenc/gifenc.js")).unwrap();
    std::fs::copy(real_vendor().join("MANIFEST.json"), v.join("MANIFEST.json")).unwrap();
    v
}

fn seed(root: &Root) {
    let case = pyjson::loads_text(&std::fs::read(repo().join("conformance/cases/P8-47/st-cli-cut-ok-16-9-plain.json")).expect("the case file")).expect("it parses");
    let doc = case.get("state").and_then(|s| s.get("files")).and_then(|f| f.get("$TMP/artifacts/take.mp4.json")).and_then(|f| f.get("json")).expect("the seeded sidecar");
    std::fs::write(root.dir.join("w/take.mp4"), std::fs::read(repo().join("conformance/fixtures/takes/real-two-frames.mp4")).unwrap()).unwrap();
    std::fs::write(root.dir.join("w/take.mp4.json"), iris_script::pyrepr::dumps(doc)).unwrap();
}

/// The whole of `cut_cli::decide` after the argv, through the library: judge, then cut.
fn one_run(root: &Root, vendor: &Path) -> Result<Value, Stop> {
    let door = Door::new(&root.env);
    let ready = front::judge_here(&ask(root), &root.env, &door, Some(vendor))?;
    let exe = chrome();
    let w = world(root, &exe);
    let run = Run { out: &ask(root).out, outside_root: false, browser_version: "test", audio_offset_ms: None };
    Ok(run_mp4(&ready, &run, &w, &door, &mut |_, _| {}))
}

#[test]
fn a_gif_cut_writes_the_gif_and_its_sidecar_and_the_encoder_is_rehashed_before_every_run() {
    let _g = serial();
    let root = Root::new("whole");
    seed(&root);
    let vendor = vendor_copy(&root);
    // run 1: the encoder is the pinned file, the cut is made, and the GIF is the only film written
    let res = one_run(&root, &vendor).unwrap_or_else(|s| panic!("{s:?}"));
    assert_eq!(res.get("state").and_then(Value::as_str), Some("cut"), "{res:?}");
    let gif = std::fs::read(root.dir.join("artifacts/cut.gif")).expect("the GIF is written");
    assert_eq!(&gif[..6], b"GIF89a");
    let side = pyjson::loads_text(&std::fs::read(root.dir.join("artifacts/cut.gif.json")).expect("its sidecar")).unwrap();
    let parsed = read_gif(&gif);
    assert!(parsed.ok, "{parsed:?}");
    // 5 fps is 20 cs, so a 3.5 s film is 17 or 18 frames of 240x135, whatever length Chrome recorded it over
    assert_eq!((parsed.width, parsed.height), (Some(240), Some(135)));
    assert_eq!(parsed.delays_cs.iter().copied().collect::<std::collections::BTreeSet<_>>(), std::collections::BTreeSet::from([20]));
    assert_eq!(side.get("gif").and_then(|g| g.get("frames")), Some(&Value::Int(parsed.frames)));
    assert_eq!(side.get("gif").and_then(|g| g.get("sha256")).and_then(Value::as_str), Some(sha256(&gif).as_str()));
    assert_eq!(side.get("gif_encoder").and_then(|e| e.get("rehashed_at_run_time")), Some(&Value::Bool(true)));
    assert_eq!(side.get("encoder").and_then(Value::as_str), Some("gifenc"));
    assert_eq!(side.get("intermediate_cut").and_then(|c| c.get("written")), Some(&Value::Bool(false)));
    let net = side.get("gif").and_then(|g| g.get("network")).expect("the network block");
    assert_eq!((net.get("enabled"), net.get("rule_in_argv"), net.get("events_dropped")), (Some(&Value::Bool(true)), Some(&Value::Bool(true)), Some(&Value::Int(0))));
    assert_eq!(net.get("left_the_page"), Some(&Value::List(vec![])));
    let browser = side.get("gif").and_then(|g| g.get("browser")).expect("the browser block");
    assert_eq!((browser.get("exe_verified"), browser.get("reaped")), (Some(&Value::Bool(true)), Some(&Value::Bool(true))));
    assert!(!root.dir.join("artifacts/cut.mp4").exists(), "the intermediate film is never written");
    assert_nothing_left(&root);
    // between two runs the file is replaced: the second run is refused by name, before a take is read or a browser exists (nothing new is made, not even a directory of the cut's)
    std::fs::remove_file(root.dir.join("artifacts/cut.gif")).unwrap();
    std::fs::remove_file(root.dir.join("artifacts/cut.gif.json")).unwrap();
    std::fs::write(vendor.join("gifenc/gifenc.js"), b"// not the pinned encoder\n").unwrap();
    match one_run(&root, &vendor) {
        Err(Stop::Refused(r)) => {
            assert_eq!(r.state, "refused:vendor-mismatch");
            assert!(r.reason.contains("it is 26 bytes, the pin is 22617"), "{}", r.reason);
        }
        other => panic!("a replaced encoder must be refused on the second run: {other:?}"),
    }
    assert!(!root.dir.join("artifacts/cut.gif").exists());
    assert_nothing_left(&root);
    // and the file restored is accepted again (the hash is read every run, never cached against the refusal)
    std::fs::copy(real_vendor().join("gifenc/gifenc.js"), vendor.join("gifenc/gifenc.js")).unwrap();
    assert!(front::judge_here(&ask(&root), &root.env, &Door::new(&root.env), Some(&vendor)).is_ok());
}
