//! P8-46 stage 2, the live take over a HELD session against the real browser: the film is encoded by Chrome (`MediaRecorder` over `captureStream`, never by iris: I-9) and read back by
//! `mp4::read`; a screencast that delivers no frame is `unverified:live-take-failed` with no file, never stillness or a black film; the caps end a take; and D-17 holds (the frozen server's
//! deferral and server-busy fields are reported TRUE, in the frozen shape).
//!
//! The server's own call hooks are what a test drives here (`Registry::begin_call` and `end_call` around a wait that stands for a long tool call), over a real `Host` and a real session, because the
//! `iris` crate's `begin` is a thin shell over exactly these. **Without a browser these tests FAIL and never skip** (`common::chrome`).

mod common;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use iris_browser::discover::Mode;
use iris_browser::pin::Target;
use iris_cdp::{codec::dict, Deadline};
use iris_ritual::live_film::{self, CameraSpec, LiveCamera, SecretsReader, TypedRead};

/// What the front hands a camera to ask for the session's typed credentials.
type Secrets = SecretsReader;
use iris_ritual::live_pump::{LivePump, TapShared};
use iris_ritual::live_registry::{self as registry, StartSpec};
use iris_ritual::live_take as lt;
use iris_ritual::mp4;
use iris_ritual::oneshot::World;
use iris_ritual::sessions::{Host, OpenRequest};
use iris_state::dirs::{Platform, ProcessEnv};
use iris_state::outpath::Door;
use iris_verdict::Value;

/// A page that keeps changing, so the screencast never settles into its single frame.
const PAGE: &str = "<!doctype html><meta charset=utf-8><title>take</title><style>body{margin:0;font:20px sans-serif}#b{width:80px;height:80px;background:#c33;position:absolute;animation:go 1s linear infinite alternate}@keyframes go{from{left:0}to{left:600px}}</style><h1>Filmed</h1><div id=b></div>";

fn world(env: &HashMap<String, String>) -> World<'_> {
    World { env, chrome_override: Some(chrome().into_os_string()), platform: Platform::Linux, target: Target::current(), discovery: Mode::PythonParity, scheme_env: None }
}

fn open_req(url: &str) -> OpenRequest {
    OpenRequest { url: url.to_string(), ttl: Some(Value::Float(120.0)), dpr: 1, held: true, ..OpenRequest::default() }
}

fn steps_of(host: &Host<'_>, sid: &str) -> Vec<iris_ritual::sessions::Step> {
    host.with_session(sid, |s| s.steps.clone()).unwrap_or_default()
}

fn camera_spec(out: &str, began: Instant, window: Option<(i64, i64)>, target_id: &str, secrets: Option<Secrets>) -> CameraSpec {
    CameraSpec { out: out.to_string(), outside_root: true, defaulted: false, show_typing: false, began, window, target_id: target_id.to_string(), secrets }
}

/// What `mcp/live.rs::begin` does, for a test that owns a `Host`.
fn start_take(host: &Host<'_>, sid: &str, out: &str) -> Value {
    start_take_with(host, sid, out, None)
}

fn start_take_with(host: &Host<'_>, sid: &str, out: &str, secrets: Option<Secrets>) -> Value {
    let token = host.token_of(sid).expect("a live handle");
    let began = Instant::now();
    let (built, at, steps) = host
        .with_session(sid, |s| {
            let b = s.browser_weak().upgrade().expect("the browser is alive");
            let window = s.browser().emulated().window;
            let page = s.page().session.clone();
            let target = s.page().target_id.clone();
            (live_film::build(&b, &page, camera_spec(out, began, window, &target, secrets)), s.steps.len(), s.steps.clone())
        })
        .expect("the session");
    let live_film::Built { pump, camera, camera_failed } = built;
    assert!(camera_failed.is_none(), "the camera must start: {camera_failed:?}");
    let spec = StartSpec { sid: sid.to_string(), token, out: Some(out.to_string()), outside_root: true, started_at_step: at, pump: Some(pump), camera: camera.map(|c| Box::new(c) as Box<dyn registry::Camera>), camera_failed };
    let env = ProcessEnv;
    let door = Door::new(&env);
    host.takes().start_if_free(spec, &door, &steps).ok().expect("the server is free")
}

/// One call of the take's own session that takes `seconds` (the stand-in for a long tool call): noted at its start and its end, exactly as the front notes every call.
fn own_call(host: &Host<'_>, sid: &str, tool: &str, seconds: f64) {
    let token = host.token_of(sid).unwrap();
    let steps_len = steps_of(host, sid).len();
    let args = Value::dict(vec![("session".into(), Value::Str(sid.to_string()))]);
    let handle = host.takes().begin_call(tool, Some((sid, token)), steps_len, &args);
    assert!(handle.is_some(), "a call of the recorded session is noted");
    host.with_session(sid, |s| s.log_step("pause", None));
    std::thread::sleep(Duration::from_secs_f64(seconds));
    host.takes().end_call(handle, None, &steps_of(host, sid));
}

fn num(v: &Value) -> f64 {
    match v {
        Value::Int(i) => *i as f64,
        Value::Float(f) => *f,
        other => panic!("not a number: {other:?}"),
    }
}

fn path_of(block: &Value, key: &str) -> String {
    block.get("film").and_then(|f| f.get(key)).and_then(Value::as_str).unwrap_or_else(|| panic!("film.{key} in {block:?}")).to_string()
}

#[test]
fn a_live_take_over_a_held_session_is_a_film_chrome_encoded_and_mp4_read_accepts() {
    let _g = serial();
    let me = Private::new("live-film");
    let site = Fixture::start(|_, _| Reply::html(PAGE));
    let host = Host::new(world(&me.env), "mcp").expect("a host");
    let opened = host.open(&open_req(&site.url("/")));
    assert_eq!(str_of(&opened, "state"), "opened", "{opened:?}");
    let sid = str_of(&opened, "session").to_string();
    let out = me.root.join("film.mp4").to_string_lossy().into_owned();
    let started = start_take(&host, &sid, &out);
    assert_eq!(str_of(&started, "state"), "take-started", "{started:?}");
    own_call(&host, &sid, "iris_pause", 1.6);
    let token = host.token_of(&sid).unwrap();
    let env = ProcessEnv;
    let door = Door::new(&env);
    let block = host.takes().stop(&sid, token, &|s| host.token_of(s), &door, &steps_of(&host, &sid)).expect("the take's log");
    assert_eq!(str_of(&block, "state"), "recorded", "{block:?}");
    assert_eq!(block.get("filmed"), Some(&Value::Bool(true)));
    assert_eq!(str_of(&block, "ended_by"), "stop");
    // CHROME ENCODED IT: the file is an mp4 the container reader accepts, with frames, whole, and at the size the camera filmed
    let film = path_of(&block, "path");
    let container = mp4::read(&film);
    assert!(container.ok, "{container:?}");
    assert!(container.samples > 0 && container.complete != Some(false), "{container:?}");
    assert_eq!(container.brand.as_deref(), Some("isom"));
    assert_eq!(block.get("film").and_then(|f| f.get("container")).and_then(|c| c.get("ok")), Some(&Value::Bool(true)));
    // the sidecar beside it names the film and says it is a live take's
    let sidecar = block.get("sidecar").and_then(Value::as_str).expect("a sidecar path");
    let side = iris_state::json::loads(&std::fs::read(sidecar).expect("the sidecar")).expect("JSON");
    assert_eq!(str_of(&side, "source"), "live");
    assert_eq!(str_of(side.get("take").unwrap(), "film_state"), "recorded");
    let rows = match side.get("timeline").and_then(|t| t.get("steps")) {
        Some(Value::List(r)) => r.clone(),
        other => panic!("timeline.steps: {other:?}"),
    };
    // the call's step reaches the timeline: one row of source `live` with its call and tool (the session had already logged its open, so the call's steps are NOT the first of the ledger)
    assert_eq!(rows.len(), 1, "the take's one call logged one step: {rows:?}");
    assert_eq!((str_of(&rows[0], "source"), str_of(&rows[0], "tool")), ("live", "iris_pause"));
    assert_eq!(rows[0].get("call"), Some(&Value::Int(1)));
    // D-17, TRUE values in the FIXED shape: no deferral queue, so nothing deferred, replayed or capped, and the freeze is 0.0 seconds
    let pump = block.get("pump").expect("a pump block");
    let deferral = pump.get("deferral").expect("the deferral block");
    for (key, want) in [("events_queued", 0), ("events_replayed", 0), ("events_waiting", 0), ("high_water_bytes", 0)] {
        assert_eq!(deferral.get(key), Some(&Value::Int(want)), "deferral.{key}");
    }
    assert_eq!(deferral.get("deferral_capped"), Some(&Value::Bool(false)));
    assert_eq!(deferral.get("capped_now"), Some(&Value::Bool(false)));
    assert_eq!(deferral.get("frozen_s"), Some(&Value::Float(0.0)));
    assert_eq!(str_of(pump, "status"), "stopped");
    assert_eq!(pump.get("stop_confirmed"), Some(&Value::Bool(true)));
    let frames = pump.get("frames").unwrap();
    assert!(num(frames.get("relayed").unwrap()) > 0.0, "{frames:?}");
    assert_eq!(num(frames.get("during_calls").unwrap()) + num(frames.get("between_calls").unwrap()), num(frames.get("relayed").unwrap()), "every frame is counted once");
    // a take that nobody else's call touched marks no `server-busy` gap and counts no calls
    let busy = block.get("camera").and_then(|c| c.get("server_busy")).unwrap();
    assert_eq!(busy.get("calls"), Some(&Value::Int(0)), "{busy:?}");
    assert!(block.get("film").and_then(|f| f.get("film_gaps")).is_some_and(|g| matches!(g, Value::List(l) if l.iter().all(|x| x.get("why").and_then(Value::as_str) != Some("server-busy")))));
    let _ = host.close(&sid, "close");
}

#[test]
fn server_busy_counts_the_calls_on_other_sessions_with_their_real_seconds_and_marks_no_gap() {
    let _g = serial();
    let me = Private::new("live-busy");
    let site = Fixture::start(|_, _| Reply::html(PAGE));
    let host = Host::new(world(&me.env), "mcp").expect("a host");
    let a = host.open(&open_req(&site.url("/")));
    let b = host.open(&open_req(&site.url("/")));
    let (sa, sb) = (str_of(&a, "session").to_string(), str_of(&b, "session").to_string());
    let out = me.root.join("busy.mp4").to_string_lossy().into_owned();
    assert_eq!(str_of(&start_take(&host, &sa, &out), "state"), "take-started");
    // a call on ANOTHER session, and a session-less tool, each run during the take: both are counted (the frozen `_begin_other` counts a session-less call too)
    let tb = host.token_of(&sb).unwrap();
    let args = Value::dict(vec![]);
    let other = host.takes().begin_call("iris_observe", Some((&sb, tb)), 0, &args);
    assert!(other.is_some(), "a call on another session is noted");
    std::thread::sleep(Duration::from_millis(600));
    host.takes().end_call(other, None, &[]);
    let sessionless = host.takes().begin_call("iris_open", None, 0, &args);
    std::thread::sleep(Duration::from_millis(300));
    host.takes().end_call(sessionless, None, &[]);
    own_call(&host, &sa, "iris_pause", 0.8);
    let ta = host.token_of(&sa).unwrap();
    let env = ProcessEnv;
    let door = Door::new(&env);
    let block = host.takes().stop(&sa, ta, &|s| host.token_of(s), &door, &steps_of(&host, &sa)).expect("the log");
    assert_eq!(str_of(&block, "state"), "recorded", "{block:?}");
    let busy = block.get("camera").and_then(|c| c.get("server_busy")).unwrap();
    assert_eq!(busy.get("calls"), Some(&Value::Int(2)), "{busy:?}");
    let seconds = num(busy.get("host_seconds").unwrap());
    assert!((0.85..8.0).contains(&seconds), "the REAL seconds of the two calls (0.6 s and 0.3 s), not a constant: {seconds}");
    let film = block.get("film").unwrap();
    assert_eq!(film.get("server_busy").and_then(|b| b.get("calls")), Some(&Value::Int(2)));
    assert_eq!(film.get("server_busy").and_then(|b| b.get("gaps")), Some(&Value::Int(0)), "D-17: no server-busy gap is ever marked");
    let _ = host.close(&sa, "close");
    let _ = host.close(&sb, "close");
}

#[test]
fn a_screencast_that_delivers_no_frame_is_a_failed_take_with_no_file_and_never_stillness() {
    let _g = serial();
    let me = Private::new("live-noframes");
    let site = Fixture::start(|_, _| Reply::html(PAGE));
    let host = Host::new(world(&me.env), "mcp").expect("a host");
    let opened = host.open(&open_req(&site.url("/")));
    let sid = str_of(&opened, "session").to_string();
    let token = host.token_of(&sid).unwrap();
    let out = me.root.join("none.mp4").to_string_lossy().into_owned();
    // the compositor, the relay and the stop are all real; only the browser's frames are absent (the screencast is never asked for: the measured WebGL shape)
    let (pump, camera, at, steps) = host
        .with_session(&sid, |s| {
            let b = s.browser_weak().upgrade().unwrap();
            let tap = Arc::new(TapShared::default());
            let camera = LiveCamera::prepare(&b, Arc::clone(&tap), camera_spec(&out, Instant::now(), None, "no-target", None)).expect("the camera starts");
            (LivePump::not_started(tap, "no screencast was asked for (the test)"), camera, s.steps.len(), s.steps.clone())
        })
        .unwrap();
    let spec = StartSpec { sid: sid.clone(), token, out: Some(out.clone()), outside_root: true, started_at_step: at, pump: Some(Box::new(pump)), camera: Some(Box::new(camera)), camera_failed: None };
    let env = ProcessEnv;
    let door = Door::new(&env);
    let started = host.takes().start_if_free(spec, &door, &steps).ok().unwrap();
    assert_eq!(str_of(&started, "state"), "take-started");
    own_call(&host, &sid, "iris_pause", 0.6);
    let block = host.takes().stop(&sid, token, &|s| host.token_of(s), &door, &steps_of(&host, &sid)).expect("the log");
    assert_eq!(str_of(&block, "state"), lt::FAILED, "zero frames is never `recorded`: {block:?}");
    assert_eq!(block.get("filmed"), Some(&Value::Bool(false)));
    let reason = str_of(&block, "reason");
    assert!(reason.contains("delivered no frame") && reason.contains("not a page holding still") && reason.contains("no file was written"), "{reason}");
    assert!(!std::path::Path::new(&out).exists(), "no file, not even a black one");
    assert!(!std::path::Path::new(&format!("{out}.partial")).exists());
    let _ = host.close(&sid, "close");
}

/// Close every page target but the session's own: the compositor goes, so every pull the spool makes fails.
fn close_the_compositor(host: &Host<'_>, sid: &str) {
    let (b, own) = host.with_session(sid, |s| (s.browser_weak().upgrade().expect("the browser is alive"), s.page().target_id.clone())).expect("the session");
    let listed = b.call(None, "Target.getTargets", dict(vec![]), Deadline::after(Duration::from_secs(15))).expect("the target list");
    let Some(Value::List(infos)) = listed.get("targetInfos") else { panic!("targetInfos in {listed:?}") };
    let mut closed = 0;
    for info in infos {
        let (kind, id) = (info.get("type").and_then(Value::as_str).unwrap_or(""), info.get("targetId").and_then(Value::as_str).unwrap_or(""));
        if kind == "page" && id != own {
            b.call(None, "Target.closeTarget", dict(vec![("targetId", Value::Str(id.to_string()))]), Deadline::after(Duration::from_secs(5))).expect("the compositor closes");
            closed += 1;
        }
    }
    assert_eq!(closed, 1, "exactly one page target is the compositor: {infos:?}");
}

/// Run the server's timer until the spool has had `servings` looks at the (closed) compositor: each look is at least `SPOOL_EVERY_SECONDS` after the last.
fn tick_for(host: &Host<'_>, seconds: f64) {
    let env = ProcessEnv;
    let door = Door::new(&env);
    let end = Instant::now() + Duration::from_secs_f64(seconds);
    while Instant::now() < end {
        host.takes().service(&|sid| host.try_with_session(sid, |s| s.steps.clone()), &door);
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// MED-2 of the P8-46 review round 1: the camera hard-coded `spool.strikes: 0` and `spool.lost: false` and left the frozen "the spool was lost" sentence out, though its spool counts both. Here the
/// spool's every pull fails (its compositor target was closed under it), so the take's own account must say so: strikes, `lost`, in both blocks of the answer, and the sentence in the reason.
#[test]
fn a_spool_that_cannot_pull_reports_its_strikes_and_that_it_gave_up_after_three() {
    let _g = serial();
    let me = Private::new("live-spoolstrikes");
    let site = Fixture::start(|_, _| Reply::html(PAGE));
    let host = Host::new(world(&me.env), "mcp").expect("a host");
    let sid = str_of(&host.open(&open_req(&site.url("/"))), "session").to_string();
    let out = me.root.join("strikes.mp4").to_string_lossy().into_owned();
    assert_eq!(str_of(&start_take(&host, &sid, &out), "state"), "take-started");
    close_the_compositor(&host, &sid);
    // the spool looks every 0.5 s: three failed looks in a row end its mid-take pulls, and it makes no fourth
    tick_for(&host, 4.0);
    let token = host.token_of(&sid).unwrap();
    let env = ProcessEnv;
    let door = Door::new(&env);
    let block = host.takes().stop(&sid, token, &|s| host.token_of(s), &door, &steps_of(&host, &sid)).expect("the take's log");
    let spool = block.get("camera").and_then(|c| c.get("spool")).unwrap_or_else(|| panic!("camera.spool in {block:?}"));
    assert_eq!(spool.get("strikes"), Some(&Value::Int(3)), "the spool gave up at three and made no fourth pull: {spool:?}");
    assert_eq!(spool.get("lost"), Some(&Value::Bool(true)), "{spool:?}");
    // the sidecar beside the film says the same (`take.spool`), when the take wrote one
    let sidecar = block.get("sidecar").and_then(Value::as_str).unwrap_or_else(|| panic!("a sidecar path in {block:?}"));
    let side = iris_state::json::loads(&std::fs::read(sidecar).expect("the sidecar")).expect("JSON");
    assert_eq!(side.get("take").and_then(|t| t.get("spool")).and_then(|sp| sp.get("lost")), Some(&Value::Bool(true)), "{side:?}");
    let reason = str_of(&block, "reason");
    assert!(reason.contains("; the spool was lost after chunk 0 (3 pulls in a row failed), so everything after it stayed in the compositor until the end: a kill in that stretch would have left only the prefix"), "{reason}");
    let _ = host.close(&sid, "close");
}

/// Set a process-wide cap for one test and put it back (the tests that do this hold `serial()`).
struct CapEnv(&'static str);

impl CapEnv {
    fn set(name: &'static str, value: &str) -> CapEnv {
        unsafe { std::env::set_var(name, value) };
        lt::load_flag(&ProcessEnv);
        CapEnv(name)
    }
}

impl Drop for CapEnv {
    fn drop(&mut self) {
        unsafe { std::env::remove_var(self.0) };
        lt::load_flag(&ProcessEnv);
    }
}

fn run_until_ended(host: &Host<'_>, seconds: f64) -> bool {
    let env = ProcessEnv;
    let door = Door::new(&env);
    let end = Instant::now() + Duration::from_secs_f64(seconds);
    while Instant::now() < end {
        host.takes().service(&|sid| host.try_with_session(sid, |s| s.steps.clone()), &door);
        if !host.takes().is_active() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    false
}

#[test]
fn the_wall_cap_ends_a_take_that_the_environment_lowered_and_the_film_is_finished() {
    let _g = serial();
    let me = Private::new("live-wallcap");
    let site = Fixture::start(|_, _| Reply::html(PAGE));
    let host = Host::new(world(&me.env), "mcp").expect("a host");
    let sid = str_of(&host.open(&open_req(&site.url("/"))), "session").to_string();
    let out = me.root.join("wall.mp4").to_string_lossy().into_owned();
    let _cap = CapEnv::set(lt::WALL_CAP_ENV, "2");
    assert_eq!(lt::wall_cap(&ProcessEnv), 2.0);
    assert_eq!(str_of(&start_take(&host, &sid, &out), "state"), "take-started");
    own_call(&host, &sid, "iris_pause", 0.5);
    assert!(run_until_ended(&host, 12.0), "the take must end itself at the wall cap");
    // the log waits for the session's next stop, with the cap as its cause and a film that was finished
    let token = host.token_of(&sid).unwrap();
    let env = ProcessEnv;
    let door = Door::new(&env);
    let block = host.takes().stop(&sid, token, &|s| host.token_of(s), &door, &steps_of(&host, &sid)).expect("the finished log");
    assert_eq!(str_of(&block, "ended_by"), "wall-cap", "{block:?}");
    assert_eq!(str_of(&block, "state"), "recorded", "{block:?}");
    let container = mp4::read(&path_of(&block, "path"));
    assert!(container.ok && container.samples > 0, "{container:?}");
    assert!(str_of(&block, "reason").contains("wall cap of 2 s"), "{}", str_of(&block, "reason"));
    let _ = host.close(&sid, "close");
}

#[test]
fn the_spool_cap_ends_a_take_once_the_film_on_disk_reaches_it() {
    let _g = serial();
    let me = Private::new("live-spoolcap");
    let site = Fixture::start(|_, _| Reply::html(PAGE));
    let host = Host::new(world(&me.env), "mcp").expect("a host");
    let sid = str_of(&host.open(&open_req(&site.url("/"))), "session").to_string();
    let out = me.root.join("spool.mp4").to_string_lossy().into_owned();
    let _cap = CapEnv::set(lt::SPOOL_CAP_ENV, "3000");
    assert_eq!(lt::spool_cap(&ProcessEnv), 3000);
    assert_eq!(str_of(&start_take(&host, &sid, &out), "state"), "take-started");
    own_call(&host, &sid, "iris_pause", 0.5);
    assert!(run_until_ended(&host, 20.0), "the take must end itself at the spool cap");
    let token = host.token_of(&sid).unwrap();
    let env = ProcessEnv;
    let door = Door::new(&env);
    let block = host.takes().stop(&sid, token, &|s| host.token_of(s), &door, &steps_of(&host, &sid)).expect("the finished log");
    assert_eq!(str_of(&block, "ended_by"), "spool-cap", "{block:?}");
    assert!(str_of(&block, "reason").contains("spool cap of 3000 bytes"), "{}", str_of(&block, "reason"));
    let _ = host.close(&sid, "close");
}

#[test]
fn a_text_capable_call_raises_the_shield_before_it_runs_and_a_margin_after_it_the_timer_lowers_it() {
    let _g = serial();
    let me = Private::new("live-shield-up");
    let site = Fixture::start(|_, _| Reply::html(PAGE));
    let host = Host::new(world(&me.env), "mcp").expect("a host");
    let sid = str_of(&host.open(&open_req(&site.url("/"))), "session").to_string();
    let out = me.root.join("shield.mp4").to_string_lossy().into_owned();
    assert_eq!(str_of(&start_take(&host, &sid, &out), "state"), "take-started");
    own_call(&host, &sid, "iris_pause", 0.5);
    // a call that can type: the shield is up before it is dispatched and, with no credential typed (no stick), the timer lowers it a margin (1 s) after the call ends
    let token = host.token_of(&sid).unwrap();
    let args = Value::dict(vec![("session".into(), Value::Str(sid.clone())), ("verb".into(), Value::Str("type".into())), ("value".into(), Value::Str("hunter2".into()))]);
    let handle = host.takes().begin_call("iris_act", Some((&sid, token)), 1, &args);
    host.takes().end_call(handle, None, &steps_of(&host, &sid));
    std::thread::sleep(Duration::from_millis(1600));
    let block = host.takes().stop(&sid, token, &|s| host.token_of(s), &Door::new(&ProcessEnv), &steps_of(&host, &sid)).expect("the log");
    let shield = block.get("camera").and_then(|c| c.get("shield")).unwrap();
    assert_eq!(shield.get("text_capable_calls"), Some(&Value::Int(1)), "{shield:?}");
    assert_eq!(shield.get("raised"), Some(&Value::Int(1)), "{shield:?}");
    assert_eq!(shield.get("sticky"), Some(&Value::Bool(false)), "{shield:?}");
    assert_eq!(shield.get("up_now"), Some(&Value::Bool(false)), "no stick holds it, so the margin lowered it: {shield:?}");
    assert!(num(shield.get("frames_shielded").unwrap()) > 0.0, "frames that arrived while it was up were dropped, not filmed: {shield:?}");
    let _ = host.close(&sid, "close");
}

/// One call of the take's own session that logs ONE act step whose locator carries the page's accessible `name` (what an act by ref with no caller locator stores: `locators::derive` over the
/// page's own nodes), and that takes `seconds`. The tool is the pause, which types nothing, so the shield stays down and the take films.
fn named_call(host: &Host<'_>, sid: &str, name: &str, seconds: f64) {
    let token = host.token_of(sid).unwrap();
    let steps_len = steps_of(host, sid).len();
    let args = Value::dict(vec![("session".into(), Value::Str(sid.to_string()))]);
    let handle = host.takes().begin_call("iris_pause", Some((sid, token)), steps_len, &args);
    assert!(handle.is_some(), "a call of the recorded session is noted");
    host.with_session(sid, |s| {
        let locator = Value::dict(vec![("role".into(), Value::Str("button".into())), ("name".into(), Value::Str(name.to_string()))]);
        s.log_step_with("click", vec![("ref", Value::Str("e1".into())), ("locator", locator), ("state", Value::Str("acted".into()))]);
    });
    std::thread::sleep(Duration::from_secs_f64(seconds));
    host.takes().end_call(handle, None, &steps_of(host, sid));
}

/// The timeline's rows of a finished take's sidecar: every `name` they carry.
fn names_of(block: &Value) -> Vec<Value> {
    let sidecar = block.get("sidecar").and_then(Value::as_str).expect("a sidecar path");
    let side = iris_state::json::loads(&std::fs::read(sidecar).expect("the sidecar")).expect("JSON");
    match side.get("timeline").and_then(|t| t.get("steps")) {
        Some(Value::List(rows)) => rows.iter().map(|r| r.get("name").cloned().unwrap_or(Value::Null)).collect(),
        other => panic!("timeline.steps: {other:?}"),
    }
}

const CANARY: &str = "hunter2-ZQXJ-canary";

/// A stand-in for the server's table of session states: `Some(values)` while it holds the state, `None` once the reaper's prune has dropped it (what `shared::typed_secrets_read` answers).
type Table = Arc<std::sync::Mutex<Option<Vec<String>>>>;

fn reader_of(table: &Table) -> Secrets {
    let table = Arc::clone(table);
    Arc::new(move || match table.lock().unwrap().clone() {
        Some(values) => TypedRead::Held(values),
        None => TypedRead::Absent,
    })
}

fn stop_and_read(host: &Host<'_>, sid: &str) -> Value {
    let token = host.token_of(sid).unwrap();
    let block = host.takes().stop(sid, token, &|s| host.token_of(s), &Door::new(&ProcessEnv), &steps_of(host, sid)).expect("the log");
    assert_eq!(str_of(&block, "state"), "recorded", "{block:?}");
    block
}

/// M-1 of the P8-46 security audit. A page that builds an accessible name from a typed credential ("Sign in as <it>") puts it in the step's locator; the camera sweeps the name at the FINISH, with the
/// values the session had typed. The server's reaper forgets the state of a session whose handle has gone, and a close removes the handle before it finishes the take, so that read could answer
/// nothing and the credential went into the sidecar. The camera now keeps what it read as each call ended.
#[test]
fn a_name_that_echoes_a_typed_credential_is_swept_though_the_server_forgot_the_session_state_before_the_finish() {
    let _g = serial();
    let me = Private::new("live-name-swept");
    let site = Fixture::start(|_, _| Reply::html(PAGE));
    let host = Host::new(world(&me.env), "mcp").expect("a host");
    let sid = str_of(&host.open(&open_req(&site.url("/"))), "session").to_string();
    let out = me.root.join("swept.mp4").to_string_lossy().into_owned();
    let table: Table = Arc::new(std::sync::Mutex::new(Some(vec![CANARY.to_string()])));
    assert_eq!(str_of(&start_take_with(&host, &sid, &out, Some(reader_of(&table))), "state"), "take-started");
    named_call(&host, &sid, &format!("Sign in as {CANARY}"), 0.8);
    // THE PRUNE LANDS before the finish reads: the handle is gone and the reaper's tick came
    *table.lock().unwrap() = None;
    let block = stop_and_read(&host, &sid);
    let names = names_of(&block);
    assert_eq!(names.len(), 1, "{names:?}");
    let everything = format!("{names:?}");
    assert!(!everything.contains(CANARY), "the sidecar's timeline carries the typed credential: {everything}");
    let sidecar_text = std::fs::read_to_string(block.get("sidecar").and_then(Value::as_str).unwrap()).unwrap();
    assert!(!sidecar_text.contains(CANARY), "the sidecar file carries the typed credential");
    let _ = host.close(&sid, "close");
}

/// The state is held at the finish too (no prune): the name is swept as it always was.
#[test]
fn a_name_that_echoes_a_typed_credential_is_swept_when_the_state_is_still_held() {
    let _g = serial();
    let me = Private::new("live-name-held");
    let site = Fixture::start(|_, _| Reply::html(PAGE));
    let host = Host::new(world(&me.env), "mcp").expect("a host");
    let sid = str_of(&host.open(&open_req(&site.url("/"))), "session").to_string();
    let out = me.root.join("held.mp4").to_string_lossy().into_owned();
    let table: Table = Arc::new(std::sync::Mutex::new(Some(vec![CANARY.to_string()])));
    assert_eq!(str_of(&start_take_with(&host, &sid, &out, Some(reader_of(&table))), "state"), "take-started");
    named_call(&host, &sid, &format!("Sign in as {CANARY}"), 0.8);
    let block = stop_and_read(&host, &sid);
    let names = names_of(&block);
    assert_eq!(names.len(), 1, "{names:?}");
    assert!(!format!("{names:?}").contains(CANARY), "{names:?}");
    assert!(matches!(&names[0], Value::Str(n) if n.starts_with("Sign in as ")), "the rest of the name is the page's: {names:?}");
    let _ = host.close(&sid, "close");
}

/// The other side of it: a name with nothing typed in the session is the page's name, unchanged (escaped and bounded as ever), whether the server never made a state, holds an empty one, or
/// dropped it.
#[test]
fn a_name_with_no_credential_typed_is_carried_unchanged_whether_or_not_the_server_holds_the_state() {
    let _g = serial();
    let me = Private::new("live-name-plain");
    let site = Fixture::start(|_, _| Reply::html(PAGE));
    let host = Host::new(world(&me.env), "mcp").expect("a host");
    let sid = str_of(&host.open(&open_req(&site.url("/"))), "session").to_string();
    let out = me.root.join("plain.mp4").to_string_lossy().into_owned();
    // nothing was ever typed: the session has no state (a read makes none), so every read answers Absent
    let table: Table = Arc::new(std::sync::Mutex::new(None));
    assert_eq!(str_of(&start_take_with(&host, &sid, &out, Some(reader_of(&table))), "state"), "take-started");
    named_call(&host, &sid, "Sign in", 0.8);
    let block = stop_and_read(&host, &sid);
    assert_eq!(names_of(&block), vec![Value::Str("Sign in".to_string())], "a state that never was holds no credential, so the name is the page's");
    let _ = host.close(&sid, "close");
    // an empty state that the reaper then dropped, with every call ended: nothing could have been typed
    let me = Private::new("live-name-plain-pruned");
    let host = Host::new(world(&me.env), "mcp").expect("a host");
    let sid = str_of(&host.open(&open_req(&site.url("/"))), "session").to_string();
    let out = me.root.join("pruned.mp4").to_string_lossy().into_owned();
    let table: Table = Arc::new(std::sync::Mutex::new(Some(Vec::new())));
    assert_eq!(str_of(&start_take_with(&host, &sid, &out, Some(reader_of(&table))), "state"), "take-started");
    named_call(&host, &sid, "Sign in", 0.8);
    *table.lock().unwrap() = None;
    let block = stop_and_read(&host, &sid);
    assert_eq!(names_of(&block), vec![Value::Str("Sign in".to_string())]);
    let _ = host.close(&sid, "close");
}

/// FAIL CLOSED. A call is running when the state goes (the close came in the middle of an act, or the reaper pruned it): what that call typed is in no read, so NO name is carried, whatever
/// the earlier calls read. A row with no name is `null`, which is the camera's answer to a name it cannot vouch for.
#[test]
fn a_state_that_goes_while_a_call_is_running_withholds_every_name_rather_than_write_one_unswept() {
    let _g = serial();
    let me = Private::new("live-name-gap");
    let site = Fixture::start(|_, _| Reply::html(PAGE));
    let host = Host::new(world(&me.env), "mcp").expect("a host");
    let sid = str_of(&host.open(&open_req(&site.url("/"))), "session").to_string();
    let out = me.root.join("gap.mp4").to_string_lossy().into_owned();
    let table: Table = Arc::new(std::sync::Mutex::new(Some(Vec::new())));
    assert_eq!(str_of(&start_take_with(&host, &sid, &out, Some(reader_of(&table))), "state"), "take-started");
    named_call(&host, &sid, "Sign in", 0.8);
    // the next call begins (it will type) and the state is gone before it ends
    let token = host.token_of(&sid).unwrap();
    let args = Value::dict(vec![("session".into(), Value::Str(sid.clone()))]);
    let open_call = host.takes().begin_call("iris_pause", Some((&sid, token)), steps_of(&host, &sid).len(), &args);
    assert!(open_call.is_some());
    *table.lock().unwrap() = None;
    let block = stop_and_read(&host, &sid);
    assert_eq!(names_of(&block), vec![Value::Null], "a name is not written when a credential may be missing from the sweep");
    let _ = host.close(&sid, "close");
}
