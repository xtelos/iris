//! P8-44 stage 4, against the real browser: the take WITH a camera (`iris_ritual::film_take::film`) end to end.
//!
//! * a plain take writes a film CHROME encoded (iris authors no encoder, I-9) that the container reader accepts, beside a sidecar that names it, over a click the page really received;
//! * a take run with `--out ""` films, keeps nothing and says `unverified:no-file` (never `recorded`);
//! * a screencast that delivers NO frame is `refused:no-frames`, never stillness and never a file (`film_with(.., false)`: the screencast delivers nothing, as the measured WebGL route's does, which no fixture page can produce: a settled, frozen or minimised page still sends one frame);
//! * a take leaves no profile directory behind.
//!
//! **Without a browser these tests FAIL and never skip** (`common::chrome`).

mod common;

use std::path::{Path, PathBuf};

use common::*;
use iris_browser::discover::Mode;
use iris_browser::pin::Target;
use iris_ritual::film_take::{self, HostFacts};
use iris_ritual::oneshot::{open_for_record, World};
use iris_ritual::recorder::{self, Ask, Plan};
use iris_ritual::signin::{self, Login};
use iris_ritual::take_login::{Profiled, TakeLogin};
use iris_script::flow::FlowRoots;
use iris_state::dirs::Platform;
use iris_state::outpath::Door;
use iris_verdict::Value;

const PAGE: &str = "<!doctype html><title>Take</title><style>body{margin:0;font:16px system-ui}button{font-size:18px;padding:10px;margin:8px}</style><button id=go>Go</button><div id=out>ready</div>\
<script>document.getElementById('go').onclick=function(){document.getElementById('out').textContent='went';};</script>";

fn click_go() -> &'static str {
    r#"{"format": 2, "header": {"record": {"width": 640, "height": 400}}, "steps": [
        {"kind": "act", "verb": "click", "locator": {"role": "button", "name": "Go"}},
        {"kind": "check", "check": "text", "expected": "went"}]}"#
}

fn pause() -> &'static str {
    r#"{"format": 2, "header": {"record": {"width": 320, "height": 200}}, "steps": [{"kind": "pause", "seconds": 0.2}]}"#
}

fn plan_of(p: &Private, screenplay: &str, url: &str, out: Option<&Path>) -> Plan {
    let file = p.root.join("sp.json");
    std::fs::write(&file, screenplay).unwrap();
    let ask = Ask {
        path: file.to_string_lossy().into_owned(),
        url: Some(url.to_string()),
        out: out.map(|o| o.to_string_lossy().into_owned()),
        direct: true,
        outside_root: true,
        allow_schemes: vec![],
        ..Ask::default()
    };
    let roots = FlowRoots { config: p.root.join("home/.config/iris").to_string_lossy().into_owned(), checkout: None };
    let door = Door::new(&p.env);
    match recorder::plan(&ask, &roots, &door) {
        Ok(plan) => plan,
        Err(e) => panic!("the screenplay does not plan: {e:?}"),
    }
}

fn world(p: &Private) -> World<'_> {
    World { env: &p.env, chrome_override: Some(chrome().into_os_string()), platform: Platform::Linux, target: Target::current(), discovery: Mode::PythonParity, scheme_env: None }
}

/// One take of `plan` the way `record_cli` runs it: open, film, close. `screencast = false` is the WebGL shape (the screencast delivers nothing: see `film_with`).
fn take(p: &Private, plan: &Plan, screencast: bool) -> Value {
    let w = world(p);
    let rec = open_for_record(&w, &chrome(), (plan.width, plan.height), vec![]).unwrap_or_else(|e| panic!("open: {e:?}"));
    let mut act = iris_ritual::act::real::ActState::default();
    let door = Door::new(&p.env);
    let res = {
        let mut d = iris_ritual::act::real::RealDrive::new(rec.browser(), rec.page(), &mut act);
        let began = iris_ritual::act::Drive::monotonic(&mut d);
        match film_take::film_with(rec.browser(), rec.page(), &mut d, &door, plan, began, &HostFacts::default(), screencast) {
            Ok(r) => r,
            Err(e) => panic!("the take raised: {e:?}"),
        }
    };
    assert_eq!(rec.close(), "closed");
    res
}

/// P8-45 stage 1: a sidecar the Rust recorder wrote holds the schema, the film rehashed (`iris_ritual::timeline_schema`, the port of the frozen validator). The frozen module itself used to be run over
/// the same file here (`python3 -m iris.timeline_schema --film <film> <sidecar>`); it is retired, and what held the port to it is the recorded corpus (`timeline_differential.rs`, `timeline-differential.json`) and
/// the contract suite's `side: timeline` cases (`conformance/cases/P8-45/`).
fn the_sidecar_holds_the_schema_for_both_validators(out: &Path) {
    let (film, side) = (out.to_string_lossy().into_owned(), format!("{}.json", out.display()));
    let args = vec!["--film".to_string(), film, side.clone()];
    let rust = iris_ritual::timeline_schema::main(&args);
    assert_eq!((rust.code, rust.stdout.as_str()), (0, format!("{side}: the timeline holds the schema\n").as_str()), "the port says: {}", rust.stdout);
    the_timeline_keys_are_in_the_frozen_order(&sidecar_of(out));
}

fn keys_of(v: &Value) -> Vec<&str> {
    match v {
        Value::Dict(items) => items.iter().map(|(k, _)| k.as_str()).collect(),
        other => panic!("not a dict: {other:?}"),
    }
}

/// P8-45 review round 1 (F1): THE ORDER of the timeline's keys, which the conformance comparator cannot see (it compares key SETS) and the Q-10 rule holds Exact. Both validators are blind to it too
/// (a schema is a set), so this reads the real sidecar a Rust take wrote against the insertion order of `recorder._timeline` and its helpers, copied from the frozen source (`recorder.py` 1307-1416 and
/// the row builders under it, `timeline_film.py` 254-309, `_stamps` and `read_*`). The differential `film_timeline_differential` holds the same orders over a corpus the frozen function built; this holds
/// them over a take the real browser made, where the `film` block (built inline in `_film_take`) and the region and target rows are also written.
fn the_timeline_keys_are_in_the_frozen_order(side: &Value) {
    fn expect(what: &str, v: &Value, want: &[&str]) {
        assert_eq!(keys_of(v), want, "the keys of {what} are not in the frozen recorder's order");
    }
    let t = side.get("timeline").expect("the sidecar has a timeline");
    expect("the timeline", t, &["version", "clock", "derived_from", "frame", "film", "steps", "chapters", "cursor", "marks", "reserved", "film_gaps", "film_gaps_reason", "film_gaps_capped", "film_gaps_threshold_s"]);
    let clock = t.get("clock").unwrap();
    expect("the clock", clock, &["basis", "origin", "unit", "source", "stamp_jitter_s", "span_check"]);
    expect("clock.span_check", clock.get("span_check").unwrap(), &["ok", "recorder_span_s", "container_s", "diff_s", "tolerance_s", "container_basis", "reason"]);
    expect("film", t.get("film").unwrap(), &["seconds", "mime_type", "mime_type_requested", "sha256", "bytes", "reason"]);
    expect(
        "the cursor",
        t.get("cursor").unwrap(),
        &["basis", "unit", "samples", "raw_count", "thinned", "capped_by_compositor", "reason", "clicks"],
    );
    for click in rows_in(t.get("cursor").unwrap(), "clicks") {
        expect("a click", click, &["n", "id", "verb", "t", "t_basis", "window", "point"]);
    }
    for chapter in rows_in(t, "chapters") {
        expect("a chapter", chapter, &["n", "id", "t", "label"]);
    }
    if let Some(Value::List(gaps)) = t.get("film_gaps") {
        for gap in gaps {
            let n = gap.get("n").is_some();
            expect("a film gap", gap, if n { &["t0", "t1", "why", "n"] } else { &["t0", "t1", "why"] });
        }
    }
    for row in rows_in(t, "steps") {
        let mut want: Vec<&str> = vec!["n", "id", "id_source", "kind", "verb", "state", "ran", "start", "end", "reason", "hidden"];
        if row.get("ramp").is_some() {
            want.push("ramp");
        }
        want.extend(["t_action", "t_acted", "motion", "target", "regions", "caption", "zoom", "still", "still_reason"]);
        want.extend(["opened_pages", "opened_pages_total", "download"].into_iter().filter(|k| row.get(k).is_some()));
        expect("a step row", row, &want);
        if let Some(m @ Value::Dict(_)) = row.get("motion") {
            expect("a motion", m, &["frames_relayed", "frames_decoded"]);
        }
        if let Some(c @ Value::Dict(_)) = row.get("caption") {
            expect("a caption", c, if c.get("place").is_some() { &["text", "start", "end", "place"] } else { &["text", "start", "end"] });
        }
        if let Some(z @ Value::Dict(_)) = row.get("zoom") {
            expect("a zoom", z, &["state", "source", "crop", "seconds", "reason", "start", "factor", "rect"]);
        }
        if let Some(s @ Value::Dict(_)) = row.get("still") {
            expect("a still", s, &["path", "width", "height", "scale", "scale_asked", "dpr", "bytes", "sha256", "evidence", "t"]);
        }
        if let Some(target @ Value::Dict(_)) = row.get("target") {
            expect("a target", target, &["source", "moment", "rect", "reason", "t"]);
        }
        for region in rows_in(row, "regions") {
            let mut want = vec!["name", "source", "moment", "rect", "reason", "zoom_crop"];
            if region.get("matches").is_some() {
                want.push("matches");
            }
            want.push("t");
            expect("a region", region, &want);
        }
    }
}

fn rows_in<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    match v.get(key) {
        Some(Value::List(l)) => l,
        _ => &[],
    }
}

/// P8-45 stage 3: the `.vtt` a Rust take wrote is byte for byte what the Rust writer (`iris_ritual::vtt::webvtt`, held to the frozen `vtt.webvtt` by its own recorded cases) makes of the sidecar's own
/// timeline, and it holds the cues the sidecar counts. Returns the number of cues found (the lines with a ` --> ` timing). The frozen strict WebVTT parser (`tests/test_vtt.py`) that used to read it
/// here is retired with the Python tree.
fn the_vtt_is_what_the_rust_writer_makes_of_the_sidecar_timeline(vtt: &Path, side: &Path) -> i64 {
    let text = std::fs::read_to_string(vtt).expect("the .vtt is UTF-8");
    let side = iris_state::json::loads(&std::fs::read(side).expect("the sidecar")).expect("the sidecar parses");
    let want = iris_ritual::vtt::webvtt(side.get("timeline").expect("the sidecar's timeline"));
    assert_eq!(text, want, "the file is not what the writer makes of the sidecar timeline");
    text.lines().filter(|l| l.contains(" --> ")).count() as i64
}

fn int_of(v: &Value, key: &str) -> i64 {
    match v.get(key) {
        Some(Value::Int(i)) => *i,
        other => panic!("{key} is {other:?} in {v:?}"),
    }
}

/// The film is Chrome's: `MediaRecorder` over `captureStream` made the bytes, and iris wrote them. The container reader accepts the file, it holds samples, its hash is the timeline's, and the sidecar
/// beside it names it. Nothing but a click the page received moved the ledger.
#[test]
fn a_plain_take_writes_a_film_chrome_encoded_that_the_container_reader_accepts() {
    let _g = serial();
    let site = Fixture::start(|_, _| Reply::html(PAGE));
    let p = Private::new("film-take-writes");
    let out = p.root.join("film.mp4");
    let plan = plan_of(&p, click_go(), &site.url("/"), Some(&out));
    let res = take(&p, &plan, true);
    assert_eq!(str_of(&res, "state"), "recorded", "{res:?}");
    assert_eq!(str_of(&res, "verdict"), "acted", "{res:?}");
    assert_eq!(str_of(&res, "out"), out.to_string_lossy());
    let film = iris_ritual::mp4::read(&out.to_string_lossy());
    assert!(film.ok, "the container reader refused Chrome's film: {:?}", film.error);
    assert_eq!(film.complete, Some(true), "{:?}", film.incomplete_reason);
    assert!(film.samples > 0, "a film with no samples is a header, not a film");
    assert!(int_of(&res, "frames") > 0, "{res:?}");
    assert_eq!(int_of(&res, "bytes"), std::fs::metadata(&out).unwrap().len() as i64);
    assert_eq!(res.get("container").and_then(|c| c.get("ok")), Some(&Value::Bool(true)), "{res:?}");
    // the timeline names the film it is about, by the hash of the bytes iris kept
    let sha = res.get("timeline").and_then(|t| t.get("film")).and_then(|f| f.get("sha256")).and_then(Value::as_str).expect("a recorded take's timeline carries its film's hash");
    let bytes = std::fs::read(&out).unwrap();
    let digest = ring::digest::digest(&ring::digest::SHA256, &bytes);
    let hex: String = digest.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(sha, hex);
    // the sidecar rides beside it, and no `.lost.json` does
    let sidecar = p.root.join("film.mp4.json");
    assert!(sidecar.exists(), "no sidecar beside the film");
    assert!(!p.root.join("film.mp4.lost.json").exists());
    assert_eq!(str_of(&res, "sidecar"), sidecar.to_string_lossy());
    the_sidecar_holds_the_schema_for_both_validators(&out);
    // the part file the film was assembled in is gone
    let stray: Vec<_> = std::fs::read_dir(&p.root).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().ends_with(".part")).collect();
    assert!(stray.is_empty(), "{stray:?}");
    assert!(p.profile_dirs().is_empty(), "{:?}", p.profile_dirs());
}

/// A page that repaints every 100 ms, so MediaRecorder cuts several fragments (a static page makes ONE however long it is filmed).
const ANIMATED: &str = "<!doctype html><title>Anim</title><style>body{margin:0}#b{width:30vw;height:30vh;background:#c33}</style><div id=b></div>\
<script>var n=0;setInterval(function(){n++;var b=document.getElementById('b');b.style.marginLeft=(n%40)+'vw';b.style.background=(n%2)?'#c33':'#33c'},100)</script>";

fn long_pause() -> &'static str {
    r#"{"format": 2, "header": {"record": {"width": 320, "height": 200}}, "steps": [{"kind": "pause", "seconds": 3.0}]}"#
}

/// `--chunked`: the spool appends chunks to the part file WHILE the take runs (the hold is serviced in slices), the write-out carries on from the same part file, and the film that lands at `--out` is
/// whole and read back by the container reader. The result says it was chunked, and the sidecar counts the chunks the spool wrote mid-take (never zero on a take this long).
#[test]
fn a_chunked_take_spools_chunks_while_it_runs_and_the_film_that_lands_is_whole() {
    let _g = serial();
    let site = Fixture::start(|_, _| Reply::html(ANIMATED));
    let p = Private::new("film-take-chunked");
    let out = p.root.join("film.mp4");
    let mut plan = plan_of(&p, long_pause(), &site.url("/"), Some(&out));
    plan.chunked = true;
    let res = take(&p, &plan, true);
    assert_eq!(str_of(&res, "state"), "recorded", "{res:?}");
    assert_eq!(res.get("chunked"), Some(&Value::Bool(true)), "{res:?}");
    let film = iris_ritual::mp4::read(&out.to_string_lossy());
    assert!(film.ok && film.complete == Some(true), "{:?} {:?}", film.error, film.incomplete_reason);
    the_sidecar_holds_the_schema_for_both_validators(&out);
    let side = sidecar_of(&out);
    let spooled = side.get("file").and_then(|f| f.get("chunks_spooled")).cloned();
    assert!(matches!(spooled, Some(Value::Int(n)) if n > 0), "the spool appended nothing mid-take: {spooled:?}");
    // Owed from P8-30 (`test_timeline_take`, a chunked take hashes what the spool appended and what the write-out added): the film at `--out` is the spool's chunks AND the write-out's tail, and BOTH
    // copies of its hash (the sidecar's `file.sha256`, the timeline's `film.sha256`, which is also what the result carries) are the SHA-256 of those bytes as they lie on disk.
    let digest = ring::digest::digest(&ring::digest::SHA256, &std::fs::read(&out).unwrap());
    let hex: String = digest.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    let file_sha = side.get("file").and_then(|f| f.get("sha256")).and_then(Value::as_str);
    let film_sha = side.get("timeline").and_then(|t| t.get("film")).and_then(|f| f.get("sha256")).and_then(Value::as_str);
    let result_sha = res.get("timeline").and_then(|t| t.get("film")).and_then(|f| f.get("sha256")).and_then(Value::as_str);
    assert_eq!((file_sha, film_sha, result_sha), (Some(hex.as_str()), Some(hex.as_str()), Some(hex.as_str())), "a chunked take's hashes are not the bytes of its film");
    let stray: Vec<_> = std::fs::read_dir(&p.root).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().ends_with(".part")).collect();
    assert!(stray.is_empty(), "{stray:?}");
    assert!(!p.root.join("film.mp4.partial").exists(), "a whole film leaves no partial");
    assert!(p.profile_dirs().is_empty(), "{:?}", p.profile_dirs());
}

/// `--out ""` films and keeps nothing: that is `unverified:no-file`, never `recorded`, and no file of any name appears.
#[test]
fn a_take_with_no_out_films_and_keeps_nothing() {
    let _g = serial();
    let p = Private::new("film-take-no-out");
    let plan = plan_of(&p, pause(), "about:blank", Some(Path::new("")));
    let res = take(&p, &plan, true);
    assert_eq!(str_of(&res, "state"), "unverified:no-file", "{res:?}");
    assert_eq!(res.get("out"), Some(&Value::Null));
    assert_eq!(res.get("sidecar"), Some(&Value::Null));
    assert!(int_of(&res, "frames") > 0, "the take was filmed: {res:?}");
    let left: Vec<_> = std::fs::read_dir(&p.root).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.ends_with(".mp4") || n.ends_with(".json") && n != "sp.json").collect();
    assert!(left.is_empty(), "{left:?}");
}

/// ZERO FRAMES IS NEVER STILLNESS (T-06): a screencast that started and delivered nothing is `refused:no-frames`, with no film and no file, and the camera drops no frame on the way (there were none).
#[test]
fn a_screencast_that_delivers_nothing_is_refused_never_called_stillness_and_writes_no_file() {
    let _g = serial();
    let p = Private::new("film-take-no-frames");
    let out = p.root.join("film.mp4");
    let plan = plan_of(&p, pause(), "about:blank", Some(&out));
    let res = take(&p, &plan, false);
    assert_eq!(str_of(&res, "state"), "refused:no-frames", "{res:?}");
    assert!(str_of(&res, "reason").contains("delivered no frame at all"), "{}", str_of(&res, "reason"));
    assert_eq!(int_of(&res, "frames"), 0);
    assert_eq!(int_of(&res, "forwarded"), 0);
    assert_eq!(int_of(&res, "dropped_frames"), 0);
    assert!(!out.exists(), "a take that filmed nothing wrote a file");
    assert!(!p.root.join("film.mp4.json").exists());
    assert!(!p.root.join("film.mp4.lost.json").exists());
    assert!(p.profile_dirs().is_empty(), "{:?}", p.profile_dirs());
}

const GLIDE_PAGE: &str = "<!doctype html><title>Glide</title>\
<style>html,body{margin:0;background:#0d1117;height:100%}button{position:fixed;width:80px;height:50px;border:0;background:#0d1117;color:#0d1117;outline:none}\
#a{left:40px;top:40px}#b{right:40px;bottom:40px}</style><button id=a aria-label=\"Alpha\"></button><button id=b aria-label=\"Omega\"></button>";

fn glide_play(steps: &str) -> String {
    format!(r#"{{"format": 2, "header": {{"record": {{"width": 960, "height": 600, "fps": 30, "cursor": "dot"}}}}, "steps": [{steps}]}}"#)
}

/// The sidecar a take wrote beside `out`, parsed.
fn sidecar_of(out: &Path) -> Value {
    let text = std::fs::read(format!("{}.json", out.display())).expect("the sidecar");
    iris_state::json::loads(&text).expect("the sidecar is JSON")
}

/// Owed from P8-30 (`test_cursor_glide`, the frames and the sidecar tests): the film's cursor is drawn along its glide, not as a jump. What the Python test reads out of the decoded frames the
/// compositor itself counts (`pointer.positions_drawn`: "a glide drawn as a jump reads about 3 here"), and the push count of the relay (`glide_pushes`) says the hook fired.
#[test]
fn a_glide_is_drawn_at_many_positions_and_the_sidecar_counts_them() {
    let _g = serial();
    let site = Fixture::start(|_, _| Reply::html(GLIDE_PAGE));
    let p = Private::new("film-take-glide");
    let out = p.root.join("glide.mp4");
    let steps = r#"{"kind": "act", "verb": "click", "locator": {"role": "button", "name": "Alpha"}, "dwell": 0.2},
        {"kind": "act", "verb": "click", "locator": {"role": "button", "name": "Omega"}, "dwell": 0.2},
        {"kind": "act", "verb": "click", "locator": {"role": "button", "name": "Alpha"}, "dwell": 0.2}"#;
    let plan = plan_of(&p, &glide_play(steps), &site.url("/"), Some(&out));
    let res = take(&p, &plan, true);
    assert_eq!(str_of(&res, "state"), "recorded", "{res:?}");
    the_sidecar_holds_the_schema_for_both_validators(&out);
    let side = sidecar_of(&out);
    let pointer = side.get("pointer").expect("the sidecar's pointer block");
    assert!(matches!(pointer.get("positions_drawn"), Some(Value::Int(n)) if *n >= 30), "a glide drawn as a jump: {pointer:?}");
    assert!(matches!(pointer.get("glide_pushes"), Some(Value::Int(n)) if *n > 30), "{pointer:?}");
}

/// Owed from P8-30 (`test_A_DRAG_IS_DRAWN_AS_A_CARRY_NOT_A_JUMP_TOO`): a drag's moves are pushed to the compositor too, so the carry is drawn at many positions.
#[test]
fn a_drag_is_drawn_as_a_carry_and_not_a_jump() {
    let _g = serial();
    let site = Fixture::start(|_, _| Reply::html(GLIDE_PAGE));
    let p = Private::new("film-take-drag");
    let out = p.root.join("drag.mp4");
    let steps = r#"{"kind": "act", "verb": "click", "locator": {"role": "button", "name": "Alpha"}, "dwell": 0.1},
        {"kind": "act", "verb": "drag", "locator": {"role": "button", "name": "Alpha"}, "to": "880,540", "dwell": 0.3}"#;
    let plan = plan_of(&p, &glide_play(steps), &site.url("/"), Some(&out));
    let res = take(&p, &plan, true);
    assert_eq!(str_of(&res, "state"), "recorded", "{res:?}");
    let Some(Value::List(rows)) = res.get("steps") else { panic!("{res:?}") };
    assert_eq!(rows.iter().take(2).map(|s| str_of(s, "state")).collect::<Vec<_>>(), ["acted", "acted"], "{rows:?}");
    let side = sidecar_of(&out);
    let pointer = side.get("pointer").expect("the sidecar's pointer block");
    assert!(matches!(pointer.get("positions_drawn"), Some(Value::Int(n)) if *n >= 15), "the carry was drawn as a jump: {pointer:?}");
}

/// Owed from P8-30 (`test_recorder_quality`, the ceiling ask and the no-file read-back): a bit rate above the ceiling is clamped, SAID in `adjusted`, and the recorder's own setting is read back
/// (`MediaRecorder.videoBitsPerSecond`) beside it; a take that keeps no file still reads the recorder back.
#[test]
fn a_ceiling_ask_is_clamped_and_the_recorder_reads_the_clamp_back_even_with_no_file() {
    let _g = serial();
    let p = Private::new("film-take-quality");
    let file = p.root.join("sp.json");
    std::fs::write(&file, pause()).unwrap();
    let ask = |out: Option<&str>| Ask {
        path: file.to_string_lossy().into_owned(),
        url: Some("about:blank".to_string()),
        out: out.map(str::to_string),
        bitrate: Some(Value::Int(999_999_999)),
        direct: true,
        outside_root: true,
        allow_schemes: vec![],
        ..Ask::default()
    };
    let roots = FlowRoots { config: p.root.join("home/.config/iris").to_string_lossy().into_owned(), checkout: None };
    let door = Door::new(&p.env);
    let with_file = p.root.join("q.mp4");
    let plan = recorder::plan(&ask(Some(&with_file.to_string_lossy())), &roots, &door).unwrap_or_else(|e| panic!("{e:?}"));
    let res = take(&p, &plan, true);
    assert_eq!(str_of(&res, "state"), "recorded", "{res:?}");
    assert_eq!(res.get("quality").and_then(|q| q.get("bitrate_requested")), Some(&Value::Int(16_000_000)), "the ceiling: {res:?}");
    assert_eq!(res.get("quality").and_then(|q| q.get("video_bits_per_second_source")).and_then(Value::as_str), Some("recorder read-back"));
    let Some(Value::List(notes)) = res.get("adjusted") else { panic!("{res:?}") };
    assert!(notes.iter().any(|n| n.as_str().is_some_and(|t| t.contains("bitrate"))), "the clamp is said: {notes:?}");
    // and with no file: still read back
    let none = recorder::plan(&ask(Some("")), &roots, &door).unwrap_or_else(|e| panic!("{e:?}"));
    let res = take(&p, &none, true);
    assert_eq!(str_of(&res, "state"), "unverified:no-file", "{res:?}");
    assert_eq!(res.get("quality").and_then(|q| q.get("video_bits_per_second_source")).and_then(Value::as_str), Some("recorder read-back"), "{res:?}");
}

/// Owed from P8-30 (`test_variants`, a busy page): the variant's film-side calls are CHARGED to the take's budget and bounded by what it can spare, so asking for a variant moves neither the
/// steps' ledger nor (much) the wall clock. The page busy-loops its main thread for 30 s starting 1.5 s after load; the dark take reads `unmeasured`, never a quiet true.
#[test]
fn a_busy_page_costs_the_ledger_nothing_and_the_variant_reads_unmeasured() {
    let _g = serial();
    let busy = "<!doctype html><title>busy</title><p>busy</p><script>setTimeout(function(){var t=performance.now();while(performance.now()<t+30000){}},1500)</script>";
    let site = Fixture::start(move |_, _| Reply::html(busy));
    let p = Private::new("film-take-busy");
    let doc = r#"{"format": 2, "header": {}, "steps": [{"kind": "pause", "seconds": 0.5}]}"#;
    let file = p.root.join("sp.json");
    std::fs::write(&file, doc).unwrap();
    let roots = FlowRoots { config: p.root.join("home/.config/iris/").to_string_lossy().into_owned(), checkout: None };
    let door = Door::new(&p.env);
    let mk = |name: &str, scheme: Option<&str>| {
        let ask = Ask {
            path: file.to_string_lossy().into_owned(),
            url: Some(site.url("/")),
            out: Some(p.root.join(format!("{name}.mp4")).to_string_lossy().into_owned()),
            width: Some(Value::Int(640)),
            height: Some(Value::Int(400)),
            color_scheme: scheme.map(str::to_string),
            deadline_seconds: Some(5.0),
            direct: true,
            outside_root: true,
            allow_schemes: vec![],
            ..Ask::default()
        };
        recorder::plan(&ask, &roots, &door).unwrap_or_else(|e| panic!("{e:?}"))
    };
    let ledger = |res: &Value| -> (Vec<String>, String, String) {
        let Some(Value::List(rows)) = res.get("steps") else { panic!("{res:?}") };
        (rows.iter().map(|r| str_of(r, "state").to_string()).collect(), str_of(res, "state").to_string(), str_of(res, "verdict").to_string())
    };
    let began = std::time::Instant::now();
    let plain = take(&p, &mk("plain", None), true);
    let t_plain = began.elapsed().as_secs_f64();
    let began = std::time::Instant::now();
    let dark = take(&p, &mk("dark", Some("dark")), true);
    let t_dark = began.elapsed().as_secs_f64();
    assert_eq!(ledger(&dark), ledger(&plain), "asking for a variant moved the steps' ledger (plain {plain:?})");
    let block = dark.get("variant").expect("the variant block");
    assert_eq!(block.get("read_back"), Some(&Value::Null), "{block:?}");
    assert_eq!(block.get("read"), Some(&Value::Null), "{block:?}");
    assert!(str_of(block, "reason").contains("not measured"), "{block:?}");
    // the wall: the plain take plus at most the two bounded calls, nowhere near a 15 s probe
    assert!(t_dark - t_plain < iris_ritual::emulation::CALL_CAP * 2.0 + 1.5 + 3.0, "plain {t_plain:.1}s, dark {t_dark:.1}s");
}

/// The constraint-1 control as far as a plain take can state it (owed from P8-30: `test_film_not_lost` and the dpr 2 control): the ledger a take with a camera reports is the one the same
/// screenplay reports with direction off and with no camera at all, on a page that has a clock of its own (a counter that changes every 50 ms).
#[test]
fn the_ledger_a_take_produces_is_the_rehearsals_and_direction_changes_nothing_on_a_page_with_a_clock() {
    let _g = serial();
    let page = "<!doctype html><title>clock</title><button id=go>Go</button><div id=out>ready</div><div id=tick>0</div>\
<script>var n=0;setInterval(function(){document.getElementById('tick').textContent=String(++n)},50);\
document.getElementById('go').onclick=function(){document.getElementById('out').textContent='went';};</script>";
    let site = Fixture::start(move |_, _| Reply::html(page));
    let p = Private::new("film-take-ledger");
    let ask = |out: Option<String>, direct: bool, rehearse: bool| Ask { path: p.root.join("sp.json").to_string_lossy().into_owned(), url: Some(site.url("/")), out, direct, rehearse, outside_root: !rehearse, allow_schemes: vec![], ..Ask::default() };
    std::fs::write(p.root.join("sp.json"), click_go()).unwrap();
    let roots = FlowRoots { config: p.root.join("home/.config/iris").to_string_lossy().into_owned(), checkout: None };
    let door = Door::new(&p.env);
    let plan = |a: Ask| recorder::plan(&a, &roots, &door).unwrap_or_else(|e| panic!("{e:?}"));
    let keys = |res: &Value| -> Vec<(i64, String, String)> {
        let Some(Value::List(rows)) = res.get("steps") else { panic!("{res:?}") };
        rows.iter().map(|r| (int_of(r, "n"), str_of(r, "kind").to_string(), str_of(r, "state").to_string())).collect()
    };
    let directed = take(&p, &plan(ask(Some(p.root.join("a.mp4").to_string_lossy().into_owned()), true, false)), true);
    let undirected = take(&p, &plan(ask(Some(p.root.join("b.mp4").to_string_lossy().into_owned()), false, false)), true);
    assert_eq!(str_of(&directed, "state"), "recorded", "{directed:?}");
    assert_eq!(keys(&directed), keys(&undirected), "direction moved the ledger");
    assert_eq!(str_of(&directed, "verdict"), str_of(&undirected, "verdict"));
    // and the rehearsal of the same screenplay reads the same states
    let w = world(&p);
    let rplan = plan(ask(None, true, true));
    let rec = open_for_record(&w, &chrome(), (rplan.width, rplan.height), vec![]).unwrap_or_else(|e| panic!("{e:?}"));
    let mut act = iris_ritual::act::real::ActState::default();
    let rehearsed = {
        let mut d = iris_ritual::act::real::RealDrive::new(rec.browser(), rec.page(), &mut act);
        let began = iris_ritual::act::Drive::monotonic(&mut d);
        match iris_ritual::take::rehearse(&mut d, &rplan, began + rplan.deadline_seconds) {
            Ok(iris_ritual::take::Ended::Result(r)) => r,
            Err(e) => panic!("{e:?}"),
        }
    };
    assert_eq!(rec.close(), "closed");
    let states = |res: &Value| -> Vec<String> {
        let Some(Value::List(rows)) = res.get("steps") else { panic!("{res:?}") };
        rows.iter().map(|r| str_of(r, "state").to_string()).collect()
    };
    assert_eq!(states(&directed), states(&rehearsed), "the camera moved the ledger a rehearsal does not");
}

// ---- P8-45 stage 2: the drawing half of direction (a caption, a zoom, `rect_of`) -------------------------------------------------------------------------------------------------------------

/// A page whose button counts: every click rewrites the status line, so a `changed` zoom has something to frame.
const COUNTING: &str = "<!doctype html><title>Count</title><style>body{margin:0;font:20px system-ui}button{font-size:20px;padding:8px;margin:12px}</style><h1>Counter</h1><button id=go>Go</button><div id=out>ready</div>\
<script>var n=0;document.getElementById('go').onclick=function(){document.getElementById('out').textContent='went '+(++n);};</script>";

fn directed_play() -> String {
    r#"{"format": 3, "header": {"record": {"width": 640, "height": 400}}, "steps": [
        {"kind": "act", "verb": "click", "locator": {"role": "button", "name": "Go"}, "caption": {"text": "Press Go <now> & wait", "place": "top"},
         "zoom": {"on": {"role": "button", "name": "Go"}, "factor": 2, "seconds": 0.2}, "rect_of": {"go": {"role": "button", "name": "Go"}, "status": {"text": "went"}, "gone": {"text": "never on this page"}}},
        {"kind": "act", "verb": "click", "locator": {"role": "button", "name": "Go"}, "zoom": {"on": "changed", "factor": 2, "seconds": 0.2}},
        {"kind": "pause", "seconds": 0.3, "caption": "Second beat", "zoom": {"on": "changed", "factor": 2, "seconds": 0.2}}]}"#
        .to_string()
}

fn rows_of<'a>(res: &'a Value, key: &str) -> &'a Vec<Value> {
    match res.get("timeline").and_then(|t| t.get(key)) {
        Some(Value::List(l)) => l,
        other => panic!("timeline.{key} is {other:?}"),
    }
}

/// THE ACCEPTANCE OF P8-45 STAGE 2, against the real browser: a take that asks for a caption, a locator zoom, a `changed` zoom and `rect_of` regions by locator and by text DRAWS them (the
/// compositor is sent strings and numbers only, I-9), reports what it drew and refused, writes the `.vtt` beside the film, and the sidecar it writes holds the schema for BOTH validators,
/// the port and the frozen `python3 -m iris.timeline_schema`.
#[test]
fn a_caption_a_zoom_and_regions_are_drawn_and_the_sidecar_holds_the_schema_for_both_validators() {
    let _g = serial();
    let site = Fixture::start(|_, _| Reply::html(COUNTING));
    let p = Private::new("film-take-directed");
    let out = p.root.join("film.mp4");
    let plan = plan_of(&p, &directed_play(), &site.url("/"), Some(&out));
    let res = take(&p, &plan, true);
    assert_eq!(str_of(&res, "state"), "recorded", "{res:?}");
    // the direction report says what was drawn: two captions, the place ask counted, one locator zoom and one changed zoom performed and one refused
    let dir = res.get("direction").expect("the direction block");
    assert_eq!((dir.get("on"), int_of(dir, "captions"), int_of(dir, "caption_place_asked")), (Some(&Value::Bool(true)), 2, 1), "{dir:?}");
    assert_eq!((int_of(dir, "zooms_performed"), int_of(dir, "zooms_refused")), (2, 1), "{dir:?}");
    let Some(Value::List(zooms)) = dir.get("zooms") else { panic!("{dir:?}") };
    assert_eq!(zooms.iter().map(|z| (int_of(z, "n"), str_of(z, "state").to_string(), str_of(z, "source").to_string())).collect::<Vec<_>>(), [(1, "zoomed".into(), "locator".into()), (2, "zoomed".into(), "changed region".into()), (3, "refused".into(), "changed region".into())], "{zooms:?}");
    assert!(str_of(&zooms[2], "reason").starts_with("nothing on the page changed measurably"), "{zooms:?}");
    // the timeline rows
    let rows = rows_of(&res, "steps");
    let cap = rows[0].get("caption").expect("step 1's caption row");
    assert_eq!((str_of(cap, "text"), str_of(cap, "place")), ("Press Go <now> & wait", "top"), "{cap:?}");
    assert!(matches!((cap.get("start"), cap.get("end")), (Some(Value::Float(a)), Some(Value::Float(z))) if a < z), "a caption has its own start and end on the film's clock: {cap:?}");
    assert_eq!(rows[1].get("caption"), Some(&Value::Null));
    let zoom = rows[0].get("zoom").expect("step 1's zoom row");
    assert_eq!((str_of(zoom, "state"), str_of(zoom, "source")), ("zoomed", "locator"), "{zoom:?}");
    let crop = zoom.get("crop").expect("a crop");
    assert_eq!(crop.get("w"), crop.get("h"), "a crop is square in fraction space: {crop:?}");
    assert!(matches!(zoom.get("start"), Some(Value::Float(_))), "a zoom that was drawn has the film time it began: {zoom:?}");
    assert_eq!(rows[2].get("zoom").and_then(|z| z.get("state")).and_then(Value::as_str), Some("refused"));
    // the regions: a control by locator, a text range, and a text that is not on the page, each read after the dwell with its own reason
    let Some(Value::List(regions)) = rows[0].get("regions") else { panic!("{:?}", rows[0]) };
    assert_eq!(regions.iter().map(|r| (str_of(r, "name").to_string(), str_of(r, "source").to_string(), !matches!(r.get("rect"), Some(Value::Null)))).collect::<Vec<_>>(), [("go".into(), "locator".into(), true), ("status".into(), "text-range".into(), true), ("gone".into(), "text-range".into(), false)], "{regions:?}");
    assert!(str_of(&regions[2], "reason").starts_with("no rendered text on the page contains it"), "{regions:?}");
    assert_eq!(regions[0].get("zoom_crop"), zoom.get("crop"), "a region read while zoomed carries the crop beside its fractions");
    // the caption file stands beside the film, escaped, and the sidecar names it
    let vtt = p.root.join("film.vtt");
    assert_eq!(str_of(&res, "vtt"), vtt.to_string_lossy(), "{res:?}");
    let body = std::fs::read_to_string(&vtt).expect("the .vtt beside the film");
    assert!(body.starts_with("WEBVTT\n"), "{body}");
    assert!(body.contains("Press Go &lt;now&gt; &amp; wait") && body.contains("Second beat"), "{body}");
    let side = sidecar_of(&out);
    assert_eq!(side.get("vtt").and_then(|v| v.get("cues")), Some(&Value::Int(2)), "{:?}", side.get("vtt"));
    assert_eq!(the_vtt_is_what_the_rust_writer_makes_of_the_sidecar_timeline(&vtt, &PathBuf::from(format!("{}.json", out.display()))), 2, "the .vtt holds the cues the sidecar counts");
    the_sidecar_holds_the_schema_for_both_validators(&out);
}

/// `--no-direction` draws nothing and counts nothing, but a step's reads still happen: the regions are read and the zoom is not performed, no caption row is written, and no `.vtt` stands beside the film.
#[test]
fn a_take_with_no_direction_draws_nothing_and_still_reads_its_regions() {
    let _g = serial();
    let site = Fixture::start(|_, _| Reply::html(COUNTING));
    let p = Private::new("film-take-undirected");
    let out = p.root.join("film.mp4");
    let file = p.root.join("sp.json");
    std::fs::write(&file, directed_play()).unwrap();
    let ask = Ask { path: file.to_string_lossy().into_owned(), url: Some(site.url("/")), out: Some(out.to_string_lossy().into_owned()), direct: false, outside_root: true, allow_schemes: vec![], ..Ask::default() };
    let roots = FlowRoots { config: p.root.join("home/.config/iris").to_string_lossy().into_owned(), checkout: None };
    let plan = recorder::plan(&ask, &roots, &Door::new(&p.env)).unwrap_or_else(|e| panic!("{e:?}"));
    let res = take(&p, &plan, true);
    assert_eq!(str_of(&res, "state"), "recorded", "{res:?}");
    let dir = res.get("direction").expect("the direction block");
    assert_eq!((dir.get("on"), int_of(dir, "captions"), int_of(dir, "caption_place_asked"), int_of(dir, "zooms_performed"), int_of(dir, "zooms_refused")), (Some(&Value::Bool(false)), 0, 1, 0, 0), "{dir:?}");
    assert_eq!(dir.get("zooms"), Some(&Value::List(vec![])));
    let rows = rows_of(&res, "steps");
    assert_eq!((rows[0].get("caption"), rows[0].get("zoom")), (Some(&Value::Null), Some(&Value::Null)), "{:?}", rows[0]);
    let Some(Value::List(regions)) = rows[0].get("regions") else { panic!("{:?}", rows[0]) };
    assert_eq!(regions.len(), 3, "the reads happen with direction off: {regions:?}");
    assert_eq!(regions[0].get("zoom_crop"), Some(&Value::Null));
    assert_eq!(res.get("vtt"), Some(&Value::Null));
    assert!(!p.root.join("film.vtt").exists());
    the_sidecar_holds_the_schema_for_both_validators(&out);
}

fn card_play(extra: &str) -> String {
    format!(r#"{{"format": 3, "header": {{"record": {{"width": 640, "height": 400{extra}}}}}, "steps": [{{"kind": "pause", "seconds": 0.5}}]}}"#)
}

fn film_gaps_of<'a>(res: &'a Value, why: &str) -> Vec<&'a Value> {
    rows_of(res, "film_gaps").iter().filter(|g| g.get("why").and_then(Value::as_str) == Some(why)).collect()
}

fn num(v: &Value, key: &str) -> f64 {
    match v.get(key) {
        Some(Value::Float(f)) => *f,
        Some(Value::Int(i)) => *i as f64,
        other => panic!("{key} is {other:?} in {v:?}"),
    }
}

/// THE ACCEPTANCE OF P8-45 STAGE 4, against the real browser: a header with `title` and `end_card` DRAWS both cards (the pinned compositor paints them, the compositor's own count says so, I-9), holds
/// each for `card_seconds` (the film's `why: card` gaps are that long, the first at the start and the second at the end), lists them in order in `direction.cards`, and the sidecar it writes holds the
/// schema for BOTH validators (the port and the frozen `python3 -m iris.timeline_schema`).
#[test]
fn a_title_and_an_end_card_are_drawn_held_for_card_seconds_and_the_sidecar_holds_the_schema_for_both_validators() {
    let _g = serial();
    let site = Fixture::start(|_, _| Reply::html(PAGE));
    let p = Private::new("film-take-cards");
    let out = p.root.join("film.mp4");
    let plan = plan_of(&p, &card_play(r#", "title": "Opening", "end_card": "Closing", "card_seconds": 1.2"#), &site.url("/"), Some(&out));
    let res = take(&p, &plan, true);
    assert_eq!(str_of(&res, "state"), "recorded", "{res:?}");
    let dir = res.get("direction").expect("the direction block");
    assert_eq!(dir.get("cards"), Some(&Value::List(vec![Value::Str("Opening".into()), Value::Str("Closing".into())])), "{dir:?}");
    let painted = sidecar_of(&out).get("file").and_then(|f| f.get("compositor_cards")).cloned();
    assert_eq!(painted, Some(Value::Int(2)), "the compositor painted two cards (the sidecar's file block)");
    let cards = film_gaps_of(&res, "card");
    assert_eq!(cards.len(), 2, "one gap per card: {:?}", rows_of(&res, "film_gaps"));
    for gap in &cards {
        let held = num(gap, "t1") - num(gap, "t0");
        assert!((1.15..1.6).contains(&held), "a card held for {held} s against card_seconds 1.2: {gap:?}");
    }
    assert!(num(cards[0], "t0") < 0.5, "the title card is the first thing in the film: {:?}", cards[0]);
    let film_seconds = num(res.get("timeline").and_then(|t| t.get("film")).expect("the film block"), "seconds");
    assert!(film_seconds - num(cards[1], "t1") < 0.5, "the end card is the last thing in the film ({film_seconds} s): {:?}", cards[1]);
    assert!(film_seconds > 2.4 + 0.5 + 2.0, "two cards, the mount hold and the step: {film_seconds} s");
    the_sidecar_holds_the_schema_for_both_validators(&out);
    assert!(p.profile_dirs().is_empty(), "{:?}", p.profile_dirs());
}

/// A card nobody drew is not a hold: `--no-direction` with two long cards draws none, lists none, holds neither and leaves no `why: card` gap, so "the raw take" is not seconds of black longer.
#[test]
fn a_take_with_no_direction_draws_no_card_and_pays_for_none() {
    let _g = serial();
    let site = Fixture::start(|_, _| Reply::html(PAGE));
    let p = Private::new("film-take-cards-undirected");
    let out = p.root.join("film.mp4");
    let file = p.root.join("sp.json");
    std::fs::write(&file, card_play(r#", "title": "T", "end_card": "E", "card_seconds": 3"#)).unwrap();
    let ask = Ask { path: file.to_string_lossy().into_owned(), url: Some(site.url("/")), out: Some(out.to_string_lossy().into_owned()), direct: false, outside_root: true, allow_schemes: vec![], ..Ask::default() };
    let roots = FlowRoots { config: p.root.join("home/.config/iris").to_string_lossy().into_owned(), checkout: None };
    let plan = recorder::plan(&ask, &roots, &Door::new(&p.env)).unwrap_or_else(|e| panic!("{e:?}"));
    let res = take(&p, &plan, true);
    assert_eq!(str_of(&res, "state"), "recorded", "{res:?}");
    assert_eq!(res.get("direction").and_then(|d| d.get("cards")), Some(&Value::List(vec![])));
    let painted = sidecar_of(&out).get("file").and_then(|f| f.get("compositor_cards")).cloned();
    assert_eq!(painted, Some(Value::Int(0)), "the compositor painted no card (the sidecar's file block)");
    assert!(film_gaps_of(&res, "card").is_empty(), "{:?}", rows_of(&res, "film_gaps"));
    let film_seconds = num(res.get("timeline").and_then(|t| t.get("film")).expect("the film block"), "seconds");
    assert!(film_seconds < 5.0, "the undirected take paid for the cards it did not draw: {film_seconds} s (two 3 s cards would make it 8 or more)");
    the_sidecar_holds_the_schema_for_both_validators(&out);
}

/// `card_seconds: 0` is the floor: the title is drawn and listed and held for nothing, and a blank title is no card at all (its end card beside it still is).
#[test]
fn a_zero_second_card_costs_nothing_and_a_blank_title_is_no_card() {
    let _g = serial();
    let site = Fixture::start(|_, _| Reply::html(PAGE));
    let p = Private::new("film-take-cards-edges");
    let zero = p.root.join("zero.mp4");
    let plan = plan_of(&p, &card_play(r#", "title": "No hold", "card_seconds": 0"#), &site.url("/"), Some(&zero));
    let res = take(&p, &plan, true);
    assert_eq!(str_of(&res, "state"), "recorded", "{res:?}");
    assert_eq!(res.get("direction").and_then(|d| d.get("cards")), Some(&Value::List(vec![Value::Str("No hold".into())])));
    for gap in film_gaps_of(&res, "card") {
        assert!(num(gap, "t1") - num(gap, "t0") < 0.5, "a zero-second card held {gap:?}");
    }
    let blank = p.root.join("blank.mp4");
    let plan = plan_of(&p, &card_play(r#", "title": "  \n ", "end_card": "only the end", "card_seconds": 1"#), &site.url("/"), Some(&blank));
    let res = take(&p, &plan, true);
    assert_eq!(str_of(&res, "state"), "recorded", "{res:?}");
    assert_eq!(res.get("direction").and_then(|d| d.get("cards")), Some(&Value::List(vec![Value::Str("only the end".into())])));
    assert_eq!(film_gaps_of(&res, "card").len(), 1, "{:?}", rows_of(&res, "film_gaps"));
    the_sidecar_holds_the_schema_for_both_validators(&blank);
}

/// Owed from P8-30 (`test_film_not_lost`, the captioned and zoomed half): the ledger a take with a camera reports is the one the same screenplay reports with direction off and with no camera at
/// all, on a page that has a clock of its own, WHEN the screenplay carries a caption, a locator zoom, a `changed` zoom and two regions. The take draws and reads all of them; none can move a step.
#[test]
fn a_captioned_zoomed_take_leaves_the_ledger_a_rehearsal_produces_on_a_page_with_a_clock() {
    let _g = serial();
    let page = "<!doctype html><title>clock</title><button id=go>Go</button><div id=out>ready</div><div id=tick>0</div>\
<script>var n=0;setInterval(function(){document.getElementById('tick').textContent=String(++n)},50);\
document.getElementById('go').onclick=function(){document.getElementById('out').textContent='went';};</script>";
    let site = Fixture::start(move |_, _| Reply::html(page));
    let p = Private::new("film-take-ledger-directed");
    std::fs::write(p.root.join("sp.json"), directed_play()).unwrap();
    let ask = |out: Option<String>, direct: bool, rehearse: bool| Ask { path: p.root.join("sp.json").to_string_lossy().into_owned(), url: Some(site.url("/")), out, direct, rehearse, outside_root: !rehearse, allow_schemes: vec![], ..Ask::default() };
    let roots = FlowRoots { config: p.root.join("home/.config/iris").to_string_lossy().into_owned(), checkout: None };
    let door = Door::new(&p.env);
    let plan = |a: Ask| recorder::plan(&a, &roots, &door).unwrap_or_else(|e| panic!("{e:?}"));
    let keys = |res: &Value| -> Vec<(i64, String, String)> {
        let Some(Value::List(rows)) = res.get("steps") else { panic!("{res:?}") };
        rows.iter().map(|r| (int_of(r, "n"), str_of(r, "kind").to_string(), str_of(r, "state").to_string())).collect()
    };
    let directed = take(&p, &plan(ask(Some(p.root.join("a.mp4").to_string_lossy().into_owned()), true, false)), true);
    let undirected = take(&p, &plan(ask(Some(p.root.join("b.mp4").to_string_lossy().into_owned()), false, false)), true);
    assert_eq!(str_of(&directed, "state"), "recorded", "{directed:?}");
    assert_eq!(int_of(directed.get("direction").unwrap(), "captions"), 2, "the camera drew the captions: {directed:?}");
    assert_eq!(keys(&directed), keys(&undirected), "direction moved the ledger");
    assert_eq!(str_of(&directed, "verdict"), str_of(&undirected, "verdict"));
    let w = world(&p);
    let rplan = plan(ask(None, true, true));
    let rec = open_for_record(&w, &chrome(), (rplan.width, rplan.height), vec![]).unwrap_or_else(|e| panic!("{e:?}"));
    let mut act = iris_ritual::act::real::ActState::default();
    let rehearsed = {
        let mut d = iris_ritual::act::real::RealDrive::new(rec.browser(), rec.page(), &mut act);
        let began = iris_ritual::act::Drive::monotonic(&mut d);
        match iris_ritual::take::rehearse(&mut d, &rplan, began + rplan.deadline_seconds) {
            Ok(iris_ritual::take::Ended::Result(r)) => r,
            Err(e) => panic!("{e:?}"),
        }
    };
    assert_eq!(rec.close(), "closed");
    let states = |res: &Value| -> Vec<String> {
        let Some(Value::List(rows)) = res.get("steps") else { panic!("{res:?}") };
        rows.iter().map(|r| str_of(r, "state").to_string()).collect()
    };
    assert_eq!(states(&directed), states(&rehearsed), "the camera moved the ledger a rehearsal does not");
}

/// P8-45 stage 3: THE ORDER THE PYTHON'S ONE THREAD GAVE FOR FREE. A `changed` zoom reads the compositor on the MAIN thread, and everything the relay's worker still holds (the `mark` baseline, the stamps)
/// must have been written to the pipe before that read, or `changedRect` is compared with a baseline that was never set. `Relay::flush` before `changedRect` is what keeps it, and the stage 2
/// sweep showed a mutant that drops it surviving every real-browser test, because the worker drains faster than a test can race it.
///
/// THE WORKER IS HELD BACK BY THE COST OF ITS OWN JOB: the first thing queued is an expression of 24 MB that the worker has to ENCODE (outside the pipe's lock) before it writes it, which takes it longer
/// than the main thread needs to write the small `changedRect` read. Without the flush the read reaches the compositor first and the log below reads `changedRect` before `held` and `queued`; with it
/// the main thread waits for both. The compositor's own `changedRect` is replaced by a logger so the order, not the picture, is what is measured (it returns nothing, which `zoom_on_changed` answers
/// with its refusal row).
#[test]
fn a_changed_zoom_reads_the_compositor_only_after_the_relay_has_written_everything_queued_before_it() {
    use iris_ritual::act::Drive;
    use iris_ritual::film_timeline::Stamps;
    use iris_ritual::relay::Relay;
    use iris_ritual::take::{Budget, Camera};
    use iris_ritual::visual::Scratch;
    let _g = serial();
    let site = Fixture::start(|_, _| Reply::html(PAGE));
    let p = Private::new("film-take-flush-order");
    let plan = plan_of(&p, pause(), &site.url("/"), None);
    let w = world(&p);
    let rec = open_for_record(&w, &chrome(), (plan.width, plan.height), vec![]).unwrap_or_else(|e| panic!("open: {e:?}"));
    let mut act = iris_ritual::act::real::ActState::default();
    let (log, moved, rows) = {
        let comp = Scratch::open(rec.browser(), 60.0).unwrap_or_else(|e| panic!("the compositor did not open: {e:?}"));
        comp.evaluate(&film_take::install_expression(&plan)).unwrap_or_else(|e| panic!("the compositor did not install: {e:?}"));
        let relay = Relay::start(&comp, plan.width, plan.height);
        let mut stamps = Stamps::new(&relay, (plan.width, plan.height), true).with_compositor(&comp);
        comp.evaluate("window.__order = []; __iris.changedRect = function () { window.__order.push('changedRect'); return null; }; true").unwrap_or_else(|e| panic!("{e:?}"));
        let big = format!("window.__order.push('held');{}", " ".repeat(24 * 1024 * 1024));
        assert!(relay.send(big), "the relay refused the held job");
        assert!(relay.send("window.__order.push('queued')".to_string()), "the relay refused the second job");
        let mut d = iris_ritual::act::real::RealDrive::new(rec.browser(), rec.page(), &mut act);
        let budget = Budget::new(Drive::monotonic(&mut d) + 100.0);
        let moved = Camera::zoom_on_change(&mut stamps, &mut d, &budget, 1, 2.0, 0.5).unwrap_or_else(|e| panic!("the zoom raised: {e:?}"));
        assert!(relay.flush(30.0), "the relay did not drain");
        let log = comp.evaluate("JSON.stringify(window.__order)").unwrap_or_else(|e| panic!("{e:?}"));
        let rows = stamps.direct.report();
        relay.stop(rec.browser());
        (log, moved, rows)
    };
    assert_eq!(rec.close(), "closed");
    assert!(!moved, "a compositor that reports nothing changed is a refusal, never a shot: {rows:?}");
    assert_eq!(
        log.as_str(),
        Some(r#"["held","queued","changedRect"]"#),
        "the compositor ran the read BEFORE the relay's queued writes (the flush before changedRect is gone): {log:?}"
    );
}

// ---- P8-45 stage 3: marks (the observer in the page's isolated world) -------------------------------------------------------------------------------------------------------------------------

/// A page whose button makes a paragraph appear 400 ms after the click, over text that is already there.
const LATE_REPORT: &str = "<!doctype html><title>Report</title><style>body{margin:0;font:20px system-ui}button{font-size:20px;padding:8px;margin:12px}p{margin:8px}</style><h1>Dashboard</h1><p>Welcome back, <b>Ada</b></p>\
<button id=go>Go</button><script>document.getElementById('go').onclick=function(){setTimeout(function(){var p=document.createElement('p');p.textContent='Report loaded';document.body.appendChild(p)},400)};</script>";

fn marks_play() -> String {
    r#"{"format": 3, "header": {"record": {"width": 640, "height": 400}}, "steps": [
        {"kind": "act", "verb": "click", "locator": {"role": "button", "name": "Go"}, "dwell": 1.5, "mark": {
            "loaded": {"text": "Report loaded"}, "never": {"text": "never on this page"}, "who": {"text": "Ada", "track": 0.5}, "go": {"role": "button", "name": "Go"},
            "unlisted": {"role": "link", "name": "Nowhere"}}},
        {"kind": "pause", "seconds": 0.2, "mark": {"loaded_again": {"text": "Report loaded"}}}]}"#
        .to_string()
}

/// THE ACCEPTANCE OF `mark` (P8-45 stage 3), against the real browser. A take whose step carries five marks writes one row each, in authored order: a text that APPEARS during the step is seen, not
/// `visible_at_install`, bracketed by the last look that did not see it and the first that did, with its rect at both ends; a text that is never on the page is `seen: false` with the looks it took said;
/// a tracked mark carries its track; a control the take listed is a locator mark; a control nothing listed is unresolved and never installed. The observer is the isolated world's (P6-13, held by
/// `worlds_sites`), and the sidecar holds the schema for BOTH validators.
#[test]
fn a_take_with_marks_writes_one_row_each_and_the_sidecar_holds_the_schema_for_both_validators() {
    let _g = serial();
    let site = Fixture::start(|_, _| Reply::html(LATE_REPORT));
    let p = Private::new("film-take-marks");
    let out = p.root.join("film.mp4");
    let plan = plan_of(&p, &marks_play(), &site.url("/"), Some(&out));
    let res = take(&p, &plan, true);
    assert_eq!(str_of(&res, "state"), "recorded", "{res:?}");
    let marks = rows_of(&res, "marks");
    let by = |name: &str| marks.iter().find(|m| str_of(m, "name") == name).unwrap_or_else(|| panic!("no mark {name}: {marks:?}"));
    assert_eq!(marks.iter().map(|m| str_of(m, "name").to_string()).collect::<Vec<_>>(), ["loaded", "never", "who", "go", "unlisted", "loaded_again"], "rows keep authored order, step by step");
    let f = |m: &Value, k: &str| match m.get(k) {
        Some(Value::Float(x)) => *x,
        other => panic!("{k} is {other:?} in {m:?}"),
    };
    let loaded = by("loaded");
    assert_eq!((loaded.get("seen"), loaded.get("visible_at_install"), str_of(loaded, "source")), (Some(&Value::Bool(true)), Some(&Value::Bool(false)), "text-range"), "{loaded:?}");
    assert!(f(loaded, "t_last_absent") < f(loaded, "t_first_visible"), "the moment is bracketed, never interpolated: {loaded:?}");
    assert!(f(loaded, "t_installed") <= f(loaded, "t_first_visible") && f(loaded, "t_first_visible") <= f(loaded, "t_watched_until"), "{loaded:?}");
    assert!(f(loaded, "t_first_visible") - f(loaded, "t_installed") > 0.2, "the text appeared 400 ms into the step, not at the install: {loaded:?}");
    assert!(matches!(loaded.get("rect"), Some(Value::Dict(_))) && matches!(loaded.get("rect_end"), Some(Value::Dict(_))), "{loaded:?}");
    assert!(int_of(loaded, "checks") >= 2, "the observer looked more than once: {loaded:?}");
    let never = by("never");
    assert_eq!(never.get("seen"), Some(&Value::Bool(false)), "{never:?}");
    assert!(str_of(never, "reason").starts_with("iris could not see it in any of its ") && str_of(never, "reason").contains(" looks, from "), "{never:?}");
    assert_eq!(int_of(never, "matches"), 0, "{never:?}");
    let who = by("who");
    assert_eq!((who.get("seen"), who.get("visible_at_install")), (Some(&Value::Bool(true)), Some(&Value::Bool(true))), "{who:?}");
    let track = who.get("track").expect("a tracked mark carries its track");
    assert_eq!((f(track, "seconds"), int_of(track, "raw_count") >= 1, track.get("capped")), (0.5, true, Some(&Value::Bool(false))), "{track:?}");
    assert!(matches!(track.get("samples"), Some(Value::List(s)) if !s.is_empty()), "{track:?}");
    assert_eq!(track.get("frame").and_then(|fr| fr.get("width")), Some(&Value::Int(640)), "{track:?}");
    let go = by("go");
    assert_eq!((go.get("seen"), str_of(go, "source"), go.get("visible_at_install")), (Some(&Value::Bool(true)), "locator", Some(&Value::Bool(true))), "{go:?}");
    let unlisted = by("unlisted");
    assert_eq!((unlisted.get("seen"), str_of(unlisted, "source"), unlisted.get("t_installed")), (Some(&Value::Null), "unresolved", Some(&Value::Null)), "{unlisted:?}");
    assert!(str_of(unlisted, "reason").starts_with("iris has not observed it in this take"), "{unlisted:?}");
    // the second step's observer is its own: the text is there already, so it is seen at the install
    assert_eq!(by("loaded_again").get("visible_at_install"), Some(&Value::Bool(true)));
    assert!(marks.iter().all(|m| matches!(m.get("t_stamped"), Some(Value::Float(_)))), "the compositor banked a stamp beside each install: {marks:?}");
    // a mark moves no ledger row and no state: the rows are the click's and the pause's
    let steps = rows_of(&res, "steps");
    assert_eq!(steps.iter().map(|r| str_of(r, "state").to_string()).collect::<Vec<_>>(), ["acted", "paused"], "{steps:?}");
    the_sidecar_holds_the_schema_for_both_validators(&out);
}

// ---- P8-45 stage 3: stills, chapters and ramp -------------------------------------------------------------------------------------------------------------------------------------------

const SHOW: &str = "<!doctype html><title>Stills</title><style>body{margin:0;font:20px system-ui}button{font-size:20px;padding:8px;margin:12px}</style><h1>Dashboard</h1><button id=go>Go</button>";

fn stills_play() -> String {
    r#"{"format": 3, "header": {"record": {"width": 640, "height": 400}}, "steps": [
        {"kind": "act", "verb": "click", "id": "open-it", "locator": {"role": "button", "name": "Go"}, "still": true, "chapter": "  Open   the app  "},
        {"kind": "pause", "seconds": 0.3, "id": "wait", "ramp": true, "still": {"scale": 1}},
        {"kind": "pause", "seconds": 0.2, "ramp": {"speed": 3}}]}"#
        .to_string()
}

/// THE ACCEPTANCE OF `still`, `chapter` AND `ramp` (P8-45 stage 3), against the real browser. A take whose steps ask for two stills writes each PNG beside the film at `<film>.stills/<NN>-<id>.png`, the page only
/// and at the window times the scale asked, with the row's `path`, `sha256` and `bytes` the file's own, `evidence: false` and the `stills` block's `derived_from`; a `chapter` is flattened and listed with the
/// step's film time; a pause's `ramp` is copied and nothing else; the sidecar holds the schema for BOTH validators; and a step that asked for a still never moves the ledger.
#[test]
fn a_take_with_stills_a_chapter_and_a_ramp_writes_the_files_and_the_sidecar_holds_the_schema_for_both_validators() {
    let _g = serial();
    let site = Fixture::start(|_, _| Reply::html(SHOW));
    let p = Private::new("film-take-stills");
    let out = p.root.join("film.mp4");
    let plan = plan_of(&p, &stills_play(), &site.url("/"), Some(&out));
    let res = take(&p, &plan, true);
    assert_eq!(str_of(&res, "state"), "recorded", "{res:?}");
    let block = res.get("stills").expect("the result names the stills");
    assert_eq!((int_of(block, "count"), int_of(block, "requested"), block.get("evidence")), (2, 2, Some(&Value::Bool(false))), "{block:?}");
    assert_eq!(str_of(block, "dir"), format!("{}.stills", out.display()), "{block:?}");
    assert_eq!(block.get("reason"), Some(&Value::Null));
    assert!(str_of(block, "derived_from").contains("never evidence"), "{block:?}");
    let steps = rows_of(&res, "steps");
    let (first, second, third) = (&steps[0], &steps[1], &steps[2]);
    let still = first.get("still").expect("still");
    assert_eq!(str_of(still, "path"), "film.mp4.stills/01-open-it.png", "{still:?}");
    assert_eq!((int_of(still, "width"), int_of(still, "height")), (1280, 800), "twice the window, the default: {still:?}");
    assert_eq!((still.get("scale"), still.get("scale_asked"), still.get("evidence")), (Some(&Value::Float(2.0)), Some(&Value::Int(2)), Some(&Value::Bool(false))), "{still:?}");
    assert_eq!(first.get("still_reason"), Some(&Value::Null));
    let png = std::fs::read(p.root.join("film.mp4.stills/01-open-it.png")).expect("the picture is beside the film");
    assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
    assert_eq!(int_of(still, "bytes") as usize, png.len());
    assert_eq!(str_of(still, "sha256"), iris_ritual::graduation::sha256_hex(&png));
    let small = second.get("still").expect("the pause's own still");
    assert_eq!((str_of(small, "path"), int_of(small, "width"), small.get("scale")), ("film.mp4.stills/02-wait.png", 640, Some(&Value::Float(1.0))), "{small:?}");
    assert_eq!(third.get("still"), Some(&Value::Null), "a step that asked for none has none");
    assert_eq!(third.get("still_reason"), Some(&Value::Null));
    assert_eq!(second.get("ramp"), Some(&Value::dict(vec![("speed".to_string(), Value::Float(2.0))])), "{second:?}");
    assert_eq!(third.get("ramp"), Some(&Value::dict(vec![("speed".to_string(), Value::Float(3.0))])), "{third:?}");
    assert_eq!(first.get("ramp"), None, "a step that asked for no ramp has no key");
    let chapters = rows_of(&res, "chapters");
    assert_eq!(chapters.len(), 1, "{chapters:?}");
    assert_eq!((int_of(&chapters[0], "n"), str_of(&chapters[0], "id"), str_of(&chapters[0], "label"), chapters[0].get("t")), (1, "open-it", "Open the app", first.get("start")), "{:?}", chapters[0]);
    assert_eq!(steps.iter().map(|r| str_of(r, "state").to_string()).collect::<Vec<_>>(), ["acted", "paused", "paused"], "a still moves no ledger row");
    the_sidecar_holds_the_schema_for_both_validators(&out);
}

/// A page that HOLDS TEXT in a rendered credential field gets no picture at all (`still: null` and a reason), a field that is not rendered does not count, and `--out ""` keeps no film so no picture either.
#[test]
fn a_page_holding_a_password_gets_no_picture_and_a_take_that_keeps_no_film_takes_none() {
    let _g = serial();
    let held = Fixture::start(|_, _| Reply::html("<!doctype html><title>Pw</title><h1>Sign in</h1><input type=password value=hunter2>"));
    let p = Private::new("film-take-stills-held");
    let out = p.root.join("film.mp4");
    let play = r#"{"format": 3, "header": {"record": {"width": 640, "height": 400}}, "steps": [{"kind": "pause", "seconds": 0.2, "still": true}]}"#;
    let res = take(&p, &plan_of(&p, play, &held.url("/"), Some(&out)), true);
    assert_eq!(str_of(&res, "state"), "recorded", "{res:?}");
    let steps = rows_of(&res, "steps");
    assert_eq!(steps[0].get("still"), Some(&Value::Null), "{:?}", steps[0]);
    assert_eq!(str_of(&steps[0], "still_reason"), iris_ritual::stills::HELD_WHY);
    let block = res.get("stills").unwrap();
    assert_eq!((int_of(block, "count"), int_of(block, "requested")), (0, 1), "{block:?}");
    assert_eq!(str_of(block, "reason"), "no still was written (steps[].still_reason says why)");
    assert!(!p.root.join("film.mp4.stills").exists(), "no picture, no directory");
    assert!(str_of(&res, "reason").contains("1 of the 1 requested still(s) were NOT written"), "{}", str_of(&res, "reason"));
    the_sidecar_holds_the_schema_for_both_validators(&out);
    // an unrendered credential field is not a reason
    let hidden = Fixture::start(|_, _| Reply::html("<!doctype html><title>Pw</title><h1>Sign in</h1><input type=password value=hunter2 style=display:none>"));
    let p2 = Private::new("film-take-stills-hidden");
    let out2 = p2.root.join("film.mp4");
    let res2 = take(&p2, &plan_of(&p2, play, &hidden.url("/"), Some(&out2)), true);
    assert_eq!(int_of(res2.get("stills").unwrap(), "count"), 1, "{:?}", res2.get("stills"));
    // `--out ""`: a take that films and keeps nothing is not asked for page work whose product it would throw away
    let p3 = Private::new("film-take-stills-no-film");
    let res3 = take(&p3, &plan_of(&p3, play, &hidden.url("/"), None), true);
    assert_eq!(str_of(&res3, "state"), "unverified:no-file", "{res3:?}");
    let steps3 = rows_of(&res3, "steps");
    assert_eq!(str_of(&steps3[0], "still_reason"), "--out was empty, so the take kept no film and there is no directory to put a picture beside");
}

// ---- P8-44 stage 5: the sign-in of a take, behind the shield (I-5) -------------------------------------------------------------------------------------------------------------------------

const PASSWORD: &str = "s3cret-p844-filmed";

fn login_site() -> Fixture {
    Fixture::start(|seen, _| {
        let path = seen.path.split('?').next().unwrap_or("/").to_string();
        if path == "/login" {
            Reply::html(&format!(
                r#"<!doctype html><meta charset=utf-8><title>Sign in</title><h1>Sign in</h1><input type=text aria-label=Username><input type=password aria-label=Password><button onclick="go()">Sign in</button><div id=out></div>
<script>function go(){{var p=document.querySelector('[aria-label=Password]').value;if(p==='{PASSWORD}'){{document.getElementById('out').innerHTML='<button>Sign out</button>';}}}}</script>"#
            ))
        } else {
            Reply::html(PAGE)
        }
    })
}

fn login_world(name: &str) -> Private {
    let me = Private::new(name);
    let cfg = me.root.join("home/.config/iris");
    std::fs::create_dir_all(cfg.join("flows")).unwrap();
    std::fs::write(cfg.join("credentials.json"), format!(r#"{{"demo": {{"user": "ann", "password": "{PASSWORD}"}}, "wrong": {{"user": "ann", "password": "not-the-password-1"}}}}"#)).unwrap();
    std::fs::write(
        cfg.join("flows/app-login.json"),
        r#"{"format": 3, "header": null, "steps": [
 {"kind": "act", "verb": "type", "locator": {"role": "textbox", "name": "Username", "nth": null}, "value": "{{user}}", "fast": true},
 {"kind": "act", "verb": "type", "locator": {"role": "textbox", "name": "Password", "nth": null}, "value": "{{pass}}", "fast": true},
 {"kind": "act", "verb": "click", "locator": {"role": "button", "name": "Sign in", "nth": null}, "value": null, "fast": false},
 {"kind": "check", "check": "visible", "locator": {"role": "button", "name": "Sign out", "nth": null}, "expected": null}]}"#,
    )
    .unwrap();
    me
}

/// One filmed take of `plan` after a sign-in as `cred`, the way `record_cli::rehearsal` runs a profiled one.
fn take_signed(p: &Private, plan: &Plan, login_url: &str, cred: &str) -> Value {
    let w = world(p);
    let rec = open_for_record(&w, &chrome(), (plan.width, plan.height), vec![]).unwrap_or_else(|e| panic!("open: {e:?}"));
    let login = Login { flow: "app-login.json".to_string(), cred: cred.to_string() };
    let roots = FlowRoots { config: p.root.join("home/.config/iris/flows").to_string_lossy().into_owned(), checkout: None };
    let profiled = Profiled { login: Some(TakeLogin { login: &login, url: Some(login_url), settle: 0.0, ctx: signin::Ctx { platform: Platform::Linux, env: &p.env, roots: &roots } }), check: None };
    let mut act = iris_ritual::act::real::ActState::default();
    let door = Door::new(&p.env);
    let res = {
        let mut d = iris_ritual::act::real::RealDrive::new(rec.browser(), rec.page(), &mut act);
        let began = iris_ritual::act::Drive::monotonic(&mut d);
        match film_take::film_profiled(rec.browser(), rec.page(), &mut d, &door, plan, began, &HostFacts::default(), &profiled) {
            Ok(r) => r,
            Err(e) => panic!("the take raised: {e:?}"),
        }
    };
    assert_eq!(rec.close(), "closed");
    res
}

/// A take that signs in is filmed AFTER the sign-in: the shield is lowered when the sign-in is over (a relay still blind would film nothing of the screenplay), the click lands on the page the
/// target navigation loaded, `login` says `signed-in`, and the password is in nothing the result, the sidecar or the timeline holds.
#[test]
fn a_take_signs_in_behind_the_shield_and_films_the_screenplay_after_it() {
    let _g = serial();
    let site = login_site();
    let p = login_world("film-take-login-ok");
    let out = p.root.join("film.mp4");
    let plan = plan_of(&p, click_go(), &site.url("/dash"), Some(&out));
    let res = take_signed(&p, &plan, &site.url("/login"), "demo");
    assert_eq!(str_of(&res, "state"), "recorded", "{res:?}");
    assert_eq!(str_of(&res, "verdict"), "acted", "{res:?}");
    assert_eq!(str_of(res.get("login").expect("login"), "state"), "signed-in", "{res:?}");
    assert!(int_of(&res, "frames") > 0 && int_of(&res, "forwarded") > 0, "the relay was still shielded after the sign-in: {res:?}");
    let side = std::fs::read_to_string(format!("{}.json", out.display())).expect("sidecar");
    let all = format!("{res:?}{side}");
    assert!(!all.contains(PASSWORD), "the password reached the result or the sidecar");
    assert!(!String::from_utf8_lossy(&std::fs::read(&out).unwrap()).contains(PASSWORD), "the password is in the film's bytes");
    assert!(p.profile_dirs().is_empty(), "{:?}", p.profile_dirs());
}

/// A failed sign-in is `refused:login`: the screenplay is NOT dispatched (no step, the target never loaded), no film file is written, and the shield is down again (the drop guard) so the process
/// can close cleanly. The wrong password never appears in the answer.
#[test]
fn a_failed_sign_in_is_refused_and_the_screenplay_is_never_dispatched() {
    let _g = serial();
    let site = login_site();
    let p = login_world("film-take-login-bad");
    let out = p.root.join("film.mp4");
    let plan = plan_of(&p, click_go(), &site.url("/dash"), Some(&out));
    let res = take_signed(&p, &plan, &site.url("/login"), "wrong");
    assert_eq!(str_of(&res, "state"), "refused:login", "{res:?}");
    assert_eq!(res.get("steps"), Some(&Value::List(vec![])));
    assert!(!out.exists(), "a refused take wrote a film");
    assert!(!format!("{res:?}").contains("not-the-password-1"));
    let seen: Vec<String> = site.requests().into_iter().map(|r| r.path).collect();
    assert!(!seen.iter().any(|x| x.starts_with("/dash")), "the target was loaded after a failed sign-in: {seen:?}");
    assert!(p.profile_dirs().is_empty(), "{:?}", p.profile_dirs());
}
