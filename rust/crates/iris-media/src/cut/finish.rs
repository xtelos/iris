//! `cut._finish` for an mp4 cut with no audio and no GIF (P8-47 stage 3): judge what the browser made, read it back, build the sidecar and write the film and the sidecar through the one out-path door.
//!
//! The sidecar's key order is held Exact (Q-10) and a conformance case reads the whole file, so the document is built in the order of the frozen dict literal, and a key a later step adds
//! (`drawing`, `ramp`, `container`) is appended where `sidecar_doc["drawing"] = ...` appends it. The `--gif` blocks (stage 4) are here: the cut's own film is judged, handed to the GIF pass and NOT written, and the
//! GIF is the file at `--out`. The `--audio` blocks (stage 5) are here too (the `audio` object, `container`, `derived_from.audio`, the `audio-mux` post entry and the answer's `audio`); `--audio` with
//! `--audio-normalize` is too (P8-48 stage 4: `audio.normalized`, `audio.sent`, the answer's `normalized` flag and the adapter's own block after `audio-mux` in `post`).

use std::io::Write as _;

use iris_state::outpath::{is_exists_refusal, Door};
use iris_verdict::Value;

use super::audio::{audio_block, container_block, BlockInput};
use super::chrome::{Facts, PassError, World, PROFILE_PREFIX};
use super::gif::{gif_stage, GifFact, StageError, GIF_COLOURS, GIF_FORMAT};
use super::clock::map_to_output;
use super::consts::{CAPTURE_FPS, HIDE_GUARD_S, MIME, RAMP_MIN_S, RAMP_SPEED_MAX};
use super::notes::{CLOCK_NOTE, CLOCK_NOTE_RAMPED, GENERATION_NOTE, GIF_NOTE, RAMP_NOTE};
use super::front::Loaded;
use super::plan::Plan;
use super::util::{at, d, f, fo, fv, ff, n, num, printable, round_to, s, sv};
use iris_ritual::mp4::Film;
use super::front::AudioFacts;

const LIVE_CURSORS: [&str; 3] = ["ring", "arrow", "dot"];

/// `_result(state, reason)`.
#[must_use]
pub fn result(state: &str, reason: Option<&str>) -> Value {
    d(vec![("state", s(state)), ("reason", sv(reason)), ("out", Value::Null), ("sidecar", Value::Null), ("evidence", Value::Bool(false))])
}

fn text_of(v: Option<&Value>) -> String {
    v.map_or("None".to_string(), iris_script::pyrepr::str_of)
}

/// `Value::Float` of an `Option<f64>` read from the container: a float or null.
fn fo_(x: Option<f64>) -> Value {
    fo(x)
}

fn ostr(x: &Option<String>) -> Value {
    sv(x.as_deref())
}

/// `_span_facts(timeline)`: `(source_span_check, timing_trusted, warnings)` from the take's `clock.span_check`.
fn span_facts(timeline: Option<&Value>) -> (Value, Value, Vec<Value>) {
    let check = timeline.and_then(|t| t.get("clock")).filter(|c| matches!(c, Value::Dict(_))).and_then(|c| c.get("span_check")).filter(|c| matches!(c, Value::Dict(_)));
    let Some(check) = check else { return (Value::Null, Value::Null, Vec::new()) };
    // `check.get("ok") if check.get("ok") in (True, False, None) else None`: `1 == True` and `0 == False` in Python, so a 0 or a 1 is kept as it is
    let raw_ok = check.get("ok").cloned().unwrap_or(Value::Null);
    let ok = match &raw_ok {
        Value::Bool(_) | Value::Null => raw_ok.clone(),
        Value::Int(0 | 1) => raw_ok.clone(),
        Value::Float(x) if *x == 0.0 || *x == 1.0 => raw_ok.clone(),
        _ => Value::Null,
    };
    let tolerance = ff(check.get("tolerance_s"));
    let diff = ff(check.get("diff_s"));
    let kept = d(vec![
        ("ok", ok.clone()),
        ("recorder_span_s", fo_(ff(check.get("recorder_span_s")))),
        ("container_s", fo_(ff(check.get("container_s")))),
        ("diff_s", fo_(diff)),
        ("tolerance_s", fo_(tolerance)),
        ("container_basis", match check.get("container_basis") {
            Some(Value::Str(b)) => s(&printable(b, 20)),
            _ => Value::Null,
        }),
        ("reason", match check.get("reason") {
            Some(Value::Str(r)) => s(&printable(r, 300)),
            _ => Value::Null,
        }),
    ]);
    if ok == Value::Bool(false) {
        let warning = format!(
            "the take's clock.span_check is false (the container's duration differs from the recorder's span by {} s against a tolerance of {} s), so the film times the crop was steered by may not line up with the file: the crop can be early or late by about that much",
            diff.map_or("an unknown number of".to_string(), |x| format!("{x:.3}")),
            tolerance.map_or("an unknown".to_string(), super::util::pct_g)
        );
        return (kept, Value::Bool(false), vec![s(&warning)]);
    }
    let trusted = if ok == Value::Bool(true) { Value::Bool(true) } else { Value::Null };
    (kept, trusted, Vec::new())
}

/// `_frames_in_spans(info, spans)`: how many of the take's frames START inside one of `spans` (half open), read from the container's own sample durations, or `None` where it does not say.
fn frames_in_spans(info: &Film, spans: &[(f64, f64)]) -> Option<i64> {
    let scale = info.media_timescale.filter(|s| *s > 0)?;
    if info.sample_durations.is_empty() {
        return None;
    }
    let (mut at_, mut count) = (0u64, 0i64);
    for dur in &info.sample_durations {
        let t = at_ as f64 / scale as f64;
        if spans.iter().any(|(t0, t1)| *t0 <= t && t < *t1) {
            count += 1;
        }
        at_ += dur;
    }
    Some(count)
}

/// `_live_pixels(doc)`: what the TAKE's own pixels already carry that a cut cannot remove (P7-42b).
fn live_pixels(doc: &Value) -> Vec<(&'static str, Value)> {
    let take = doc.get("take").filter(|t| matches!(t, Value::Dict(_)));
    let live = take.and_then(|t| t.get("cursor"));
    let (in_pixels, style) = match live {
        Some(Value::Str(c)) if LIVE_CURSORS.contains(&c.as_str()) => (Value::Bool(true), s(c)),
        Some(Value::Str(c)) if c == "none" => (Value::Bool(false), s("none")),
        _ => (Value::Null, Value::Null),
    };
    let steps = doc.get("timeline").filter(|t| matches!(t, Value::Dict(_))).and_then(|t| t.get("steps"));
    let band = match steps {
        Some(Value::List(rows)) => rows.iter().any(|r| matches!(r, Value::Dict(_)) && matches!(r.get("caption"), Some(c @ Value::Dict(_)) if matches!(c.get("text"), Some(Value::Str(_))))),
        _ => false,
    };
    vec![
        ("live_cursor_in_pixels", in_pixels),
        ("live_cursor_style", style),
        ("live_caption_in_pixels", Value::Bool(band)),
        ("note", s("the cut draws ON TOP of the take's pixels and does not remove anything the compositor already drew: where live_cursor_in_pixels is true the take's own cursor and click ripples stay in the film and a restyled cursor is a second one at the same place (a cut cannot erase a pixel it did not draw); where live_caption_in_pixels is true the take's own bottom caption band stays too, and a placed caption sits on or beside it. `--no-direction` removes the take's captions, zooms and cards, not its cursor; only a take filmed with cursor `none` has no live cursor.")),
    ]
}

/// `_direction_warnings(doc)`: what the take cannot give the cut that the screenplay asked for.
fn direction_warnings(doc: &Value) -> Vec<Value> {
    let Some(direction) = doc.get("direction").filter(|d| matches!(d, Value::Dict(_))) else { return Vec::new() };
    if direction.get("on") != Some(&Value::Bool(false)) {
        return Vec::new();
    }
    let asked = match direction.get("caption_place_asked") {
        Some(Value::Int(a)) if *a > 0 => *a,
        _ => return Vec::new(),
    };
    vec![s(&format!(
        "caption placement was asked for {asked} step{} but this take has no caption times (recorded with --no-direction, which draws no caption and so banks no time for one), so iris cut drew none: record the take with direction on to place its captions",
        if asked == 1 { "" } else { "s" }
    ))]
}

/// `_ramp_rows(the_plan, clock_rows, fact, take_info)`: one row per ramped piece, in take order, with the output times the pass measured.
fn ramp_rows(the_plan: &Plan, clock_rows: &[Value], fact: &Facts, take_info: &Film) -> Vec<Value> {
    let mut by_ramp: Vec<(i64, Value)> = Vec::new();
    for row in clock_rows {
        if let Some(Value::List(segs)) = row.get("segments") {
            for g in segs {
                if let Some(Value::Int(r)) = g.get("ramp") {
                    if let Some(slot) = by_ramp.iter_mut().find(|(k, _)| k == r) {
                        slot.1 = g.clone();
                    } else {
                        by_ramp.push((*r, g.clone()));
                    }
                }
            }
        }
    }
    let presented: &[Value] = match &fact.ramp_presented {
        Value::List(l) => l,
        _ => &[],
    };
    let mut rows = Vec::new();
    for (j, r) in the_plan.ramps.iter().enumerate() {
        let seg = by_ramp.iter().find(|(k, _)| *k == j as i64).map(|(_, g)| g.clone()).unwrap_or(Value::Dict(Vec::new()));
        let badge = r.badge.as_ref().filter(|b| matches!(b, Value::Dict(_)));
        let count = frames_in_spans(take_info, &[(r.take_t0, r.take_t1)]);
        let shown = match presented.get(j) {
            Some(Value::Int(p)) => Some(*p),
            _ => None,
        };
        let get = |k: &str| seg.get(k).cloned().unwrap_or(Value::Null);
        let bget = |k: &str| badge.and_then(|b| b.get(k)).cloned().unwrap_or(Value::Null);
        rows.push(d(vec![
            ("step", r.step.clone()),
            ("id", s(&r.id)),
            ("take_t0", f(r.take_t0)),
            ("take_t1", f(r.take_t1)),
            ("speed", f(r.speed)),
            ("speed_asked", f(r.speed_asked)),
            ("capped", Value::Bool(r.capped)),
            ("out_t0", get("out_t0")),
            ("out_t1", get("out_t1")),
            ("out_t0_planned", get("out_t0_planned")),
            ("out_t1_planned", get("out_t1_planned")),
            ("out_source", get("source")),
            ("badge", Value::Bool(badge.is_some())),
            ("badge_text", if badge.is_some() { bget("text") } else { Value::Null }),
            ("badge_place", if badge.is_some() { bget("place") } else { Value::Null }),
            (
                "badge_rect",
                match badge.and_then(|b| b.get("rect")) {
                    Some(Value::List(rect)) => Value::List(rect.iter().map(|v| f(round_to(num(v), 2))).collect()),
                    _ => Value::Null,
                },
            ),
            ("badge_clear", if badge.is_some() { bget("clear") } else { Value::Null }),
            ("source_frames", count.map_or(Value::Null, n)),
            ("presented_frames", shown.map_or(Value::Null, n)),
            ("why", s("author-marked")),
            ("evidence", Value::Bool(false)),
        ]));
    }
    rows
}

/// `_drawn_on_output(entries, clock_rows)`: each drawn element with its take times mapped onto the OUTPUT's clock.
fn drawn_on_output(entries: &Value, clock_rows: &[Value]) -> Value {
    let mut out = Vec::new();
    if let Value::List(list) = entries {
        for e in list {
            let mut row = e.clone();
            for (key, from) in [("out_t0", "t0"), ("out_t1", "t1")] {
                let mapped = map_to_output(clock_rows, e.get(from).unwrap_or(&Value::Null));
                row.insert(key, mapped.map_or(Value::Null, |v| f(round_to(v, 3))));
            }
            out.push(row);
        }
    }
    Value::List(out)
}

/// What `_finish` is given besides the facts of the pass.
pub struct Request<'a> {
    pub plan: &'a Plan,
    pub take_abs: &'a str,
    pub take_bytes: u64,
    pub take_sha: &'a str,
    /// `mp4.read` of the take (the box tree the front judged).
    pub take_info: &'a Film,
    /// The take's sidecar document.
    pub doc: &'a Value,
    pub side_path: &'a str,
    pub side_sha: &'a str,
    pub out: &'a str,
    pub outside_root: bool,
    /// `text.printable(str(probe.version), 120)`.
    pub browser_version: &'a str,
    /// `--trim-idle`'s account, when asked.
    pub idle_trim: Option<&'a Value>,
    pub tmp: &'a str,
    /// `--audio`: `_prepare_audio`'s facts: the supplied file as `audio_in.judge` read it, and with `--audio-normalize` the normalised file the page was handed, the adapter's block and its `post` entry.
    pub audio: Option<&'a AudioFacts>,
}

/// What the GIF blocks of `_finish` read.
struct GifBlocks<'a> {
    gf: &'a GifFact,
    g_req: &'a Value,
    loaded: &'a Loaded,
    the_plan: &'a Plan,
    out_sha: &'a str,
    cut_bytes: usize,
    out_seconds: Option<f64>,
    out_frames: Option<i64>,
    out_fps: Option<f64>,
    mime_type: &'a Value,
}

/// The `if gif_fact is not None:` block of `_finish` that writes the sidecar: the cut's film becomes `intermediate_cut` (and the `cut_*` keys), the top-level figures become the GIF's, and the blocks that
/// say what the GIF is, how it was encoded and what the scratch browser saw are appended, in the frozen order.
fn gif_blocks(doc: &mut Value, warnings: &mut Vec<Value>, b: GifBlocks<'_>) {
    let GifBlocks { gf, g_req, loaded, the_plan, out_sha, cut_bytes, out_seconds, out_frames, out_fps, mime_type } = b;
    let state = &gf.pass.state;
    let parsed = &gf.parsed;
    let fps_eff = round_to(100.0 / gf.delay_cs as f64, 4);
    let fps_asked = g_req.get("fps").cloned().unwrap_or(Value::Null);
    let fps_asked_n = if let Value::Int(i) = &fps_asked { *i as f64 } else { 0.0 };
    let (out_w, out_h) = the_plan.output_size;
    doc.insert(
        "intermediate_cut",
        d(vec![
            ("sha256", s(out_sha)),
            ("bytes", n(cut_bytes as i64)),
            ("seconds", fo(out_seconds)),
            ("frames", out_frames.map_or(Value::Null, n)),
            ("fps", fo(out_fps)),
            ("width", n(out_w)),
            ("height", n(out_h)),
            ("mime_type", mime_type.clone()),
            ("written", Value::Bool(false)),
            (
                "note",
                s("the cut's own second-pass film, held in memory and handed to the GIF pass; it is not written. The top-level `output_size`, `output_frames`, `output_fps` and `encoder` are the GIF's; this film's are `cut_output_size`, `cut_output_frames`, `cut_output_fps` and `cut_encoder`. `recorder_mime_type`, `mime_type_requested`, `capture_fps_asked`, `dropped_source_frames`, `output_clock`, `hide` and `timing` are about this film too, not the GIF"),
            ),
        ]),
    );
    for (to, from) in [("cut_output_size", "output_size"), ("cut_output_frames", "output_frames"), ("cut_output_fps", "output_fps"), ("cut_encoder", "encoder")] {
        let v = doc.get(from).cloned().unwrap_or(Value::Null);
        doc.insert(to, v);
    }
    doc.insert("output_size", Value::List(vec![n(gf.width), n(gf.height)]));
    doc.insert("output_frames", n(gf.frames));
    doc.insert("output_fps", f(fps_eff));
    doc.insert("encoder", s(loaded.name()));
    doc.insert(
        "output",
        d(vec![
            ("sha256", s(&gf.sha256)),
            ("bytes", n(gf.pass.bytes.len() as i64)),
            ("format", s("gif")),
            ("seconds", f(round_to((gf.frames * gf.delay_cs) as f64 / 100.0, 3))),
            ("width", n(gf.width)),
            ("height", n(gf.height)),
            ("frames", n(gf.frames)),
            ("brand", Value::Null),
            ("sample_entry", Value::Null),
            ("avc_profile", Value::Null),
            ("avc_level", Value::Null),
        ]),
    );
    let mut derived = doc.get("derived_from").cloned().unwrap_or(Value::Null);
    derived.insert("cut", d(vec![("sha256", s(out_sha)), ("bytes", n(cut_bytes as i64)), ("pass", s("chrome-mediarecorder")), ("planner", s(&the_plan.planner))]));
    let note = derived.get("note").and_then(Value::as_str).unwrap_or("").to_string();
    derived.insert("note", s(&(note + "; the GIF is re-sampled from the cut named in `cut`, which is itself derived from the take")));
    doc.insert("derived_from", derived);
    doc.insert("gif_encoder", loaded.block());
    doc.insert(
        "gif_options",
        d(vec![
            ("format", s(GIF_FORMAT)),
            ("dither", Value::Null),
            ("colours", n(GIF_COLOURS)),
            ("palette", s("per frame")),
            ("delay_cs", n(gf.delay_cs)),
            ("fps_asked", fps_asked.clone()),
            ("fps_effective", f(fps_eff)),
            (
                "rounding",
                s(&format!(
                    "a GIF delay is a whole number of centiseconds: {} fps is {} cs, applied as {} cs ({} fps), and the frames are sampled at that effective rate so the GIF plays at the cut's own speed",
                    fps_asked_n as i64,
                    iris_ritual::direction::fmt_g(100.0 / fps_asked_n, 4),
                    gf.delay_cs,
                    iris_ritual::direction::fmt_g(100.0 / gf.delay_cs as f64, 4)
                )),
            ),
            ("width", n(gf.width)),
            ("width_asked", n(gf.width_asked)),
            ("height", n(gf.height)),
            ("frames", n(gf.frames)),
            ("film_seconds", f(round_to(gf.film_seconds, 3))),
            ("film_seconds_source", s(gf.film_seconds_source)),
            (
                "film_seconds_note",
                s("the length the frames were sampled over: the longer of the sum of the cut's sample durations (`intermediate_cut.seconds`) and the container's own length, because the sum can miss a gap between fragments and so cut the GIF's tail"),
            ),
            ("loop_count", parsed.loop_count.map_or(Value::Null, n)),
            ("format_calls", d(vec![("quantize", state.get("fmt_quantize").cloned().unwrap_or(Value::Null)), ("apply_palette", state.get("fmt_apply").cloned().unwrap_or(Value::Null))])),
        ]),
    );
    let mut delays = parsed.delays_cs.clone();
    delays.sort_unstable();
    delays.dedup();
    let per_frame = |key: &str| match state.get(key) {
        Some(v @ (Value::Int(_) | Value::Float(_))) => f(round_to(fv(v).unwrap_or(0.0) / gf.frames as f64, 2)),
        _ => Value::Null,
    };
    doc.insert(
        "gif",
        d(vec![
            ("bytes", n(gf.pass.bytes.len() as i64)),
            ("sha256", s(&gf.sha256)),
            ("version", parsed.version.as_deref().map_or(Value::Null, s)),
            ("frames", n(parsed.frames)),
            ("width", parsed.width.map_or(Value::Null, n)),
            ("height", parsed.height.map_or(Value::Null, n)),
            ("delays_cs", Value::List(delays.iter().map(|x| n(*x)).collect())),
            ("global_table", Value::Bool(parsed.global_table)),
            ("local_tables", n(parsed.local_tables)),
            ("trailer", Value::Bool(parsed.trailer)),
            ("trailing_bytes", parsed.trailing_bytes.map_or(Value::Null, n)),
            ("read_back", Value::Bool(true)),
            ("seek_stalls", state.get("stalls").cloned().unwrap_or(Value::Null)),
            ("palette_colours", Value::List(vec![state.get("palette_min").cloned().unwrap_or(Value::Null), state.get("palette_max").cloned().unwrap_or(Value::Null)])),
            ("wall_seconds", f(gf.pass.wall_seconds)),
            ("encode_ms_per_frame", per_frame("encode_ms")),
            ("draw_ms_per_frame", per_frame("draw_ms")),
            ("network", gf.pass.network.value()),
            (
                "browser",
                d(vec![("pid", n(i64::from(gf.pass.pid))), ("exe_verified", Value::Bool(gf.pass.exe_verified)), ("reaped", Value::Bool(gf.pass.reaped))]),
            ),
            ("evidence", Value::Bool(false)),
        ]),
    );
    doc.insert("limits", Value::List(loaded.limits()));
    let mut posts = match doc.get("post") {
        Some(Value::List(l)) => l.clone(),
        _ => Vec::new(),
    };
    posts.push(d(vec![("tool", s("iris cut")), ("pass", s("gif-encode")), ("encoder", s(loaded.name())), ("version", s(loaded.version())), ("format", s(GIF_FORMAT)), ("dither", Value::Null)]));
    doc.insert("post", Value::List(posts));
    if let Some(stalls @ (Value::Int(_) | Value::Float(_))) = state.get("stalls") {
        if fv(stalls).is_some_and(|x| x != 0.0) {
            warnings.push(s(&format!("{} GIF frame(s) were drawn after a seek that had not landed, so they may show a nearby moment of the cut", iris_script::pyrepr::str_of(stalls))));
            doc.insert("warnings", Value::List(warnings.clone()));
        }
    }
}

/// What a `--gif` cut carries into `_finish` besides the facts of the pass (`gif`, the `check_gif_args` dict with the encoder's text on it, in the frozen module).
pub struct GifRun<'a> {
    /// `check_gif_args`'s `{fps, width, delay_cs, fps_effective}`.
    pub req: &'a Value,
    /// The encoder, re-hashed before the take was read.
    pub loaded: &'a Loaded,
    pub world: &'a World<'a>,
    pub progress: &'a mut dyn FnMut(f64, f64),
}

/// `_finish`'s answer for a GIF stage that did not make a GIF: a refusal and a failure by name, the browser's own refusals as they are, and a browser that could not be driven as `unverified:gif-failed`.
fn stage_answer(e: StageError) -> Value {
    match e {
        StageError::Refused(r) => result(&r.state, Some(&r.reason)),
        StageError::Pass(PassError::Failed(f)) => result(&f.state, Some(&f.reason)),
        StageError::Pass(PassError::Slots { state, reason }) => result(&state, Some(&printable(&reason, 300))),
        StageError::Pass(PassError::Driven(class, _)) => result("unverified:gif-failed", Some(&format!("the browser could not be driven for the GIF ({class})"))),
    }
}

fn basename(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    ctx.update(bytes);
    ctx.finish().as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

/// `_write_probe_file` and `mp4.read` of the film's bytes: written to a private directory (`iris-cut-out-`) the box-tree reader can read a path from, and gone afterwards.
fn read_output(data: &[u8], tmp: &str) -> Result<Film, std::io::Error> {
    let work = iris_proc::profile::ProfileDir::create_prefixed(std::path::Path::new(tmp), "iris-cut-out-")?;
    let path = work.path().join("cut.mp4");
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut fh = std::fs::OpenOptions::new().write(true).create_new(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).mode(0o600).open(&path)?;
        fh.write_all(data)?;
    }
    Ok(iris_ritual::mp4::read(&path.to_string_lossy()))
}

fn version() -> Value {
    s(env!("CARGO_PKG_VERSION"))
}

fn now_unix() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0.0, |t| t.as_secs_f64())
}

/// `cut._finish` for an mp4 or a GIF with no audio: the answer `run` returns, and (for a cut that was made) the file and its sidecar written to `req.out`.
#[allow(clippy::too_many_lines)]
pub fn finish(req: &Request<'_>, fact: &Facts, door: &Door<'_>, mut gif: Option<GifRun<'_>>) -> Value {
    let the_plan = req.plan;
    let take_info = req.take_info;
    let video = &fact.source_video;
    let want = the_plan.source_size;
    let decoded = (video.get("width").cloned(), video.get("height").cloned());
    let Some(data) = fact.bytes.as_deref().filter(|_| decoded == (Some(Value::Int(want.0)), Some(Value::Int(want.1)))) else {
        return result(
            "unverified:cut-output",
            Some(&format!("the browser decoded the take as {}x{}, not the {}x{} the timeline describes; nothing was written", text_of(video.get("width")), text_of(video.get("height")), want.0, want.1)),
        );
    };
    if data.len() < 16 || &data[4..8] != b"ftyp" {
        return result("unverified:cut-output", Some("the recorder's output is not an mp4 (its first bytes carry no `ftyp`); nothing was written"));
    }
    let out_info = match read_output(data, req.tmp) {
        Ok(i) => i,
        Err(e) => return result("unverified:cut-failed", Some(&format!("iris could not complete the cut ({}); nothing was written", crate::pyos::class_of_error(&e)))),
    };
    let size_ok = out_info.track_width == Some(the_plan.output_size.0 as f64) && out_info.track_height == Some(the_plan.output_size.1 as f64);
    if !out_info.ok || out_info.complete == Some(false) || !size_ok {
        let shown = match out_info.error.as_deref().filter(|e| !e.is_empty()) {
            Some(e) => e.to_string(),
            None => format!("{}x{}", out_info.track_width.map_or("None".to_string(), iris_verdict::pystr::float_repr), out_info.track_height.map_or("None".to_string(), iris_verdict::pystr::float_repr)),
        };
        return result(
            "unverified:cut-output",
            Some(&format!("the recorder's output does not read as a {}x{} mp4 ({}); nothing was written", the_plan.output_size.0, the_plan.output_size.1, printable(&shown, 120))),
        );
    }
    // P7-44: the supplied audio's block, judged against what the output's own box tree says (two tracks, one of them audio) before anything is written
    let audio_given: Option<Value> = req.audio.map(|a| a.given.public());
    let audio_sent: Option<Value> = req.audio.map(|a| a.sent().public());
    let mut audio_block_v: Option<Value> = None;
    if let Some(given) = &audio_given {
        let read = fact.audio_read.clone().unwrap_or(Value::Dict(vec![]));
        let input = BlockInput { given, sent: audio_sent.as_ref().unwrap_or(given), normalized: req.audio.and_then(|a| a.normalized.as_ref()), read: &read, offset: fact.audio_offset.as_ref(), mime_type: &fact.mime_type, starts: &fact.audio_starts, resync: Some(&fact.ramp_resync) };
        match audio_block(&input, &out_info.to_value(), the_plan) {
            Ok((block, _rows)) => audio_block_v = Some(block),
            Err(why) => return result("unverified:cut-output", Some(&why)),
        }
    }
    let out_sha = sha256_hex(data);
    let out_info_value = d(vec![("duration_from_samples_s", fo_(out_info.duration_from_samples_s)), ("movie_duration_s", fo_(out_info.movie_duration_s))]);
    // P7-45. The film above is the INTERMEDIATE: it is judged (a whole mp4 of the planned size) and then handed to the GIF pass; only the GIF is written. Every failure is a named state and nothing
    // reaches the out-path door.
    let gif_fact: Option<GifFact> = match gif.as_mut() {
        Some(g) => match gif_stage(g.world, g.req, &g.loaded.source, data, &out_info_value, the_plan.output_size, &mut *g.progress) {
            Ok(done) => Some(done),
            Err(e) => return stage_answer(e),
        },
        None => None,
    };
    let source_frames = (take_info.samples > 0).then_some(take_info.samples as i64);
    let presented = fact.presented_source_frames;
    let mut dropped = source_frames.map(|sf| (sf - presented).max(0));
    let mut in_kept = None;
    let source_frames_for_fraction;
    if the_plan.removed.is_empty() {
        source_frames_for_fraction = source_frames;
    } else {
        // A cut that removes a span presents (and draws) only the frames of what it keeps, so the loss is counted against the take's frames INSIDE the kept spans, never the whole take's (P7-40).
        in_kept = frames_in_spans(take_info, &the_plan.kept);
        dropped = in_kept.map(|k| (k - fact.drawn_frames).max(0));
        source_frames_for_fraction = in_kept;
    }
    let out_seconds = out_info.duration_from_samples_s.filter(|x| *x != 0.0).or(out_info.movie_duration_s);
    let (clock_rows, clock_exact) = the_plan.measured_clock(&fact.marks);
    let out_frames = (out_info.samples > 0).then_some(out_info.samples as i64);
    let summary = the_plan.summary();
    let ramp_rows_v = if the_plan.ramps.is_empty() { Vec::new() } else { ramp_rows(the_plan, &clock_rows, fact, take_info) };
    let (span_check, timing_trusted, mut warnings) = span_facts(req.doc.get("timeline"));
    warnings.extend(direction_warnings(req.doc));
    warnings.extend(the_plan.warnings());
    if let Some(block) = audio_block_v.as_ref().filter(|b| b.get("source").and_then(Value::as_str) == Some("constant")) {
        // P7-44 review: an applied figure that was NOT measured on this binary is said so where a reader looks first, not only in `audio.calibration`
        let applied = block.get("applied_offset_s").and_then(fv).unwrap_or(0.0);
        let why = block.get("calibration").and_then(|c| c.get("why_not")).and_then(Value::as_str).filter(|w| !w.is_empty()).unwrap_or("no reason recorded");
        warnings.push(s(&format!("the audio's delay is the measured constant {applied:.4} s and was not measured on this binary ({why}); the sync is that of the binary it was measured on")));
    }
    let note = printable(basename(req.take_abs), 120);
    let mut crop_note = "the crop is derived from the timeline's DOM rects and cursor samples, never from pixels".to_string();
    let mut post = d(vec![("tool", s("iris cut")), ("pass", s("chrome-mediarecorder")), ("planner", s(&the_plan.planner)), ("aspect", s(&the_plan.aspect)), ("follow", Value::Bool(the_plan.follow))]);
    if !the_plan.removed.is_empty() {
        post.insert("trims", n(the_plan.removed.len() as i64));
    }
    if the_plan.drawing.is_some() {
        let mut kinds: Vec<String> = the_plan.drawn.iter().filter_map(|e| e.get("kind").and_then(Value::as_str).map(str::to_string)).collect();
        kinds.sort();
        kinds.dedup();
        post.insert("draws", Value::List(kinds.iter().map(|k| s(k)).collect()));
        crop_note.push_str("; the elements iris itself DREW into the cut (a placed caption, a restyled cursor, a ripple) are listed in `drawn` and were placed from the timeline and never read from a pixel");
    }
    let max_drift = {
        let mut drifts: Vec<f64> = Vec::new();
        for r in &clock_rows {
            if let Some(x) = r.get("drift_s").and_then(fv) {
                drifts.push(x.abs());
            }
        }
        for r in &clock_rows {
            if let Some(Value::List(segs)) = r.get("segments") {
                for g in segs {
                    if let Some(x) = g.get("drift_s").and_then(fv) {
                        drifts.push(x.abs());
                    }
                }
            }
        }
        if drifts.is_empty() { 0.0 } else { drifts.iter().copied().fold(drifts[0], super::util::pmax) }
    };
    let trimmed_seconds = {
        if the_plan.removed.is_empty() {
            n(0)
        } else {
            let mut acc = 0.0;
            for r in &the_plan.removed {
                acc += r.t1 - r.t0;
            }
            f(round_to(acc, 3))
        }
    };
    let ratio = match (dropped, source_frames_for_fraction) {
        (Some(dr), Some(sf)) if sf != 0 => f(round_to(dr as f64 / sf as f64, 4)),
        _ => Value::Null,
    };
    let mut ramped_note = String::new();
    let mut sidecar_doc = d(vec![
        ("iris_version", version()),
        ("kind", s("post-production")),
        ("evidence", Value::Bool(false)),
        ("note", s("a derived film: a recording is never evidence and no verdict reads this one")),
        ("written_at_unix", f(now_unix())),
        (
            "derived_from",
            d(vec![
                ("take", d(vec![("name", s(&note)), ("sha256", s(req.take_sha)), ("bytes", n(req.take_bytes as i64))])),
                ("timeline", d(vec![("sha256", s(req.side_sha)), ("name", s(&printable(basename(req.side_path), 120)))])),
                ("note", s(&crop_note)),
            ]),
        ),
        ("post", Value::List(vec![post])),
        ("removed", at(&summary, "removed").cloned().unwrap_or(Value::Null)),
        ("kept", at(&summary, "kept").cloned().unwrap_or(Value::Null)),
        ("trim_refused", at(&summary, "trim_refused").cloned().unwrap_or(Value::Null)),
    ]);
    if let Some(account) = req.idle_trim {
        sidecar_doc.insert("trim_idle", account.clone());
    }
    for (k, v) in [
        ("aspect", s(&the_plan.aspect)),
        ("source_size", Value::List(vec![n(want.0), n(want.1)])),
        ("output_size", Value::List(vec![n(the_plan.output_size.0), n(the_plan.output_size.1)])),
        ("crop_math", at(&summary, "crop_math").cloned().unwrap_or(Value::Null)),
        ("source_frames", source_frames.map_or(Value::Null, n)),
        ("presented_source_frames", n(presented)),
        ("dropped_source_frames", dropped.map_or(Value::Null, n)),
        ("dropped_source_fraction", ratio),
        ("take_fps", fo_(take_info.fps_from_samples)),
        ("output_frames", out_frames.map_or(Value::Null, n)),
        ("output_fps", fo_(out_info.fps_from_samples)),
        ("generation_note", s(&if gif_fact.is_some() { format!("{GENERATION_NOTE} {GIF_NOTE}") } else { GENERATION_NOTE.to_string() })),
        ("source_span_check", span_check),
        ("timing_trusted", timing_trusted.clone()),
        ("warnings", Value::List(warnings.clone())),
        ("drawn", super::plan::drawn_list(the_plan)),
        ("hidden_steps", Value::List(the_plan.hidden_steps.iter().map(super::trim::HiddenRow::value).collect())),
        ("kept_hidden", Value::List(the_plan.kept_hidden.clone())),
        (
            "hide",
            d(vec![
                ("guard_s", f(HIDE_GUARD_S)),
                ("trimmed_seconds", trimmed_seconds),
                ("source_frames_in_kept", in_kept.map_or(Value::Null, n)),
                ("source_frames_in_kept_note", s("counted from the container's sample durations, which are a frame's decode time (0 to 5 ms from its presentation time on a measured take): exact to one frame per span edge")),
                ("drawn_frames", n(fact.drawn_frames)),
                ("skipped_removed_frames", n(fact.skipped_removed_frames)),
                ("seeks", n(fact.seeks)),
                ("note", s("the live take filmed every hidden step whole; this cut removed the spans in `removed` (a hidden step that succeeded, its end plus `guard_s`) and kept every hidden step that did not, named in `kept_hidden`. A removed frame was never drawn, the recorder was paused across the span and a long span was seeked over. The sign-in shield is the take's own and is neither set nor undone by `hidden`.")),
            ]),
        ),
    ] {
        sidecar_doc.insert(k, v);
    }
    let mut clock = d(vec![("spans", Value::List(clock_rows.clone())), ("exact", Value::Bool(clock_exact))]);
    if !the_plan.ramps.is_empty() {
        clock.insert("piecewise", Value::Bool(true));
    }
    clock.insert("max_drift_s", f(max_drift));
    clock.insert("seconds_expected", the_plan.output_seconds());
    clock.insert("seconds_measured", fo_(out_seconds));
    clock.insert("note", s(if the_plan.ramps.is_empty() { CLOCK_NOTE } else { CLOCK_NOTE_RAMPED }));
    sidecar_doc.insert("output_clock", clock);
    sidecar_doc.insert("ramps", Value::List(ramp_rows_v.clone()));
    sidecar_doc.insert("ramps_refused", Value::List(the_plan.ramps_refused.clone()));
    sidecar_doc.insert("audio", audio_block_v.clone().unwrap_or(Value::Null));
    sidecar_doc.insert("encoder", s("chrome-mediarecorder"));
    sidecar_doc.insert("recorder_mime_type", fact.mime_type.clone());
    sidecar_doc.insert("mime_type_requested", s(MIME));
    sidecar_doc.insert("capture_fps_asked", n(CAPTURE_FPS));
    sidecar_doc.insert("source_decoded", d(vec![("width", video.get("width").cloned().unwrap_or(Value::Null)), ("height", video.get("height").cloned().unwrap_or(Value::Null)), ("duration_s", fo_(ff(video.get("duration"))))]));
    sidecar_doc.insert(
        "timing",
        d(vec![("wall_seconds", f(fact.wall_seconds)), ("film_seconds", f(the_plan.duration_s)), ("kept_seconds", the_plan.kept_seconds()), ("real_time_bound", s(&the_plan.real_time_bound()))]),
    );
    sidecar_doc.insert(
        "output",
        d(vec![
            ("sha256", s(&out_sha)),
            ("bytes", n(data.len() as i64)),
            ("seconds", fo_(out_seconds)),
            ("brand", ostr(&out_info.brand)),
            ("sample_entry", ostr(&out_info.sample_entry)),
            ("avc_profile", out_info.avc_profile.map_or(Value::Null, |x| n(i64::from(x)))),
            ("avc_level", out_info.avc_level.map_or(Value::Null, |x| n(i64::from(x)))),
        ]),
    );
    sidecar_doc.insert(
        "browser",
        d(vec![
            ("version", s(req.browser_version)),
            ("pid", n(i64::from(fact.pid))),
            ("exe_verified", Value::Bool(fact.exe_verified)),
            ("reaped", fact.reaped.map_or(Value::Null, Value::Bool)),
            ("profile_prefix", s(PROFILE_PREFIX)),
            ("debugging_port", Value::Null),
        ]),
    );
    if let Some(drawing) = &the_plan.drawing {
        let mut block = drawing.clone();
        for (k, v) in live_pixels(req.doc) {
            block.insert(k, v);
        }
        sidecar_doc.insert("drawing", block);
    }
    if !the_plan.ramps.is_empty() {
        let saved = round_to(num(&the_plan.kept_seconds()) - num(&the_plan.output_seconds()), 3);
        let rows: Vec<Value> = ramp_rows_v
            .iter()
            .map(|r| {
                let g = |k: &str| r.get(k).cloned().unwrap_or(Value::Null);
                d(vec![("step", g("step")), ("id", g("id")), ("take_t0", g("take_t0")), ("take_t1", g("take_t1")), ("speed", g("speed")), ("badge", g("badge")), ("why", g("why"))])
            })
            .collect();
        ramped_note.push_str(&format!("; {} span(s) the author marked were played faster (ramps), named in `ramps`", ramp_rows_v.len()));
        let mut derived = sidecar_doc.get("derived_from").cloned().unwrap_or(Value::Null);
        derived.insert("ramps", Value::List(rows));
        let base = derived.get("note").and_then(Value::as_str).unwrap_or("").to_string();
        derived.insert("note", s(&(base + &ramped_note)));
        sidecar_doc.insert("derived_from", derived);
        let mut posts = match sidecar_doc.get("post") {
            Some(Value::List(l)) => l.clone(),
            _ => Vec::new(),
        };
        if let Some(first) = posts.first_mut() {
            first.insert("ramps", n(ramp_rows_v.len() as i64));
        }
        sidecar_doc.insert("post", Value::List(posts));
        let drawn = sidecar_doc.get("drawn").cloned().unwrap_or(Value::Null);
        sidecar_doc.insert("drawn", drawn_on_output(&drawn, &clock_rows));
        let shown: Vec<Option<i64>> = ramp_rows_v.iter().map(|r| if let Some(Value::Int(x)) = r.get("presented_frames") { Some(*x) } else { None }).collect();
        let have: Vec<Option<i64>> = ramp_rows_v.iter().map(|r| if let Some(Value::Int(x)) = r.get("source_frames") { Some(*x) } else { None }).collect();
        let total = |v: &[Option<i64>]| if v.iter().any(Option::is_none) { Value::Null } else { n(v.iter().flatten().sum()) };
        sidecar_doc.insert(
            "ramp",
            d(vec![
                ("planner", s(super::consts::RAMP_PLANNER)),
                ("count", n(ramp_rows_v.len() as i64)),
                ("badge", Value::Bool(the_plan.ramp_badge)),
                ("speed_max", f(RAMP_SPEED_MAX)),
                ("min_span_s", f(RAMP_MIN_S)),
                ("saved_seconds", f(saved)),
                ("rate_changes", fact.rate_changes.clone()),
                ("audio_muted_over_ramps", Value::Bool(audio_block_v.is_some())),
                (
                    "frames",
                    d(vec![
                        ("source_in_ramps", total(&have)),
                        ("presented_in_ramps", total(&shown)),
                        ("note", s("a ramped span presents fewer of the take's frames on purpose, so the top-level `dropped_source_frames` counts them; `ramps[].source_frames` is what the take holds in the span (the container's sample durations, exact to one frame per edge) and `presented_frames` what the <video> presented there")),
                    ]),
                ),
                ("note", s(RAMP_NOTE)),
            ]),
        );
    }
    if let (Some(block), Some(given)) = (audio_block_v.as_ref(), audio_given.as_ref()) {
        // P7-44. Only a cut that muxed audio carries these, so a cut without `--audio` is the previous sidecar plus `audio: null`.
        sidecar_doc.insert("container", container_block(&out_info.to_value()));
        let mut derived = sidecar_doc.get("derived_from").cloned().unwrap_or(Value::Null);
        let g = |k: &str| given.get(k).cloned().unwrap_or(Value::Null);
        derived.insert("audio", d(vec![("name", g("name")), ("sha256", g("sha256")), ("bytes", g("bytes")), ("duration_s", g("duration_s"))]));
        sidecar_doc.insert("derived_from", derived);
        let mut posts = match sidecar_doc.get("post") {
            Some(Value::List(l)) => l.clone(),
            _ => Vec::new(),
        };
        posts.push(d(vec![
            ("tool", s("iris cut")),
            ("pass", s("audio-mux")),
            ("mux", s("chrome-mediarecorder")),
            ("source", block.get("source").cloned().unwrap_or(Value::Null)),
            ("applied_offset_s", block.get("applied_offset_s").cloned().unwrap_or(Value::Null)),
        ]));
        // `--audio-normalize`: the adapter's own block follows the mux (`if audio_facts.get("post")`: a non-empty dict)
        if let Some(adapter @ Value::Dict(items)) = req.audio.and_then(|a| a.post.as_ref()) {
            if !items.is_empty() {
                posts.push(adapter.clone());
            }
        }
        sidecar_doc.insert("post", Value::List(posts));
    }

    let mut written: &[u8] = data;
    let mut written_sha = out_sha.clone();
    if let (Some(gf), Some(g)) = (gif_fact.as_ref(), gif.as_ref()) {
        written = &gf.pass.bytes;
        written_sha = gf.sha256.clone();
        gif_blocks(&mut sidecar_doc, &mut warnings, GifBlocks { gf, g_req: g.req, loaded: g.loaded, the_plan, out_sha: &out_sha, cut_bytes: data.len(), out_seconds, out_frames, out_fps: out_info.fps_from_samples, mime_type: &fact.mime_type });
    }

    // NEVER REPLACED, AT THE MOMENT OF THE WRITE (P7-42 review): the up-front check ran before a pass that takes the film's length, so the name is claimed here with a write that cannot replace
    // (`link(2)`), film first and sidecar second. A second cut that reached the same name loses at the film; a name taken between the two takes the film back out.
    if let Some(err) = door.write_out_atomic(req.out, written, req.outside_root, &[], true) {
        if is_exists_refusal(&err) {
            return result("refused:out-exists", Some(&format!("{} was made while this cut ran, and iris never replaces a file with a derived one; nothing was written", printable(req.out, 200))));
        }
        return result("refused:out", Some(&err));
    }
    let film_at = door.out_target(req.out, req.outside_root).unwrap_or_else(|_| req.out.to_string());
    let wrote_id = std::fs::symlink_metadata(&film_at).ok().map(|m| {
        use std::os::unix::fs::MetadataExt as _;
        (m.dev(), m.ino())
    });
    let side_out = format!("{}.json", req.out);
    let body = format!("{}\n", iris_state::json::dumps_indent2(&sidecar_doc));
    if let Some(err) = door.write_out_atomic(&side_out, body.as_bytes(), req.outside_root, &[], true) {
        let mut removed = false;
        if let Ok(now) = std::fs::symlink_metadata(&film_at) {
            use std::os::unix::fs::MetadataExt as _;
            if wrote_id.is_some_and(|id| id == (now.dev(), now.ino())) && std::fs::remove_file(&film_at).is_ok() {
                removed = true;
            }
        }
        let taken = is_exists_refusal(&err);
        return result(
            if taken && removed { "refused:out-exists" } else { "unverified:sidecar" },
            Some(&format!(
                "the cut was made but its sidecar could not be written ({err}), so {}",
                if removed { "the film was removed".to_string() } else { format!("the film at {} must not be shipped without it", printable(&film_at, 200)) }
            )),
        );
    }
    let sidecar_target = door.out_target(&side_out, req.outside_root).unwrap_or_else(|_| side_out.clone());
    let mut res = result("cut", None);
    for (k, v) in [
        ("sidecar", s(&sidecar_target)),
        ("bytes", n(written.len() as i64)),
        ("sha256", s(&written_sha)),
        ("aspect", s(&the_plan.aspect)),
        ("output_size", Value::List(vec![n(the_plan.output_size.0), n(the_plan.output_size.1)])),
        ("removed", at(&summary, "removed").cloned().unwrap_or(Value::Null)),
        ("kept_hidden", Value::List(the_plan.kept_hidden.clone())),
        ("dropped_source_frames", dropped.map_or(Value::Null, n)),
        ("timing_trusted", timing_trusted),
        ("warnings", Value::List(warnings)),
        ("output_fps", fo_(out_info.fps_from_samples)),
        ("output_frames", out_frames.map_or(Value::Null, n)),
        ("encoder", s("chrome-mediarecorder")),
        ("wall_seconds", f(fact.wall_seconds)),
    ] {
        res.insert(k, v);
    }
    if the_plan.drawing.is_some() {
        res.insert("drawn", n(the_plan.drawn.len() as i64));
    }
    if let Some(account) = req.idle_trim {
        res.insert("trim_idle", account.clone());
    }
    if let (Some(gf), Some(g)) = (gif_fact.as_ref(), gif.as_ref()) {
        // P7-45 review MED-1: the figures at the top are the file at `--out`; the unwritten film's own sit under `cut_*`, the same keys the sidecar uses
        for (to, from) in [("cut_output_size", "output_size"), ("cut_output_frames", "output_frames"), ("cut_output_fps", "output_fps"), ("cut_encoder", "encoder")] {
            let v = res.get(from).cloned().unwrap_or(Value::Null);
            res.insert(to, v);
        }
        let fps_eff = round_to(100.0 / gf.delay_cs as f64, 4);
        res.insert("output_size", Value::List(vec![n(gf.width), n(gf.height)]));
        res.insert("output_frames", n(gf.frames));
        res.insert("output_fps", f(fps_eff));
        res.insert("encoder", s(g.loaded.name()));
        res.insert(
            "gif",
            d(vec![
                ("frames", n(gf.frames)),
                ("width", n(gf.width)),
                ("height", n(gf.height)),
                ("delay_cs", n(gf.delay_cs)),
                ("fps_asked", g.req.get("fps").cloned().unwrap_or(Value::Null)),
                ("fps_effective", f(fps_eff)),
                ("format", s(GIF_FORMAT)),
                ("dither", Value::Null),
                ("cut_sha256", s(&out_sha)),
                ("encoder_sha256", s(&g.loaded.sha256)),
                ("wall_seconds", f(gf.pass.wall_seconds)),
            ]),
        );
    }
    if let (Some(block), Some(given)) = (audio_block_v.as_ref(), audio_given.as_ref()) {
        res.insert(
            "audio",
            d(vec![
                ("applied_offset_s", block.get("applied_offset_s").cloned().unwrap_or(Value::Null)),
                ("measured_offset_s", block.get("measured_offset_s").cloned().unwrap_or(Value::Null)),
                ("source", block.get("source").cloned().unwrap_or(Value::Null)),
                ("sha256", given.get("sha256").cloned().unwrap_or(Value::Null)),
                ("normalized", Value::Bool(block.get("normalized").is_some_and(|n| !matches!(n, Value::Null)))),
            ]),
        );
    }
    let named = door.named_out(req.out, req.outside_root, false, &[]);
    res.insert("out", s(&named.out));
    if named.outside_root {
        res.insert("outside_root", Value::Bool(true));
    }
    if let Some(note) = named.note {
        res.insert("note", s(&note));
    }
        res
}
