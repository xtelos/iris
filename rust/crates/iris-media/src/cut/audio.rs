//! `iris cut --audio` (P8-47 stage 5): the supplied audio's decode in the scratch page, the calibration of the audio's delay, the sidecar's `audio` block and the page's resync rows.
//!
//! The frozen pieces, by their Python names: `_tree_rss_mib` and `_stop_tree` (here through `iris_proc`, whose census is the only place a process table is read or a signal sent), `_push_audio`
//! ([`push_audio`]), `_check_decoded` ([`check_decoded`]), `_calibrate` ([`calibrate`]), `_audio_block` ([`audio_block`]) and `_resync_rows` ([`resync_rows`]). The audio is the CALLER's file, judged
//! by [`crate::audio_in`] before a browser exists; Chrome decodes it and Chrome muxes it (a `MediaStreamAudioDestinationNode` track of the same stream the canvas is recorded from). iris authors no
//! decoder, encoder or muxer (I-9), and nothing here reads a sample.
//!
//! **D-12 (the resync's self-report).** The frozen page moves the audio after a speed ramp from means of the frames' timing, with no check that those frames held steady, and reports
//! `ramp_resync_error_s` as the larger of the window's jitter and the residual it measured AFTER moving it, against a target it never measured the spread of: under CPU starvation the audio sat
//! 94 to 227 ms out of step while the field read 0.0275 s or less. The Rust page script is [`RUN_JS_D12`] (`cut/RUN_JS.d12.js`, D-12a: its diff from the Python's script is `lagFromWindow`, `rzOpen`,
//! `rzApply`, `rzFrame`, `rzClose` and the row `rzOpen` writes, held by `tests/cut_d12_scope.rs`): a re-alignment is made only when BOTH windows held steady, and a window that did not leaves the audio where it
//! restarted, the row `applied: false` with its reason in `why` (a SECOND move whose held second did not hold steady is not made: the first stands, `applied: true`, and `why` says so). [`ramp_resync_error`]
//! is then an UPPER BOUND (D-12b): the held residual PLUS the spread of the window the lag target was read from PLUS what the audio clock did (its spread, its slip over the held second) and, for a second
//! move, the spreads it was gated on, and null where an applied row lacks one of them. No key is added.

use iris_proc::snapshot::tree_resident;
use iris_proc::tree::kill_if_exe;
use iris_verdict::numeric::is_finite_number;
use iris_verdict::Value;

use super::args::{audio_extent, decide_offset, lead_from_probe};
use super::chrome::PassError;
use super::consts::{AUDIO_LEAD_S, AUDIO_MIME, MAX_RAMPS, MAX_TRIMS};
use super::notes::{AUDIO_NOTE, RAMP_AUDIO_NOTE};
use super::plan::Plan;
use super::util::{d, f, fo, fv, n, num, printable, printable_of, round_to, s, sv};
use super::CutFailed;

/// `cut.AUDIO_DECODE_TIMEOUT_S`.
pub const AUDIO_DECODE_TIMEOUT_S: f64 = 120.0;
/// `cut.AUDIO_DECODE_RSS_MIB`.
pub const AUDIO_DECODE_RSS_MIB: i64 = 2560;
/// `cut.AUDIO_POLL_S`.
pub const AUDIO_POLL_S: f64 = 0.1;
/// `cut.AUDIO_POLL_TIMEOUT_S`.
pub const AUDIO_POLL_TIMEOUT_S: f64 = 1.0;
/// `cut.AUDIO_SILENT_POLLS`: this many polls in a row with no answer, and the page is gone or wedged.
pub const AUDIO_SILENT_POLLS: u32 = 8;
/// `cut.CALIBRATION_MIN_FILM_S`: the probe plays the take's first second.
pub const CALIBRATION_MIN_FILM_S: f64 = 1.2;
/// `cut.CALIBRATION_TIMEOUT_S`: the probe's evaluate budget; past it the labelled constant is applied.
pub const CALIBRATION_TIMEOUT_S: f64 = 90.0;

/// The page script of a cut that supplies audio (D-12a): the frozen `_RUN_JS` with `lagFromWindow`, `rzOpen` and `rzApply` changed to measure the lag target's spread and to leave the audio unmoved on an
/// unsteady window. A cut with no audio runs the verbatim `RUN_JS` (`chrome.rs`), so the C-12 pin of every other path is untouched.
pub const RUN_JS_D12: &str = include_str!("../../../iris-js/assets/cut/RUN_JS.d12.js");
/// `_AUDIO_JS`.
pub const AUDIO_JS: &str = include_str!("../../../iris-js/assets/cut/AUDIO_JS.js");
/// `_CALIBRATE_JS`.
pub const CALIBRATE_JS: &str = include_str!("../../../iris-js/assets/cut/CALIBRATE_JS.js");
/// `_PUSH_AUDIO_JS` is `_PUSH_JS.replace("__iris_parts", "__iris_aparts")`.
const PUSH_JS: &str = include_str!("../../../iris-js/assets/cut/PUSH_JS.js");
/// `JSON.stringify(window.__iris_adec)`.
const POLL_JS: &str = include_str!("../../../iris-js/assets/cut/push_audio.js");

/// What a pass is given of the supplied audio: the bytes the page is handed (already read, bounded, hashed and scanned by [`crate::audio_in`]), the bounds `_check_decoded` holds the decode to and the
/// caller's own delay (`--audio-offset-ms`, in seconds), if any.
pub struct AudioPass<'a> {
    pub data: &'a [u8],
    pub duration_bound_s: f64,
    pub channels: i64,
    pub override_s: Option<f64>,
}

/// The scratch page's one evaluate, as [`push_audio`] and [`calibrate`] use it, so a test can stand a page in.
pub trait Eval {
    /// `_Scratch.eval(expression, await_promise, timeout, user_gesture)`.
    ///
    /// # Errors
    /// A `CutFailed` when the page threw, or the browser's own error when it did not answer.
    fn eval(&self, expression: &str, await_promise: bool, timeout: f64, user_gesture: bool) -> Result<Value, PassError>;
}

impl Eval for super::chrome::ScratchTarget<'_> {
    fn eval(&self, expression: &str, await_promise: bool, timeout: f64, user_gesture: bool) -> Result<Value, PassError> {
        super::chrome::ScratchTarget::eval(self, expression, await_promise, timeout, user_gesture)
    }
}

/// What [`push_audio`] reads from outside itself: the browser tree's resident memory and the stop, and the two clocks (`rss`, `stop`, `clock` and `sleep` of the frozen function).
pub struct Hooks<'a> {
    /// `(MiB resident over the pid and every descendant, their (pid, start time) pairs)`, or `None` where `/proc` cannot say.
    pub rss: &'a mut dyn FnMut(u32) -> Option<(f64, Vec<(u32, u64)>)>,
    /// SIGKILL each (pid, start time) that is still the browser binary and still the process the walk saw.
    pub stop: &'a mut dyn FnMut(&[(u32, u64)], &str),
    /// Monotonic seconds.
    pub clock: &'a mut dyn FnMut() -> f64,
    pub sleep: &'a mut dyn FnMut(f64),
}

/// The real hooks: `/proc` through `iris_proc` (a process table read by parent link from the pid recorded at spawn, a kill through a pinned descriptor), the monotonic clock and the thread's sleep.
pub fn with_real_hooks<R>(body: impl FnOnce(&mut Hooks<'_>) -> R) -> R {
    let start = std::time::Instant::now();
    let mut rss = tree_resident;
    let mut stop = |pids: &[(u32, u64)], shell: &str| {
        kill_if_exe(pids, shell);
    };
    let mut clock = move || start.elapsed().as_secs_f64();
    let mut sleep = |secs: f64| std::thread::sleep(std::time::Duration::from_secs_f64(secs.max(0.0)));
    body(&mut Hooks { rss: &mut rss, stop: &mut stop, clock: &mut clock, sleep: &mut sleep })
}

fn failed(state: &str, reason: &str) -> PassError {
    PassError::Failed(CutFailed { state: state.to_string(), reason: reason.to_string() })
}

/// The `JSON.stringify(...)` answer of a poll as a dict, or the frozen `json.loads` failure (`None`).
fn parse_reading(raw: &Value) -> Option<Value> {
    let Value::Str(text) = raw else { return None };
    iris_state::json::loads_probe(text.as_bytes()).ok().filter(|v| matches!(v, Value::Dict(_)))
}

/// `_push_audio`: the supplied audio's bytes (already read, bounded and hashed by `audio_in`) into the page, in the slices the take goes in, then the DECODE: kicked and polled under
/// `AUDIO_DECODE_TIMEOUT_S` and under `AUDIO_DECODE_RSS_MIB` of the browser tree's resident memory, so a file whose header did not describe its decode is stopped (`refused:audio-too-long`, the
/// processes killed and the profile removed by the caller) and a page that stops answering is a named failure and not a 120 s wait. Returns the page's reading with `state` as the context's
/// state and `peak_rss_mib` (null when `/proc` could not be read).
///
/// # Errors
/// `refused:audio-too-long`, `refused:audio-format`, `unverified:cut-failed`: each as the frozen function raises it.
pub fn push_audio(scratch: &dyn Eval, data: &[u8], pid: Option<u32>, shell: Option<&str>, hooks: &mut Hooks<'_>) -> Result<Value, PassError> {
    for block in data.chunks(super::chrome::SLICE_BYTES) {
        let call = iris_ritual::pagejs::pct(&PUSH_JS.replace("__iris_parts", "__iris_aparts"), &[iris_ritual::pagejs::json_str(&iris_ritual::visual::b64_encode(block))]);
        scratch.eval(&call, false, 60.0, false)?;
    }
    if scratch.eval(AUDIO_JS, false, 30.0, true)? != Value::Str("started".to_string()) {
        return Err(failed("unverified:cut-failed", "the scratch page did not start the audio decode"));
    }
    let deadline = (hooks.clock)() + AUDIO_DECODE_TIMEOUT_S;
    let mut peak: Option<f64> = None;
    let mut silent: u32 = 0;
    loop {
        if let Some(pid) = pid {
            if let Some((used, tree)) = (hooks.rss)(pid) {
                peak = Some(peak.map_or(used, |p| p.max(used)));
                if used > AUDIO_DECODE_RSS_MIB as f64 {
                    if let Some(shell) = shell {
                        (hooks.stop)(&tree, shell);
                    }
                    return Err(failed(
                        "refused:audio-too-long",
                        &format!(
                            "the audio's decode held {used:.0} MiB of the browser's memory, past the {AUDIO_DECODE_RSS_MIB} MiB iris allows (its header did not describe what it decodes to), so the browser was stopped and nothing was muxed"
                        ),
                    ));
                }
            }
        }
        let raw = match scratch.eval(POLL_JS, false, AUDIO_POLL_TIMEOUT_S, false) {
            Ok(raw) => {
                silent = 0;
                raw
            }
            Err(PassError::Driven(..)) => {
                silent += 1;
                if silent >= AUDIO_SILENT_POLLS {
                    return Err(failed(
                        "unverified:cut-failed",
                        "the scratch page stopped answering while the audio decoded (a renderer that died, or a decode it could not finish); nothing was muxed",
                    ));
                }
                (hooks.sleep)(AUDIO_POLL_S);
                continue;
            }
            Err(other) => return Err(other),
        };
        let Some(mut got) = parse_reading(&raw) else {
            return Err(failed("unverified:cut-failed", "the scratch page returned no reading of the audio"));
        };
        match got.get("state").and_then(Value::as_str) {
            Some("failed") => {
                return Err(failed(
                    "refused:audio-format",
                    &format!(
                        "this Chrome could not decode the audio ({}: {}): it is not a file it decodes, or what it decodes to is more than the renderer could hold",
                        printable_of(got.get("name"), 40),
                        printable_of(got.get("error"), 120)
                    ),
                ));
            }
            Some("done") => {
                if !got.get("duration").is_some_and(is_finite_number) {
                    return Err(failed("unverified:cut-failed", "the scratch page returned no reading of the audio"));
                }
                let ctx = got.remove("stateOfContext").unwrap_or(Value::Null);
                got.insert("state", ctx);
                got.insert("peak_rss_mib", peak.map_or(Value::Null, |p| f(round_to(p, 1))));
                return Ok(got);
            }
            _ => {}
        }
        if (hooks.clock)() > deadline {
            return Err(failed("unverified:cut-failed", &format!("the audio did not decode within {AUDIO_DECODE_TIMEOUT_S:.0} s; nothing was muxed")));
        }
        (hooks.sleep)(AUDIO_POLL_S);
    }
}

/// `_check_decoded(audio, got)`: what the page decoded against what the file's own structure allowed (`audio_in`'s bound). A decode LONGER than the bound means the header lied about its length; the
/// cut stops there and writes nothing, never a film with audio of a length nobody judged.
///
/// # Errors
/// `refused:audio-format`.
pub fn check_decoded(duration_bound_s: f64, channels: i64, got: &Value) -> Result<(), PassError> {
    let seconds = got.get("duration").and_then(fv).unwrap_or(0.0);
    if seconds > duration_bound_s * 1.02 + 0.25 {
        return Err(failed(
            "refused:audio-format",
            &format!("the audio decoded to {seconds:.2} s and its own structure allows at most {duration_bound_s:.2} s: its header does not describe it, so it was not muxed"),
        ));
    }
    let ch = got.get("channels");
    let ok = matches!(ch, Some(Value::Int(c)) if *c >= 1 && *c <= channels);
    if !ok {
        return Err(failed("refused:audio-format", &format!("the audio decoded to {} channel(s) and its header allows {channels}", printable_of(ch, 12))));
    }
    Ok(())
}

/// `_calibrate(scratch, the_plan, source_video, audio)`: measure this binary's lead in the scratch page and decide the delay. Never raises a cut failure for a probe that could not measure: that is the
/// labelled constant, with the reason. A caller's `--audio-offset-ms` needs NO measurement: the probe is not run, so an override can never be failed by, or slowed by, a probe it does not use.
#[must_use]
pub fn calibrate(scratch: &dyn Eval, the_plan: &Plan, source_video: &Value, override_s: Option<f64>) -> Value {
    let note: Option<String>;
    let mut measured: Option<f64> = None;
    let mut rows: Vec<Value> = Vec::new();
    let mut reading: Option<Value> = None;
    if override_s.is_some() {
        note = Some("not run: the caller gave --audio-offset-ms, so the delay is theirs and nothing was measured".to_string());
    } else {
        let duration = source_video.get("duration").and_then(fv);
        if duration.is_none_or(|x| x < CALIBRATION_MIN_FILM_S) {
            note = Some(format!("the take is shorter than {CALIBRATION_MIN_FILM_S:.1} s, which the probe plays"));
        } else {
            let cfg = d(vec![("w", n(the_plan.output_size.0)), ("h", n(the_plan.output_size.1)), ("mime", s(AUDIO_MIME)), ("fps", n(super::consts::CAPTURE_FPS))]);
            match scratch.eval(&iris_ritual::pagejs::pct(CALIBRATE_JS, &[iris_ritual::pagejs::dumps(&cfg)]), true, CALIBRATION_TIMEOUT_S, true) {
                Ok(raw) => {
                    // `json.loads(raw)`: a string that is not JSON (`ValueError`) and a value that is not a string (`TypeError`) are the same "no reading"; any JSON value is `lead_from_probe`'s to judge
                    let loaded = match &raw {
                        Value::Str(t) => iris_state::json::loads_probe(t.as_bytes()).ok(),
                        _ => None,
                    };
                    match loaded {
                        Some(read) => {
                            let (m, why, r) = lead_from_probe(&read, &[0.15, 0.40, 0.66]);
                            measured = m;
                            note = why;
                            rows = r;
                            reading = Some(read);
                        }
                        None => note = Some("the probe returned no reading".to_string()),
                    }
                }
                Err(PassError::Failed(e)) => note = Some(format!("the probe page failed: {}", printable(&e.reason, 160))),
                Err(PassError::Driven(class, _)) => note = Some(format!("the probe's browser call failed ({class}: the browser did not answer)")),
                Err(PassError::NotStarted { .. }) => note = Some("the probe returned no reading".to_string()),
            }
        }
    }
    let (applied, source) = decide_offset(override_s, measured);
    let decoded = reading.as_ref().and_then(|r| r.get("decoded")).cloned().unwrap_or(Value::Null);
    d(vec![
        ("applied_s", f(applied)),
        ("measured_s", fo(measured)),
        ("source", s(source)),
        (
            "calibration",
            d(vec![
                ("state", s(if measured.is_some() { "measured" } else { "unmeasured" })),
                ("why_not", sv(note.as_deref())),
                ("events", Value::List(rows)),
                ("constant_s", f(AUDIO_LEAD_S)),
                ("probe_seconds", f(1.0)),
                ("decoded_seconds", decoded),
            ]),
        ),
    ])
}

/// One of the page's resync rows, cleaned, with the figures the sidecar does not carry as keys (D-12b, C-13): what [`ramp_resync_error`] is the sum of beside the row's own `window_jitter_s` and
/// `held_error_s`. Each is the page's own reading, `None` where the page did not write one (a reading that was not taken is not a zero).
#[derive(Clone, Debug)]
pub struct ResyncRow {
    /// The sidecar's row (`ramp_resyncs[*]`): known keys only, finite numbers, a bounded sentence.
    pub row: Value,
    /// `target_spread_s` of the page's row: the spread of the pre-ramp window the lag target was read from; null where the target was the calibrated delay (no pre-ramp window to measure).
    pub target_spread_s: Option<f64>,
    /// `audio_spread_s`: how far the audio clock, read against the wall at each frame of the window the move was read from, sat from that window's mean (seconds, the largest distance).
    pub audio_spread_s: Option<f64>,
    /// `audio_slip_s`: the largest distance of the audio clock, read against the wall over the second held after the LAST move, from the reading the audio was moved by. Null where no held frame was read.
    pub audio_slip_s: Option<f64>,
    /// `held_worst_s`: the largest distance of ONE frame of the second held after the LAST move from the line the audio was moved to (seconds, rounded up). `held_error_s` is the mean of that second and a mean is
    /// not a bound on it (30 frames on the line and four 50 ms late read 6.7 ms). Null where no held frame was read.
    pub held_worst_s: Option<f64>,
    /// `gate_frames_spread_s`: a SECOND move only, the spread of the held second's frames (against the line the audio was moved to) that the move was gated on.
    pub gate_frames_spread_s: Option<f64>,
    /// `gate_audio_spread_s`: a SECOND move only, the spread of the audio clock over the held second that the move was gated on.
    pub gate_audio_spread_s: Option<f64>,
}

/// `_resync_rows(raw, the_plan)`: the page's re-alignment rows (one per ramp end), cleaned: only known keys, finite numbers, a bounded sentence, and the index of the ramp each follows. `None` where the pass
/// reported none.
#[must_use]
pub fn resync_rows(raw: &Value, the_plan: &Plan) -> Option<Vec<ResyncRow>> {
    let Value::List(list) = raw else { return None };
    let int_of = |v: Option<&Value>| match v {
        Some(Value::Int(i)) => Value::Int(*i),
        _ => Value::Null,
    };
    let mut rows = Vec::new();
    for r in list.iter().take(MAX_RAMPS) {
        if !matches!(r, Value::Dict(_)) {
            continue;
        }
        let at_t = r.get("t").and_then(fv);
        let mut ramp = Value::Null;
        for (j, ramp_row) in the_plan.ramps.iter().enumerate() {
            if at_t.is_some_and(|a| ramp_row.take_t1 - 1e-3 <= a && a <= ramp_row.take_t1 + 0.5) {
                ramp = n(j as i64);
                break;
            }
        }
        let target = match r.get("target").and_then(Value::as_str) {
            Some(t @ ("pre-ramp" | "delay")) => s(t),
            _ => Value::Null,
        };
        let row = d(vec![
            ("ramp", ramp),
            ("take_s", at_t.map_or(Value::Null, |a| f(round_to(a, 3)))),
            ("applied", Value::Bool(r.get("applied") == Some(&Value::Bool(true)))),
            ("passes", int_of(r.get("passes"))),
            ("frames", int_of(r.get("frames"))),
            ("target", target),
            ("target_lag_s", fo(r.get("target_lag_s").and_then(fv))),
            ("correction_s", fo(r.get("correction_s").and_then(fv))),
            ("window_jitter_s", fo(r.get("window_jitter_s").and_then(fv))),
            ("held_error_s", fo(r.get("held_error_s").and_then(fv))),
            ("held_frames", int_of(r.get("held_frames"))),
            ("why", match r.get("why") {
                Some(Value::Str(w)) => s(&printable(w, 160)),
                _ => Value::Null,
            }),
        ]);
        let seen = |key: &str| r.get(key).and_then(fv);
        rows.push(ResyncRow {
            row,
            target_spread_s: seen("target_spread_s"),
            audio_spread_s: seen("audio_spread_s"),
            audio_slip_s: seen("audio_slip_s"),
            held_worst_s: seen("held_worst_s"),
            gate_frames_spread_s: seen("gate_frames_spread_s"),
            gate_audio_spread_s: seen("gate_audio_spread_s"),
        });
    }
    Some(rows)
}

/// `ramp_resync_error_s` under D-12b (and D-12a's widening of 2026-12-12): an UPPER BOUND on how far an applied re-alignment can have left the audio from the place it was aligned to. Per applied row it is
/// the sum of every term the row has: the held residual (the largest of the window's jitter, the mean error the pass measured after moving, as the frozen field was, and the WORST single frame of the second held
/// after the last move: a mean is not a bound on that second), the spread of the pre-ramp window the lag target was read from, the spread of the audio clock against the wall in the window the move was read from,
/// the largest distance the audio clock sat from that reading over the held second (its slip), and the two spreads a second move was gated on, whether it was made or declined for an unsteady second. The field is the
/// worst of those, rounded UP to four places (never to nearest: that could print it below the sum). It is `null` where no re-alignment was applied, and `null` where one applied
/// with ANY of those terms not measured (the calibrated delay as its target, a film that ended before one held frame was read, a figure the page did not write): a bound that omits a term is not an upper bound.
#[must_use]
pub fn ramp_resync_error(rows: Option<&[ResyncRow]>) -> Value {
    let mut worst: Option<f64> = None;
    for r in rows.unwrap_or(&[]) {
        if r.row.get("applied") != Some(&Value::Bool(true)) {
            continue;
        }
        let Some(bound) = applied_bound(r) else { return Value::Null };
        worst = Some(worst.map_or(bound, |w| w.max(bound)));
    }
    worst.map_or(Value::Null, |w| f(ceil_to(w, 4)))
}

/// `x` rounded UP to `ndigits` decimal places: the smallest figure of that many places that is not below `x`, so a bound printed at four places is never lower than the sum it bounds. A sum of decimals
/// carries binary noise (`0.1 + 0.2` is a hair over `0.3`), so a figure within a relative `1e-12` of a whole place is that place, and only a real remainder goes up. `x` that is not finite is returned as it is.
fn ceil_to(x: f64, ndigits: i32) -> f64 {
    if !x.is_finite() {
        return x;
    }
    let scale = 10f64.powi(ndigits);
    let scaled = x * scale;
    let whole = scaled.round();
    let places = if (scaled - whole).abs() <= scaled.abs() * 1e-12 { whole } else { scaled.ceil() };
    places / scale
}

/// What the page's rounding to NEAREST at four places can have lost from `window_jitter_s` and `held_error_s` (the frozen sidecar keys, whose rounding stays the frozen one): half of the last place. The terms the
/// page writes for the host alone (`target_spread_s`, the audio clock's two, the worst held frame, the gate spreads) are rounded UP there and need no allowance.
const NEAREST_ROUNDING_S: f64 = 0.000_05;

/// The bound of one APPLIED row, `None` where it lacks a term it needs.
fn applied_bound(r: &ResyncRow) -> Option<f64> {
    let jitter = r.row.get("window_jitter_s").and_then(fv)?;
    let held = r.row.get("held_error_s").and_then(fv)?;
    // the second the audio was held to after its last move is bounded by its WORST frame, never by the mean `held_error_s` reads (a mean of 6.7 ms hid four frames 50 ms late); the larger of the two stands
    let worst = r.held_worst_s?.abs();
    // the spreads a second move was gated on: made (two passes) it needs both, declined (one pass, the first move stands, `why` set) the page recorded them too and they are the spread of the very second the worst
    // frame came from, so they are added when it wrote them; a row that has one without the other is a row the bound cannot cover
    let Some(Value::Int(passes)) = r.row.get("passes") else { return None };
    let gates = match (r.gate_frames_spread_s, r.gate_audio_spread_s) {
        (Some(frames), Some(audio)) => frames.abs() + audio.abs(),
        (None, None) if *passes < 2 => 0.0,
        _ => return None,
    };
    let held = (jitter.abs() + NEAREST_ROUNDING_S).max(held.abs() + NEAREST_ROUNDING_S).max(worst);
    Some(held + r.target_spread_s?.abs() + r.audio_spread_s?.abs() + r.audio_slip_s?.abs() + gates)
}

/// `_container_block(out_info)`: the OUTPUT's own per-track reading (P7-44), the figures a two-track file's scalar fields used to blur.
#[must_use]
pub fn container_block(out_info: &Value) -> Value {
    let tracks: Vec<Value> = match out_info.get("tracks") {
        Some(Value::List(l)) => l.clone(),
        _ => Vec::new(),
    };
    let mut rows: Vec<Value> = Vec::new();
    for t in &tracks {
        let g = |k: &str| t.get(k).cloned().unwrap_or(Value::Null);
        rows.push(d(vec![
            ("kind", g("kind")),
            ("track_id", g("track_id")),
            ("sample_entry", g("sample_entry")),
            ("width", g("width")),
            ("height", g("height")),
            ("media_timescale", g("media_timescale")),
            ("samples", g("samples")),
            ("duration_s", g("duration_s")),
            ("first_decode_s", g("first_decode_s")),
        ]));
    }
    let video = rows.iter().find(|r| r.get("kind").and_then(Value::as_str) == Some("video")).cloned().unwrap_or(Value::Null);
    d(vec![
        ("track_count", out_info.get("track_count").cloned().unwrap_or(Value::Null)),
        ("tracks", Value::List(rows)),
        ("video", video),
        (
            "note",
            s("read from the output's own box tree PER TRACK: `mp4.read`'s scalar fields once summed the video and audio samples (measured: 96 s for a 63 s film), so every video figure in this sidecar comes from the video track alone"),
        ),
    ])
}

/// What the pass and the file say about the audio, for [`audio_block`].
pub struct BlockInput<'a> {
    /// `audio_in.public(given)`: the input's facts.
    pub given: &'a Value,
    /// `audio_facts["sent"]`: the bytes the page was handed (the input itself without `--audio-normalize`).
    pub sent: &'a Value,
    /// `audio_facts["normalized"]`: the adapter's block (`--audio-normalize`), `None` for a file sent as it was given.
    pub normalized: Option<&'a Value>,
    /// The page's reading of the decode (`_push_audio`'s return), `{}` where the pass did not report one.
    pub read: &'a Value,
    pub offset: Option<&'a Value>,
    pub mime_type: &'a Value,
    pub starts: &'a Value,
    pub resync: Option<&'a Value>,
}

/// `_audio_block(audio_facts, fact, out_info, the_plan)`: the sidecar's `audio` object and the resync rows it was made from, or the sentence of the `unverified:cut-output` that says why not.
///
/// # Errors
/// The sentence a failed read-back is answered with.
pub fn audio_block(b: &BlockInput<'_>, out_info: &Value, the_plan: &Plan) -> Result<(Value, Option<Vec<ResyncRow>>), String> {
    let Some(offset @ Value::Dict(_)) = b.offset else {
        return Err("the pass reported no audio offset, so the audio's timing is unknown; nothing was written".to_string());
    };
    let tracks: Vec<Value> = match out_info.get("tracks") {
        Some(Value::List(l)) => l.clone(),
        _ => Vec::new(),
    };
    let atrack = tracks.iter().find(|t| t.get("kind").and_then(Value::as_str) == Some("audio"));
    let track_count = out_info.get("track_count");
    let (Some(atrack), Some(Value::Int(2))) = (atrack, track_count) else {
        return Err(format!(
            "the recorder's output has {} track(s) and no audio track among them, so the audio was not muxed; nothing was written",
            track_count.map_or("None".to_string(), iris_script::pyrepr::str_of)
        ));
    };
    let decoded = b.read.get("duration").and_then(fv);
    let extent = audio_extent(the_plan, &fo(decoded));
    let given = b.given;
    let g = |k: &str| given.get(k).cloned().unwrap_or(Value::Null);
    let o = |k: &str| offset.get(k).cloned().unwrap_or(Value::Null);
    let e = |k: &str| extent.get(k).cloned().unwrap_or(Value::Null);
    let starts: Vec<Value> = match b.starts {
        Value::List(list) => list
            .iter()
            .filter_map(|a| match a {
                Value::List(pair) if pair.len() == 2 && is_finite_number(&pair[0]) => {
                    Some(d(vec![("take_s", f(round_to(num(&pair[0]), 3))), ("played", Value::Bool(!matches!(pair[1], Value::Null)))]))
                }
                _ => None,
            })
            .take(MAX_TRIMS + 1)
            .collect(),
        _ => Vec::new(),
    };
    let mut block = d(vec![
        ("applied_offset_s", o("applied_s")),
        ("measured_offset_s", o("measured_s")),
        ("source", o("source")),
        ("calibration", o("calibration")),
        (
            "input",
            d(vec![
                ("name", g("name")),
                ("sha256", g("sha256")),
                ("bytes", g("bytes")),
                ("format", g("format")),
                ("codec", g("codec")),
                ("sample_rate", g("sample_rate")),
                ("channels", g("channels")),
                ("duration_s", g("duration_s")),
                ("duration_bound_s", g("duration_bound_s")),
            ]),
        ),
        ("sent", d(vec![("sha256", b.sent.get("sha256").cloned().unwrap_or(Value::Null)), ("bytes", b.sent.get("bytes").cloned().unwrap_or(Value::Null)), ("format", b.sent.get("format").cloned().unwrap_or(Value::Null))])),
        ("normalized", b.normalized.cloned().unwrap_or(Value::Null)),
        (
            "decoded",
            d(vec![
                ("duration_s", fo(decoded)),
                ("sample_rate", b.read.get("sampleRate").cloned().unwrap_or(Value::Null)),
                ("channels", b.read.get("channels").cloned().unwrap_or(Value::Null)),
                ("context_state", s(&printable_of(b.read.get("state"), 32))),
                ("peak_rss_mib", fo(b.read.get("peak_rss_mib").and_then(fv))),
            ]),
        ),
        ("film_seconds", f(the_plan.duration_s)),
        ("kept_seconds", the_plan.kept_seconds()),
        ("audible_seconds", e("audible_seconds")),
        ("audible_until_output_s", e("audible_until_output_s")),
        ("truncated_to_film", e("truncated_to_film")),
        ("silence_after_s", e("silence_after_s")),
        ("looped", Value::Bool(false)),
        ("track_count", out_info.get("track_count").cloned().unwrap_or(Value::Null)),
        ("track_seconds", atrack.get("duration_s").cloned().unwrap_or(Value::Null)),
        (
            "codec_read_back",
            d(vec![
                ("sample_entry", s(&printable_of(atrack.get("sample_entry"), 16))),
                ("mime_type", s(&printable_of(Some(b.mime_type), 120))),
                ("mime_type_requested", s(AUDIO_MIME)),
            ]),
        ),
        ("starts", Value::List(starts)),
        ("evidence", Value::Bool(false)),
        ("note", s(AUDIO_NOTE)),
    ]);
    let mut resync_out = None;
    if !the_plan.ramps.is_empty() {
        // P7-46. Only a cut that ramped something carries these: the audio is not sped up (pitch would shift), it is stopped across each ramp and restarted at the take time of the first frame after it.
        block.insert("audio_muted_over_ramps", Value::Bool(true));
        block.insert(
            "muted_over_ramps",
            Value::List(the_plan.ramps.iter().map(|r| d(vec![("take_t0", f(r.take_t0)), ("take_t1", f(r.take_t1)), ("speed", f(r.speed))])).collect()),
        );
        block.insert("muted_over_ramps_note", s(RAMP_AUDIO_NOTE));
        let rows = b.resync.and_then(|raw| resync_rows(raw, the_plan));
        block.insert("ramp_resyncs", rows.as_ref().map_or(Value::Null, |r| Value::List(r.iter().map(|x| x.row.clone()).collect())));
        block.insert("ramp_resync_error_s", ramp_resync_error(rows.as_deref()));
        resync_out = rows;
    }
    Ok((block, resync_out))
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    /// A page that answers each evaluate from a script, and remembers what it was asked.
    struct Page {
        asked: RefCell<Vec<String>>,
        start: Value,
        polls: RefCell<Vec<Result<Value, PassError>>>,
    }

    impl Page {
        fn new(polls: Vec<Result<Value, PassError>>) -> Page {
            Page { asked: RefCell::new(Vec::new()), start: Value::Str("started".to_string()), polls: RefCell::new(polls) }
        }
    }

    impl Eval for Page {
        fn eval(&self, expression: &str, _await: bool, _timeout: f64, gesture: bool) -> Result<Value, PassError> {
            self.asked.borrow_mut().push(expression.to_string());
            if expression == AUDIO_JS {
                assert!(gesture, "the decode starts under a user gesture (Chrome muxes no audio from an evaluate without one)");
                return Ok(self.start.clone());
            }
            if expression == POLL_JS {
                let mut p = self.polls.borrow_mut();
                return if p.len() > 1 { p.remove(0) } else { p[0].clone() };
            }
            Ok(Value::Int(1)) // a slice of the file
        }
    }

    fn reading(state: &str) -> Result<Value, PassError> {
        let text = match state {
            "done" => r#"{"state": "done", "duration": 3.5, "sampleRate": 48000, "channels": 1, "length": 168000, "stateOfContext": "running", "bytes": 7000}"#,
            "failed" => r#"{"state": "failed", "name": "EncodingError", "error": "Unable to decode audio data"}"#,
            _ => r#"{"state": "running"}"#,
        };
        Ok(Value::Str(text.to_string()))
    }

    /// Hooks with a fake clock that moves 1 s a reading and sleeps that do not sleep.
    fn run(page: &Page, data: &[u8], rss: &mut dyn FnMut(u32) -> Option<(f64, Vec<(u32, u64)>)>, stopped: &mut Vec<(Vec<(u32, u64)>, String)>) -> Result<Value, PassError> {
        let mut now = 0.0;
        let mut clock = || {
            now += 1.0;
            now
        };
        let mut sleep = |_: f64| {};
        let mut stop = |pids: &[(u32, u64)], shell: &str| stopped.push((pids.to_vec(), shell.to_string()));
        push_audio(page, data, Some(77), Some("/x/chrome-headless-shell"), &mut Hooks { rss, stop: &mut stop, clock: &mut clock, sleep: &mut sleep })
    }

    fn code(r: Result<Value, PassError>) -> (String, String) {
        match r {
            Err(PassError::Failed(e)) => (e.state, e.reason),
            other => panic!("not a CutFailed: {other:?}"),
        }
    }

    #[test]
    fn a_decode_that_finishes_returns_the_page_reading_with_the_peak_rss_and_the_context_state_renamed() {
        let page = Page::new(vec![reading("running"), reading("done")]);
        let mut stopped = Vec::new();
        let mut rss = |_pid: u32| Some((100.0, vec![(77, 5)]));
        let got = run(&page, &[1, 2, 3], &mut rss, &mut stopped).expect("decoded");
        assert_eq!(got.get("state"), Some(&Value::Str("running".to_string())), "`state` is the CONTEXT's, as the frozen function renames it");
        assert_eq!(got.get("stateOfContext"), None);
        assert_eq!(got.get("peak_rss_mib"), Some(&Value::Float(100.0)));
        assert!(stopped.is_empty());
        // the bytes went in under the `__iris_aparts` name the decode reads, and only there
        let asked = page.asked.borrow();
        assert!(asked[0].contains("__iris_aparts") && !asked[0].contains("__iris_parts"), "{}", asked[0]);
    }

    #[test]
    fn a_decode_past_the_memory_cap_stops_the_browser_tree_and_refuses_audio_too_long() {
        let page = Page::new(vec![reading("running")]);
        let mut stopped = Vec::new();
        let mut rss = |_pid: u32| Some((3000.4, vec![(77, 5), (78, 6), (79, 7)]));
        let (state, reason) = code(run(&page, &[0], &mut rss, &mut stopped));
        assert_eq!(state, "refused:audio-too-long");
        assert!(reason.starts_with("the audio's decode held 3000 MiB of the browser's memory, past the 2560 MiB iris allows"), "{reason}");
        assert_eq!(stopped, vec![(vec![(77, 5), (78, 6), (79, 7)], "/x/chrome-headless-shell".to_string())], "the whole tree, each with the start time the walk read, against the browser binary");
    }

    #[test]
    fn a_page_that_stops_answering_is_a_named_failure_after_eight_silent_polls() {
        let page = Page::new(vec![Err(PassError::driven("CdpTimeout"))]);
        let mut stopped = Vec::new();
        let mut rss = |_pid: u32| None;
        let (state, reason) = code(run(&page, &[0], &mut rss, &mut stopped));
        assert_eq!(state, "unverified:cut-failed");
        assert!(reason.starts_with("the scratch page stopped answering while the audio decoded"), "{reason}");
        assert_eq!(page.asked.borrow().iter().filter(|e| *e == POLL_JS).count(), AUDIO_SILENT_POLLS as usize);
    }

    #[test]
    fn a_decode_the_page_could_not_do_is_refused_audio_format_with_the_pages_own_words() {
        let page = Page::new(vec![reading("failed")]);
        let (state, reason) = code(run(&page, &[0], &mut |_| None, &mut Vec::new()));
        assert_eq!(state, "refused:audio-format");
        assert!(reason.contains("(EncodingError: Unable to decode audio data)"), "{reason}");
    }

    #[test]
    fn a_decode_that_never_ends_is_a_timeout_and_a_reading_that_is_not_an_object_is_no_reading() {
        let page = Page::new(vec![reading("running")]);
        let (state, reason) = code(run(&page, &[0], &mut |_| None, &mut Vec::new()));
        assert_eq!((state.as_str(), reason.as_str()), ("unverified:cut-failed", "the audio did not decode within 120 s; nothing was muxed"));
        let page = Page::new(vec![Ok(Value::Str("[1]".to_string()))]);
        let (state, reason) = code(run(&page, &[0], &mut |_| None, &mut Vec::new()));
        assert_eq!((state.as_str(), reason.as_str()), ("unverified:cut-failed", "the scratch page returned no reading of the audio"));
        let mut bad = Page::new(vec![reading("running")]);
        bad.start = Value::Str("no".to_string());
        let (state, reason) = code(run(&bad, &[0], &mut |_| None, &mut Vec::new()));
        assert_eq!((state.as_str(), reason.as_str()), ("unverified:cut-failed", "the scratch page did not start the audio decode"));
    }

    #[test]
    fn the_decode_is_held_to_what_the_files_own_structure_allows() {
        let got = |dur: &str, ch: &str| iris_script::pyjson::loads_text(format!(r#"{{"duration": {dur}, "channels": {ch}}}"#).as_bytes()).unwrap();
        assert!(check_decoded(3.5, 2, &got("3.5", "1")).is_ok());
        assert!(check_decoded(3.5, 2, &got("3.82", "2")).is_ok(), "a little over is the resampler's");
        let (state, reason) = code(check_decoded(3.5, 2, &got("3.83", "1")).map(|()| Value::Null));
        assert_eq!(state, "refused:audio-format");
        assert_eq!(reason, "the audio decoded to 3.83 s and its own structure allows at most 3.50 s: its header does not describe it, so it was not muxed");
        let (_, reason) = code(check_decoded(3.5, 2, &got("1.0", "3")).map(|()| Value::Null));
        assert_eq!(reason, "the audio decoded to 3 channel(s) and its header allows 2");
        for bad in ["0", "true", "1.0", "null", "\"2\""] {
            assert!(check_decoded(3.5, 2, &got("1.0", bad)).is_err(), "channels {bad}");
        }
    }

    /// A page row as the sidecar carries it (`applied`, `passes`, the jitter and the held residual) with every figure the bound needs, each overridable.
    fn row(applied: bool, jitter: Option<f64>, held: Option<f64>, spread: Option<f64>) -> ResyncRow {
        ResyncRow {
            row: d(vec![("applied", Value::Bool(applied)), ("passes", Value::Int(1)), ("window_jitter_s", fo(jitter)), ("held_error_s", fo(held))]),
            target_spread_s: spread,
            audio_spread_s: Some(0.0),
            audio_slip_s: Some(0.0),
            held_worst_s: held.map(f64::abs),
            gate_frames_spread_s: None,
            gate_audio_spread_s: None,
        }
    }

    /// `row`, made a second move: two passes and the two spreads that move was gated on.
    fn second_move(mut r: ResyncRow, frames: Option<f64>, audio: Option<f64>) -> ResyncRow {
        r.row.insert("passes", Value::Int(2));
        r.gate_frames_spread_s = frames;
        r.gate_audio_spread_s = audio;
        r
    }

    #[test]
    fn the_reported_error_is_an_upper_bound_the_held_residual_plus_the_targets_spread() {
        // the frozen field was max(|jitter|, |held|) = 0.0097; the bound adds the spread of the window the target was read from
        let rows = [row(true, Some(0.0097), Some(0.0008), Some(0.0125)), row(true, Some(0.0089), Some(-0.012), Some(0.001))];
        assert_eq!(ramp_resync_error(Some(&rows)), f(0.0223), "the worst row: 0.0097 + 0.0125, and the 0.05 ms the jitter's rounding to nearest can have lost (0.02225 up to four places)");
        // a row that was not applied bounds nothing (the audio was not moved), whatever it did or did not read
        let rows = [row(false, Some(0.2), None, Some(0.3)), row(false, None, None, None), row(true, Some(0.01), Some(0.0), Some(0.0))];
        assert_eq!(ramp_resync_error(Some(&rows)), f(0.0101), "0.01 plus the 0.05 ms of the jitter's rounding, up");
        assert_eq!(ramp_resync_error(Some(&[row(false, Some(0.2), None, Some(0.3))])), Value::Null, "nothing applied, nothing to bound");
        assert_eq!(ramp_resync_error(None), Value::Null);
        // an applied re-alignment whose target had no measured window has no bound: a bound that leaves a term out is not an upper bound
        let rows = [row(true, Some(0.0097), Some(0.0008), Some(0.0125)), row(true, Some(0.0089), Some(0.0), None)];
        assert_eq!(ramp_resync_error(Some(&rows)), Value::Null);
    }

    #[test]
    fn the_reported_bound_is_rounded_up_never_to_nearest() {
        // 0.01 + 0.01224 = 0.02224 s: to nearest at four places it would read 0.0222, 0.04 ms BELOW the sum it is the upper bound of
        let rows = [row(true, Some(0.01), Some(0.0), Some(0.01224))];
        assert_eq!(ramp_resync_error(Some(&rows)), f(0.0223), "up, not to nearest");
        // the smallest overshoot of a place still goes up (0.05 ms is what to-nearest could lose)
        let rows = [row(true, Some(0.01), Some(0.0), Some(0.010_000_5))];
        assert_eq!(ramp_resync_error(Some(&rows)), f(0.0201));
        // a sum already at four places stays there, however its binary noise falls (0.0097 + 0.0125 is 0.0222 to the digit; 0.1 + 0.2 is not 0.3 in binary)
        let mut r = row(true, Some(0.0), Some(0.0), Some(0.2));
        r.held_worst_s = Some(0.1);
        assert_eq!(ramp_resync_error(Some(&[r])), f(0.3));
        assert_eq!(ceil_to(0.1 + 0.2, 4), 0.3);
        assert_eq!(ceil_to(0.0, 4), 0.0);
        assert_eq!(ceil_to(1.0, 4), 1.0);
        assert_eq!(ceil_to(0.000_01, 4), 0.0001);
    }

    #[test]
    fn an_applied_row_that_lacks_a_term_the_bound_needs_has_no_bound() {
        // the held residual: a film that ended, or a removed span or another ramp that began, before one held frame was read (the hold is reset by a second move, so the error that caused it is lost too)
        assert_eq!(ramp_resync_error(Some(&[row(true, Some(0.01), None, Some(0.0))])), Value::Null, "no held residual");
        assert_eq!(ramp_resync_error(Some(&[row(true, None, Some(0.0), Some(0.0))])), Value::Null, "no window jitter");
        // one such row spoils the field even beside a well-measured one
        assert_eq!(ramp_resync_error(Some(&[row(true, Some(0.01), Some(0.0), Some(0.0)), row(true, Some(0.01), None, Some(0.0))])), Value::Null);
        // the audio clock's spread over the window the move was read from, and its slip over the held second
        let mut r = row(true, Some(0.01), Some(0.0), Some(0.0));
        r.audio_spread_s = None;
        assert_eq!(ramp_resync_error(Some(&[r])), Value::Null, "no audio-clock spread");
        let mut r = row(true, Some(0.01), Some(0.0), Some(0.0));
        r.audio_slip_s = None;
        assert_eq!(ramp_resync_error(Some(&[r])), Value::Null, "no audio-clock slip");
        // a row whose pass count is not a whole number is not one the bound can be read off
        let mut r = row(true, Some(0.01), Some(0.0), Some(0.0));
        r.row.insert("passes", Value::Null);
        assert_eq!(ramp_resync_error(Some(&[r])), Value::Null, "no pass count");
    }

    #[test]
    fn the_audio_clocks_spread_and_slip_are_in_the_bound() {
        // jitter 5 ms, target spread 5 ms and an audio clock that spread 24 ms in the window (still inside the 25 ms gate): about 10 ms was reported, 34 ms is the bound
        let mut r = row(true, Some(0.005), Some(0.001), Some(0.005));
        r.audio_spread_s = Some(0.024);
        assert_eq!(ramp_resync_error(Some(&[r])), f(0.0341), "0.005 + 0.00005 + 0.005 + 0.024");
        // the audio clock slips 100 ms against the wall over the held second while the picture keeps its time (held 1 ms): the field says so
        let mut r = row(true, Some(0.005), Some(0.001), Some(0.005));
        r.audio_slip_s = Some(0.1);
        assert_eq!(ramp_resync_error(Some(&[r])), f(0.1101));
        // the worst row is the field
        let mut worse = row(true, Some(0.002), Some(0.0), Some(0.002));
        worse.audio_slip_s = Some(0.2);
        assert_eq!(ramp_resync_error(Some(&[row(true, Some(0.005), Some(0.001), Some(0.005)), worse])), f(0.2041));
    }

    #[test]
    fn a_second_move_is_bounded_by_the_spreads_it_was_gated_on() {
        let moved = || row(true, Some(0.005), Some(0.002), Some(0.005));
        // 5 ms jitter (the larger of it and the held 2 ms) + 5 ms target + the two spreads the second move was made on, 12 ms and 9 ms
        assert_eq!(ramp_resync_error(Some(&[second_move(moved(), Some(0.012), Some(0.009))])), f(0.0311));
        // the same row as a first move needs neither, and neither is added
        assert_eq!(ramp_resync_error(Some(&[moved()])), f(0.0101));
        // a second move whose gates were not read is a move the bound cannot cover
        assert_eq!(ramp_resync_error(Some(&[second_move(moved(), None, Some(0.009))])), Value::Null);
        assert_eq!(ramp_resync_error(Some(&[second_move(moved(), Some(0.012), None)])), Value::Null);
    }

    #[test]
    fn the_worst_held_frame_is_in_the_bound_not_the_mean_of_the_held_second() {
        // review P8-47 round 2, finding 1, scenario A: 30 frames read in the held second, the last 4 of them 50 ms late and the picture staying there: the mean is 6.7 ms
        // (so no second move, no gate, `why` null) and the audio is 50 ms off for the rest of the cut. The page's row carries the worst frame, and the field must cover it.
        let mean = (4.0 * 0.05) / 30.0;
        let mut r = row(true, Some(0.010), Some(mean), Some(0.015));
        r.audio_spread_s = Some(0.006);
        r.audio_slip_s = Some(0.002);
        r.held_worst_s = Some(0.05);
        let got = num(&ramp_resync_error(Some(&[r.clone()])));
        assert!(got >= 0.05, "{got} does not cover the 50 ms the held second showed");
        assert_eq!(f(got), f(0.073), "the worst held frame 50 + target 15 + audio spread 6 + slip 2 ms");
        // the same row without the worst figure is a row the bound cannot cover
        r.held_worst_s = None;
        assert_eq!(ramp_resync_error(Some(&[r])), Value::Null, "no worst held frame");
        // the worst frame stands in for the mean only where it is larger (it never is smaller than the mean it is a maximum of)
        let mut r = row(true, Some(0.02), Some(0.001), Some(0.01));
        r.held_worst_s = Some(0.004);
        assert_eq!(ramp_resync_error(Some(&[r])), f(0.0301), "the window's jitter is still the larger of the two (0.02 + the 0.05 ms the page's rounding to nearest can lose)");
    }

    #[test]
    fn a_second_move_that_was_declined_still_has_the_spreads_that_declined_it_in_the_bound() {
        // scenario B: the first half of the held second on the line and the second half 60 ms late: the mean is 30 ms, the spread 30 ms, the second move is declined (one pass, the row
        // stays applied) and the page recorded both spreads. They were dropped for `passes: 1`; the bound is now the worst frame 60 + target 15 + the spreads 30 and 9
        let mut r = row(true, Some(0.01), Some(0.03), Some(0.015));
        r.held_worst_s = Some(0.06);
        r.gate_frames_spread_s = Some(0.03);
        r.gate_audio_spread_s = Some(0.009);
        assert_eq!(r.row.get("passes"), Some(&Value::Int(1)));
        assert_eq!(ramp_resync_error(Some(&[r.clone()])), f(0.114));
        // a first move that was never judged for a second one has no spreads and adds none
        r.gate_frames_spread_s = None;
        r.gate_audio_spread_s = None;
        assert_eq!(ramp_resync_error(Some(&[r])), f(0.075));
    }

    #[test]
    fn the_windows_jitter_is_read_as_the_nearest_rounding_it_was_written_with_and_the_sum_is_never_low() {
        // `window_jitter_s` is the frozen sidecar key and is rounded to NEAREST in the page (10.04 ms is written 0.0100): the true jitter can be 0.05 ms above what the row says,
        // so the bound allows for that. The target's spread arrives already rounded up (0.0141 for 14.04 ms): 10.04 + 14.04 = 24.08 ms is printed 0.0241 without the allowance, below the sum.
        let rows = [row(true, Some(0.0100), Some(0.0), Some(0.0141))];
        assert_eq!(ramp_resync_error(Some(&rows)), f(0.0242), "0.0100 + 0.00005 + 0.0141 = 0.02415, up to four places");
        // the held mean's own rounding is allowed for the same way where it is the larger figure
        let mut r = row(true, Some(0.0), Some(0.0100), Some(0.0141));
        r.held_worst_s = Some(0.0);
        assert_eq!(ramp_resync_error(Some(&[r])), f(0.0242));
    }

    #[test]
    fn the_bound_is_never_smaller_than_the_one_it_replaces_for_the_same_inputs() {
        // the previous bound: max(|jitter|, |held|) + the target's spread
        for (jitter, held, spread) in [(0.0097, 0.0008, 0.0125), (0.0089, -0.012, 0.001), (0.0, 0.0, 0.0), (0.03, 0.0, 0.02), (0.001, -0.05, 0.0)] {
            let before = round_to(f64::max(f64::abs(jitter), f64::abs(held)) + spread, 4);
            let got = num(&ramp_resync_error(Some(&[row(true, Some(jitter), Some(held), Some(spread))])));
            assert!(got >= before, "{got} < {before} for {jitter} {held} {spread}");
        }
    }

    #[test]
    fn the_page_row_is_read_for_the_bounds_figures_and_the_sidecar_row_keeps_its_twelve_keys() {
        let plan = crate::cut::plan::plan(&iris_script::pyjson::loads_text(&std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../conformance/cases/P8-47/st-cli-cut-ok-16-9-plain.json")).unwrap()).unwrap().get("state").and_then(|s| s.get("files")).and_then(|f| f.get("$TMP/artifacts/take.mp4.json")).and_then(|f| f.get("json")).and_then(|d| d.get("timeline")).cloned().unwrap(), &Value::Str("16:9".to_string()), &crate::cut::plan::PlanOptions::default()).unwrap();
        let page = iris_script::pyjson::loads_text(
            br#"[{"t": 5.0, "applied": true, "passes": 2, "frames": 24, "target": "pre-ramp", "target_lag_s": 0.08, "target_spread_s": 0.0125, "correction_s": 0.02, "window_jitter_s": 0.01, "held_error_s": 0.001,
                  "held_frames": 28, "why": null, "audio_spread_s": 0.003, "audio_slip_s": 0.004, "held_worst_s": 0.0021, "gate_frames_spread_s": 0.012, "gate_audio_spread_s": 0.009, "unknown_key": 1}]"#,
        )
        .unwrap();
        let rows = resync_rows(&page, &plan).expect("rows");
        assert_eq!(rows.len(), 1);
        let got = &rows[0];
        assert_eq!((got.target_spread_s, got.audio_spread_s, got.audio_slip_s, got.gate_frames_spread_s, got.gate_audio_spread_s), (Some(0.0125), Some(0.003), Some(0.004), Some(0.012), Some(0.009)));
        assert_eq!(got.held_worst_s, Some(0.0021));
        let keys: Vec<&str> = match &got.row {
            Value::Dict(kv) => kv.iter().map(|(k, _)| k.as_str()).collect(),
            other => panic!("{other:?}"),
        };
        assert_eq!(keys, ["ramp", "take_s", "applied", "passes", "frames", "target", "target_lag_s", "correction_s", "window_jitter_s", "held_error_s", "held_frames", "why"], "no key is added to the sidecar's row (C-13)");
        // a figure the page did not write is not a zero
        let bare = iris_script::pyjson::loads_text(br#"[{"t": 5.0, "applied": true, "passes": 1}]"#).unwrap();
        let rows = resync_rows(&bare, &plan).expect("rows");
        assert_eq!((rows[0].audio_spread_s, rows[0].audio_slip_s, rows[0].held_worst_s, rows[0].gate_frames_spread_s), (None, None, None, None));
    }

    #[test]
    fn rows_the_real_page_wrote_for_a_late_tail_a_declined_second_move_and_a_delay_target_are_bounded_as_the_page_read_them() {
        // The rows below are the output of the REAL `rzOpen`, `rzFrame`, `rzApply`, `rzMove` and `rzClose` of `cut/RUN_JS.d12.js`, run under node over synthetic frames (a ramp ending at take second 10, a
        // 25 frame window, a held second of 30 frames at 30 fps; the lag target 75 ms read over a window that spread 14.04 ms), copied here so this test needs no node: A the last 4 held frames 50 ms
        // late (the mean 6.5 ms, no second move), B the second half of the held second 60 ms late (the second move declined), D the calibrated delay as the target (no pre-ramp window).
        let plan = crate::cut::plan::plan(&iris_script::pyjson::loads_text(&std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../conformance/cases/P8-47/st-cli-cut-ok-16-9-plain.json")).unwrap()).unwrap().get("state").and_then(|s| s.get("files")).and_then(|f| f.get("$TMP/artifacts/take.mp4.json")).and_then(|f| f.get("json")).and_then(|d| d.get("timeline")).cloned().unwrap(), &Value::Str("16:9".to_string()), &crate::cut::plan::PlanOptions::default()).unwrap();
        let bound = |raw: &str| {
            let rows = resync_rows(&iris_script::pyjson::loads_text(raw.as_bytes()).unwrap(), &plan).expect("rows");
            ramp_resync_error(Some(&rows))
        };
        let a = r#"[{"t": 10, "applied": true, "passes": 1, "frames": 25, "target": "pre-ramp", "target_lag_s": 0.075, "target_spread_s": 0.0141, "correction_s": 18.975, "window_jitter_s": 0, "held_error_s": 0.0065,
                     "held_frames": 31, "why": null, "audio_spread_s": 0.0001, "audio_slip_s": 0.0001, "held_worst_s": 0.0501, "gate_frames_spread_s": null, "gate_audio_spread_s": null}]"#;
        let got = num(&bound(a));
        assert!(got >= 0.05, "{got} does not cover the 50 ms the held second showed");
        assert_eq!(f(got), f(0.0644), "the worst held frame 50.1 + the target window's 14.1 + the audio clock's 0.1 and 0.1 ms");
        let b = r#"[{"t": 10, "applied": true, "passes": 1, "frames": 25, "target": "pre-ramp", "target_lag_s": 0.075, "target_spread_s": 0.0141, "correction_s": 18.975, "window_jitter_s": 0, "held_error_s": 0.029,
                     "held_frames": 31, "why": "the frames held after the move did not hold steady (spread 31 ms, over 25 ms), so a second move was not made and the first one stands",
                     "audio_spread_s": 0.0001, "audio_slip_s": 0.0001, "held_worst_s": 0.0601, "gate_frames_spread_s": 0.031, "gate_audio_spread_s": 0.0001}]"#;
        let got = num(&bound(b));
        assert!(got >= 0.06, "{got} does not cover the 60 ms the held second showed");
        assert_eq!(f(got), f(0.1055), "the worst held frame 60.1 + 14.1 + 0.2 and the two spreads that declined the second move, 31 and 0.1 ms");
        let d = r#"[{"t": 10, "applied": true, "passes": 1, "frames": 25, "target": "delay", "target_lag_s": 0.075, "target_spread_s": null, "correction_s": 18.975, "window_jitter_s": 0, "held_error_s": 0,
                     "held_frames": 31, "why": null, "audio_spread_s": 0.0001, "audio_slip_s": 0.0001, "held_worst_s": 0.0001, "gate_frames_spread_s": null, "gate_audio_spread_s": null}]"#;
        assert_eq!(bound(d), Value::Null, "the calibrated delay as the target has no spread to add");
        // the page of before this change wrote no `held_worst_s`: such a row is not one the bound can cover
        assert_eq!(bound(&a.replace(r#""held_worst_s": 0.0501, "#, "")), Value::Null);
    }

    #[test]
    fn a_probe_that_could_not_measure_falls_back_to_the_labelled_constant_and_an_override_runs_no_probe() {
        let plan = crate::cut::plan::plan(&iris_script::pyjson::loads_text(&std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../conformance/cases/P8-47/st-cli-cut-ok-16-9-plain.json")).unwrap()).unwrap().get("state").and_then(|s| s.get("files")).and_then(|f| f.get("$TMP/artifacts/take.mp4.json")).and_then(|f| f.get("json")).and_then(|d| d.get("timeline")).cloned().unwrap(), &Value::Str("16:9".to_string()), &crate::cut::plan::PlanOptions::default()).unwrap();
        let video = |dur: &str| iris_script::pyjson::loads_text(format!(r#"{{"width": 1920, "height": 1080, "duration": {dur}}}"#).as_bytes()).unwrap();
        // a probe the page threw in
        struct Throws;
        impl Eval for Throws {
            fn eval(&self, _: &str, _: bool, _: f64, _: bool) -> Result<Value, PassError> {
                Err(PassError::Failed(CutFailed { state: "unverified:cut-failed".to_string(), reason: "the scratch page threw (boom)".to_string() }))
            }
        }
        let off = calibrate(&Throws, &plan, &video("3.5"), None);
        assert_eq!(off.get("source"), Some(&Value::Str("constant".to_string())));
        assert_eq!(off.get("applied_s"), Some(&Value::Float(AUDIO_LEAD_S)));
        assert_eq!(at(off.get("calibration").unwrap(), "why_not"), Some(&Value::Str("the probe page failed: the scratch page threw (boom)".to_string())));
        // a take too short to play the probe's second
        let off = calibrate(&Throws, &plan, &video("1.0"), None);
        assert_eq!(at(off.get("calibration").unwrap(), "why_not"), Some(&Value::Str("the take is shorter than 1.2 s, which the probe plays".to_string())));
        // a caller's delay: the probe is not asked at all
        let off = calibrate(&Throws, &plan, &video("3.5"), Some(0.25));
        assert_eq!((off.get("source"), off.get("applied_s")), (Some(&Value::Str("override".to_string())), Some(&Value::Float(0.25))));
        assert_eq!(at(off.get("calibration").unwrap(), "why_not"), Some(&Value::Str("not run: the caller gave --audio-offset-ms, so the delay is theirs and nothing was measured".to_string())));
        // three clicks found where the events were, agreeing: measured, and the applied delay is the measurement
        struct Clicks;
        impl Eval for Clicks {
            fn eval(&self, _: &str, _: bool, _: f64, g: bool) -> Result<Value, PassError> {
                assert!(g, "the probe runs under a user gesture");
                Ok(Value::Str(r#"{"audio_onsets": [0.0765, 0.3265, 0.5865], "events": [0.15, 0.4, 0.66], "decoded": 1.02, "blob_bytes": 9000, "mime": "x"}"#.to_string()))
            }
        }
        let off = calibrate(&Clicks, &plan, &video("3.5"), None);
        assert_eq!((off.get("source"), off.get("applied_s"), off.get("measured_s")), (Some(&Value::Str("calibrated".to_string())), Some(&Value::Float(0.0735)), Some(&Value::Float(0.0735))));
        assert_eq!(at(off.get("calibration").unwrap(), "decoded_seconds"), Some(&Value::Float(1.02)));
    }

    fn at<'a>(v: &'a Value, k: &str) -> Option<&'a Value> {
        v.get(k)
    }
}
