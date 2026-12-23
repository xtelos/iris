//! The pure helpers of the run that sit around the planner in `cut.py`: `_run_config` (what the page is given), the GIF and audio flag judgements, the audio offset and the audio's extent on the
//! output, and the GIF's sampling arithmetic. Each is a function of its arguments alone, so stage 2 (the front door) and stages 3 to 5 (the passes) call them as they are.

use iris_verdict::Value;
use iris_verdict::numeric::is_finite_number;
use iris_verdict::pystr;

use super::consts::{
    AUDIO_LEAD_S, AUDIO_MIME, AUDIO_OFFSET_MS_MAX, AUDIO_TRUNCATION_TOLERANCE_S, CALIBRATION_LEAD_RANGE_S, CALIBRATION_SPREAD_MAX_S, CAPTURE_FPS, GIF_FPS_ALLOWED, GIF_FPS_DEFAULT, GIF_WIDTH_DEFAULT,
    GIF_WIDTH_MAX, GIF_WIDTH_MIN, MIME, RAMP_BADGE_EDGE, RAMP_BADGE_FILL, RAMP_BADGE_INK, SEEK_MIN_S,
};
use super::geom::pairs_value;
use super::plan::Plan;
use super::util::{d, f, fl, fv, n, num, pmin, pmax, printable, round_to, s};
use super::CutRefused;

/// `_run_config(the_plan, audio)`: what the page is given, a pure function of the plan. `audio` is the decoded-audio block (a dict with `offset.applied_s`) or `None`.
#[must_use]
pub fn run_config(the_plan: &Plan, audio: Option<&Value>) -> Value {
    let mut cfg = d(vec![
        ("w", n(the_plan.output_size.0)),
        ("h", n(the_plan.output_size.1)),
        ("mime", s(MIME)),
        ("fps", n(CAPTURE_FPS)),
        ("t", fl(&the_plan.waypoints.iter().map(|w| w.0).collect::<Vec<_>>())),
        ("x", Value::List(the_plan.waypoints.iter().map(|w| n(w.1)).collect())),
        ("y", Value::List(the_plan.waypoints.iter().map(|w| n(w.2)).collect())),
        ("sw", n(the_plan.source_size.0)),
        ("sh", n(the_plan.source_size.1)),
        ("fit", pairs_value(&the_plan.fit_spans)),
        ("fit_rect", the_plan.fit_rect.map_or(Value::Null, |r| Value::List(r.iter().map(|v| n(*v)).collect()))),
    ]);
    if let Value::Dict(items) = &the_plan.draw_cfg {
        for (k, v) in items {
            cfg.insert(k, v.clone());
        }
    }
    let audio_truthy = matches!(audio, Some(Value::Dict(items)) if !items.is_empty());
    if audio_truthy {
        let applied = audio.and_then(|a| a.get("offset")).and_then(|o| o.get("applied_s")).cloned().unwrap_or(Value::Null);
        cfg.insert("mime", s(AUDIO_MIME));
        cfg.insert("audio", d(vec![("delay", applied)]));
    }
    if !the_plan.removed.is_empty() {
        let last = the_plan.kept.last().map_or(the_plan.duration_s, |k| k.1);
        cfg.insert("rm", pairs_value(&the_plan.removed.iter().map(|r| (r.t0, r.t1)).collect::<Vec<_>>()));
        cfg.insert("k0", f(the_plan.kept.first().map_or(0.0, |k| k.0)));
        cfg.insert("ke", if last < the_plan.duration_s - 1e-6 { f(last) } else { Value::Null });
        cfg.insert("seek_min", f(SEEK_MIN_S));
    }
    if !the_plan.ramps.is_empty() {
        let rs: Vec<Value> = the_plan
            .ramps
            .iter()
            .map(|r| {
                let badge = match &r.badge {
                    Some(b @ Value::Dict(_)) => d(vec![
                        ("r", b.get("rect").cloned().unwrap_or(Value::Null)),
                        ("text", b.get("text").cloned().unwrap_or(Value::Null)),
                        ("fs", b.get("font_px").cloned().unwrap_or(Value::Null)),
                    ]),
                    _ => Value::Null,
                };
                d(vec![("t", fl(&[r.take_t0, r.take_t1])), ("s", f(r.speed)), ("b", badge)])
            })
            .collect();
        cfg.insert("rs", Value::List(rs));
        cfg.insert("rbs", d(vec![("fill", s(RAMP_BADGE_FILL)), ("ink", s(RAMP_BADGE_INK)), ("edge", s(RAMP_BADGE_EDGE))]));
    }
    cfg
}

/// `gif_delay_cs(fps)`: the whole-centisecond delay a GIF frame carries for `fps`, rounded half UP (8 fps is 12.5 cs: 13).
#[must_use]
pub fn gif_delay_cs(fps: f64) -> i64 {
    (100.0 / fps + 0.5) as i64
}

/// `gif_frame_count(seconds, delay_cs)`: how many frames a `seconds`-long film gives at one frame per `delay_cs` centiseconds (at least one).
#[must_use]
pub fn gif_frame_count(seconds: f64, delay_cs: f64) -> i64 {
    1.max((seconds * 100.0 / delay_cs + 1e-9).floor() as i64)
}

fn lower_ends_gif(v: &Value) -> bool {
    matches!(v, Value::Str(o) if pystr::lower(o).ends_with(".gif"))
}

fn repr_printable(v: &Value, limit: usize) -> String {
    iris_script::pyrepr::str_repr(&printable(&iris_script::pyrepr::str_of(v), limit))
}

/// `check_gif_args(gif, gif_fps, gif_width, out, audio, audio_offset_ms, audio_normalize)`: `None` for a cut with no GIF, else `{"fps", "width", "delay_cs", "fps_effective"}`; refuses by name.
#[allow(clippy::too_many_arguments)]
pub fn check_gif_args(gif: bool, gif_fps: Option<&Value>, gif_width: Option<&Value>, out: &Value, audio_given: bool, audio_offset_ms: Option<&Value>, audio_normalize: bool) -> Result<Option<Value>, CutRefused> {
    let not_null = |v: Option<&Value>| v.is_some_and(|x| !matches!(x, Value::Null));
    if !gif {
        if not_null(gif_fps) || not_null(gif_width) {
            return Err(CutRefused::new("refused:gif-args", "--gif-fps and --gif-width apply to --gif; it was not given"));
        }
        if lower_ends_gif(out) {
            let shown = match out {
                Value::Str(o) => printable(o, 200),
                _ => String::new(),
            };
            return Err(CutRefused::new(
                "refused:out-extension",
                &format!("{shown} ends in .gif but no --gif was given, so this would write an mp4 under a GIF's name; add --gif, or name the film .mp4"),
            ));
        }
        return Ok(None);
    }
    if audio_given || not_null(audio_offset_ms) || audio_normalize {
        return Err(CutRefused::new("refused:gif-audio", "a GIF has no sound: --audio cannot be combined with --gif"));
    }
    let fps_v = match gif_fps {
        Some(v) if !matches!(v, Value::Null) => v.clone(),
        _ => Value::Int(GIF_FPS_DEFAULT),
    };
    let ok_fps = !matches!(fps_v, Value::Bool(_)) && is_finite_number(&fps_v) && fv(&fps_v).is_some_and(|x| GIF_FPS_ALLOWED.iter().any(|a| *a as f64 == x));
    if !ok_fps {
        let allowed: Vec<String> = GIF_FPS_ALLOWED.iter().map(ToString::to_string).collect();
        return Err(CutRefused::new(
            "refused:gif-fps",
            &format!(
                "--gif-fps is one of {} (a GIF frame's delay is a whole number of centiseconds, so 15 fps is not representable); got {}",
                allowed.join(", "),
                repr_printable(&fps_v, 40)
            ),
        ));
    }
    let width_v = match gif_width {
        Some(v) if !matches!(v, Value::Null) => v.clone(),
        _ => Value::Int(GIF_WIDTH_DEFAULT),
    };
    let width = match &width_v {
        Value::Int(w) if (GIF_WIDTH_MIN..=GIF_WIDTH_MAX).contains(w) => Some(*w),
        _ => None,
    };
    let Some(width) = width else {
        return Err(CutRefused::new(
            "refused:gif-width",
            &format!("--gif-width is a whole number of pixels from {GIF_WIDTH_MIN} to {GIF_WIDTH_MAX}; got {}", repr_printable(&width_v, 40)),
        ));
    };
    if !lower_ends_gif(out) {
        return Err(CutRefused::new("refused:out-extension", &format!("with --gif the output is the GIF and its name ends in .gif; got {}", repr_printable(out, 200))));
    }
    let fps = fv(&fps_v).unwrap_or(0.0) as i64;
    let delay = gif_delay_cs(fps as f64);
    Ok(Some(d(vec![("fps", n(fps)), ("width", n(width)), ("delay_cs", n(delay)), ("fps_effective", f(round_to(100.0 / delay as f64, 4)))])))
}

/// `check_audio_args(audio, audio_offset_ms, audio_normalize)`: an offset or a normalise with no audio is a refusal, and an offset is a finite number in `[0, 2000]` ms.
pub fn check_audio_args(audio_given: bool, audio_offset_ms: Option<&Value>, audio_normalize: bool) -> Result<(), CutRefused> {
    let not_null = audio_offset_ms.is_some_and(|x| !matches!(x, Value::Null));
    if !audio_given {
        if not_null || audio_normalize {
            return Err(CutRefused::new("refused:audio", "--audio-offset-ms and --audio-normalize apply to a supplied audio file; none was given (--audio FILE)"));
        }
        return Ok(());
    }
    if let (true, Some(v)) = (not_null, audio_offset_ms) {
        let bad = matches!(v, Value::Bool(_)) || !is_finite_number(v) || fv(v).is_some_and(|x| x < 0.0 || x > AUDIO_OFFSET_MS_MAX);
        if bad {
            return Err(CutRefused::new(
                "refused:audio-offset",
                &format!(
                    "--audio-offset-ms is a finite number of milliseconds from 0 to {} (the audio can be started late, never early); got {}",
                    AUDIO_OFFSET_MS_MAX as i64,
                    repr_printable(v, 40)
                ),
            ));
        }
    }
    Ok(())
}

/// `num(row[key])`.
fn nv(row: &Value, key: &str) -> f64 {
    num(row.get(key).unwrap_or(&Value::Null))
}

/// `lead_from_probe(reading, events)`: `(measured lead in seconds or None, why-not or None, rows)` from the calibration page's reading.
#[must_use]
pub fn lead_from_probe(reading: &Value, events: &[f64]) -> (Option<f64>, Option<String>, Vec<Value>) {
    if !matches!(reading, Value::Dict(_)) {
        return (None, Some("the probe returned no reading".to_string()), Vec::new());
    }
    let Some(Value::List(on)) = reading.get("audio_onsets") else {
        return (None, Some("the probe returned no onsets".to_string()), Vec::new());
    };
    if on.len() != events.len() {
        return (None, Some(format!("the probe found {} audio onset(s) for {} clicks", on.len(), events.len())), Vec::new());
    }
    let mut rows: Vec<Value> = Vec::new();
    let mut leads: Vec<f64> = Vec::new();
    for (ev, a) in events.iter().zip(on) {
        if !is_finite_number(a) || matches!(a, Value::Bool(_)) {
            return (None, Some("an audio click was not found in the probe's output".to_string()), rows);
        }
        let av = num(a);
        if (av - ev).abs() > 0.35 {
            return (None, Some(format!("an audio onset sits {:.3} s from its event", av - ev)), rows);
        }
        let audio_s = match a {
            Value::Int(_) | Value::BigInt(_) => a.clone(),
            _ => f(round_to(av, 4)),
        };
        let lead = round_to(ev - av, 4);
        leads.push(lead);
        rows.push(d(vec![("event_s", f(*ev)), ("audio_s", audio_s), ("lead_s", f(lead))]));
    }
    let (mut lo_l, mut hi_l) = (leads[0], leads[0]);
    for l in &leads {
        lo_l = pmin(lo_l, *l);
        hi_l = pmax(hi_l, *l);
    }
    if hi_l - lo_l > CALIBRATION_SPREAD_MAX_S {
        return (None, Some(format!("the clicks disagree by {:.3} s (over {:.3}), so there is no one constant to measure", hi_l - lo_l, CALIBRATION_SPREAD_MAX_S)), rows);
    }
    let mut total = 0.0;
    for l in &leads {
        total += l;
    }
    let mean = total / leads.len() as f64;
    let (lo, hi) = CALIBRATION_LEAD_RANGE_S;
    if !(lo <= mean && mean <= hi) {
        return (None, Some(format!("a lead of {mean:.3} s is outside {lo:.2} to {hi:.2} s")), rows);
    }
    (Some(round_to(mean, 4)), None, rows)
}

/// `decide_offset(override_s, measured_s)`: `(applied seconds, source)`. A caller's override wins; else the measurement (never negative); else the P7-06 constant.
#[must_use]
pub fn decide_offset(override_s: Option<f64>, measured_s: Option<f64>) -> (f64, &'static str) {
    if let Some(o) = override_s {
        return (o, "override");
    }
    if let Some(m) = measured_s {
        return (round_to(pmin(pmax(0.0, m), AUDIO_OFFSET_MS_MAX / 1000.0), 4), "calibrated");
    }
    (AUDIO_LEAD_S, "constant")
}

/// `audio_extent(the_plan, decoded_s)`: where the supplied audio falls on the OUTPUT, from the plan alone.
#[must_use]
pub fn audio_extent(the_plan: &Plan, decoded_s: &Value) -> Value {
    let Some(decoded) = fv(decoded_s) else {
        return d(vec![("audible_seconds", Value::Null), ("audible_until_output_s", Value::Null), ("silence_after_s", Value::Null), ("truncated_to_film", Value::Bool(false))]);
    };
    let mut audible = 0.0_f64;
    let mut until: Option<f64> = None;
    let clock = the_plan.output_clock();
    if !the_plan.ramps.is_empty() {
        for row in &clock {
            if let Some(Value::List(segs)) = row.get("segments") {
                for g in segs {
                    if !matches!(g.get("ramp"), Some(Value::Null)) {
                        continue;
                    }
                    let heard = pmin(nv(g, "t1"), decoded) - nv(g, "t0");
                    if heard > 0.0 {
                        audible += heard;
                        until = Some(nv(g, "out_t0") + heard);
                    }
                }
            }
        }
    } else {
        for ((k0, k1), row) in the_plan.kept.iter().zip(&clock) {
            let heard = pmin(*k1, decoded) - k0;
            if heard > 0.0 {
                audible += heard;
                until = Some(nv(row, "out_t0") + heard);
            }
        }
    }
    let last_end = the_plan.kept.last().map_or(the_plan.duration_s, |k| k.1);
    let output = match the_plan.output_seconds() {
        Value::Int(i) => i as f64,
        other => num(&other),
    };
    d(vec![
        ("audible_seconds", f(round_to(audible, 3))),
        ("audible_until_output_s", until.map_or(Value::Null, |u| f(round_to(u, 3)))),
        ("silence_after_s", f(round_to(pmax(0.0, output - until.unwrap_or(0.0)), 3))),
        ("truncated_to_film", Value::Bool(decoded > last_end + AUDIO_TRUNCATION_TOLERANCE_S)),
    ])
}

/// `gif_film_seconds(out_info)`: `(seconds, source)` the GIF is sampled over: the LONGER of `mp4.read`'s `duration_from_samples_s` and `movie_duration_s`.
#[must_use]
pub fn gif_film_seconds(out_info: &Value) -> (Option<f64>, Option<&'static str>) {
    let (mut best, mut source) = (None, None);
    for (key, name) in [("duration_from_samples_s", "samples"), ("movie_duration_s", "movie")] {
        let Some(v) = out_info.get(key) else { continue };
        if matches!(v, Value::Int(_) | Value::BigInt(_) | Value::Float(_)) && is_finite_number(v) {
            let x = num(v);
            let x = if matches!(v, Value::BigInt(_) | Value::Int(_)) { fv(v).unwrap_or(x) } else { x };
            if x > 0.0 && best.is_none_or(|b: f64| x > b) {
                best = Some(x);
                source = Some(name);
            }
        }
    }
    (best, source)
}
