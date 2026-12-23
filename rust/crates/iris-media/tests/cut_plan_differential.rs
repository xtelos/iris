//! P8-47 stage 1: `iris_media::cut` (the planner) against the frozen `iris/cut.py`, over `tests/data/cut-plan-differential.json` (rendered by `tests/data/gen_cut_plan_differential.py` from the frozen
//! module, which says `python3 tests/data/gen_cut_plan_differential.py check` when the file is stale).
//!
//! WHY THIS EXISTS: the conformance comparator reads key SETS, so no golden can see the ORDER a sidecar's keys are written in (Q-10 holds it Exact) or the last bit of a float a plan computed with
//! `math.exp`, `round` and `%g`. `Value` is an ordered list of pairs and an int is not a float in it, so this test sees both. Each `plan` case is the inputs of `cut.plan` as plain data and a snapshot
//! of what the frozen function built (the `CutRefused` it raised, or the Plan's summary, run config, drawn list, zoom report, ramps, measured clock and the rest); the Rust builds the same
//! snapshot from the same inputs and the two must be equal AS ORDERED JSON, floats by their bits.

use iris_media::cut::args::{audio_extent, check_audio_args, check_gif_args, decide_offset, gif_delay_cs, gif_film_seconds, gif_frame_count, lead_from_probe, run_config};
use iris_media::cut::clock::{map_to_output, map_to_take};
use iris_media::cut::consts::*;
use iris_media::cut::draw::{band_metrics, caption_text, ease, measure, ripple_radius, scale, wrap_caption};
use iris_media::cut::east_asian::WIDE;
use iris_media::cut::plan::{output_size, plan, Plan, PlanOptions};
use iris_media::cut::ramps::speed_label;
use iris_media::cut::trim::{idle_account, idle_spans};
use iris_media::cut::util::{d, f, fl, fv, n, s};
use iris_media::cut::zoomfit::fit_for;
use iris_media::cut::CutRefused;
use iris_script::{pyjson, pyrepr};
use iris_verdict::Value;

fn corpus() -> Value {
    pyjson::loads(include_bytes!("data/cut-plan-differential.json")).expect("the corpus parses")
}

fn get<'a>(v: &'a Value, key: &str) -> &'a Value {
    v.get(key).unwrap_or_else(|| panic!("no {key} in {}", pyrepr::dumps(v).chars().take(200).collect::<String>()))
}

fn list<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    match v.get(key) {
        Some(Value::List(l)) => l,
        other => panic!("{key}: {other:?}"),
    }
}

/// The corpus spells a non-finite float as `{"$float": "nan" | "inf" | "-inf"}`.
fn decode(v: &Value) -> Value {
    match v {
        Value::Dict(items) if items.len() == 1 && v.get("$float").is_some() => match v.get("$float").and_then(Value::as_str) {
            Some("nan") => Value::Float(f64::NAN),
            Some("inf") => Value::Float(f64::INFINITY),
            Some("-inf") => Value::Float(f64::NEG_INFINITY),
            other => panic!("a float tag {other:?}"),
        },
        Value::List(l) => Value::List(l.iter().map(decode).collect()),
        Value::Dict(items) => Value::dict(items.iter().map(|(k, x)| (k.clone(), decode(x))).collect()),
        other => other.clone(),
    }
}

/// The first place two values differ, as a path: key ORDER at every depth, an int against a float, floats by their bits (a NaN against a NaN is equal).
fn diff(a: &Value, b: &Value, path: &str) -> Option<String> {
    match (a, b) {
        (Value::Float(x), Value::Float(y)) => {
            if x.to_bits() == y.to_bits() || (x.is_nan() && y.is_nan()) { None } else { Some(format!("{path}: {x:?} against {y:?}")) }
        }
        (Value::List(x), Value::List(y)) => {
            if x.len() != y.len() {
                return Some(format!("{path}: a list of {} against {}", x.len(), y.len()));
            }
            x.iter().zip(y).enumerate().find_map(|(i, (p, q))| diff(p, q, &format!("{path}[{i}]")))
        }
        (Value::Dict(x), Value::Dict(y)) => {
            let kx: Vec<&String> = x.iter().map(|(k, _)| k).collect();
            let ky: Vec<&String> = y.iter().map(|(k, _)| k).collect();
            if kx != ky {
                return Some(format!("{path}: keys {kx:?} against {ky:?}"));
            }
            x.iter().zip(y).find_map(|((k, p), (_, q))| diff(p, q, &format!("{path}.{k}")))
        }
        (p, q) => {
            if std::mem::discriminant(p) == std::mem::discriminant(q) && p == q { None } else { Some(format!("{path}: {} against {}", pyrepr::dumps(p), pyrepr::dumps(q))) }
        }
    }
}

fn list_of(items: Vec<Value>) -> Value {
    Value::List(items)
}

fn opt(v: Option<f64>) -> Value {
    v.map_or(Value::Null, Value::Float)
}

fn refused_value(e: &CutRefused) -> Value {
    d(vec![("state", s(&e.state)), ("reason", s(&e.reason))])
}

fn options_of(opts: &Value) -> PlanOptions {
    let mut o = PlanOptions::default();
    if let Some(Value::List(sz)) = opts.get("source_size") {
        if let (Value::Int(w), Value::Int(h)) = (&sz[0], &sz[1]) {
            o.source_size = Some((*w, *h));
        }
    }
    if let Some(t) = opts.get("trim") {
        o.trim = t.clone();
    }
    if let Some(c) = opts.get("cursor_style") {
        o.cursor_style = c.clone();
    }
    o.zoom_fit = opts.get("zoom_fit") == Some(&Value::Bool(true));
    if let Some(Value::Bool(b)) = opts.get("ramps") {
        o.ramps = *b;
    }
    if let Some(Value::Bool(b)) = opts.get("ramp_badge") {
        o.ramp_badge = *b;
    }
    o
}

/// The snapshot of a Plan, in the key order `snapshot()` of the generator writes it. The probes (times, marks, decoded lengths) come from the expectation: they are inputs.
fn snapshot(p: &Plan, want: &Value) -> Value {
    let crop_at: Vec<Value> = list(want, "crop_at")
        .iter()
        .map(|probe| {
            let t = match &probe_of(probe, 0) {
                Value::Float(t) => *t,
                other => panic!("a crop_at probe {other:?}"),
            };
            let (x, y) = p.crop_at(t);
            list_of(vec![f(t), n(x), n(y)])
        })
        .collect();
    let measured: Vec<Value> = list(want, "measured")
        .iter()
        .map(|m| {
            let marks = get(m, "marks").clone();
            let (rows, exact) = p.measured_clock(&marks);
            let maps: Vec<Value> = list(m, "maps")
                .iter()
                .map(|probe| {
                    let t = probe_of(probe, 0);
                    let out = map_to_output(&rows, &t);
                    let take = match out {
                        Some(o) => map_to_take(&rows, &Value::Float(o)),
                        None => map_to_take(&rows, &t),
                    };
                    list_of(vec![t, opt(out), opt(take)])
                })
                .collect();
            d(vec![("marks", marks), ("rows", Value::List(rows)), ("exact", Value::Bool(exact)), ("maps", Value::List(maps))])
        })
        .collect();
    let extents: Vec<Value> = list(want, "audio_extent")
        .iter()
        .map(|probe| {
            let dec = probe_of(probe, 0);
            list_of(vec![dec.clone(), audio_extent(p, &dec)])
        })
        .collect();
    d(vec![
        ("summary", p.summary()),
        ("planner", s(&p.planner)),
        ("waypoints_sha256", s(&p.waypoints_sha256())),
        ("waypoints_count", n(p.waypoints.len() as i64)),
        ("run_config", run_config(p, None)),
        ("run_config_audio", audio_config(p)),
        ("fit_spans", iris_media::cut::geom::pairs_value(&p.fit_spans)),
        ("fit_rect", p.fit_rect.map_or(Value::Null, |r| Value::List(r.iter().map(|v| n(*v)).collect()))),
        ("draw_cfg", p.draw_cfg.clone()),
        ("drawn", Value::List(p.drawn.clone())),
        ("drawing", p.drawing.clone().unwrap_or(Value::Null)),
        ("warnings", Value::List(p.warnings())),
        ("hidden_steps", Value::List(p.hidden_steps.iter().map(iris_media::cut::trim::HiddenRow::value).collect())),
        ("kept_hidden", Value::List(p.kept_hidden.clone())),
        ("ramps", Value::List(p.ramps.iter().map(iris_media::cut::ramps::Ramp::value).collect())),
        ("ramps_refused", Value::List(p.ramps_refused.clone())),
        ("ramp_badge", Value::Bool(p.ramp_badge)),
        ("kept_seconds", p.kept_seconds()),
        ("output_seconds", p.output_seconds()),
        ("segments", Value::List(p.segments().iter().map(|segs| Value::List(segs.iter().map(iris_media::cut::plan::Seg::value).collect())).collect())),
        ("output_clock", Value::List(p.output_clock())),
        ("real_time_bound", s(&p.real_time_bound())),
        ("crop_at", Value::List(crop_at)),
        ("measured", Value::List(measured)),
        ("audio_extent", Value::List(extents)),
    ])
}

/// `{"keys", "mime", "audio"}` of `_run_config(plan, {"offset": {"applied_s": 0.0735}})`: the rest of that config is `run_config`'s, which is compared whole.
fn audio_config(p: &Plan) -> Value {
    let cfg = run_config(p, Some(&d(vec![("offset", d(vec![("applied_s", f(0.0735))]))])));
    let keys = match &cfg {
        Value::Dict(items) => Value::List(items.iter().map(|(k, _)| s(k)).collect()),
        _ => Value::Null,
    };
    d(vec![("keys", keys), ("mime", get(&cfg, "mime").clone()), ("audio", get(&cfg, "audio").clone())])
}

fn probe_of(probe: &Value, i: usize) -> Value {
    match probe {
        Value::List(l) => l[i].clone(),
        other => panic!("a probe {other:?}"),
    }
}

/// What one `plan` case computes, in the order the generator's `run_plan_case` writes it.
fn plan_case(case: &Value) -> Value {
    let want = decode(get(case, "expect"));
    let timeline = decode(get(case, "timeline"));
    let aspect = decode(get(case, "aspect"));
    let opts = decode(get(case, "opts"));
    let mut out = Vec::new();
    match plan(&timeline, &aspect, &options_of(&opts)) {
        Err(e) => out.push(("refused".to_string(), refused_value(&e))),
        Ok(p) => out.push(("plan".to_string(), snapshot(&p, get(&want, "plan")))),
    }
    out.push(("idle_spans".to_string(), Value::List(idle_spans(&timeline, MAX_TRIMS))));
    out.push(("idle_account".to_string(), idle_account(&timeline, MAX_TRIMS)));
    Value::dict(out)
}

fn int_of(v: &Value) -> i64 {
    match v {
        Value::Int(i) => *i,
        Value::Bool(b) => i64::from(*b),
        Value::Float(x) => *x as i64,
        other => panic!("not a number {other:?}"),
    }
}

fn value_or_refused(r: Result<Value, CutRefused>) -> Value {
    match r {
        Ok(v) => d(vec![("value", v)]),
        Err(e) => d(vec![("refused", refused_value(&e))]),
    }
}

fn opt_str(v: Option<&str>) -> Value {
    v.map_or(Value::Null, s)
}

/// One `helper` case.
fn helper_case(case: &Value) -> Value {
    let name = get(case, "fn").as_str().expect("a fn name").to_string();
    let args: Vec<Value> = match decode(get(case, "args")) {
        Value::List(l) => l,
        other => panic!("args {other:?}"),
    };
    match name.as_str() {
        "output_size" => {
            let aspect = match &args[0] {
                Value::Str(a) => a.clone(),
                _ => String::new(),
            };
            let as_int = |v: &Value| match v {
                Value::Int(i) => Some(*i),
                Value::Bool(b) => Some(i64::from(*b)),
                _ => None,
            };
            let r = match (as_int(&args[1]), as_int(&args[2])) {
                (Some(w), Some(h)) => output_size(&aspect, w, h),
                _ => None,
            };
            d(vec![("value", r.map_or(Value::Null, |(w, h)| list_of(vec![n(w), n(h)])))])
        }
        "speed_label" => d(vec![("value", s(&speed_label(fv(&args[0]))))]),
        "gif_delay_cs" => d(vec![("value", n(gif_delay_cs(fv(&args[0]).expect("a rate"))))]),
        "gif_frame_count" => d(vec![("value", n(gif_frame_count(fv(&args[0]).expect("secs"), fv(&args[1]).expect("delay"))))]),
        "fit_for" => {
            let r = fv(&args[0]).filter(|x| *x > 0.0).and_then(|largest| fit_for(largest, fv(&args[1])));
            d(vec![("value", r.map_or(Value::Null, |(k, side, zoom)| list_of(vec![s(k), opt(side), opt(zoom)])))])
        }
        "wrap_caption" => {
            let text = args[0].as_str().expect("text");
            let (units, lines) = (int_of(&args[1]), int_of(&args[2]));
            let (l, cut) = wrap_caption(text, units, lines);
            d(vec![("value", list_of(vec![Value::List(l.iter().map(|x| s(x)).collect()), Value::Bool(cut)]))])
        }
        "_caption_text" => {
            let (safe, cut) = caption_text(Some(&args[0]));
            d(vec![("value", list_of(vec![s(&safe), Value::Bool(cut)]))])
        }
        "measure" => d(vec![("value", n(measure(args[0].as_str().expect("text")) as i64))]),
        "_band_metrics" => {
            let m = band_metrics(int_of(&args[0]), int_of(&args[1]));
            d(vec![("value", d(vec![("font_px", n(m.font_px)), ("line_px", n(m.line_px)), ("pad", n(m.pad)), ("margin_px", n(m.margin_px)), ("max_units", n(m.max_units)), ("max_lines", n(m.max_lines))]))])
        }
        "_ease" => d(vec![("value", f(ease(fv(&args[0]).expect("k"))))]),
        "_scale" => d(vec![("value", f(scale(int_of(&args[0]))))]),
        "_ripple_radius" => d(vec![("value", f(ripple_radius(int_of(&args[0]))))]),
        "check_gif_args" => {
            let gif = args[0] == Value::Bool(true);
            let r = check_gif_args(gif, Some(&args[1]), Some(&args[2]), &args[3], !matches!(args[4], Value::Null), Some(&args[5]), args[6] == Value::Bool(true));
            value_or_refused(r.map(|o| o.unwrap_or(Value::Null)))
        }
        "check_audio_args" => value_or_refused(check_audio_args(!matches!(args[0], Value::Null), Some(&args[1]), args[2] == Value::Bool(true)).map(|()| Value::Null)),
        "lead_from_probe" => {
            let events: Vec<f64> = match args.get(1) {
                Some(Value::List(l)) => l.iter().map(|x| fv(x).expect("an event")).collect(),
                _ => vec![0.15, 0.40, 0.66],
            };
            let (lead, why, rows) = lead_from_probe(&args[0], &events);
            d(vec![("value", list_of(vec![opt(lead), opt_str(why.as_deref()), Value::List(rows)]))])
        }
        "decide_offset" => {
            let (applied, source) = decide_offset(fv(&args[0]), fv(&args[1]));
            d(vec![("value", list_of(vec![f(applied), s(source)]))])
        }
        "gif_film_seconds" => {
            let (best, source) = gif_film_seconds(&args[0]);
            d(vec![("value", list_of(vec![opt(best), opt_str(source)]))])
        }
        other => panic!("a helper this test does not know: {other}"),
    }
}

#[test]
fn every_case_is_the_frozen_pythons_as_ordered_json() {
    let c = corpus();
    let cases = list(&c, "cases");
    let (mut plans, mut helpers, mut refused, mut planned, mut failures) = (0, 0, 0, 0, Vec::new());
    for case in cases {
        let id = get(case, "id").as_str().expect("an id");
        let got;
        let kind = get(case, "kind").as_str().expect("a kind");
        if kind == "plan" {
            plans += 1;
            got = plan_case(case);
            if decode(get(case, "expect")).get("refused").is_some() {
                refused += 1;
            } else {
                planned += 1;
            }
        } else {
            helpers += 1;
            got = helper_case(case);
        }
        let want = decode(get(case, "expect"));
        if let Some(path) = diff(&got, &want, "") {
            failures.push(format!("{id}: {path}"));
        } else if pyrepr::dumps(&got) != pyrepr::dumps(&want) {
            failures.push(format!("{id}: the dumps differ though no path does"));
        }
    }
    eprintln!("cut plan differential: {} cases ({plans} plan: {planned} planned and {refused} refused, {helpers} helper)", cases.len());
    assert!(failures.is_empty(), "{} of {} cases differ; the first {}:\n{}", failures.len(), cases.len(), failures.len().min(8), failures.iter().take(8).cloned().collect::<Vec<_>>().join("\n"));
    assert!(plans >= 250 && helpers >= 3000, "the corpus is thin: {plans} plans, {helpers} helpers");
    assert!(refused >= 20 && planned >= 200, "the corpus holds {planned} plans and {refused} refusals");
}

/// The sites of `cut.py` (every refusal, `why` and note sentence of the planner half) with the cases that reach them, traced in the generator's process: a site no case reaches fails here unless it
/// is named in the generator's `UNREACHABLE` table, which is also in the corpus.
#[test]
fn every_refusal_and_why_sentence_of_the_planner_is_reached_by_a_case() {
    let c = corpus();
    let sites = list(&c, "sites");
    assert!(sites.len() >= 100, "{} sites", sites.len());
    let ids: std::collections::HashSet<&str> = list(&c, "cases").iter().map(|x| get(x, "id").as_str().unwrap()).collect();
    let mut unreached = Vec::new();
    let (mut reached, mut unreachable_named) = (0, 0);
    for st in sites {
        let cases = list(st, "cases");
        if cases.is_empty() {
            match get(st, "unreachable") {
                Value::Str(why) if why.len() > 40 => unreachable_named += 1,
                _ => unreached.push(format!("line {:?}: {}", get(st, "line"), get(st, "text").as_str().unwrap_or(""))),
            }
            continue;
        }
        reached += 1;
        for id in cases {
            assert!(ids.contains(id.as_str().unwrap()), "the site table names {id:?}, which is not a case");
        }
    }
    eprintln!("cut plan differential: {} sites, {reached} reached, {unreachable_named} named unreachable with a reason, {} unreached", sites.len(), unreached.len());
    assert!(unreachable_named <= 2, "the unreachable table grew: {unreachable_named}");
    assert!(unreached.is_empty(), "sites no case reaches:\n{}", unreached.join("\n"));
}

/// Every constant the Rust carries is the frozen module's own.
#[test]
fn the_constants_are_the_frozen_modules() {
    let c = decode(get(&corpus(), "constants"));
    let sl = |xs: &[&str]| Value::List(xs.iter().map(|x| s(x)).collect());
    let fls = |xs: &[f64]| fl(xs);
    let il = |xs: &[i64]| Value::List(xs.iter().map(|x| n(*x)).collect());
    let aspects = Value::dict(ASPECTS.iter().map(|(k, (w, h))| ((*k).to_string(), il(&[*w, *h]))).collect());
    let table: Vec<(&str, Value)> = vec![
        ("SUCCESS_STATES", sl(&SUCCESS_STATES)),
        ("MIME", s(MIME)),
        ("CAPTURE_FPS", n(CAPTURE_FPS)),
        ("PLAN_HZ", n(PLAN_HZ)),
        ("EASE_TAU_S", f(EASE_TAU_S)),
        ("MAX_SPEED_CROPS_PER_S", f(MAX_SPEED_CROPS_PER_S)),
        ("MAX_FILM_SECONDS", f(MAX_FILM_SECONDS)),
        ("ZOOM_SECONDS_MAX", f(ZOOM_SECONDS_MAX)),
        ("MAX_TRIMS", n(MAX_TRIMS as i64)),
        ("HIDE_GUARD_S", f(HIDE_GUARD_S)),
        ("KEPT_MIN_S", f(KEPT_MIN_S)),
        ("SEEK_MIN_S", f(SEEK_MIN_S)),
        ("MAX_STEPS", n(MAX_STEPS as i64)),
        ("IDLE_KEEP_AFTER_S", f(IDLE_KEEP_AFTER_S)),
        ("IDLE_KEEP_BEFORE_S", f(IDLE_KEEP_BEFORE_S)),
        ("IDLE_MIN_TRIM_S", f(IDLE_MIN_TRIM_S)),
        ("MAX_CURSOR_SAMPLES", n(MAX_CURSOR_SAMPLES as i64)),
        ("AUDIO_MIME", s(AUDIO_MIME)),
        ("AUDIO_LEAD_S", f(AUDIO_LEAD_S)),
        ("AUDIO_OFFSET_MS_MAX", f(AUDIO_OFFSET_MS_MAX)),
        ("CALIBRATION_SPREAD_MAX_S", f(CALIBRATION_SPREAD_MAX_S)),
        ("CALIBRATION_LEAD_RANGE_S", fls(&[CALIBRATION_LEAD_RANGE_S.0, CALIBRATION_LEAD_RANGE_S.1])),
        ("AUDIO_TRUNCATION_TOLERANCE_S", f(AUDIO_TRUNCATION_TOLERANCE_S)),
        ("GIF_FPS_ALLOWED", il(&GIF_FPS_ALLOWED)),
        ("GIF_FPS_DEFAULT", n(GIF_FPS_DEFAULT)),
        ("GIF_WIDTH_MIN", n(GIF_WIDTH_MIN)),
        ("GIF_WIDTH_MAX", n(GIF_WIDTH_MAX)),
        ("GIF_WIDTH_DEFAULT", n(GIF_WIDTH_DEFAULT)),
        ("GIF_FRAMES_MAX", n(GIF_FRAMES_MAX)),
        ("PLANNER", s(PLANNER)),
        ("HIDE_PLANNER", s(HIDE_PLANNER)),
        ("RAMP_PLANNER", s(RAMP_PLANNER)),
        ("RAMP_MIN_S", f(RAMP_MIN_S)),
        ("MAX_RAMPS", n(MAX_RAMPS as i64)),
        ("RAMP_BADGE_FILL", s(RAMP_BADGE_FILL)),
        ("RAMP_BADGE_INK", s(RAMP_BADGE_INK)),
        ("RAMP_BADGE_EDGE", s(RAMP_BADGE_EDGE)),
        ("RAMP_BADGE_FONT_FRAC", f(RAMP_BADGE_FONT_FRAC)),
        ("RAMP_BADGE_FONT_MIN", n(RAMP_BADGE_FONT_MIN)),
        ("RAMP_BADGE_FONT_MAX", n(RAMP_BADGE_FONT_MAX)),
        ("RAMP_BADGE_MARGIN", f(RAMP_BADGE_MARGIN)),
        ("RAMP_BADGE_ORDER", sl(&RAMP_BADGE_ORDER)),
        ("FIT_KINDS", sl(&FIT_KINDS)),
        ("DRAW_PLANNER", s(DRAW_PLANNER)),
        ("CAPTION_FONT_FRAC", f(CAPTION_FONT_FRAC)),
        ("CAPTION_FONT_MIN", n(CAPTION_FONT_MIN)),
        ("CAPTION_FONT_MAX", n(CAPTION_FONT_MAX)),
        ("CAPTION_MARGIN", f(CAPTION_MARGIN)),
        ("CAPTION_BAND_MAX", f(CAPTION_BAND_MAX)),
        ("CAPTION_MAX_LINES", n(CAPTION_MAX_LINES)),
        ("CAPTION_CHARS_MAX", n(CAPTION_CHARS_MAX as i64)),
        ("CAPTION_ADVANCE_EM", f(CAPTION_ADVANCE_EM)),
        ("CAPTION_TIE_PX", f(CAPTION_TIE_PX)),
        ("LIVE_BAND_FRAC", f(LIVE_BAND_FRAC)),
        ("CAPTION_FILL", s(CAPTION_FILL)),
        ("CAPTION_INK", s(CAPTION_INK)),
        ("CURSOR_COLOUR", s(CURSOR_COLOUR)),
        ("CURSOR_EDGE", s(CURSOR_EDGE)),
        ("MAX_CAPTIONS", n(MAX_CAPTIONS as i64)),
        ("MAX_RIPPLES", n(MAX_RIPPLES as i64)),
        ("MAX_NOT_DRAWN", n(MAX_NOT_DRAWN as i64)),
        ("RIPPLE_SECONDS", f(RIPPLE_SECONDS)),
        ("TARGET_SAMPLES_MAX", n(TARGET_SAMPLES_MAX as i64)),
        ("CURSOR_GLIDE_GAP_S", f(CURSOR_GLIDE_GAP_S)),
        ("IDENTITY_VIEW", fls(&IDENTITY_VIEW)),
        ("VIEW_EASE_MAX_S", f(VIEW_EASE_MAX_S)),
        ("EASE_SAMPLE_S", f(EASE_SAMPLE_S)),
        ("BREAKPOINTS_MAX", n(BREAKPOINTS_MAX as i64)),
        ("OVERLAP_EPS", f(OVERLAP_EPS)),
        ("PRESS_SLACK_PX", f(PRESS_SLACK_PX)),
        ("SCROLL_EPS_PX", f(SCROLL_EPS_PX)),
        ("ZOOM_FIT_PLANNER", s(ZOOM_FIT_PLANNER)),
        ("FIT_FLOOR_ZOOM", f(FIT_FLOOR_ZOOM)),
        ("FIT_PADDING", f(FIT_PADDING)),
        ("FIT_SIDE_MAX", f(FIT_SIDE_MAX)),
        ("FIT_EPS", f(FIT_EPS)),
        ("FIT_EASE_MIN_S", f(FIT_EASE_MIN_S)),
        ("FIT_EASE_MAX_S", f(FIT_EASE_MAX_S)),
        ("MAX_ZOOM_FIT", n(MAX_ZOOM_FIT as i64)),
        ("INSET_BOX_MAX", f(INSET_BOX_MAX)),
        ("INSET_MARGIN", f(INSET_MARGIN)),
        ("INSET_PAD", f(INSET_PAD)),
        ("INSET_PAD_MIN_CSS", f(INSET_PAD_MIN_CSS)),
        ("INSET_MAG_MIN", f(INSET_MAG_MIN)),
        ("INSET_MAG_MAX", f(INSET_MAG_MAX)),
        ("INSET_MAG_FLOOR", f(INSET_MAG_FLOOR)),
        ("INSET_SHRINK", fls(&INSET_SHRINK)),
        ("INSET_MIN_BOX_PX", f(INSET_MIN_BOX_PX)),
        ("INSET_BORDER", s(INSET_BORDER)),
        ("INSET_EDGE", s(INSET_EDGE)),
        ("CORNERS", sl(&CORNERS)),
        ("FIT_PLACE_NOTE", s(FIT_PLACE_NOTE)),
        ("REAL_TIME_BOUND", s(REAL_TIME_BOUND)),
        ("CAPTION_PLACES", sl(&CAPTION_PLACES)),
        ("CURSOR_STYLES", sl(&CURSOR_STYLES)),
        ("ASPECTS", aspects),
        ("timeline_schema.RAMP_KINDS", sl(&RAMP_KINDS)),
        ("timeline_schema.RAMP_SPEED_MIN_EXCLUSIVE", f(RAMP_SPEED_MIN_EXCLUSIVE)),
        ("timeline_schema.RAMP_SPEED_MAX", f(RAMP_SPEED_MAX)),
        ("timeline_schema.CLICKS_MAX", n(CLICKS_MAX as i64)),
        ("direction.MAX_FACTOR", f(DIRECTION_MAX_FACTOR)),
        ("direction.DEFAULT_FACTOR", f(DIRECTION_DEFAULT_FACTOR)),
        ("direction.DEFAULT_ZOOM_SECONDS", f(DIRECTION_DEFAULT_ZOOM_SECONDS)),
        ("direction.NO_FIT_PHRASE", s(NO_FIT_PHRASE)),
    ];
    let want_names: Vec<&str> = match &c {
        Value::Dict(items) => items.iter().map(|(k, _)| k.as_str()).collect(),
        _ => panic!("constants"),
    };
    let got_names: Vec<&str> = table.iter().map(|(k, _)| *k).collect();
    assert_eq!(got_names, want_names, "the constants this test names and the ones the generator records");
    for (name, v) in &table {
        let want = c.get(name).expect("recorded");
        if let Some(path) = diff(v, want, name) {
            panic!("{path}");
        }
    }
}

/// The wide East Asian table is the frozen interpreter's (Unicode 13, where an unassigned code point is `F`), range for range.
#[test]
fn the_east_asian_width_table_is_the_frozen_interpreters() {
    let c = corpus();
    let want: Vec<(i64, i64)> = list(&c, "east_asian_wide")
        .iter()
        .map(|r| match r {
            Value::List(p) => (int_of(&p[0]), int_of(&p[1])),
            other => panic!("{other:?}"),
        })
        .collect();
    let got: Vec<(i64, i64)> = WIDE.iter().map(|&(a, b)| (i64::from(a), i64::from(b))).collect();
    assert_eq!(got, want);
}

/// The comparator is the one thing this file trusts blindly, so it is shown to see what it exists for: key ORDER, an int against a float, a signed zero and the last bit of a float.
#[test]
fn the_comparator_sees_order_int_float_signed_zero_and_the_last_bit() {
    let a = d(vec![("x", n(1)), ("y", f(1.0))]);
    assert!(diff(&a, &a.clone(), "").is_none());
    assert!(diff(&a, &d(vec![("y", f(1.0)), ("x", n(1))]), "").is_some(), "key order");
    assert!(diff(&n(1), &f(1.0), "").is_some(), "an int is not a float");
    assert!(diff(&f(0.0), &f(-0.0), "").is_some(), "a signed zero");
    assert!(diff(&f(0.1 + 0.2), &f(0.3), "").is_some(), "the last bit");
    assert!(diff(&f(f64::NAN), &f(f64::NAN), "").is_none());
    assert!(diff(&Value::Bool(true), &n(1), "").is_some(), "a bool is not an int");
}

/// The corpus holds every feature the planner has (a count per feature, read off the frozen snapshots), so a green run is not green over a thin file.
#[test]
fn the_corpus_holds_every_feature_of_the_planner() {
    let c = corpus();
    let mut counts: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    let mut bump = |k: &'static str| *counts.entry(k).or_insert(0) += 1;
    for case in list(&c, "cases") {
        if get(case, "kind").as_str() != Some("plan") {
            continue;
        }
        let want = decode(get(case, "expect"));
        if let Some(r) = want.get("refused") {
            match get(r, "state").as_str() {
                Some("refused:aspect") => bump("refused:aspect"),
                Some("refused:timeline") => bump("refused:timeline"),
                Some("refused:too-many-steps") => bump("refused:too-many-steps"),
                Some("refused:cursor-style") => bump("refused:cursor-style"),
                other => panic!("a refusal this test does not know: {other:?}"),
            }
            continue;
        }
        let p = get(&want, "plan");
        bump("planned");
        let kinds: Vec<&str> = list(p, "drawn").iter().filter_map(|x| x.get("kind").and_then(Value::as_str)).collect();
        for (k, name) in [("caption", "caption"), ("fit", "fit"), ("inset", "inset"), ("cursor", "cursor"), ("ripple", "ripple")] {
            if kinds.contains(&k) {
                bump(name);
            }
        }
        if !list(p, "ramps").is_empty() {
            bump("ramps");
        }
        if !list(p, "ramps_refused").is_empty() {
            bump("ramps_refused");
        }
        if !list(get(p, "summary"), "removed").is_empty() {
            bump("removed");
        }
        if !list(get(p, "summary"), "trim_refused").is_empty() {
            bump("trim_refused");
        }
        if !list(p, "hidden_steps").is_empty() {
            bump("hidden");
        }
        if !list(p, "fit_spans").is_empty() {
            bump("fit_spans");
        }
        if !list(p, "warnings").is_empty() {
            bump("warnings");
        }
        if p.get("draw_cfg").and_then(|x| x.get("zm")).is_some() {
            bump("zoom_moves");
        }
    }
    eprintln!("cut plan differential features: {counts:?}");
    for (k, min) in [
        ("planned", 200),
        ("caption", 40),
        ("fit", 15),
        ("inset", 15),
        ("cursor", 25),
        ("ripple", 20),
        ("ramps", 20),
        ("ramps_refused", 40),
        ("removed", 40),
        ("trim_refused", 15),
        ("hidden", 30),
        ("fit_spans", 15),
        ("warnings", 3),
        ("zoom_moves", 2),
        ("refused:aspect", 5),
        ("refused:timeline", 8),
        ("refused:too-many-steps", 1),
        ("refused:cursor-style", 3),
    ] {
        let have = counts.get(k).copied().unwrap_or(0);
        assert!(have >= min, "the corpus holds {have} cases of `{k}`, want at least {min}");
    }
}
