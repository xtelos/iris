//! `iris record` (`iris/recorder.py`, P8-44): the scripted take. This module is the half of `record()` that comes BEFORE a browser: every refusal a document, a flag or a destination can earn,
//! and the numbers a take is configured with.
//!
//! **Everything here touches nothing.** No socket, no browser, no file written: a screenplay is read and judged, the numeric asks are clamped (and the clamp REPORTED in `adjusted`), the
//! per-call host list is validated, the target and the `--out` destination are judged. That is the order the Python does them in, because a take can run for minutes and an `--out` the
//! artifact root will refuse used to be found out only at the write, after the browser, the sign-in and the whole replay.
//!
//! A rehearsal (`--rehearse`) is the camera switched OFF (`film = false`): it films nothing and writes nothing, and a request for either contradicts it, so it is refused rather than
//! ignored. It still DISPATCHES (it clicks and types exactly as a real take does), which is why it is not a dry run and never a pass.

use iris_script::flow::{self, FlowRoots, PathError};
use iris_script::{pyrepr, screenplay};
use iris_session::{hostlist, policy};
use iris_state::outpath::Door;
use iris_verdict::numeric::{self, Cast, Number};
use iris_verdict::{arms, Value};

use crate::emulation;

/// Every key a record result carries, on EVERY path, in the Python's order. The optional ones default to `null` so a caller can read a field without asking whether the take got far enough
/// to have one.
pub const RESULT_KEYS: [&str; 29] = [
    "state", "arm", "reason", "out", "sidecar", "bytes", "seconds", "frames", "forwarded", "dropped_frames", "steps", "verdict", "failed_step", "chunked", "adjusted", "teardown", "screenplay",
    "direction", "login", "server_teardown", "container", "dialogs", "film_seconds", "quality", "timeline", "vtt", "stills", "variant", "filmed",
];

pub const DEFAULT_WIDTH: i64 = 1920;
pub const DEFAULT_HEIGHT: i64 = 1080;
pub const DEFAULT_FPS: i64 = 30;
pub const DEFAULT_SEED: i64 = 0;
pub const MIN_WIDTH: i64 = 16;
pub const MAX_WIDTH: i64 = 7680;
pub const MIN_HEIGHT: i64 = 16;
pub const MAX_HEIGHT: i64 = 4320;
pub const MIN_FPS: i64 = 1;
pub const MAX_FPS: i64 = 120;
/// The pointer seed's clamp: a JavaScript-safe integer either way.
pub const MIN_SEED: i64 = -(1 << 53);
pub const MAX_SEED: i64 = 1 << 53;
/// The bounds on a caller's `bitrate` (bits per second asked of `MediaRecorder`).
pub const MIN_BITRATE: i64 = 250_000;
pub const MAX_BITRATE: i64 = 16_000_000;
/// The whole take's wall clock, in seconds.
pub const MAX_TAKE_SECONDS: f64 = 600.0;
/// `recorder.MAX_TAKE_SECONDS`, or the literal a conformance build was handed for it (`IRIS_CONFORMANCE_CONSTANT=recorder.MAX_TAKE_SECONDS=1.0`, the Rust side of the `constant`
/// seam `st-cli-record-the-take-outlasts-its-bound`; a release build has no such door). In the Python the swapped constant is also the default of `record()`'s own parameter.
#[must_use]
pub fn max_take_seconds() -> f64 {
    crate::seam::constant("recorder", "MAX_TAKE_SECONDS").and_then(|v| v.trim().parse::<f64>().ok()).unwrap_or(MAX_TAKE_SECONDS)
}
/// `recorder._MP4_SAMPLE`: the first bytes of a film, which the out-path door judges an overwrite against.
pub const MP4_SAMPLE: &[u8] = b"\0\0\0\x18ftypisom";
/// `screenplay.CURSORS`.
pub const CURSORS: [&str; 4] = ["arrow", "dot", "ring", "none"];

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

/// `recorder.result(state, reason, **extra)`: the full-shaped answer, every key of [`RESULT_KEYS`] present, stamped with its arm. `extra` replaces a key in place.
#[must_use]
pub fn result(state: &str, reason: &str, extra: Vec<(&str, Value)>) -> Value {
    let mut out: Vec<(String, Value)> = RESULT_KEYS.iter().map(|k| ((*k).to_string(), Value::Null)).collect();
    let put = |out: &mut Vec<(String, Value)>, key: &str, value: Value| match out.iter_mut().find(|(k, _)| k == key) {
        Some(slot) => slot.1 = value,
        None => out.push((key.to_string(), value)),
    };
    put(&mut out, "state", s(state));
    put(&mut out, "reason", s(reason));
    put(&mut out, "steps", Value::List(vec![]));
    put(&mut out, "frames", Value::Int(0));
    put(&mut out, "forwarded", Value::Int(0));
    put(&mut out, "dropped_frames", Value::Int(0));
    put(&mut out, "adjusted", Value::List(vec![]));
    put(&mut out, "chunked", Value::Bool(false));
    for (key, value) in extra {
        put(&mut out, key, value);
    }
    let mut value = Value::Dict(out);
    arms::stamp(&mut value);
    value
}

fn strings(items: &[String]) -> Value {
    Value::List(items.iter().map(|x| s(x)).collect())
}

/// What `record()` is asked, as the CLI hands it (`cli._record_once`). A field a caller leaves off is `None`: the screenplay's own header is consulted then, and a given flag wins.
#[derive(Clone, Debug, Default)]
pub struct Ask {
    pub path: String,
    pub out: Option<String>,
    pub url: Option<String>,
    /// `--width`, `--height`, `--fps` and `--seed`, as the parser read them (an int, or a float for `--fps` and `--seed`): `record()` is the one place that clamps them.
    pub width: Option<Value>,
    pub height: Option<Value>,
    pub fps: Option<Value>,
    pub seed: Option<Value>,
    pub chunked: bool,
    pub stop_on_fail: bool,
    /// `None` when the flag is absent (the header's `allow_all_hosts` is consulted, default on), `Some(false)` for `--no-allow-all-hosts`.
    pub allow_all_hosts: Option<bool>,
    pub cursor: Option<String>,
    /// `not --no-direction`.
    pub direct: bool,
    pub allow_schemes: Vec<String>,
    pub outside_root: bool,
    /// `--bitrate`, raw (`nan` and `inf` included).
    pub bitrate: Option<Value>,
    /// `Some(true)` only when `--high-profile` was given.
    pub high_profile: Option<bool>,
    pub rehearse: bool,
    pub color_scheme: Option<String>,
    /// `Some(true)` only when `--reduced-motion` was given.
    pub reduced_motion: Option<bool>,
    /// The RAW `--allow-host` list, or `None`.
    pub allow_hosts: Option<Vec<String>>,
    pub allow_internal_hosts: bool,
    pub deadline_seconds: Option<f64>,
    pub settle: Option<f64>,
    /// `film=` of the library call: `None` is "not said". The CLI never says it; `Some(true)` beside a rehearsal is refused.
    pub film: Option<bool>,
}

/// Everything a take is told, built ONCE (`recorder.TakeConfig`'s early half).
#[derive(Clone, Debug)]
pub struct Plan {
    pub doc: Value,
    pub resolved: String,
    pub out: Option<String>,
    pub target: String,
    pub width: i64,
    pub height: i64,
    pub fps: i64,
    pub seed: i64,
    pub cursor: String,
    pub chunked: bool,
    pub stop_on_fail: bool,
    pub allow_all_hosts: bool,
    /// The header's and the call's host list, validated and merged.
    pub allow_hosts: Vec<String>,
    pub allow_internal_opt_in: bool,
    pub deadline_seconds: f64,
    pub bitrate: Option<i64>,
    pub high_profile: bool,
    pub color_scheme: Option<String>,
    pub reduced_motion: bool,
    pub pacing: Vec<Value>,
    pub humanize: bool,
    pub settle: f64,
    pub film: bool,
    pub direct: bool,
    pub rehearse: bool,
    pub outside_root: bool,
    pub record_head: Value,
    /// The notes every clamp and fallback left: the result and the sidecar carry them.
    pub adjusted: Vec<String>,
}

/// Why `plan` did not produce one.
#[derive(Clone, Debug, PartialEq)]
pub enum Stop {
    /// A refusal: the finished result, printed as is.
    Refused(Value),
}

fn truthy(v: &Value) -> bool {
    crate::act::truthy(v)
}

fn clamp(name: &str, raw: &Value, default: Number, low: Number, high: Number, cast: Cast, adjusted: &mut Vec<String>) -> Number {
    let c = numeric::clamped(name, raw, default, low, high, cast, true).expect("bounds that fit");
    adjusted.extend(c.note);
    c.value
}

fn int_of(n: Number) -> i64 {
    match n {
        Number::Int(i) => i,
        Number::Float(f) => f as i64,
    }
}

/// `_pick_bitrate(raw, adjusted)`: a caller's bitrate as an int in `[MIN_BITRATE, MAX_BITRATE]`, or `None` for "not asked". FINITENESS FIRST, then the range: `nan`, either infinity, a bool,
/// text, a list and an integer too large for a float all become `None` (the recorder's default) with a note, never a bound, because the ceiling would MEAN the most permissive setting.
#[must_use]
pub fn pick_bitrate(raw: Option<&Value>, adjusted: &mut Vec<String>) -> Option<i64> {
    let raw = raw.filter(|r| !matches!(r, Value::Null))?;
    if !numeric::is_finite_number(raw) {
        let shown: String = pyrepr::repr_or_big(raw).chars().take(40).collect();
        adjusted.push(format!("bitrate {shown} is not a finite number, using the recorder's default"));
        return None;
    }
    let c = numeric::clamped("bitrate", raw, Number::Int(0), Number::Int(MIN_BITRATE), Number::Int(MAX_BITRATE), Cast::Int, true).expect("int bounds");
    adjusted.extend(c.note);
    Some(int_of(c.value))
}

/// `record()` up to the browser: judge the ask and the screenplay, and return the take's configuration or the finished refusal. The `roots` are where a screenplay's name is looked up (the
/// config's `flows/`, then the frozen checkout's); a `door` judges the destination of `--out`.
///
/// # Errors
/// [`Stop::Refused`] with the result to print. A flow NAME is looked up in the config's `flows/`, then (a conformance build) the frozen checkout's; a name nowhere is the config path, whose read then fails as `refused:screenplay` with the file system's own words. There is no "no checkout above itself" refusal any more.
#[allow(clippy::too_many_lines)]
pub fn plan(ask: &Ask, roots: &FlowRoots, door: &Door<'_>) -> Result<Plan, Stop> {
    let mut adjusted: Vec<String> = vec![];
    let mut film = ask.film;
    let mut stop_on_fail = ask.stop_on_fail;
    let refuse = |reason: &str, extra: Vec<(&str, Value)>| Stop::Refused(result("refused:screenplay", reason, extra));
    if ask.rehearse {
        // A REHEARSAL FILMS NOTHING AND WRITES NOTHING, so a request for either contradicts it, and a declaration nothing can act on is worse than a loud refusal
        let contradicts: Vec<&str> = [
            ("film=True", film == Some(true)),
            ("out", ask.out.as_deref().is_some_and(|o| !o.is_empty())),
            ("chunked", ask.chunked),
            ("bitrate", ask.bitrate.is_some()),
            ("high_profile", ask.high_profile == Some(true)),
            // A VARIANT IS HOW A FILM LOOKS: there is no film to look any way
            ("color_scheme", ask.color_scheme.is_some()),
            ("reduced_motion", ask.reduced_motion.is_some_and(|r| r)),
            // THE FLAGS THAT NAME A FILE OR A FILM PROPERTY. `direct=False` is NOT here: a rehearsal never directs, so the flag already describes what a rehearsal does
            ("outside_root", ask.outside_root),
            ("fps", ask.fps.is_some()),
            ("cursor", ask.cursor.is_some()),
        ]
        .into_iter()
        .filter_map(|(name, given)| given.then_some(name))
        .collect();
        if !contradicts.is_empty() {
            return Err(refuse(
                &format!("a rehearsal films nothing and writes nothing, so it cannot be combined with {}; nothing ran", contradicts.join(", ")),
                vec![("screenplay", s(&ask.path))],
            ));
        }
        film = Some(false);
        stop_on_fail = true;
    }
    let film = film.unwrap_or(true);
    // THE VARIANT ASK IS CHECKED BEFORE THE SCREENPLAY IS READ and before anything opens. Closed: nothing is coerced, so a typo cannot film the default look under a green state
    if let Err(why) = emulation::check(ask.color_scheme.as_deref()) {
        return Err(refuse(&format!("{why}; nothing ran"), vec![("screenplay", s(&ask.path))]));
    }
    if !film && (ask.color_scheme.is_some() || ask.reduced_motion == Some(true)) {
        return Err(refuse("a take with film=False films nothing, so it cannot be filmed as a variant (color_scheme, reduced_motion); nothing ran", vec![("screenplay", s(&ask.path))]));
    }
    // THE SCREENPLAY IS VALIDATED BEFORE ANYTHING OPENS. A document iris cannot understand stops it here rather than halfway through a take
    let resolved = match flow::flow_path(&ask.path, roots) {
        Ok(p) => p,
        Err(PathError::Refused(why)) => return Err(refuse(&why, vec![("screenplay", s(&ask.path))])),
    };
    let doc = match flow::load(&resolved) {
        Ok(d) => d,
        Err(why) => return Err(refuse(&why, vec![("screenplay", s(&ask.path))])),
    };
    let checked = screenplay::validate(&doc);
    if !checked.valid {
        return Err(refuse(&format!("the screenplay will not film: {}", checked.reason), vec![("screenplay", s(&resolved)), ("adjusted", strings(&checked.problems))]));
    }
    let left = flow::unsubstituted(&doc);
    if !left.is_empty() {
        let shown: Vec<String> = left.iter().take(4).map(|(n, kind, what)| format!("step {n} {} {what}", pyrepr::str_of(kind))).collect();
        return Err(refuse(
            &format!("the screenplay still carries credential placeholders and iris will not type them literally: {}", shown.join(", ")),
            vec![("screenplay", s(&resolved))],
        ));
    }
    let header = doc.get("header").filter(|h| matches!(h, Value::Dict(_)));
    let record_head: Value = match header.and_then(|h| h.get("record")) {
        Some(r @ Value::Dict(_)) if truthy(r) => r.clone(),
        _ => Value::Dict(vec![]),
    };
    let head_get = |key: &str| record_head.get(key).cloned();
    let mut pick = |name: &str, given: Option<&Value>, default: i64, low: i64, high: i64| -> i64 {
        let raw = given.filter(|g| !matches!(g, Value::Null)).cloned().or_else(|| head_get(name)).unwrap_or(Value::Int(default));
        int_of(clamp(name, &raw, Number::Int(default), Number::Int(low), Number::Int(high), Cast::Int, &mut adjusted))
    };
    let width = pick("width", ask.width.as_ref(), DEFAULT_WIDTH, MIN_WIDTH, MAX_WIDTH);
    let height = pick("height", ask.height.as_ref(), DEFAULT_HEIGHT, MIN_HEIGHT, MAX_HEIGHT);
    let fps = pick("fps", ask.fps.as_ref(), DEFAULT_FPS, MIN_FPS, MAX_FPS);
    let seed = pick("seed", ask.seed.as_ref(), DEFAULT_SEED, MIN_SEED, MAX_SEED);
    let mut cursor = match &ask.cursor {
        Some(c) => Value::Str(c.clone()),
        None => head_get("cursor").unwrap_or_else(|| s("ring")),
    };
    if !matches!(&cursor, Value::Str(c) if CURSORS.contains(&c.as_str())) {
        adjusted.push(format!("cursor {} is not one iris draws, using ring", pyrepr::repr_or_big(&cursor)));
        cursor = s("ring");
    }
    let allow_all_hosts = ask.allow_all_hosts.unwrap_or_else(|| head_get("allow_all_hosts").is_none_or(|v| truthy(&v)));
    // THE PER-CALL HOST LIST: the header's `allow_hosts` and the caller's, one union, validated BEFORE a browser, a preflight or a rule exists. `allow_all_hosts` WINS (a recording defaults to
    // it): with it on there is no blackhole to except, the list is not applied. TWO OPT-INS, ONE EACH: neither door can borrow the other's consent
    let header_internal = head_get("allow_internal_hosts") == Some(Value::Bool(true));
    let call_internal = ask.allow_internal_hosts;
    let from_header = hostlist::check(&head_get("allow_hosts").unwrap_or(Value::Null), header_internal, Some(hostlist::MAX_ENTRIES));
    let from_call = from_header.and_then(|h| {
        let raw = ask.allow_hosts.as_ref().map_or(Value::Null, |l| strings(l));
        hostlist::check(&raw, call_internal, Some(hostlist::MAX_ENTRIES)).map(|c| (h, c))
    });
    let (header_hosts, call_hosts) = match from_call {
        Ok(pair) => pair,
        Err(e) => return Err(Stop::Refused(result(hostlist::STATE, &e.0, vec![("screenplay", s(&resolved)), ("adjusted", strings(&adjusted))]))),
    };
    let allow_hosts = hostlist::merge(&[&header_hosts, &call_hosts]);
    if !allow_all_hosts && allow_hosts.len() > hostlist::MAX_ENTRIES {
        let why = format!("{}: {} allow-host entries (the header's and the call's together), at most {} are allowed", hostlist::STATE, allow_hosts.len(), hostlist::MAX_ENTRIES);
        return Err(Stop::Refused(result(hostlist::STATE, &why, vec![("screenplay", s(&resolved)), ("adjusted", strings(&adjusted))])));
    }
    let deadline = clamp(
        "deadline",
        &Value::Float(ask.deadline_seconds.unwrap_or(max_take_seconds())),
        Number::Float(max_take_seconds()),
        Number::Float(1.0),
        Number::Float(max_take_seconds()),
        Cast::Float,
        &mut adjusted,
    );
    let bitrate_raw = ask.bitrate.clone().or_else(|| head_get("bitrate"));
    let bitrate = pick_bitrate(bitrate_raw.as_ref(), &mut adjusted);
    // `is True`, never truthiness (a client's "false" is truthy text), and the caller beats the header
    let high_profile = match ask.high_profile {
        Some(h) => h,
        None => head_get("high_profile") == Some(Value::Bool(true)),
    };
    // THE VARIANT: the caller beats the header, and a take that films nothing ignores a header's variant as it ignores its `fps`
    let mut color_scheme = ask.color_scheme.clone().or_else(|| match head_get("color_scheme") {
        Some(Value::Str(c)) => Some(c),
        _ => None,
    });
    let mut reduced_motion = match ask.reduced_motion {
        Some(r) => r,
        None => head_get("reduced_motion") == Some(Value::Bool(true)),
    };
    if !film {
        color_scheme = None;
        reduced_motion = false;
    }
    let target = ask
        .url
        .clone()
        .filter(|u| !u.is_empty())
        .or_else(|| match header.and_then(|h| h.get("route")) {
            Some(Value::Str(r)) if !r.is_empty() => Some(r.clone()),
            _ => None,
        })
        .unwrap_or_else(|| "about:blank".to_string());
    // THE TARGET POLICY, on the header's `route` as much as on `--url`: both are caller-supplied. Before the preflight, so a refused target costs no socket either
    if let Some(refusal) = policy::check_target(&target, &ask.allow_schemes) {
        return Err(Stop::Refused(result(policy::STATE, &refusal.reason, vec![("screenplay", s(&resolved)), ("adjusted", strings(&adjusted))])));
    }
    // THE DESTINATION IS JUDGED BEFORE ANYTHING IS FILMED: a take can run for minutes. Touches nothing, and the write judges it again. A rehearsal writes no file, so it is not judged
    if let (Some(out), true) = (ask.out.as_deref().filter(|o| !o.is_empty()), film) {
        if let Some(why) = door.out_check(out, MP4_SAMPLE, ask.outside_root, &[]) {
            return Err(Stop::Refused(result("refused:out", &format!("nothing was filmed: {out}: {why}"), vec![("screenplay", s(&resolved)), ("adjusted", strings(&adjusted))])));
        }
    }
    let pacing = screenplay::pacing(&doc);
    // `humanize` IS READ: False is the machine hand (no glide, no pace); the pointer still moves to the target, because a cursor that teleports is what humanize turns off
    let humanize = head_get("humanize").is_none_or(|v| truthy(&v));
    let settle = clamp("settle", &Value::Float(ask.settle.unwrap_or(0.0)), Number::Float(0.0), Number::Float(0.0), Number::Float(120.0), Cast::Float, &mut adjusted);
    let Value::Str(cursor) = cursor else { unreachable!("a cursor is text by here") };
    Ok(Plan {
        doc,
        resolved,
        out: ask.out.clone(),
        target,
        width,
        height,
        fps,
        seed,
        cursor,
        chunked: ask.chunked,
        stop_on_fail,
        allow_all_hosts,
        allow_hosts,
        allow_internal_opt_in: header_internal || call_internal,
        deadline_seconds: match deadline {
            Number::Float(f) => f,
            Number::Int(i) => i as f64,
        },
        bitrate,
        high_profile,
        color_scheme,
        reduced_motion,
        pacing,
        humanize,
        settle: match settle {
            Number::Float(f) => f,
            Number::Int(i) => i as f64,
        },
        film,
        direct: ask.direct,
        rehearse: ask.rehearse,
        outside_root: ask.outside_root,
        record_head,
        adjusted,
    })
}
