//! Visual baselines that cannot quietly lie, and the in-page diff (`iris/visual.py`'s `record`, `compare`, `environment`, and `cli.sane_tolerances`, P8-33).
//!
//! A visual baseline is the easiest false green to build by accident, and it has two classic shapes:
//!
//! 1. **The first compare writes the baseline and passes.** Every "visual test" then passes forever on its first run, including the run where the page was
//!    already broken, because the broken render IS the baseline. So a compare with no stored baseline is `unverified:no-baseline` and **writes nothing**.
//! 2. **The baseline was captured somewhere else.** A different browser build, ratio, viewport, a device, a software rasteriser on or off, and the diff is
//!    measuring the environment rather than the app, so every baseline carries a sidecar and a mismatch is `unverified:baseline-env`.
//!
//! **THE DIFF RUNS IN A SCRATCH DOCUMENT, never in the page under test** (I-9: iris authors no encoder or decoder; Chrome decodes both PNGs and compares them with
//! `OffscreenCanvas`, `createImageBitmap` and `getImageData`). A restrictive CSP would turn "the images differ" into "the diff would not run". A SIZE MISMATCH IS
//! REPORTED AS BOTH DIMENSIONS, never rescaled: rescaling to compare is how a layout change at a different viewport becomes a small pixel delta and passes.
//!
//! **D-13 (2026-12-04, formerly Q-2): `iris_version` is compared only when both sides were written by the same implementation.** [`ENVIRONMENT_KEYS`] holds
//! `iris_version` and this port stamps its own (`CARGO_PKG_VERSION`, C-19), which can never equal the frozen Python's [`PYTHON_IRIS_VERSION`], so a Python-recorded
//! baseline would be `unverified:baseline-env` naming that one key at every swap. **Which implementation wrote a sidecar is read from the version it stamps, and from
//! nothing else:** the stored `iris_version` is the Python's iff it equals [`PYTHON_IRIS_VERSION`] (`0.3.0.dev0`, the only value `iris/__init__.py` has ever held, so
//! every Python-written sidecar carries it and the tree is frozen), and any other value is this port's. A marker field in the sidecar was built first and REFUSED:
//! the frozen Python (`paths._json_kind`) and this port's own artifact guard (`outpath::json_kind`) both recognise a baseline sidecar by EXACTLY the keys `name`,
//! `environment`, `bytes`, so a sidecar with a fourth key is "data of no known kind" and a re-record over it is `refused:out`, in both implementations. For a Python
//! sidecar the stored `iris_version` is left out of the comparison; every other field is compared as before, so a real environment change (a browser build, a ratio, a
//! viewport, a device, `os`, `applied`) still refuses, and a version that is neither the Python's nor this build's still refuses naming `iris_version`. The sidecar
//! keeps its true version. **`browser_build` is the one more field a Python stamp cannot be held to, and that is an EXTENSION of D-13's wording, flagged for the
//! coordinator:** the frozen Python's `Browser` has no `binary` attribute, so its stamp holds `browser_build: null` in every sidecar it ever wrote, where this port
//! stamps the path it launched; read literally ("every other field matches") no Python baseline could ever be diffed. A Python stamp's `null` build is therefore
//! skipped (the Python recorded none), and a build string the Python stamped, which cannot exist, would still be compared. The reverse is unchanged and is the frozen Python's: it reads a Rust sidecar's version as different and answers `unverified:baseline-env`.

pub use iris_cdp::{Browser, Page};
use iris_cdp::CdpError;
use iris_script::pyrepr;
use iris_state::outpath::Door;
use iris_state::session::py_eq;
use iris_verdict::{numeric, pystr, Value};

use crate::visual::{b64_decode, data_url, Scratch};
use crate::{oneshot, visual};

/// Fields a baseline's sidecar records. A comparison across ANY difference here is measuring the environment rather than the app.
pub const ENVIRONMENT_KEYS: [&str; 8] = ["iris_version", "browser_build", "viewport", "dpr", "swiftshader", "os", "device", "applied"];
/// The frozen Python's `iris.__version__`: the one version a Python-written sidecar can carry (D-13). A test reads it from the frozen tree.
pub const PYTHON_IRIS_VERSION: &str = "0.3.0.dev0";
/// HOW the stamped size was reached: `launch` for a page born at it and `resize` for one resized after its load. The same pixels wide, not the same page.
pub const APPLIED_LAUNCH: &str = "launch";
pub const APPLIED_RESIZE: &str = "resize";
/// Per-channel tolerance (0-255) and the fraction of pixels allowed to exceed it. Both are echoed in every result: a tolerance nobody can see decides verdicts.
pub const DEFAULT_CHANNEL_TOLERANCE: i64 = 8;
pub const DEFAULT_PIXEL_FRACTION: f64 = 0.001;
/// Every key a visual result carries, on EVERY path.
pub const RESULT_KEYS: [&str; 17] = ["state", "arm", "reason", "name", "baseline", "environment", "changed", "total", "fraction", "bbox", "tolerance", "dimensions", "diff_path", "out_error", "session", "teardown", "comparison"];

const DIFF: &str = include_str!("../../iris-js/assets/visual/DIFF.js");

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

/// `visual.result(state, reason, **extra)`.
#[must_use]
pub fn result(state: &str, reason: &str, extra: Vec<(&str, Value)>) -> Value {
    let mut out: Vec<(String, Value)> = RESULT_KEYS.iter().map(|k| ((*k).to_string(), Value::Null)).collect();
    let mut set = |key: &str, v: Value| match out.iter_mut().find(|(k, _)| k == key) {
        Some(slot) => slot.1 = v,
        None => out.push((key.to_string(), v)),
    };
    set("state", s(state));
    set("reason", s(reason));
    set("environment", Value::List(Vec::new()));
    set("changed", Value::Int(0));
    set("total", Value::Int(0));
    set("fraction", Value::Float(0.0));
    for (k, v) in extra {
        set(k, v);
    }
    let mut value = Value::Dict(out);
    iris_verdict::arms::stamp(&mut value);
    value
}

fn number(n: f64) -> Value {
    if n.is_finite() && n == n.trunc() && n.abs() < 9e15 { Value::Int(n as i64) } else { Value::Float(n) }
}

/// `platform.system()`, which the Python stamps as `os`: on a POSIX box it is `os.uname().sysname` as the kernel says it (`Linux` on Linux, `Darwin` on macOS,
/// `FreeBSD` on FreeBSD), read the same way here; on Windows the Python answers `Windows`. Anything this build cannot name stays null (nothing invented), where the
/// Python would print an empty string.
fn system_name() -> Option<String> {
    #[cfg(unix)]
    {
        // SAFETY: `uname` fills the whole struct it is given and nothing else; a zeroed `utsname` is a valid initial value (arrays of `c_char`).
        let mut u: libc::utsname = unsafe { std::mem::zeroed() };
        if unsafe { libc::uname(&mut u) } != 0 {
            return None;
        }
        let bytes: Vec<u8> = u.sysname.iter().take_while(|c| **c != 0).map(|c| *c as u8).collect();
        let name = String::from_utf8(bytes).ok()?;
        (!name.is_empty()).then_some(name)
    }
    #[cfg(not(unix))]
    {
        (std::env::consts::OS == "windows").then(|| "Windows".to_string())
    }
}

/// `environment(b, viewport)`: what this capture was taken under. Unknown stays null; nothing invented.
#[must_use]
pub fn environment(b: &Browser, viewport: Option<(i64, i64)>) -> Value {
    let st = b.emulated();
    let window = viewport.or(st.window);
    let mut out = vec![
        ("iris_version".to_string(), Value::Str(env!("CARGO_PKG_VERSION").to_string())),
        ("browser_build".to_string(), st.binary.as_deref().map_or(Value::Null, s)),
        ("viewport".to_string(), window.map_or(Value::Null, |(w, h)| Value::List(vec![Value::Int(w), Value::Int(h)]))),
        ("dpr".to_string(), st.dpr.map_or(Value::Null, number)),
        ("swiftshader".to_string(), Value::Bool(st.swiftshader)),
        ("os".to_string(), system_name().map_or(Value::Null, Value::Str)),
    ];
    // A NAMED DEVICE is in the stamp ONLY WHEN THERE IS ONE, so every stamp written before it existed is still equal to a no-device one (both read None),
    // while a device capture and a plain capture of the same size and ratio disagree: same pixels wide, not the same user agent or touch.
    if let Some(device) = &st.device {
        out.push(("device".to_string(), Value::Str(device.clone())));
    }
    // `resize` while a per-call override is in force on the browser (live, or one a dialog kept from being cleared), else `launch`.
    let held = st.viewport_live.is_some() || st.viewport_stale.is_some();
    out.push(("applied".to_string(), s(if held { APPLIED_RESIZE } else { APPLIED_LAUNCH })));
    Value::Dict(out)
}

fn falsy(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::Bool(b) => !b,
        Value::Int(n) => *n == 0,
        Value::Float(f) => *f == 0.0,
        Value::Str(t) => t.is_empty(),
        Value::List(l) => l.is_empty(),
        Value::Dict(d) => d.is_empty(),
        Value::BigInt(_) => false,
    }
}

/// Which implementation stamped an environment, from its `iris_version` alone (D-13): the Python iff the version is the frozen Python's, else this port.
fn written_by_python(environment: Option<&Value>) -> bool {
    environment.and_then(|e| e.get("iris_version")).and_then(Value::as_str) == Some(PYTHON_IRIS_VERSION)
}

/// `compare_environment(recorded, current)`: every environment field that disagrees, by name. A MISSING field on the baseline side IS a disagreement here:
/// a baseline with an unmeasured field cannot be compared honestly, because the whole claim is that the two captures came from the same place.
///
/// D-13: `iris_version` is compared only when both stamps were written by the same implementation. The two builds name themselves differently (C-19), so the
/// difference between a Python stamp and a Rust one measures nothing about the environment. A stamp that states no version at all still disagrees on it, as before:
/// the skip is for "the other implementation's own stamp", never for a field nobody measured.
#[must_use]
pub fn compare_environment(recorded: Option<&Value>, current: &Value) -> Vec<Value> {
    let mut out = Vec::new();
    let across = written_by_python(recorded) != written_by_python(Some(current));
    // The frozen Python stamps `browser_build` from `getattr(b, "binary", None)` and its `Browser` has no such attribute, so EVERY sidecar it wrote holds `null` there
    // (measured: `rust/crates/iris/tests/baseline_swap.rs`). A Python stamp's `null` is "the Python recorded no build", never a build that differs from this one's.
    let python_recorded_no_build = written_by_python(recorded) && recorded.and_then(|r| r.get("browser_build")).is_none_or(|v| matches!(v, Value::Null));
    for key in ENVIRONMENT_KEYS {
        if (key == "iris_version" && across) || (key == "browser_build" && python_recorded_no_build && !written_by_python(Some(current))) {
            continue;
        }
        let mut was = recorded.and_then(|r| r.get(key)).cloned().unwrap_or(Value::Null);
        let mut now = current.get(key).cloned().unwrap_or(Value::Null);
        if key == "applied" {
            // A stamp from before the key existed is a `launch` one, on either side: the one legacy rule.
            if falsy(&was) {
                was = s(APPLIED_LAUNCH);
            }
            if falsy(&now) {
                now = s(APPLIED_LAUNCH);
            }
        }
        if !py_eq(&was, &now) {
            out.push(Value::Dict(vec![("field".to_string(), s(key)), ("baseline".to_string(), was), ("now".to_string(), now)]));
        }
    }
    out
}

/// `paths_for(directory, name)`: the image and the sidecar a baseline name is stored under.
#[must_use]
pub fn paths_for(directory: &str, name: &str) -> (String, String) {
    let safe: String = name.chars().map(|c| if pystr::is_alnum(c) || matches!(c, '-' | '_' | '.') { c } else { '_' }).collect();
    let join = |leaf: String| if directory.ends_with('/') { format!("{directory}{leaf}") } else { format!("{directory}/{leaf}") };
    (join(format!("{safe}.png")), join(format!("{safe}.json")))
}

/// `_capture(b, name)`: `(png, None)` or `(None, an unverified result)`. A screenshot is a CDP round trip and it can fail for reasons that have nothing to do
/// with the page being wrong: a renderer wedged in a loop, a browser that went away. Never raises.
fn capture(b: &Browser, page: &Page, name: &str) -> Result<Vec<u8>, Value> {
    visual::screenshot(b, page, 30.0).map_err(|e| {
        result("unverified:visual", &format!("iris could not capture the page for {}: {}. That is blindness, not a match", pystr::str_repr(name), oneshot::py_message(&e)), vec![("name", s(name))])
    })
}

/// `record(b, directory, name, ...)`: store a baseline and its sidecar. A DELIBERATE act, never a side effect. `extra_roots` is where the baseline STORE lives:
/// the store is iris's own tree, so a path under it is admitted beside the artifact root, and a `--dir` anywhere else needs `outside_root`.
///
/// THE PAIR IS JUDGED BEFORE EITHER FILE IS WRITTEN: the image and its sidecar stand or fall together, because a new image beside the old sidecar's environment
/// and byte count is a baseline that compares against the wrong thing.
pub fn record(b: &Browser, page: &Page, door: &Door<'_>, directory: &str, name: &str, outside_root: bool, extra_roots: &[String]) -> Value {
    let png = match capture(b, page, name) {
        Ok(p) => p,
        Err(unverified) => return unverified,
    };
    let (image_path, meta_path) = paths_for(directory, name);
    let meta = Value::Dict(vec![("name".to_string(), s(name)), ("environment".to_string(), environment(b, None)), ("bytes".to_string(), Value::Int(png.len() as i64))]);
    let meta_bytes = pyrepr::dumps_indent2(&meta).into_bytes();
    let write_error = door
        .out_check(&image_path, &png, outside_root, extra_roots)
        .or_else(|| door.out_check(&meta_path, &meta_bytes, outside_root, extra_roots))
        .or_else(|| door.write_out(&image_path, &png, outside_root, extra_roots))
        .or_else(|| door.write_out(&meta_path, &meta_bytes, outside_root, extra_roots));
    if let Some(why) = write_error {
        return result("refused:out", &format!("iris captured {} and could not store the baseline: {why}", pystr::str_repr(name)), vec![("name", s(name)), ("out_error", Value::Str(why))]);
    }
    let where_ = door.named_out(&image_path, outside_root, false, extra_roots);
    let mut extra = vec![("name", s(name)), ("baseline", Value::Str(where_.out))];
    if where_.outside_root {
        extra.push(("outside_root", Value::Bool(true)));
    }
    result("recorded", &format!("wrote a baseline for {} ({} bytes)", pystr::str_repr(name), png.len()), extra)
}

/// `load_baseline(directory, name)`: `(png, metadata)` or `None`. Never raises.
fn load_baseline(directory: &str, name: &str) -> Option<(Vec<u8>, Value)> {
    let (image_path, meta_path) = paths_for(directory, name);
    let png = std::fs::read(image_path).ok()?;
    let meta_text = std::fs::read(meta_path).ok()?;
    // the sidecar is a file the frozen Python writes, with `json.dumps`: a `name` from an argv byte that is not UTF-8 is a lone surrogate ESCAPE in it, which the Python's
    // `json.load` reads back and the strict reader refuses (a baseline that exists would read as `unverified:no-baseline`)
    let meta = iris_state::json::loads_standin(&meta_text).ok()?;
    Some((png, meta))
}

/// What the tolerances of a compare are, echoed in every result.
fn tolerance(channel: i64, fraction: f64) -> Value {
    Value::Dict(vec![("channel".to_string(), Value::Int(channel)), ("fraction".to_string(), Value::Float(fraction))])
}

/// `_diff`: run the comparison in a scratch document, never in the page under test. The failure wording is the Python's (`the diff threw`, `the diff returned an
/// unreadable result`).
fn diff(b: &Browser, baseline_png: &[u8], png: &[u8], tolerance: i64, timeout: f64) -> Result<Value, CdpError> {
    diff_with(b, baseline_png, png, tolerance, true, timeout)
}

/// `_diff(b, a, b, tolerance, timeout, want_diff)`: the same, with the diff IMAGE asked for or not (`effect.compare` wants only the counts).
pub(crate) fn diff_with(b: &Browser, baseline_png: &[u8], png: &[u8], tolerance: i64, want_diff: bool, timeout: f64) -> Result<Value, CdpError> {
    let scratch = Scratch::open(b, timeout)?;
    let args = [Value::Str(data_url(baseline_png)), Value::Str(data_url(png)), Value::Int(tolerance), Value::Bool(want_diff)];
    scratch.json_call(DIFF, &args).map_err(|e| match e {
        CdpError::Threw(why) => CdpError::Refused(format!("the diff threw: {}", why.strip_prefix("the scratch document threw: ").unwrap_or(&why))),
        CdpError::Refused(why) if why == "the scratch document returned an unreadable result" => CdpError::Refused("the diff returned an unreadable result".to_string()),
        other => other,
    })
}

fn int_of(v: Option<&Value>) -> i64 {
    match v {
        Some(Value::Int(n)) => *n,
        Some(Value::Float(f)) => *f as i64,
        _ => 0,
    }
}

fn shown_int(v: Option<&Value>) -> String {
    match v {
        Some(Value::Int(n)) => n.to_string(),
        Some(Value::Float(f)) => pystr::float_repr(*f),
        Some(Value::Null) | None => "None".to_string(),
        Some(other) => format!("{other:?}"),
    }
}

/// How `"%.4f" % x` prints.
fn four(x: f64) -> String {
    format!("{x:.4}")
}

/// `compare(b, directory, name, ...)`: compare a capture against a stored baseline. NEVER writes one. The DIFF image is a caller-chosen output and goes through
/// the artifact-root door (`outside_root` escapes it, and the result says so with `outside_root: true`).
///
/// States: `visual-match`, `fail:visual`, `unverified:no-baseline`, `unverified:baseline-env`, `unverified:visual`.
#[allow(clippy::too_many_arguments)]
pub fn compare(b: &Browser, page: &Page, door: &Door<'_>, directory: &str, name: &str, channel_tolerance: i64, pixel_fraction: f64, diff_path: Option<&str>, timeout: f64, outside_root: bool) -> Value {
    let tol = tolerance(channel_tolerance, pixel_fraction);
    let png = match capture(b, page, name) {
        Ok(p) => p,
        Err(mut unverified) => {
            // The tolerances still ride along: a caller comparing results across runs must be able to see what the refused run WOULD have used.
            iris_ritual_set(&mut unverified, "tolerance", tol);
            return unverified;
        }
    };
    let Some((baseline, meta)) = load_baseline(directory, name) else {
        // NOTHING IS WRITTEN HERE. A first compare that stored the baseline and passed would make every visual check pass forever on its first run.
        return result(
            "unverified:no-baseline",
            &format!(
                "there is no baseline for {}, so iris has nothing to compare against and will not invent one by storing this capture; record it deliberately if this render is correct",
                pystr::str_repr(name)
            ),
            vec![("name", s(name)), ("tolerance", tol)],
        );
    };
    let now = environment(b, None);
    let drift = compare_environment(meta.get("environment"), &now);
    if !drift.is_empty() {
        let fields: Vec<String> = drift.iter().filter_map(|d| d.get("field").and_then(Value::as_str).map(str::to_string)).collect();
        return result(
            "unverified:baseline-env",
            &format!("the baseline for {} was captured under a different environment ({}), so a diff would measure that rather than the app", pystr::str_repr(name), fields.join(", ")),
            vec![("name", s(name)), ("environment", Value::List(drift)), ("tolerance", tol)],
        );
    }
    let diffed = match diff(b, &baseline, &png, channel_tolerance, timeout) {
        Ok(d) => d,
        Err(e) => return result("unverified:visual", &format!("iris could not diff the images: {}", oneshot::py_message(&e)), vec![("name", s(name)), ("tolerance", tol)]),
    };
    if matches!(diffed.get("size_mismatch"), Some(Value::Bool(true))) {
        // BOTH dimensions, never rescaled. Rescaling to compare is how a layout change at a different viewport becomes a small pixel delta and passes.
        let reason = format!(
            "the capture is {}x{} and the baseline is {}x{}; iris will not rescale to compare, because a layout change is exactly what a rescale would hide",
            shown_int(diffed.get("width")),
            shown_int(diffed.get("height")),
            shown_int(diffed.get("baseline_width")),
            shown_int(diffed.get("baseline_height"))
        );
        return result("fail:visual", &reason, vec![("name", s(name)), ("dimensions", diffed), ("tolerance", tol)]);
    }
    let changed = int_of(diffed.get("changed"));
    let total = match int_of(diffed.get("total")) {
        0 => 1,
        t => t,
    };
    let fraction = changed as f64 / total as f64;
    let (mut out_error, mut escaped) = (None::<String>, false);
    let mut shown_path: Option<String> = None;
    let diff_png = diffed.get("diff_png").and_then(Value::as_str).filter(|d| !d.is_empty());
    if let (Some(encoded), Some(path)) = (diff_png, diff_path.filter(|p| !p.is_empty())) {
        // The shared out-path door: a missing directory is made, and a path that still cannot be written is SAID (`out_error`) instead of vanishing as a bare
        // `diff_path: null`, which read as "no diff was asked for". The verdict below is unmoved either way.
        match b64_decode(encoded) {
            None => out_error = Some("the diff image could not be decoded (Incorrect padding)".to_string()),
            Some(bytes) => out_error = door.write_out(path, &bytes, outside_root, &[]),
        }
        if out_error.is_none() {
            let where_ = door.named_out(path, outside_root, false, &[]);
            shown_path = Some(where_.out);
            escaped = where_.outside_root;
        }
    }
    let state = if fraction <= pixel_fraction { "visual-match" } else { "fail:visual" };
    let reason = format!(
        "{changed} of {total} pixel(s) differ by more than {channel_tolerance} per channel ({}%, tolerance {}%)",
        four(fraction * 100.0),
        four(pixel_fraction * 100.0)
    );
    let mut extra = vec![
        ("name", s(name)),
        ("changed", Value::Int(changed)),
        ("total", Value::Int(total)),
        ("fraction", Value::Float((fraction * 1e6).round_ties_even() / 1e6)),
        ("bbox", diffed.get("bbox").cloned().unwrap_or(Value::Null)),
        ("tolerance", tol),
        ("diff_path", shown_path.map_or(Value::Null, Value::Str)),
        ("out_error", out_error.map_or(Value::Null, Value::Str)),
    ];
    if escaped {
        extra.push(("outside_root", Value::Bool(true)));
    }
    result(state, &reason, extra)
}

fn iris_ritual_set(v: &mut Value, key: &str, value: Value) {
    crate::result::set(v, key, value);
}

/// `cli.sane_tolerances`: `(channel, fraction, note)`. Non-finite refused, finite clamped to range. Both are numbers a caller chooses and both decide verdicts:
/// measured before this existed, `pixel_fraction: Infinity` answered `visual-match` at exit 0 over 1023693 differing pixels, and any fraction above 1.0 does the
/// same without even being non-finite; NaN silently inverted the verdict because every comparison against it is false. The clamp is REPORTED, never silent.
///
/// `channel` is the `int` the parser held (an `Int`, or a `BigInt` past the machine's range, which is out of range and clamped).
#[must_use]
pub fn sane_tolerances(channel: &Value, fraction: f64) -> (i64, f64, String) {
    let mut notes: Vec<String> = Vec::new();
    let mut ch: i64 = match channel {
        Value::Int(n) => *n,
        // past the machine's range: out of range either way, clamped below
        Value::BigInt(d) => {
            if d.starts_with('-') {
                i64::MIN
            } else {
                i64::MAX
            }
        }
        _ => DEFAULT_CHANNEL_TOLERANCE,
    };
    if !numeric::is_finite_number(channel) {
        ch = DEFAULT_CHANNEL_TOLERANCE;
        let shown = if let Value::BigInt(d) = channel { d.clone() } else { "nan".to_string() };
        notes.push(format!("a channel tolerance must be a real number, so {shown} was refused and the default used"));
    }
    let mut frac = fraction;
    if !frac.is_finite() {
        notes.push(format!("a pixel fraction must be a real number, so {} was refused and the default used", pystr::float_repr(frac)));
        frac = DEFAULT_PIXEL_FRACTION;
    }
    if !(0..=255).contains(&ch) {
        let shown = match channel {
            Value::Int(n) => n.to_string(),
            Value::BigInt(d) => d.clone(),
            _ => ch.to_string(),
        };
        notes.push(format!("a channel tolerance outside 0-255 cannot mean anything, so {shown} was clamped"));
        ch = ch.clamp(0, 255);
    }
    if !(0.0..=1.0).contains(&frac) {
        notes.push(format!("a pixel fraction outside 0.0-1.0 cannot mean anything, so {} was clamped", pystr::float_repr(frac)));
        frac = frac.clamp(0.0, 1.0);
    }
    (ch, frac, notes.join("; "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_non_finite_or_out_of_range_tolerance_is_refused_or_clamped_and_said() {
        // I-11: finite FIRST. NaN is not "accept everything" and not "accept nothing"
        let (c, f, note) = sane_tolerances(&Value::Int(8), f64::NAN);
        assert_eq!((c, f), (8, DEFAULT_PIXEL_FRACTION));
        assert_eq!(note, "a pixel fraction must be a real number, so nan was refused and the default used");
        let (_, f, note) = sane_tolerances(&Value::Int(8), f64::INFINITY);
        assert_eq!(f, DEFAULT_PIXEL_FRACTION, "an infinite fraction never reads as 'every pixel may differ'");
        assert!(note.contains("inf was refused"), "{note}");
        let (_, f, note) = sane_tolerances(&Value::Int(8), 1.5);
        assert_eq!((f, note.as_str()), (1.0, "a pixel fraction outside 0.0-1.0 cannot mean anything, so 1.5 was clamped"));
        let (_, f, _) = sane_tolerances(&Value::Int(8), -1.0);
        assert_eq!(f, 0.0);
        let (c, _, note) = sane_tolerances(&Value::Int(999), 0.001);
        assert_eq!((c, note.as_str()), (255, "a channel tolerance outside 0-255 cannot mean anything, so 999 was clamped"));
        let (c, _, _) = sane_tolerances(&Value::Int(-1), 0.001);
        assert_eq!(c, 0);
        let (c, _, note) = sane_tolerances(&Value::BigInt("99999999999999999999".to_string()), 0.001);
        assert_eq!((c, note.as_str()), (255, "a channel tolerance outside 0-255 cannot mean anything, so 99999999999999999999 was clamped"));
        let (c, f, note) = sane_tolerances(&Value::Int(8), 0.001);
        assert_eq!((c, f, note.as_str()), (8, 0.001, ""));
    }

    #[test]
    fn the_environment_stamp_compares_every_key_and_a_missing_one_is_a_disagreement() {
        let current = Value::Dict(vec![
            ("iris_version".to_string(), s("0.0.1")),
            ("browser_build".to_string(), s("/b")),
            ("viewport".to_string(), Value::List(vec![Value::Int(1280), Value::Int(800)])),
            ("dpr".to_string(), Value::Int(1)),
            ("swiftshader".to_string(), Value::Bool(true)),
            ("os".to_string(), s("Linux")),
            ("applied".to_string(), s("launch")),
        ]);
        assert!(compare_environment(Some(&current), &current).is_empty());
        // D-13: the version that answered (C-19) is compared between two Rust stamps, and is NOT compared against another implementation's own stamp
        let mut python = current.clone();
        crate::result::set(&mut python, "iris_version", s("0.3.0.dev0"));
        assert!(compare_environment(Some(&python), &current).is_empty(), "another implementation: its version is its own");
        let mut other_build = current.clone();
        crate::result::set(&mut other_build, "iris_version", s("0.0.0"));
        let drift = compare_environment(Some(&other_build), &current);
        assert_eq!(drift.len(), 1, "same implementation: a different version is a different build");
        assert_eq!(drift[0].get("field").and_then(Value::as_str), Some("iris_version"));
        // ...and only that key is let go: a real change still disagrees, and so does a version nobody stated
        let mut moved = python.clone();
        crate::result::set(&mut moved, "dpr", Value::Int(2));
        let drift = compare_environment(Some(&moved), &current);
        assert_eq!(drift.iter().filter_map(|d| d.get("field").and_then(Value::as_str)).collect::<Vec<_>>(), ["dpr"]);
        // a Python stamp records no browser build (`null`): not a disagreement; a Rust stamp's missing or different build still is
        let mut no_build = python.clone();
        crate::result::set(&mut no_build, "browser_build", Value::Null);
        assert!(compare_environment(Some(&no_build), &current).is_empty(), "the Python never records a build");
        let mut other_build_py = python.clone();
        crate::result::set(&mut other_build_py, "browser_build", s("/other/chrome"));
        assert_eq!(compare_environment(Some(&other_build_py), &current).len(), 1, "a build the Python stamped (it cannot) is compared");
        let mut rust_no_build = current.clone();
        crate::result::set(&mut rust_no_build, "browser_build", Value::Null);
        assert_eq!(compare_environment(Some(&rust_no_build), &current).len(), 1, "a Rust stamp with no build is an unmeasured field");
        let mut unversioned = current.clone();
        if let Value::Dict(items) = &mut unversioned {
            items.retain(|(k, _)| k != "iris_version");
        }
        assert_eq!(compare_environment(Some(&unversioned), &current).len(), 1, "no stated version is a missing field, never the other implementation's stamp");
        let mut empty = current.clone();
        crate::result::set(&mut empty, "iris_version", s(""));
        assert_eq!(compare_environment(Some(&empty), &current).len(), 1);
        // a field the baseline never measured is a disagreement, not a pass (1 == 1.0 and True == 1, as Python's `!=` says)
        let mut older = current.clone();
        if let Value::Dict(items) = &mut older {
            items.retain(|(k, _)| k != "swiftshader");
        }
        assert_eq!(compare_environment(Some(&older), &current).len(), 1);
        let mut float = current.clone();
        crate::result::set(&mut float, "dpr", Value::Float(1.0));
        assert!(compare_environment(Some(&float), &current).is_empty(), "1.0 == 1");
        // the legacy rule: no `applied` is `launch`, on either side
        let mut legacy = current.clone();
        if let Value::Dict(items) = &mut legacy {
            items.retain(|(k, _)| k != "applied");
        }
        assert!(compare_environment(Some(&legacy), &current).is_empty());
        assert_eq!(compare_environment(None, &current).len(), 6, "no sidecar environment at all: every measured key disagrees (`device` is absent on both sides, and `applied` reads `launch` on both by the legacy rule)");
    }

    #[test]
    fn only_the_frozen_pythons_own_version_is_the_pythons_and_this_builds_never_is() {
        let stamp = |v: &str| Value::Dict(vec![("iris_version".to_string(), s(v))]);
        assert!(written_by_python(Some(&stamp(PYTHON_IRIS_VERSION))));
        for other in [env!("CARGO_PKG_VERSION"), "0.0.0", "1.0.0", "0.3.0.dev1", "0.3.0", ""] {
            assert!(!written_by_python(Some(&stamp(other))), "{other}");
        }
        assert!(!written_by_python(None), "no stamp at all is nobody's");
        assert!(!written_by_python(Some(&Value::Dict(vec![]))));
        assert_ne!(env!("CARGO_PKG_VERSION"), PYTHON_IRIS_VERSION, "the build's own stamp must never read as the Python's, or its own baselines would skip the version check");
    }

    #[test]
    fn a_baseline_is_stored_under_a_safe_name() {
        assert_eq!(paths_for("/d", "home page/1"), ("/d/home_page_1.png".to_string(), "/d/home_page_1.json".to_string()));
        assert_eq!(paths_for("/d/", "a-b_c.d").0, "/d/a-b_c.d.png");
    }

    #[test]
    fn the_result_carries_every_key_on_every_path() {
        let r = result("recorded", "ok", vec![("name", s("x"))]);
        for k in RESULT_KEYS {
            assert!(r.get(k).is_some(), "{k}");
        }
        assert_eq!(r.get("arm"), Some(&Value::Null), "`recorded` names no arm: it is not a verdict");
        assert_eq!(result("unverified:visual", "x", vec![]).get("arm").and_then(Value::as_str), Some("unverified:visual"));
    }

    /// P8-33 review LOW-3: `os` is what the Python's `platform.system()` gives on the same box, read from the kernel, never a constant.
    #[cfg(unix)]
    #[test]
    fn the_os_of_the_stamp_is_the_kernels_own_name_for_itself() {
        let out = std::process::Command::new("uname").arg("-s").output().expect("uname");
        let said = String::from_utf8(out.stdout).unwrap();
        assert_eq!(system_name().as_deref(), Some(said.trim_end()), "`uname -s` is `os.uname().sysname`, which `platform.system()` returns on a POSIX box");
    }
}
