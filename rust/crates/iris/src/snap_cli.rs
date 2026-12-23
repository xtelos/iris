//! `iris snap --session SID [--out PATH] [--width PX] [--height PX] [--dpr RATIO]` (P8-33): photograph a session WHERE IT ALREADY IS.
//!
//! **Session-only, deliberately.** A one-shot snap would have to open and navigate first, and then it is `iris shoot` wearing another name. A session dies with the
//! process holding its CDP pipe, so from the CLI there is never a live session to photograph: the answer is the registry's, which is one of two named refusals.
//! The picture itself is taken by the MCP server holding the session (`iris_snap`, P8-40), through the per-call viewport of [`iris_ritual::emulation`], which is built
//! and tested in this row and has no CLI caller.
//!
//! The order is the Python's and is a property: a per-call viewport iris will refuse is `refused:viewport` BEFORE a session is looked up (a caller error, like
//! `_device_of`), then the registry: a session recorded but opened by another process is `refused:not-live-here`, a name nobody recorded is `no-such-session`.

use iris_ritual::emulation::{self, Asked, ViewportAsk};
use iris_verdict::{pystr, Value};

use crate::argparse::Parsed;
use crate::route::Answer;

/// `cli._viewport_value`: the number the text spells, else the text. Never an argparse error: a value iris cannot use is a named `refused:viewport` BEFORE any
/// session is touched, and `nan`, `inf` reach the validator as what they are.
#[must_use]
pub fn viewport_value(text: &str) -> Asked {
    if let Some(digits) = crate::types::py_int_text(text) {
        if let Some(v) = Value::int_from_decimal(&digits) {
            return Asked::Number(v);
        }
    }
    match pystr::float_from_str(text) {
        Some(f) => Asked::Number(Value::Float(f)),
        None => Asked::Text(text.to_string()),
    }
}

/// `cli._viewport_of(args, dpr=)`: the per-call viewport a verb was given, or the sentence it is refused with. `dpr: false` leaves the ratio out: a one-shot
/// baseline's `--dpr` is the LAUNCH ratio, not an override.
///
/// # Errors
/// The first value `emulation::check_viewport` refuses.
pub fn viewport_of(parsed: &Parsed, dpr: bool) -> Result<ViewportAsk, String> {
    let get = |flag: &str| parsed.value(flag).map(viewport_value);
    emulation::check_viewport(get("--width").as_ref(), get("--height").as_ref(), if dpr { get("--dpr") } else { None }.as_ref(), None)
}

/// `session.read()["sessions"]`: is this name recorded in the registry? `Err` is a location the reaper cannot compute.
pub(crate) fn recorded(sid: &str) -> Result<bool, String> {
    recorded_row(sid).map(|r| r.is_some())
}

/// The listing row of the record this name has, or `None` when nobody recorded it: what a refusal that reports the RECORD's policy (`blackhole`, `isolation`)
/// reads it from. `Err` is a location the reaper cannot compute.
pub(crate) fn recorded_row(sid: &str) -> Result<Option<Value>, String> {
    let viewed = crate::doctor::here(|w| crate::doctor::entry(w, true)?.ok_or_else(|| "iris: no state location".to_string()));
    let view = viewed?;
    Ok(view.rows.into_iter().find(|r| r.get("session").and_then(Value::as_str) == Some(sid)))
}

/// `SNAP_KEYS`: every key a snap result carries, on EVERY path.
const SNAP_KEYS: [&str; 9] = ["state", "arm", "session", "url", "reason", "out", "bytes", "blackhole", "isolation"];

/// `cli._snap_res(state, sid, url, reason, **extra)`: every key of [`SNAP_KEYS`] on every path, the extras laid over them in the order given, then the arm.
pub(crate) fn snap_res_full(state: &str, sid: Value, url: Value, reason: Option<&str>, extra: Vec<(&str, Value)>) -> Value {
    let mut out: Vec<(String, Value)> = SNAP_KEYS.iter().map(|k| ((*k).to_string(), Value::Null)).collect();
    let mut put = |k: &str, v: Value| match out.iter_mut().find(|(key, _)| key == k) {
        Some(slot) => slot.1 = v,
        None => out.push((k.to_string(), v)),
    };
    put("state", Value::Str(state.to_string()));
    put("session", sid);
    put("url", url);
    put("reason", reason.map_or(Value::Null, |r| Value::Str(r.to_string())));
    for (k, v) in extra {
        put(k, v);
    }
    let mut value = Value::Dict(out);
    iris_verdict::arms::stamp(&mut value);
    value
}

fn snap_res(state: &str, sid: &str, reason: &str) -> Value {
    let mut out: Vec<(String, Value)> = SNAP_KEYS.iter().map(|k| ((*k).to_string(), Value::Null)).collect();
    for (k, v) in [("state", Value::Str(state.to_string())), ("session", Value::Str(crate::types::typed(sid))), ("reason", Value::Str(reason.to_string()))] {
        if let Some(slot) = out.iter_mut().find(|(key, _)| key == k) {
            slot.1 = v;
        }
    }
    let mut value = Value::Dict(out);
    iris_verdict::arms::stamp(&mut value);
    value
}

/// Answer `iris snap` from this process: there is no live session here to photograph, whatever the registry says.
#[must_use]
pub fn answer(parsed: &Parsed) -> Answer {
    crate::verbs::reap();
    let as_json = parsed.flags.contains(&"--json");
    let Some(sid) = parsed.value("--session") else { return Answer { stdout: String::new(), stderr: "iris: snap: no session\n".to_string(), code: 70 } };
    let emit = |res: Value| Answer { stdout: crate::doctor::render_flat(res, as_json), stderr: String::new(), code: 1 };
    if let Err(bad) = viewport_of(parsed, true) {
        // A CALLER ERROR, refused before a session is looked up
        return emit(snap_res("refused:viewport", sid, &bad));
    }
    let known = match recorded(sid) {
        Ok(k) => k,
        Err(message) => return Answer { stdout: String::new(), stderr: format!("{message}\n"), code: 1 },
    };
    if known {
        emit(snap_res(
            "refused:not-live-here",
            sid,
            &format!(
                "session {} is recorded but was opened by another process, and a session cannot be photographed from outside the process holding its CDP pipe. Snap it from there (iris_snap over MCP).",
                pystr::str_repr(sid)
            ),
        ))
    } else {
        emit(snap_res("no-such-session", sid, &format!("iris has no record of a session {}", pystr::str_repr(sid))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_viewport_value_is_the_number_it_spells_else_the_text() {
        assert_eq!(viewport_value("390"), Asked::Number(Value::Int(390)));
        assert_eq!(viewport_value(" 390 "), Asked::Number(Value::Int(390)));
        assert_eq!(viewport_value("2.5"), Asked::Number(Value::Float(2.5)));
        assert_eq!(viewport_value("wide"), Asked::Text("wide".to_string()));
        assert_eq!(viewport_value("99999999999999999999"), Asked::Number(Value::BigInt("99999999999999999999".to_string())));
        assert!(matches!(viewport_value("nan"), Asked::Number(Value::Float(f)) if f.is_nan()));
        assert!(matches!(viewport_value("-inf"), Asked::Number(Value::Float(f)) if f == f64::NEG_INFINITY));
    }

    #[test]
    fn every_snap_result_carries_every_key() {
        let r = snap_res("no-such-session", "s1", "x");
        for k in SNAP_KEYS {
            assert!(r.get(k).is_some(), "{k}");
        }
        assert_eq!(r.get("arm").and_then(Value::as_str), Some("no-such-session"));
    }
}
