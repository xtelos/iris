//! `iris/screenplay.py`: the validator (`validate`) and the pacing table (`pacing`) of a screenplay, which is a flow plus the keys a
//! flow has no place for. PURE: no browser, no network, no clock. A malformed document is a refusal with a sentence, never a panic.
//!
//! The order in which a problem is found is part of the answer (`reason` quotes the first six), so every check below sits where the
//! Python's does. `timeline_schema` and `stills` are the one place the bounds on `id`, `ramp` and `still` are decided; their
//! document-side halves are here as private functions.

use iris_session::hostlist;
use iris_verdict::numeric::{hold_problem, is_finite_number};
use iris_verdict::{pystr, Value};

use crate::flow;
use crate::locators;
use crate::pyrepr::{plen, printable, repr_or_big, str_of, str_repr, type_name};
use crate::unicode::{cps_of, string_of};
use crate::waits;

const RECORD_KEYS: &[&str] = &[
    "width", "height", "fps", "humanize", "allow_all_hosts", "allow_hosts", "allow_internal_hosts", "cursor", "seed", "title", "end_card", "card_seconds",
    "bitrate", "high_profile", "color_scheme", "reduced_motion",
];
const STEP_KEYS: &[&str] = &["pace", "dwell", "caption", "zoom", "id", "rect_of", "chapter", "mark", "still", "hidden", "ramp"];
const FLOW_STEP_KEYS: &[&str] = &[
    "kind", "verb", "locator", "value", "fast", "check", "expected", "seconds", "cadence", "to", "at", "answer", "text", "until", "url", "idle_ms", "timeout", "hold",
];
const ZOOM_KEYS: &[&str] = &["on", "factor", "seconds"];
const CAPTION_KEYS: &[&str] = &["text", "place"];
const CAPTION_PLACES: &[&str] = &["top", "bottom", "auto"];
const COLOR_SCHEMES: &[&str] = &["light", "dark"];
const CURSORS: &[&str] = &["arrow", "dot", "ring", "none"];
const ZOOM_CHANGED: &str = "changed";
const CREDENTIAL_TOKENS: &[&str] = &["{{user}}", "{{pass}}"];
const HOLD_VERBS: &[&str] = &["press", "click"];

// `timeline_schema`
const ID_MAX: usize = 64;
const REGION_NAMES_MAX: usize = 8;
const CHAPTER_LABEL_MAX: usize = 80;
const TEXT_MATCHES_MAX: i64 = 50;
const MARKS_PER_STEP_MAX: usize = REGION_NAMES_MAX;
const MARKS_MAX: usize = 64;
const TRACK_SECONDS_MIN: f64 = 0.1;
const TRACK_SECONDS_MAX: f64 = 10.0;
/// `timeline_schema.STILLS_MAX`, the one place the bound is decided (P8-44 F1: `iris-ritual`'s stale-still remover reads it too, so the two cannot drift).
pub const STILLS_MAX: usize = 64;
/// `timeline_schema.STILL_BYTES_MAX`: the bytes one PNG may hold (`stills.PNG_BYTES_MAX` is this).
pub const STILL_BYTES_MAX: u64 = 24 << 20;
const RECT_TEXT_MAX: usize = 200;
const RECT_NTH_MAX: i64 = TEXT_MATCHES_MAX - 1;
const RAMP_DEFAULT_SPEED: &str = "2";
const STILL_SCALES: &[i64] = &[1, 2, 3];

const DEFAULT_PACE: f64 = 1.0;
const DERIVED_DWELL_MIN: f64 = 0.0;
const DERIVED_DWELL_MAX: f64 = 4.0;

/// A bound: the Python's table mixes ints and floats and the sentence prints each as it is (`%s`).
#[derive(Clone, Copy)]
enum Bound {
    I(i64),
    F(f64),
}

impl Bound {
    fn shown(self) -> String {
        match self {
            Bound::I(n) => n.to_string(),
            Bound::F(f) => pystr::float_repr(f),
        }
    }
}

fn bounds(key: &str) -> (Bound, Bound) {
    match key {
        "width" => (Bound::I(16), Bound::I(7680)),
        "height" => (Bound::I(16), Bound::I(4320)),
        "fps" => (Bound::I(1), Bound::I(120)),
        "seed" => (Bound::I(-(1i64 << 53)), Bound::I(1i64 << 53)),
        "pace" => (Bound::F(0.05), Bound::F(20.0)),
        "dwell" => (Bound::F(0.0), Bound::F(60.0)),
        "factor" => (Bound::F(1.0), Bound::F(8.0)),
        "seconds" => (Bound::F(0.0), Bound::F(30.0)),
        "at" => (Bound::F(0.0), Bound::F(4e10)),
        "card_seconds" => (Bound::F(0.0), Bound::F(30.0)),
        _ => (Bound::I(250_000), Bound::I(16_000_000)), // bitrate
    }
}

fn big_f64(d: &str) -> f64 {
    d.parse().unwrap_or(f64::INFINITY)
}

/// `low <= value <= high` for a finite number against a bound, exactly where both are integers.
fn within(value: &Value, low: Bound, high: Bound) -> bool {
    let ge = |b: Bound| -> bool {
        match (value, b) {
            (Value::Int(v), Bound::I(x)) => *v >= x,
            // an integer past the machine's range is far above every bound or far below it
            (Value::BigInt(d), _) => !d.starts_with('-'),
            (Value::Int(v), Bound::F(x)) => (*v as f64) >= x,
            (Value::Float(v), Bound::I(x)) => *v >= x as f64,
            (Value::Float(v), Bound::F(x)) => *v >= x,
            _ => false,
        }
    };
    let le = |b: Bound| -> bool {
        match (value, b) {
            (Value::Int(v), Bound::I(x)) => *v <= x,
            (Value::BigInt(d), _) => d.starts_with('-'),
            (Value::Int(v), Bound::F(x)) => (*v as f64) <= x,
            (Value::Float(v), Bound::I(x)) => *v <= x as f64,
            (Value::Float(v), Bound::F(x)) => *v <= x,
            _ => false,
        }
    };
    ge(low) && le(high)
}

fn check_number(where_: &str, key: &str, value: &Value, problems: &mut Vec<String>) {
    let (low, high) = bounds(key);
    if !is_finite_number(value) {
        problems.push(format!("{where_}: {key} must be a finite number, got {}", repr_or_big(value)));
        return;
    }
    if !within(value, low, high) {
        problems.push(format!("{where_}: {key} must be between {} and {}, got {}", low.shown(), high.shown(), repr_or_big(value)));
    }
}

/// `_ANY_TOKEN.findall(s)`: every `{{...}}` (`\{\{[^}]*\}\}`), left to right and not overlapping.
fn any_tokens(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(at) = s[from..].find("{{") {
        let start = from + at;
        let rest = &s[start + 2..];
        match rest.find('}') {
            Some(close) if rest[close..].starts_with("}}") => {
                let end = start + 2 + close + 2;
                out.push(s[start..end].to_string());
                from = end;
            }
            _ => from = start + 1,
        }
    }
    out
}

fn credentials_in(value: Option<&Value>) -> Vec<&'static str> {
    match value {
        Some(Value::Str(s)) => CREDENTIAL_TOKENS.iter().copied().filter(|t| s.contains(t)).collect(),
        _ => Vec::new(),
    }
}

/// `_walk_strings`: every string inside a nested structure, with a readable path to it.
fn walk_strings(value: &Value, path: &str, out: &mut Vec<(String, String)>) {
    match value {
        Value::Str(s) => out.push((path.to_string(), s.clone())),
        Value::Dict(items) => {
            for (k, inner) in items {
                let sub = if path.is_empty() { k.clone() } else { format!("{path}.{k}") };
                walk_strings(inner, &sub, out);
            }
        }
        Value::List(items) => {
            for (i, inner) in items.iter().enumerate() {
                walk_strings(inner, &format!("{path}[{i}]"), out);
            }
        }
        _ => {}
    }
}

/// `locator_key(loc)`: `(role, name)` as values, or `None` when `loc` is no dict.
fn locator_key(loc: &Value) -> Option<(Value, Value)> {
    let Value::Dict(_) = loc else { return None };
    Some((loc.get("role").cloned().unwrap_or(Value::Null), loc.get("name").cloned().unwrap_or(Value::Null)))
}

fn py_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Int(x), Value::Float(y)) | (Value::Float(y), Value::Int(x)) => (*x as f64) == *y,
        (Value::Bool(x), Value::Int(y)) | (Value::Int(y), Value::Bool(x)) => i64::from(*x) == *y,
        (Value::Bool(x), Value::Float(y)) | (Value::Float(y), Value::Bool(x)) => f64::from(u8::from(*x)) == *y,
        (Value::List(x), Value::List(y)) => x.len() == y.len() && x.iter().zip(y).all(|(p, q)| py_eq(p, q)),
        (Value::Dict(x), Value::Dict(y)) => {
            x.len() == y.len() && x.iter().all(|(k, v)| y.iter().any(|(k2, v2)| k == k2 && py_eq(v, v2)))
        }
        _ => a == b,
    }
}

/// `matches_locator(want, known_locators)`.
pub fn matches_locator(want: &Value, known: &[&Value]) -> bool {
    let Some(key) = locator_key(want) else { return false };
    let want_nth = want.get("nth").filter(|n| !matches!(n, Value::Null));
    for loc in known {
        let Some(k) = locator_key(loc) else { continue };
        if !(py_eq(&k.0, &key.0) && py_eq(&k.1, &key.1)) {
            continue;
        }
        let loc_nth = loc.get("nth").filter(|n| !matches!(n, Value::Null));
        match (want_nth, loc_nth) {
            (None, _) | (_, None) => return true,
            (Some(a), Some(b)) if py_eq(a, b) => return true,
            _ => {}
        }
    }
    false
}

/// `ID_PATTERN.match(s)`: `^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$` (a `$` also matches before one trailing newline).
pub fn id_ok(s: &str) -> bool {
    let body = s.strip_suffix('\n').unwrap_or(s);
    let b = body.as_bytes();
    !b.is_empty()
        && b.len() <= ID_MAX
        && b[0].is_ascii_alphanumeric()
        && b.iter().all(|c| c.is_ascii_alphanumeric() || matches!(*c, b'_' | b'.' | b':' | b'-'))
}

/// `POSITIONAL.match(s)`: `^step-[0-9]+$`.
fn positional(s: &str) -> bool {
    let body = s.strip_suffix('\n').unwrap_or(s);
    body.strip_prefix("step-").is_some_and(|d| !d.is_empty() && d.bytes().all(|c| c.is_ascii_digit()))
}

fn cut(s: &str, n: usize) -> String {
    let cps = cps_of(s);
    string_of(&cps[..cps.len().min(n)])
}

pub fn author_id_problem(value: &Value) -> Option<String> {
    let Value::Str(s) = value else { return Some(format!("id must be text, got {}", repr_or_big(value))) };
    if !id_ok(s) {
        let shown = if plen(s) <= 40 { s.clone() } else { format!("{}...", cut(s, 40)) };
        return Some(format!(
            "id {} is not usable: 1 to {ID_MAX} ASCII letters, digits, `_` `.` `:` `-`, starting with a letter or digit",
            str_repr(&shown)
        ));
    }
    if positional(s) {
        return Some(format!("id {} is reserved for the step's position (`step-<n>`); pick another name", str_repr(s)));
    }
    None
}

fn sorted_extra<'a>(keys: impl Iterator<Item = &'a String>, skip: &str) -> Vec<&'a String> {
    let mut v: Vec<&String> = keys.filter(|k| k.as_str() != skip).collect();
    v.sort_by_key(|k| iris_session::pyprint::sort_key(k));
    v
}

pub fn speed_problem(speed: &Value) -> Option<String> {
    if !is_finite_number(speed) {
        return Some(format!("the speed must be a finite number, got {}", repr_or_big(speed)));
    }
    let n = match speed {
        Value::Int(i) => *i as f64,
        Value::Float(f) => *f,
        Value::BigInt(d) => big_f64(d),
        _ => f64::NAN,
    };
    if !(1.0 < n && n <= 4.0) {
        return Some(format!("the speed must be above 1 and at most 4, got {}", repr_or_big(speed)));
    }
    None
}

fn ramp_ask_problem(value: &Value) -> Option<String> {
    if value == &Value::Bool(true) {
        return None;
    }
    if let Value::Dict(items) = value {
        let extra = sorted_extra(items.iter().map(|(k, _)| k), "speed");
        if !extra.is_empty() {
            let shown: Vec<String> = extra.iter().take(3).map(|k| str_repr(k)).collect();
            return Some(format!("ramp takes only `speed`, not {}", shown.join(", ")));
        }
        let Some(speed) = value.get("speed") else {
            return Some(format!("ramp needs `speed` (or write `ramp: true` for {RAMP_DEFAULT_SPEED}x)"));
        };
        return speed_problem(speed).map(|why| format!("ramp.{why}"));
    }
    Some(format!("ramp must be true or {{speed: N}} with 1 < N <= 4, got {}", repr_or_big(value)))
}

/// `stills.ask(value)`: the scale a step's `still` key asks for, or `None` where it asks for nothing usable.
#[must_use]
pub fn still_ask(value: &Value) -> Option<i64> {
    if value == &Value::Bool(true) {
        return Some(2);
    }
    if let Value::Dict(items) = value {
        let scale = value.get("scale").cloned().unwrap_or(Value::Int(2));
        if let Value::Int(n) = scale {
            if STILL_SCALES.contains(&n) && items.iter().all(|(k, _)| k == "scale") {
                return Some(n);
            }
        }
    }
    None
}

/// `timeline_schema.ramp_ask_speed(value)`: the speed a VALID `ramp` ask names (`true` is 2.0), or `None` for no ask or an invalid one.
#[must_use]
pub fn ramp_ask_speed(value: &Value) -> Option<f64> {
    if ramp_ask_problem(value).is_some() {
        return None;
    }
    if value == &Value::Bool(true) {
        return Some(2.0);
    }
    match value.get("speed") {
        Some(Value::Int(i)) => Some(*i as f64),
        Some(Value::Float(f)) => Some(*f),
        Some(Value::BigInt(d)) => Some(big_f64(d)),
        _ => None,
    }
}

fn still_problem(value: &Value) -> Option<String> {
    if still_ask(value).is_some() {
        return None;
    }
    if let Value::Dict(items) = value {
        let extra = sorted_extra(items.iter().map(|(k, _)| k), "scale");
        if !extra.is_empty() {
            let shown: Vec<String> = extra.iter().take(3).map(|k| str_repr(k)).collect();
            return Some(format!("still takes only `scale`, not {}", shown.join(", ")));
        }
        return Some(format!("still.scale must be one of 1, 2, 3, got {}", repr_or_big(value.get("scale").unwrap_or(&Value::Null))));
    }
    Some(format!("still must be true or {{scale: 1|2|3}}, got {}", repr_or_big(value)))
}

fn truthy_text(v: Option<&Value>) -> bool {
    matches!(v, Some(Value::Str(s)) if !s.is_empty())
}

fn is_real_int(v: &Value) -> bool {
    matches!(v, Value::Int(_) | Value::BigInt(_))
}

fn int_in(v: &Value, low: i64, high: i64) -> bool {
    matches!(v, Value::Int(n) if (low..=high).contains(n))
}

fn check_named_targets(where_: &str, step: &Value, key: &str, limit: usize, allow_track: bool, problems: &mut Vec<String>) {
    let Some(block) = step.get(key) else { return };
    let usable = matches!(block, Value::Dict(d) if !d.is_empty());
    if !usable {
        problems.push(format!("{where_}: {key} must be an object of {{name: locator or {{text}}}}, got {}", repr_or_big(block)));
        return;
    }
    let Value::Dict(entries) = block else { return };
    if entries.len() > limit {
        problems.push(format!("{where_}: {key} names {} regions, the bound is {limit}", entries.len()));
    }
    if !credentials_in(step.get("value")).is_empty() {
        problems.push(format!(
            "{where_}: {key} on a step that types a credential: a sign-in step gets no page read (the shield owns that moment)"
        ));
    }
    let track_note = if allow_track { " and `track`" } else { "" };
    for (name, want) in entries {
        if !id_ok(name) {
            let shown = if plen(name) <= 40 { name.clone() } else { cut(name, 40) };
            problems.push(format!(
                "{where_}: {key} name {} is not usable (1 to {ID_MAX} ASCII letters, digits, `_` `.` `:` `-`)",
                str_repr(&shown)
            ));
            continue;
        }
        let Value::Dict(wants) = want else {
            problems.push(format!("{where_}: {key}.{name} must be a locator or {{text}}, got {}", repr_or_big(want)));
            continue;
        };
        let extra: &[&str] = if allow_track { &["track"] } else { &[] };
        if allow_track {
            if let Some(seconds) = want.get("track") {
                let ok = !matches!(seconds, Value::Bool(_))
                    && is_finite_number(seconds)
                    && {
                        let n = match seconds {
                            Value::Int(i) => *i as f64,
                            Value::Float(f) => *f,
                            Value::BigInt(d) => big_f64(d),
                            _ => f64::NAN,
                        };
                        TRACK_SECONDS_MIN <= n && n <= TRACK_SECONDS_MAX
                    };
                if !ok {
                    problems.push(format!(
                        "{where_}: {key}.{name}.track must be a number of seconds from {} to {}, got {}",
                        pystr::float_repr(TRACK_SECONDS_MIN),
                        pystr::float_repr(TRACK_SECONDS_MAX),
                        repr_or_big(seconds)
                    ));
                }
            }
        }
        if want.get("text").is_some() {
            for (k, _) in wants {
                if !(k == "text" || k == "nth" || extra.contains(&k.as_str())) {
                    problems.push(format!("{where_}: {key}.{name}: a {{text}} range takes `text` and `nth`{track_note}, not {}", str_repr(k)));
                }
            }
            let text = want.get("text");
            let bad_text = match text {
                Some(Value::Str(s)) => crate::pyrepr::is_blank(s) || plen(s) > RECT_TEXT_MAX,
                _ => true,
            };
            if bad_text {
                problems.push(format!("{where_}: {key}.{name}.text must be 1 to {RECT_TEXT_MAX} characters of text"));
            }
            if let Some(nth) = want.get("nth") {
                if !(is_real_int(nth) && int_in(nth, 0, RECT_NTH_MAX)) {
                    problems.push(format!("{where_}: {key}.{name}.nth must be a whole number from 0 to {RECT_NTH_MAX}"));
                }
            }
        } else if !(truthy_text(want.get("role")) && truthy_text(want.get("name"))) {
            problems.push(format!("{where_}: {key}.{name} must be a locator with a role and a name, or {{text}}"));
        } else {
            for (k, _) in wants {
                if !(matches!(k.as_str(), "role" | "name" | "nth") || extra.contains(&k.as_str())) {
                    problems.push(format!("{where_}: {key}.{name}: a locator takes `role`, `name` and `nth`{track_note}, not {}", str_repr(k)));
                }
            }
        }
    }
}

fn check_timeline_keys(where_: &str, index: usize, step: &Value, seen_ids: &mut Vec<(Value, usize)>, problems: &mut Vec<String>) {
    if let Some(id) = step.get("id") {
        if let Some(why) = author_id_problem(id) {
            problems.push(format!("{where_}: {why}"));
        } else if let Some((_, at)) = seen_ids.iter().find(|(v, _)| v == id) {
            problems.push(format!("{where_}: id {} is also step {at}'s, and a consumer looks a step up by it", repr_or_big(id)));
        } else {
            seen_ids.push((id.clone(), index));
        }
    }
    if let Some(label) = step.get("chapter") {
        match label {
            Value::Str(s) if !crate::pyrepr::is_blank(s) => {
                if plen(s) > CHAPTER_LABEL_MAX {
                    problems.push(format!("{where_}: chapter is {} characters, the bound is {CHAPTER_LABEL_MAX}", plen(s)));
                } else {
                    for found in any_tokens(s) {
                        if !CREDENTIAL_TOKENS.contains(&found.as_str()) {
                            problems.push(format!("{where_}: chapter carries {found}, which iris does not substitute"));
                        }
                    }
                }
            }
            other => problems.push(format!("{where_}: chapter must be non-empty text, got {}", repr_or_big(other))),
        }
    }
    check_named_targets(where_, step, "rect_of", REGION_NAMES_MAX, false, problems);
    check_named_targets(where_, step, "mark", MARKS_PER_STEP_MAX, true, problems);
    if let Some(h) = step.get("hidden") {
        if !matches!(h, Value::Bool(_)) {
            problems.push(format!("{where_}: hidden must be true or false, got {}", repr_or_big(h)));
        }
    }
    if let Some(ramp) = step.get("ramp") {
        let kind = step.get("kind");
        if kind != Some(&Value::Str("pause".to_string())) {
            problems.push(format!(
                "{where_}: ramp sits on a pause step only, not on a {} one (a ramp over an action would speed up the app's work, and over a failed step would hide it)",
                kind.map_or_else(|| "None".to_string(), repr_or_big)
            ));
        }
        if let Some(why) = ramp_ask_problem(ramp) {
            problems.push(format!("{where_}: {why}"));
        }
    }
    if let Some(still) = step.get("still") {
        if let Some(why) = still_problem(still) {
            problems.push(format!("{where_}: {why}"));
        }
        if !credentials_in(step.get("value")).is_empty() {
            problems.push(format!(
                "{where_}: still on a step that types a credential: a sign-in step gets no picture of the page (the shield owns that moment)"
            ));
        }
    }
}

fn caption_problems(where_: &str, caption: &Value) -> Vec<String> {
    if let Value::Str(_) = caption {
        return Vec::new();
    }
    let Value::Dict(items) = caption else {
        return vec![format!("{where_}: caption must be text or {{text, place}}, got {}", repr_or_big(caption))];
    };
    let mut found = Vec::new();
    for (k, _) in items {
        if !CAPTION_KEYS.contains(&k.as_str()) {
            found.push(format!("{where_}: caption has unknown key {}; known: {}", str_repr(k), CAPTION_KEYS.join(", ")));
        }
    }
    if !matches!(caption.get("text"), Some(Value::Str(_))) {
        found.push(format!("{where_}: caption.text must be text, got {}", repr_or_big(caption.get("text").unwrap_or(&Value::Null))));
    }
    if let Some(place) = caption.get("place") {
        if !matches!(place, Value::Str(p) if CAPTION_PLACES.contains(&p.as_str())) {
            found.push(format!("{where_}: caption.place must be one of {}, got {}", CAPTION_PLACES.join(", "), repr_or_big(place)));
        }
    }
    found
}

fn result(problems: Vec<String>, notes: Vec<String>) -> Validation {
    if !problems.is_empty() {
        let first: Vec<&str> = problems.iter().take(6).map(String::as_str).collect();
        let reason = format!("{} problem(s): {}", problems.len(), first.join("; "));
        return Validation { valid: false, problems, notes, reason };
    }
    let mut reason = "the screenplay is valid".to_string();
    if !notes.is_empty() {
        let first: Vec<&str> = notes.iter().take(3).map(String::as_str).collect();
        reason.push_str(&format!(" ({} note(s): {})", notes.len(), first.join("; ")));
    }
    Validation { valid: true, problems, notes, reason }
}

/// What `screenplay.validate` answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Validation {
    pub valid: bool,
    pub problems: Vec<String>,
    pub notes: Vec<String>,
    pub reason: String,
}

impl Validation {
    /// The result dict, in the Python's key order: `state`, `problems`, `notes`, `reason`.
    #[must_use]
    pub fn to_value(&self) -> Value {
        Value::Dict(vec![
            ("state".to_string(), Value::Str(if self.valid { "valid" } else { "invalid" }.to_string())),
            ("problems".to_string(), Value::List(self.problems.iter().cloned().map(Value::Str).collect())),
            ("notes".to_string(), Value::List(self.notes.iter().cloned().map(Value::Str).collect())),
            ("reason".to_string(), Value::Str(self.reason.clone())),
        ])
    }
}

fn dict_len(v: Option<&Value>) -> usize {
    match v {
        Some(Value::Dict(d)) => d.len(),
        _ => 0,
    }
}

fn kind_is(step: &Value, word: &str) -> bool {
    matches!(step.get("kind"), Some(Value::Str(k)) if k == word)
}

/// `screenplay.validate(doc)`: check a screenplay without opening anything. Never panics.
#[must_use]
pub fn validate(doc: &Value) -> Validation {
    let mut problems: Vec<String> = Vec::new();
    if !matches!(doc, Value::Dict(_)) {
        return result(vec!["the screenplay is not an object".to_string()], Vec::new());
    }
    let Some(Value::List(steps)) = doc.get("steps") else {
        return result(vec!["the screenplay has no step list".to_string()], Vec::new());
    };
    if let Some(stale) = flow::format_problem(doc) {
        problems.push(stale);
    }
    let head = doc.get("header");
    if let Some(Value::Dict(items)) = head {
        let mut allowed: Vec<&str> = flow::ENVIRONMENT_KEYS.to_vec();
        allowed.push("record");
        allowed.sort_unstable();
        for (key, _) in items {
            if !allowed.contains(&key.as_str()) {
                problems.push(format!("header: unknown key {}; known: {}", str_repr(key), allowed.join(", ")));
            }
        }
    }
    let record = match head {
        Some(h @ Value::Dict(_)) => h.get("record"),
        _ => None,
    };
    if let Some(record) = record.filter(|r| !matches!(r, Value::Null)) {
        match record {
            Value::Dict(items) => validate_record(record, items, &mut problems),
            _ => problems.push("header.record is not an object".to_string()),
        }
    }
    // every locator the flow names, so a zoom can be checked against it
    let known: Vec<&Value> = steps.iter().filter_map(|s| s.get("locator").filter(|l| matches!(l, Value::Dict(_)))).collect();
    let mut notes: Vec<String> = Vec::new();
    let mut seen_ids: Vec<(Value, usize)> = Vec::new();
    let marks_total: usize = steps.iter().map(|st| if matches!(st, Value::Dict(_)) { dict_len(st.get("mark")) } else { 0 }).sum();
    let stills_total = steps.iter().filter(|st| matches!(st, Value::Dict(d) if d.iter().any(|(k, _)| k == "still"))).count();
    if stills_total > STILLS_MAX {
        problems.push(format!(
            "the screenplay asks for {stills_total} stills, the bound is {STILLS_MAX} (each is a PNG held in memory until the film is written)"
        ));
    }
    if marks_total > MARKS_MAX {
        problems.push(format!(
            "the screenplay names {marks_total} marks, the bound is {MARKS_MAX} (each is an observer in the page for the length of its step)"
        ));
    }
    for (i, step) in steps.iter().enumerate() {
        let index = i + 1;
        let where_ = format!("step {index}");
        let Value::Dict(entries) = step else {
            problems.push(format!("{where_} is not an object"));
            continue;
        };
        let kind = step.get("kind");
        let kind_known = matches!(kind, Some(Value::Str(k)) if flow::STEP_KINDS.contains(&k.as_str()));
        if !kind_known {
            problems.push(format!(
                "{where_}: kind {} is not one iris can replay; known: {}",
                kind.map_or_else(|| "None".to_string(), repr_or_big),
                flow::STEP_KINDS.join(", ")
            ));
        }
        if kind_is(step, "dialog") && !matches!(step.get("answer"), Some(Value::Str(a)) if a == "accept" || a == "dismiss") {
            problems.push(format!(
                "{where_}: a dialog step answers `accept` or `dismiss` in `answer`, got {}",
                step.get("answer").map_or_else(|| "None".to_string(), repr_or_big)
            ));
        }
        for (key, _) in entries {
            if !FLOW_STEP_KEYS.contains(&key.as_str()) && !STEP_KEYS.contains(&key.as_str()) {
                problems.push(format!(
                    "{where_}: unknown key {}; a screenplay step may carry {} on top of a flow step",
                    str_repr(key),
                    STEP_KEYS.join(", ")
                ));
            }
        }
        if let Some(hold) = step.get("hold").filter(|h| !matches!(h, Value::Null)) {
            if !kind_is(step, "act") {
                problems.push(format!(
                    "{where_}: hold belongs to an act step (a press or a click), not to a {} step",
                    kind.map_or_else(|| "None".to_string(), str_of)
                ));
            } else {
                let verb = step.get("verb");
                let why = if !matches!(verb, Some(Value::Str(v)) if HOLD_VERBS.contains(&v.as_str())) {
                    let shown = printable(&verb.map_or_else(|| "None".to_string(), str_of), Some(40));
                    Some(format!("hold applies to press (a held key) and click (a long press), not {shown}; nothing was dispatched"))
                } else {
                    hold_problem(hold).map(|w| format!("{w}; nothing was dispatched"))
                };
                if let Some(why) = why {
                    problems.push(format!("{where_}: {why}"));
                }
            }
        }
        if (kind_is(step, "act") || kind_is(step, "check")) && matches!(step.get("locator"), Some(Value::Dict(_))) {
            let loc = step.get("locator").unwrap_or(&Value::Null);
            if let Value::Dict(keys) = loc {
                for (key, _) in keys {
                    if !locators::LOCATOR_KEYS.contains(&key.as_str()) {
                        let shown = if plen(key) <= 40 { key.clone() } else { cut(key, 40) };
                        problems.push(format!("{where_}: locator has unknown key {}; a locator takes {}", str_repr(&shown), locators::LOCATOR_KEYS.join(", ")));
                    }
                }
            }
            if let Some(why) = locators::problem(loc) {
                problems.push(format!("{where_}: locator: {why}"));
            }
        }
        if kind_is(step, "wait") || kind_is(step, "navigate") {
            let outcome = if kind_is(step, "wait") { waits::parse(step, STEP_KEYS) } else { waits::parse_navigate(step, STEP_KEYS) };
            if let Err(why) = outcome {
                problems.push(format!("{where_}: {why}"));
            }
        }
        for key in ["pace", "dwell", "at"] {
            if let Some(v) = step.get(key) {
                check_number(&where_, key, v, &mut problems);
            }
        }
        if let Some(caption) = step.get("caption") {
            problems.extend(caption_problems(&where_, caption));
        }
        for (key, value) in entries {
            if key == "value" || key == "expected" {
                continue;
            }
            let mut found = Vec::new();
            walk_strings(value, key, &mut found);
            for (sub_path, text) in found {
                for token in CREDENTIAL_TOKENS.iter().filter(|t| text.contains(*t)) {
                    problems.push(format!(
                        "{where_}: {sub_path} carries {token}, which iris substitutes only into `value` and `expected`. In a caption it would be DRAWN INTO THE FILM."
                    ));
                }
            }
        }
        let caption_text = match step.get("caption") {
            Some(c @ Value::Dict(_)) => c.get("text"),
            other => other,
        };
        if let Some(Value::Str(text)) = caption_text {
            for found in any_tokens(text) {
                if CREDENTIAL_TOKENS.contains(&found.as_str()) {
                    continue;
                }
                problems.push(format!(
                    "{where_}: caption carries {found}, which iris does not substitute: it would be drawn into the film literally, braces and all"
                ));
            }
        }
        check_timeline_keys(&where_, index, step, &mut seen_ids, &mut problems);
        if let Some(zoom) = step.get("zoom").filter(|z| !matches!(z, Value::Null)) {
            validate_zoom(&where_, index, zoom, steps, &known, &mut problems, &mut notes);
        }
    }
    result(problems, notes)
}

fn validate_zoom(where_: &str, index: usize, zoom: &Value, steps: &[Value], known: &[&Value], problems: &mut Vec<String>, notes: &mut Vec<String>) {
    let Value::Dict(items) = zoom else {
        problems.push(format!("{where_}: zoom is not an object"));
        return;
    };
    for (key, _) in items {
        if !ZOOM_KEYS.contains(&key.as_str()) {
            problems.push(format!("{where_}: zoom has unknown key {}; known: {}", str_repr(key), ZOOM_KEYS.join(", ")));
        }
    }
    for key in ["factor", "seconds"] {
        if let Some(v) = zoom.get(key) {
            check_number(&format!("{where_} zoom"), key, v, problems);
        }
    }
    let on = zoom.get("on").filter(|o| !matches!(o, Value::Null));
    let Some(on) = on else {
        problems.push(format!("{where_}: zoom needs `on`: a locator, or {}", str_repr(ZOOM_CHANGED)));
        return;
    };
    if on == &Value::Str(ZOOM_CHANGED.to_string()) {
        return;
    }
    if locator_key(on).is_none() {
        problems.push(format!("{where_}: zoom.on must be a locator object or {}, got {}", str_repr(ZOOM_CHANGED), repr_or_big(on)));
        return;
    }
    let Value::Dict(keys) = on else { return };
    let named = |role_name: bool| {
        let role = on.get("role").map_or_else(|| "None".to_string(), str_of);
        let name = on.get("name").map_or_else(|| "None".to_string(), repr_or_big);
        let _ = role_name;
        (role, name)
    };
    if keys.iter().any(|(k, _)| !matches!(k.as_str(), "role" | "name" | "nth")) {
        let extra: Vec<String> = keys.iter().filter(|(k, _)| !matches!(k.as_str(), "role" | "name" | "nth")).map(|(k, _)| str_repr(k)).collect();
        problems.push(format!("{where_}: zoom.on is an exact locator (role, name, nth); {} is not supported there", extra.join(", ")));
    } else if !matches_locator(on, known) {
        let (role, name) = named(true);
        problems.push(format!(
            "{where_}: zoom.on names {role} {name}, which no step in this screenplay acts on, so iris would be filming something the recording never touched"
        ));
    } else {
        let earlier: Vec<&Value> =
            steps[..index].iter().filter_map(|st| st.get("locator").filter(|l| matches!(l, Value::Dict(_)))).collect();
        if !matches_locator(on, &earlier) {
            let (role, name) = named(true);
            notes.push(format!(
                "{where_}: zoom.on names {role} {name}, which only a later step acts on, so the take can frame it only if an earlier reading already listed it; a control this step reveals is refused (give it a step of its own first)"
            ));
        }
    }
}

fn validate_record(record: &Value, items: &[(String, Value)], problems: &mut Vec<String>) {
    for (key, _) in items {
        if !RECORD_KEYS.contains(&key.as_str()) {
            problems.push(format!("header.record: unknown key {}; known: {}", str_repr(key), RECORD_KEYS.join(", ")));
        }
    }
    for key in ["width", "height", "fps", "seed", "card_seconds", "bitrate"] {
        if let Some(v) = record.get(key) {
            check_number("header.record", key, v, problems);
        }
    }
    for key in ["title", "end_card"] {
        match record.get(key) {
            Some(Value::Str(s)) => {
                for found in any_tokens(s) {
                    let tail = if CREDENTIAL_TOKENS.contains(&found.as_str()) { ". A credential there would be PUBLISHED." } else { "" };
                    problems.push(format!(
                        "header.record: {key} carries {found}, which iris does not substitute: it would be drawn into the film literally, braces and all{tail}"
                    ));
                }
            }
            Some(other) => problems.push(format!("header.record: {key} must be text, got {}", repr_or_big(other))),
            None => {}
        }
    }
    if let Some(cs) = record.get("color_scheme") {
        if !matches!(cs, Value::Str(s) if COLOR_SCHEMES.contains(&s.as_str())) {
            problems.push(format!("header.record: color_scheme {} is not one iris emulates; known: {}", repr_or_big(cs), COLOR_SCHEMES.join(", ")));
        }
    }
    if let Some(hosts) = record.get("allow_hosts") {
        let internal = record.get("allow_internal_hosts") == Some(&Value::Bool(true));
        if let Err(e) = hostlist::check(hosts, internal, Some(hostlist::MAX_ENTRIES)) {
            problems.push(format!("header.record: allow_hosts: {}", e.0));
        }
    }
    for key in ["humanize", "allow_all_hosts", "allow_internal_hosts", "high_profile", "reduced_motion"] {
        if let Some(v) = record.get(key) {
            if !matches!(v, Value::Bool(_)) {
                problems.push(format!("header.record: {key} must be true or false, got {}", repr_or_big(v)));
            }
        }
    }
    if let Some(c) = record.get("cursor") {
        if !matches!(c, Value::Str(s) if CURSORS.contains(&s.as_str())) {
            problems.push(format!("header.record: cursor {} is not one iris draws; known: {}", repr_or_big(c), CURSORS.join(", ")));
        }
    }
    let _ = type_name(record);
}

// ---------------------------------------------------------------------------------------------------------------------
// pacing
// ---------------------------------------------------------------------------------------------------------------------

/// A number as Python holds it through the arithmetic of `pacing`: an int stays an int until a float meets it.
#[derive(Clone, Copy, Debug)]
enum Num {
    I(i128),
    F(f64),
}

impl Num {
    fn of(v: &Value) -> Option<Num> {
        if !is_finite_number(v) {
            return None;
        }
        match v {
            Value::Int(n) => Some(Num::I(i128::from(*n))),
            Value::BigInt(d) => Some(d.parse::<i128>().map_or_else(|_| Num::F(big_f64(d)), Num::I)),
            Value::Float(f) => Some(Num::F(*f)),
            _ => None,
        }
    }

    fn f(self) -> f64 {
        match self {
            Num::I(n) => n as f64,
            Num::F(f) => f,
        }
    }

    fn to_value(self) -> Value {
        match self {
            Num::I(n) => i64::try_from(n).map_or_else(|_| Value::BigInt(n.to_string()), Value::Int),
            Num::F(f) => Value::Float(f),
        }
    }

    fn gt_zero(self) -> bool {
        self.f() > 0.0
    }
}

fn sub(a: Num, b: Num) -> Num {
    match (a, b) {
        (Num::I(x), Num::I(y)) => x.checked_sub(y).map_or(Num::F(a.f() - b.f()), Num::I),
        _ => Num::F(a.f() - b.f()),
    }
}

/// `round(x, 4)` of a float (half to even on the exact binary value), and of an int (itself).
fn round4(x: Num) -> Num {
    match x {
        Num::I(_) => x,
        Num::F(f) => Num::F(format!("{f:.4}").parse().unwrap_or(f)),
    }
}

fn clamp_f(low: f64, high: f64, v: f64) -> f64 {
    // `min(high, max(low, v))`
    let m = if v > low { v } else { low };
    if m < high { m } else { high }
}

/// `screenplay.pacing(doc)`: per-step pacing and where each number came from.
#[must_use]
pub fn pacing(doc: &Value) -> Vec<Value> {
    let empty = Value::Dict(Vec::new());
    let steps: Vec<&Value> = match doc.get("steps") {
        Some(Value::List(items)) => items.iter().map(|s| if matches!(s, Value::Dict(_)) { s } else { &empty }).collect(),
        // `steps or []` iterates whatever it is: a string by character, a dict by key (a loaded flow never gets here)
        Some(Value::Str(s)) => (0..plen(s)).map(|_| &empty).collect(),
        Some(Value::Dict(d)) => d.iter().map(|_| &empty).collect(),
        _ => Vec::new(),
    };
    struct Row {
        pace: f64,
        pace_source: &'static str,
        dwell: Num,
        dwell_source: &'static str,
        interval: Option<Num>,
    }
    let mut rows: Vec<Row> = Vec::new();
    for step in &steps {
        let (pace, source) = match step.get("pace").and_then(Num::of) {
            Some(p) => (clamp_f(0.05, 20.0, p.f()), "declared"),
            None => (DEFAULT_PACE, "default"),
        };
        rows.push(Row { pace: round4(Num::F(pace)).f(), pace_source: source, dwell: Num::F(0.0), dwell_source: "default", interval: None });
    }
    let mut previous: Option<(Num, usize)> = None;
    for (index, step) in steps.iter().enumerate() {
        let at = step.get("at").and_then(Num::of);
        if let (Some(at), Some((prev_at, prev_idx))) = (at, previous) {
            let gap = sub(at, prev_at);
            if gap.f().is_finite() && gap.gt_zero() {
                let row = &mut rows[prev_idx];
                row.interval = Some(round4(gap));
                if row.dwell_source != "declared" {
                    // `min(4.0, max(0.0, gap))`: `max` keeps the gap (it is above 0), `min` keeps the first on a tie
                    let kept = if gap.f() < DERIVED_DWELL_MAX { gap } else { Num::F(DERIVED_DWELL_MAX) };
                    let _ = DERIVED_DWELL_MIN;
                    row.dwell = round4(kept);
                    row.dwell_source = "recorded";
                }
            }
        }
        if let Some(at) = at {
            previous = Some((at, index));
        }
    }
    for (index, step) in steps.iter().enumerate() {
        if let Some(d) = step.get("dwell").and_then(Num::of) {
            rows[index].dwell = round4(Num::F(clamp_f(0.0, 60.0, d.f())));
            rows[index].dwell_source = "declared";
        }
    }
    rows.into_iter()
        .enumerate()
        .map(|(i, r)| {
            Value::Dict(vec![
                ("n".to_string(), Value::Int(i as i64 + 1)),
                ("pace".to_string(), Value::Float(r.pace)),
                ("pace_source".to_string(), Value::Str(r.pace_source.to_string())),
                ("dwell".to_string(), r.dwell.to_value()),
                ("dwell_source".to_string(), Value::Str(r.dwell_source.to_string())),
                ("interval".to_string(), r.interval.map_or(Value::Null, Num::to_value)),
            ])
        })
        .collect()
}
