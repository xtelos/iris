//! The document half of `iris/flow.py`: the format numbers a reader accepts (1 to 5), the rule that a document's number must cover what
//! it holds, the step kinds, and `load`, which reads a flow off disk with the refusal sentences of the frozen Python.
//!
//! It parses and validates only. Replaying a flow against a page is `flow.run`, which needs a browser and is not here (SPEC C-25).

use std::ffi::CString;
use std::fs::File;
use std::io::Read;

use iris_os::files;
use iris_os::path::{is_absolute, join_relative, leads_above, normalize};
use iris_verdict::pystr;
use iris_verdict::Value;

use crate::pyjson::{self, LoadError};
use crate::pyrepr::{printable, repr_or_big, str_repr};

/// `FORMAT_VERSION`: what `save` writes unless a step needs more.
pub const FORMAT_VERSION: i64 = 3;
/// `LOOSE_FORMAT`: the first format that holds a loose locator (a name mode, a role list).
pub const LOOSE_FORMAT: i64 = 4;
/// `HOLD_FORMAT`: the first format that holds a held step.
pub const HOLD_FORMAT: i64 = 5;
/// `READABLE_VERSIONS`.
pub const READABLE_VERSIONS: &[i64] = &[1, 2, 3, 4, 5];
/// `STEP_KINDS`.
pub const STEP_KINDS: &[&str] = &["act", "check", "pause", "dialog", "wait", "navigate"];
/// `ENVIRONMENT_KEYS`.
pub const ENVIRONMENT_KEYS: &[&str] = &["iris_version", "browser_build", "profile", "route", "viewport", "dpr", "network_policy", "swiftshader", "device"];
/// `emulation.DEVICE_NAMES`, in the table's order (the sentence lists them so).
pub const DEVICE_NAMES: &[&str] = &["iphone-se", "iphone-15", "pixel-8", "ipad-mini"];
/// `MAX_FLOW_BYTES`.
pub const MAX_FLOW_BYTES: usize = 16 * 1024 * 1024;

/// `needs_format(steps)`: the lowest format number that can hold `steps`.
#[must_use]
pub fn needs_format(steps: Option<&Value>) -> i64 {
    let Some(Value::List(steps)) = steps else { return FORMAT_VERSION };
    for step in steps {
        if let Value::Dict(_) = step {
            if step.get("hold").is_some_and(|h| !matches!(h, Value::Null)) {
                return HOLD_FORMAT;
            }
        }
    }
    for step in steps {
        if let Some(loc @ Value::Dict(_)) = step.get("locator") {
            if loc.get("name_mode").is_some() || matches!(loc.get("role"), Some(Value::List(_))) {
                return LOOSE_FORMAT;
            }
        }
    }
    FORMAT_VERSION
}

/// `format_problem(doc)`: why this document's format number is lower than its steps need, or `None`.
#[must_use]
pub fn format_problem(doc: &Value) -> Option<String> {
    let Value::Dict(_) = doc else { return None };
    let version = doc.get("format")?;
    let (shown, lower_than) = match version {
        Value::Int(n) => (n.to_string(), Box::new(move |need: i64| *n < need) as Box<dyn Fn(i64) -> bool>),
        Value::BigInt(d) => {
            let negative = d.starts_with('-');
            (d.clone(), Box::new(move |_| negative) as Box<dyn Fn(i64) -> bool>)
        }
        _ => return None,
    };
    let need = needs_format(doc.get("steps"));
    if need == HOLD_FORMAT && lower_than(need) {
        return Some(format!(
            "the document is format {shown} and holds a step with a hold, which needs format {need}: an older iris reads format {shown} and would replay that step as a plain press or click, with nothing held (re-save it, or set \"format\": {need})"
        ));
    }
    if need == LOOSE_FORMAT && lower_than(need) {
        return Some(format!(
            "the document is format {shown} and holds a step with a name mode or a role list, which needs format {need}: an older iris reads format {shown} and would replay that step as an exact locator (re-save it, or set \"format\": {need})"
        ));
    }
    None
}

/// `version in READABLE_VERSIONS`: Python's `==`, so `true` is 1 and `3.0` is 3.
fn readable(version: Option<&Value>) -> bool {
    match version {
        Some(Value::Bool(true)) => true,
        Some(Value::Int(n)) => READABLE_VERSIONS.contains(n),
        Some(Value::Float(f)) => READABLE_VERSIONS.iter().any(|&v| (v as f64) == *f),
        _ => false,
    }
}

/// `str(OSError)` for a failure on `path`: `[Errno 2] No such file or directory: '/x'`.
fn os_error(err: &std::io::Error, path: &str) -> String {
    let n = err.raw_os_error().unwrap_or(0);
    format!("[Errno {n}] {}: {}", files::strerror(n), str_repr(path))
}

/// The refusal text of `flow.load(path)` (a `ValueError`'s message), or the document.
pub fn load(path: &str) -> Result<Value, String> {
    let wrap = |inner: String| format!("could not read a flow at {path}: {inner}");
    if CString::new(path).is_err() {
        return Err(wrap("embedded null byte".to_string()));
    }
    let mut body = Vec::new();
    let meta = std::fs::metadata(path).map_err(|e| wrap(os_error(&e, path)))?;
    if !meta.file_type().is_file() {
        return Err(wrap(format!("{path} is not a regular file")));
    }
    let file = File::open(path).map_err(|e| wrap(os_error(&e, path)))?;
    file.take(MAX_FLOW_BYTES as u64 + 1).read_to_end(&mut body).map_err(|e| wrap(os_error(&e, path)))?;
    if body.len() > MAX_FLOW_BYTES {
        return Err(wrap(format!("it is larger than the {MAX_FLOW_BYTES} bytes a flow may be")));
    }
    let doc = match pyjson::loads(&body) {
        Ok(v) => v,
        Err(LoadError::Recursion) => return Err(wrap("it nests deeper than iris can decode".to_string())),
        Err(LoadError::Message(m)) => return Err(wrap(m)),
    };
    let Value::Dict(_) = doc else { return Err(format!("{path} is not a flow file")) };
    let version = doc.get("format");
    if !readable(version) {
        let shown = version.map_or_else(|| "None".to_string(), repr_or_big);
        return Err(format!(
            "{path} is format {shown} and this iris reads format(s) {}; it will not guess at the difference",
            READABLE_VERSIONS.iter().map(i64::to_string).collect::<Vec<_>>().join(", ")
        ));
    }
    if !matches!(doc.get("steps"), Some(Value::List(_))) {
        return Err(format!("{path} has no step list"));
    }
    if let Some(head @ Value::Dict(_)) = doc.get("header") {
        if let Some(device) = head.get("device") {
            if !matches!(device, Value::Null) {
                let ok = matches!(device, Value::Str(n) if DEVICE_NAMES.contains(&n.as_str()));
                if !ok {
                    let shown = crate::pyrepr::repr(device).unwrap_or_default();
                    return Err(format!(
                        "{path} has a header device must be one of {}, got {}",
                        DEVICE_NAMES.join(", "),
                        printable(&shown, Some(40))
                    ));
                }
            }
        }
    }
    Ok(doc)
}

/// Where flows are looked for: the config directory first, then (conformance builds only) the checkout's `flows/`.
///
/// `checkout` is `None` in a shipped build: the binary reads nothing from a checkout and ships no flow of its own (owner's ruling, 2026-12-18: a flow comes only from the
/// user's flows directory), so a name nowhere resolves to the config path (where it is then reported as unreadable), exactly as the frozen resolution does when no root has
/// the name. The working directory is never a root (a planted `./flows/evil.json` would validate). A conformance build still names the checkout's `flows/` so the recorded
/// cases keep their second root.
#[derive(Clone, Debug, Default)]
pub struct FlowRoots {
    pub config: String,
    pub checkout: Option<String>,
}

/// Why a flow name did not resolve to a path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PathError {
    /// `paths.flow_path`'s own `ValueError` (a name that climbs out of the flows directory).
    Refused(String),
}

/// `paths.flow_path(name)`: the path a recorded flow's name resolves to, or why it does not.
pub fn flow_path(name: &str, roots: &FlowRoots) -> Result<String, PathError> {
    if is_absolute(name) {
        return Ok(name.to_string());
    }
    let rel = normalize(name);
    if leads_above(&rel) || is_absolute(&rel) {
        return Err(PathError::Refused(format!(
            "login flow {} resolves outside the flows directory; iris will not replay a file from outside it against a live app",
            str_repr(name)
        )));
    }
    let in_config = join_relative(&roots.config, &rel);
    if std::path::Path::new(&in_config).exists() {
        return Ok(in_config);
    }
    if let Some(checkout) = &roots.checkout {
        let in_checkout = join_relative(checkout, &rel);
        if std::path::Path::new(&in_checkout).exists() {
            return Ok(in_checkout);
        }
    }
    Ok(in_config)
}

/// `str.strip` of the Python's whitespace, for the callers that read it.
#[must_use]
pub fn py_strip(s: &str) -> &str {
    s.trim_matches(pystr::is_space)
}

/// `flow.CREDENTIAL_STATE`: a step that carries a sign-in placeholder, or types into a credential field, is refused by this state.
pub const CREDENTIAL_STATE: &str = "refused:credential-step";

/// `flow._PLACEHOLDER.search(text)`: the leftmost `{{user}}` or `{{pass}}` in `text`.
fn placeholder_in(text: &str) -> Option<&'static str> {
    let user = text.find("{{user}}");
    let pass = text.find("{{pass}}");
    match (user, pass) {
        (Some(u), Some(p)) => Some(if u <= p { "{{user}}" } else { "{{pass}}" }),
        (Some(_), None) => Some("{{user}}"),
        (None, Some(_)) => Some("{{pass}}"),
        (None, None) => None,
    }
}

/// The sign-in placeholder a value holds anywhere in it (a string, or a string, key or item inside a list or dict), or `None`.
#[must_use]
pub fn placeholder_anywhere(v: &Value) -> Option<&'static str> {
    match v {
        Value::Str(s) => placeholder_in(s),
        Value::List(l) => l.iter().find_map(placeholder_anywhere),
        Value::Dict(d) => d.iter().find_map(|(k, v)| placeholder_in(k).or_else(|| placeholder_anywhere(v))),
        _ => None,
    }
}

/// Whether the regular file at `path` is a flow that carries a sign-in placeholder in a step, read as [`load`] reads one. A file that does not parse as a flow is judged by its
/// bytes. Nothing there, or something that is not a regular file, is `false` (the write door judges those).
///
/// # Errors
/// The file exists and could not be read whole, so it cannot be called either.
pub fn carries_placeholder(path: &str) -> Result<bool, String> {
    let Ok(meta) = std::fs::symlink_metadata(path) else { return Ok(false) };
    if !meta.file_type().is_file() {
        return Ok(false);
    }
    let mut body = Vec::new();
    let file = files::open_read_no_follow(path).map_err(|e| os_error(&e, path))?;
    file.take(MAX_FLOW_BYTES as u64 + 1).read_to_end(&mut body).map_err(|e| os_error(&e, path))?;
    if body.len() > MAX_FLOW_BYTES {
        return Err(format!("it is larger than the {MAX_FLOW_BYTES} bytes a flow may be"));
    }
    if let Ok(doc) = pyjson::loads(&body) {
        if let Some(steps @ Value::List(_)) = doc.get("steps") {
            return Ok(placeholder_anywhere(steps).is_some());
        }
    }
    let raw = String::from_utf8_lossy(&body);
    Ok(placeholder_in(&raw).is_some())
}

/// `flow.unsubstituted(doc)`: the steps still carrying a `{{token}}`, as `(n, verb, token)` triples, `n` from 1. THE FIELDS ARE `value`, `expected` and `url` (and `text` of a `wait` or a `dialog`): `substitute` fills in
/// `value` only, so a check recorded with `expected: "{{user}}"` would assert the literal placeholder; a url and a wait's text are never substituted either. The verb is the step's `verb`, else
/// its `check`, else its `kind`, as the Python's `or` chain reads it (a falsy word falls through).
#[must_use]
pub fn unsubstituted(doc: &Value) -> Vec<(usize, Value, &'static str)> {
    let Some(Value::List(steps)) = doc.get("steps") else { return Vec::new() };
    let truthy = |v: Option<&Value>| match v {
        Some(Value::Null) | None => false,
        Some(Value::Str(s)) => !s.is_empty(),
        Some(Value::Bool(b)) => *b,
        Some(Value::Int(n)) => *n != 0,
        Some(Value::Float(f)) => *f != 0.0,
        Some(Value::List(l)) => !l.is_empty(),
        Some(Value::Dict(d)) => !d.is_empty(),
        Some(Value::BigInt(_)) => true,
    };
    let mut out = Vec::new();
    for (i, step) in steps.iter().enumerate() {
        // a wait's text and a dialog's (a prompt is typed into) are sent as they stand
        let has_text = matches!(step.get("kind"), Some(Value::Str(k)) if k == "wait" || k == "dialog");
        let fields: &[&str] = if has_text { &["value", "expected", "url", "text"] } else { &["value", "expected", "url"] };
        for field in fields {
            let Some(Value::Str(text)) = step.get(field) else { continue };
            if let Some(found) = placeholder_in(text) {
                let word = ["verb", "check", "kind"].iter().find_map(|k| step.get(k).filter(|v| truthy(Some(v)))).cloned().unwrap_or(Value::Null);
                out.push((i + 1, word, found));
            }
        }
    }
    out
}
