//! `iris/localprofiles.py` (P6-29): the profile files a box declares in `~/.config/iris/profiles/<name>.json`, read and judged, and
//! the block `iris doctor` prints about them. Reading only: the writing half (`iris learn --write`: `check_write`, `write`, `document_of`, `dump`) is
//! `iris/src/profile_file.rs` (P8-43), over this module's `parse` and `read`.
//!
//! A FILE IS THE PROFILE OF ITS NAME, whole (iris ships none, so there is nothing for it to merge with). A file is data: a closed set of keys, each refused by
//! name when it would be something iris executes or enters (`start`), says where an app is served (`host`, `remote`), is a login
//! (`login`) or a sandbox. Nothing is compiled in (iris ships no profile), so a file is the only profile of its name, and a remote one is a format 2 file under the guard
//! (below): no single edit turns it into a local one. Each file is opened `O_NOFOLLOW | O_NONBLOCK` and judged on the DESCRIPTOR: a regular file, owned by this
//! user, not writable by group or others, at most 64 KiB; at most 64 files are read; an invalid one is skipped and LISTED with its
//! reason, never half-loaded.
//!
//! The messages are the frozen Python's, word for word: they are what `doctor` prints and what the cases compare. Two places differ: `hostlist`'s non-ASCII
//! names (see that module), and the tails of the three sentences a format 1 file earns for `start`, `host` and `login` (`EXEC`, `WHERE`, `LOGIN`), which named
//! `profiles.py` and `servers._REMOTE_REPOS` (neither exists any more) and now name the format 2 file and its guard.
//!
//! **THE APP POWER (format 2).** `app` says that this name is not served at a port: it is a desktop (Electron) app iris LAUNCHES itself, on the debugging pipe, into a
//! throwaway instance (`iris_ritual::app`). It names the program iris runs, so it is guarded like the other powers; it can only come from a file, never from a call. An
//! app profile is kept in [`Table::apps`], apart from `profiles`, so the one verb that launches it (`iris verify`) asks for it by name and every other verb finds nothing.
//!
//! **THE THREE SERVED POWERS (format 2, 2026-12-18).** A file that says `"format": 2` AND carries at least one of the keys below (a format 2 file with none is refused with the
//! old sentence, "reads format 1 only", so no recorded refusal moved) may carry `start` (the shell command that brings the app's dev server up), a
//! remote `host` (with `scheme`, and the explicit marker `"remote": true`) and a `login` (the route, the recorded flow's NAME and the credential KEY: only
//! names, the secret stays in `credentials.json`). A format 1 file carrying any of them is refused with the same sentence as ever. A file that uses a power
//! is judged by [`crate::guard`] on top of the file-level checks every file passes: owner, mode, real path, the directory's own owner and mode. A file that
//! fails is REFUSED WHOLE, never loaded with the power dropped. A remote file can never `start` (a pid names a process on THIS box), and its remoteness is
//! two-sourced in the file: a non-loopback `host` AND `"remote": true`, each refused without the other, so no single edit turns a remote file into a local one.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::Path;

use iris_os::errno::{self, Errno};
use iris_os::{account, files};
use iris_os::path::{self, normalize};
use iris_verdict::numeric::{is_finite_number, py_repr};
use iris_verdict::pystr;
use iris_verdict::Value;

use crate::hostlist;
use crate::pyjson::{self, JsonError};
use crate::shipped;

pub const STATE: &str = "refused:profile-invalid";
/// The format of a file that uses no power (and the one `iris learn --write` writes).
pub const FORMAT: i64 = 1;
/// The format a file must say to use `start`, a remote `host` or `login`.
pub const FORMAT_POWERS: i64 = 2;
/// The keys only a format 2 file may carry: each one is a POWER and is judged by the guard.
pub const POWER_KEYS: &[&str] = &["start", "host", "scheme", "remote", "login", "app"];
/// The keys an `app` profile cannot carry: each is about a served URL, a second load of it or a tab iris makes, none of which an app has here.
pub const NOT_FOR_APPS: &[&str] = &["port", "start", "host", "scheme", "remote", "login", "canvas_routes", "recur", "contrast", "a11y", "aliases", "states"];
/// How long an app may take to open its window and meet `ready`: the default and the ceiling (a first run under load is slow).
pub const APP_READY_TIMEOUT: f64 = 90.0;
pub const APP_MAX_READY_TIMEOUT: f64 = 180.0;
pub const MAX_APP_PATH: usize = 1024;
pub const MAX_ISOLATE: usize = 16;
/// Schemes an app origin may never use: the web's and the browser's own, which other doors of iris judge.
const NOT_AN_APP_SCHEME: &[&str] = &["http", "https", "ws", "wss", "ftp", "file", "data", "blob", "javascript", "about", "filesystem", "view-source", "chrome", "chrome-error", "chrome-untrusted", "chrome-extension", "devtools"];
/// Variables iris sets itself for an instance, so a profile cannot point them anywhere with `isolate`.
const RESERVED_ENV: &[&str] = &["PATH", "BROWSER", "HOME", "USER", "LOGNAME", "SHELL", "LANG", "DISPLAY", "XAUTHORITY", "TMPDIR", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"];
pub const MAX_START: usize = 512;
pub const MAX_HOST: usize = 253;
pub const MAX_CRED: usize = 64;
pub const MAX_BYTES: usize = 64 * 1024;
pub const MAX_FILES: usize = 64;
pub const MAX_ROUTES: usize = 64;
pub const MAX_ROUTE_LENGTH: usize = 256;
pub const MAX_OPTIONAL_REQUESTS: usize = 32;
pub const MAX_OPTIONAL_LENGTH: usize = 512;
pub const MAX_ALIAS_GROUPS: usize = 16;
pub const MAX_ALIAS_ROUTES: usize = 16;
pub const MAX_STATES: usize = 16;
pub const MAX_READY_ROUTES: usize = 64;
pub const MAX_SETTLE: f64 = 60.0;
pub const MAX_READY_TIMEOUT: f64 = 30.0;
pub const MAX_LISTED: usize = 4096;
/// The `note` of a table whose profiles directory is a symlink to nothing (state `unreadable`, never `absent`).
pub const DANGLING_LINK: &str = "is a link that points nowhere";

pub const DATA_KEYS: &[&str] = &[
    "format", "name", "port", "routes", "canvas_routes", "settle", "recur", "scrolls_horizontally", "contrast", "a11y", "stay",
    "optional_requests", "allow_hosts", "aliases", "states", "ready", "ready_by_route", "ready_timeout",
];
const REQUIRED_KEYS: &[&str] = &["format", "name", "port"];
const BOOL_KEYS: &[&str] = &["recur", "scrolls_horizontally", "contrast", "a11y", "stay"];

const EXEC: &str = "it would be a program or a place iris runs or enters: a profile file is data, so a `start` command needs a format 2 file (`format: 2`) in a guarded profiles directory (yours, and not writable by group or others)";
const WHERE: &str = "a format 1 profile file is always local (localhost, http) and cannot say where an app is served or that it is remote: a remote profile needs a format 2 file with `remote: true` and a `host` that is not this box (with its `scheme`), in a guarded profiles directory (yours, and not writable by group or others)";
const LOGIN: &str = "a credential KEY would be typed into whatever page the file's port serves: a file never carries a secret or a user name, and a login is the `login` power of a format 2 file (the route, the NAME of a recorded flow and the credential KEY kept in credentials.json, with `scheme: https`) in a guarded profiles directory";
const APP: &str = "it is a program iris launches: a desktop app needs a format 2 file (`format: 2`) with `app` in a guarded profiles directory (yours, and not writable by group or others)";
const SANDBOX: &str = "a sandbox is declared in sandboxes.json behind a pinned certificate key, never here";

/// `REFUSED_KEYS`: the reason a key is refused by name.
fn refused_key(key: &str) -> Option<&'static str> {
    const E: &[&str] = &[
        "start", "cmd", "command", "exec", "execute", "script", "shell", "run", "args", "argv", "env", "environ", "cwd", "workdir", "repo",
        "repo_path", "path", "dir", "directory", "root", "launch", "serve", "up", "down", "stop", "binary", "program", "entry", "entrypoint",
    ];
    const W: &[&str] = &["host", "hostname", "hosts", "remote", "local", "scheme", "protocol", "url", "origin", "base_url", "address", "connect", "ip"];
    const L: &[&str] = &["login", "cred", "creds", "credential", "credentials", "password", "passwd", "pass", "user", "username", "token", "secret", "auth"];
    const S: &[&str] = &["sandbox", "sandboxes", "base", "ca_file", "spki"];
    if key == "app" {
        Some(APP)
    } else if E.contains(&key) {
        Some(EXEC)
    } else if W.contains(&key) {
        Some(WHERE)
    } else if L.contains(&key) {
        Some(LOGIN)
    } else if S.contains(&key) {
        Some(SANDBOX)
    } else {
        None
    }
}

/// A document that is not a profile this iris will load: the field (`None` for the file as a whole) and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invalid {
    pub key: Option<String>,
    pub why: String,
}

type R<T> = Result<T, Invalid>;

fn refuse<T>(key: Option<&str>, why: impl Into<String>) -> R<T> {
    Err(Invalid { key: key.map(str::to_string), why: why.into() })
}

/// `_NAME`: `[A-Za-z0-9][A-Za-z0-9_-]{0,31}\Z`.
#[must_use]
pub fn name_ok(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty() && b.len() <= 32 && b[0].is_ascii_alphanumeric() && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'-')
}

fn state_name_ok(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty() && b.len() <= 64 && b[0].is_ascii_alphanumeric() && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'-')
}

fn flow_name_ok(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty() && b.len() <= 200 && b[0].is_ascii_alphanumeric() && b.iter().all(|c| c.is_ascii_alphanumeric() || matches!(*c, b'_' | b'.' | b'/' | b'-'))
}

/// `_kind`.
fn kind(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "a boolean",
        Value::Int(_) | Value::BigInt(_) | Value::Float(_) => "a number",
        Value::Str(_) => "a string",
        Value::List(_) => "a list",
        Value::Dict(_) => "an object",
    }
}

/// Python's `type(x).__name__`.
fn type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "NoneType",
        Value::Bool(_) => "bool",
        Value::Int(_) | Value::BigInt(_) => "int",
        Value::Float(_) => "float",
        Value::Str(_) => "str",
        Value::List(_) => "list",
        Value::Dict(_) => "dict",
    }
}

/// `repr(value)` of anything.
fn repr(v: &Value) -> String {
    py_repr(v).unwrap_or_else(|| "<too large to print>".to_string())
}

/// `_q`: a value from a file, quoted for a sentence: escaped, bounded.
fn q(value: &Value, limit: usize) -> String {
    let shown = match value {
        Value::Str(s) => s.clone(),
        other => repr(other),
    };
    pystr::str_repr(crate::pyprint::printable(&shown, Some(limit)).as_str())
}

fn qs(value: &str, limit: usize) -> String {
    q(&Value::Str(value.to_string()), limit)
}

fn text_item(key: &str, value: &Value, limit: usize, what: &str) -> R<String> {
    let Value::Str(s) = value else {
        return refuse(Some(key), format!("{what} must be text, got {}", kind(value)));
    };
    let n = pystr::len(s);
    if n == 0 || n > limit {
        return refuse(Some(key), format!("{what} must be 1 to {limit} characters, got {n}"));
    }
    if crate::pyprint::printable(s, None).as_str() != s {
        return refuse(Some(key), format!("{what} holds a control, bidi or non-printable character"));
    }
    Ok(s.clone())
}

fn list<'a>(doc: &'a [(String, Value)], key: &str, limit: usize) -> R<&'a [Value]> {
    match doc.iter().find(|(k, _)| k == key) {
        None => Ok(&[]),
        Some((_, Value::List(items))) => {
            if items.len() > limit {
                refuse(Some(key), format!("holds {} entries, at most {limit} are read", items.len()))
            } else {
                Ok(items)
            }
        }
        Some((_, other)) => refuse(Some(key), format!("must be a list, got {}", kind(other))),
    }
}

fn route(key: &str, value: &Value) -> R<String> {
    let s = text_item(key, value, MAX_ROUTE_LENGTH, "a route")?;
    if s.chars().any(pystr::is_space) {
        return refuse(Some(key), format!("a route carries whitespace, which no url path does: {}", qs(&s, 40)));
    }
    Ok(s)
}

fn get<'a>(doc: &'a [(String, Value)], key: &str) -> Option<&'a Value> {
    doc.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn check_name(doc: &[(String, Value)], stem: Option<&str>) -> R<String> {
    let name_v = get(doc, "name").expect("required keys were checked");
    let ok = matches!(name_v, Value::Str(s) if name_ok(s));
    if !ok {
        return refuse(Some("name"), format!("must be letters, digits, - and _ (at most 32, no dot, no @), got {}", q(name_v, 40)));
    }
    let Value::Str(name) = name_v else { unreachable!() };
    if let Some(stem) = stem {
        if stem != name {
            return refuse(Some("name"), format!("is {} but the file is {}.json: a profile file is named for its profile", q(name_v, 40), qs(stem, 40)));
        }
    }
    Ok(name.clone())
}

fn number(doc: &[(String, Value)], key: &str, high: f64, default: f64) -> R<f64> {
    let Some(value) = get(doc, key) else { return Ok(default) };
    if !is_finite_number(value) {
        let what = if matches!(value, Value::Float(_)) { "a non-finite number" } else { kind(value) };
        return refuse(Some(key), format!("must be a finite number, got {what}"));
    }
    let n = match value {
        Value::Int(i) => *i as f64,
        Value::Float(f) => *f,
        _ => f64::INFINITY,
    };
    if n < 0.0 || n > high {
        return refuse(Some(key), format!("must be from 0 to {}, got {}", g_format(high), q(value, 20)));
    }
    Ok(n)
}

/// `"%g" % x` for the whole numbers used as ceilings.
fn g_format(x: f64) -> String {
    if x.fract() == 0.0 { format!("{}", x as i64) } else { format!("{x}") }
}

fn bool_key(doc: &[(String, Value)], key: &str) -> R<bool> {
    match get(doc, key) {
        None => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(other) => refuse(Some(key), format!("must be true or false, got {}", kind(other))),
    }
}

/// `route_key(route, query=True)`.
fn route_key(route: &str) -> String {
    route_key_with(route, true)
}

/// `route_key(route, query=query)`.
fn route_key_with(route: &str, query_kept: bool) -> String {
    let text = if route.starts_with('/') { route.to_string() } else { format!("/{route}") };
    let (path_q, hash, frag) = match text.split_once('#') {
        Some((a, b)) => (a.to_string(), true, b.to_string()),
        None => (text.clone(), false, String::new()),
    };
    let (path, q, query) = match path_q.split_once('?') {
        Some((a, b)) => (a.to_string(), true, b.to_string()),
        None => (path_q.clone(), false, String::new()),
    };
    let trimmed = path.trim_end_matches('/');
    let path = if trimmed.is_empty() { "/".to_string() } else { trimmed.to_string() };
    let mut out = path.clone();
    if q && query_kept && !query.is_empty() {
        out.push('?');
        out.push_str(&query);
    }
    if hash && path == "/" {
        let (frag, fq, fquery) = match frag.split_once('?') {
            Some((a, b)) => (a.to_string(), true, b.to_string()),
            None => (frag.clone(), false, String::new()),
        };
        let frag = frag.trim_end_matches('/').to_string();
        if !frag.is_empty() {
            out.push('#');
            out.push_str(&frag);
            if fq && query_kept && !fquery.is_empty() {
                out.push('?');
                out.push_str(&fquery);
            }
        }
    }
    out
}

/// `presence.parse` for a profile's `ready` (never `loose`): the spec is validated and nothing of it is kept. `Err` is the
/// `SpecError` message.
fn presence_parse(raw: &Value, label: &str) -> Result<(), String> {
    let Value::Dict(items) = raw else {
        return Err(format!("{label} must be {{role, name[, nth]}} or {{text}}, got {}", type_name(raw)));
    };
    if items.is_empty() {
        return Err(format!("{label} is empty; name a role and name, or a text"));
    }
    let keys: Vec<&str> = items.iter().map(|(k, _)| k.as_str()).collect();
    let shape_role = keys.iter().any(|k| matches!(*k, "role" | "name" | "nth"));
    let shape_text = keys.contains(&"text");
    if shape_role && shape_text {
        return Err(format!("{label} names both a role/name and a text; declare one condition, not two"));
    }
    let mut unknown: Vec<&str> = keys.iter().copied().filter(|k| !matches!(*k, "role" | "name" | "nth" | "text")).collect();
    unknown.sort_unstable();
    if !unknown.is_empty() {
        let shown: Vec<String> = unknown.iter().map(|k| pystr::str_repr(k)).collect();
        return Err(format!("{label} has unknown key(s) {}; the keys are role, name, nth, or text", shown.join(", ")));
    }
    let printable = |value: &Value, what: &str, limit: usize| -> Result<String, String> {
        let Value::Str(s) = value else {
            return Err(format!("{what} must be a string, got {}", type_name(value)));
        };
        if s.trim_matches(pystr::is_space).is_empty() {
            return Err(format!("{what} is empty. An empty {what} matches everything, which is no condition at all."));
        }
        if pystr::len(s) > limit {
            return Err(format!("{what} is {} characters; the limit is {limit}", pystr::len(s)));
        }
        if crate::pyprint::printable(s, None).as_str() != s {
            return Err(format!("{what} carries a control, line-break or bidi character; write the plain visible text"));
        }
        Ok(s.clone())
    };
    if shape_text {
        printable(get(items, "text").expect("text is a key"), &format!("{label} text"), shipped::MAX_TEXT)?;
        return Ok(());
    }
    if get(items, "role").is_none() || get(items, "name").is_none() {
        return Err(format!("{label} needs both a role and a name (a role alone matches every control of that kind); or use {{text}}"));
    }
    let role = get(items, "role").expect("checked");
    let role_ok = matches!(role, Value::Str(r) if shipped::READABLE_ROLES.contains(&r.as_str()));
    if !role_ok {
        let shown = match role {
            Value::Str(r) => r.clone(),
            other => repr(other),
        };
        let mut sorted: Vec<&str> = shipped::READABLE_ROLES.to_vec();
        sorted.sort_unstable();
        return Err(format!(
            "{label} role {} is not one iris reads. It reads actionable and landmark roles ({}, ...); for rendered prose declare {{text}}",
            pystr::str_repr(crate::pyprint::printable(&shown, Some(40)).as_str()),
            sorted[..6].join(", ")
        ));
    }
    let name_v = get(items, "name").expect("checked");
    printable(name_v, &format!("{label} name"), shipped::MAX_NAME)?;
    if let Value::Str(n) = name_v {
        if n != n.trim_matches(pystr::is_space) {
            return Err(format!("{label} name has surrounding whitespace, which an accessible name never carries, so it would match nothing"));
        }
    }
    if let Some(nth) = get(items, "nth") {
        let ok = matches!(nth, Value::Int(n) if (0..=shipped::MAX_NTH).contains(n));
        if !ok {
            let shown = match nth {
                Value::Int(_) | Value::BigInt(_) | Value::Float(_) | Value::Bool(_) => repr(nth),
                other => pystr::str_repr(type_name(other)),
            };
            return Err(format!("{label} nth must be a whole number from 0 to {}, got {shown}", shipped::MAX_NTH));
        }
    }
    Ok(())
}

/// Python's repr of a tuple of strings.
fn tuple_repr(items: &[String]) -> String {
    let parts: Vec<String> = items.iter().map(|s| pystr::str_repr(s)).collect();
    if parts.len() == 1 { format!("({},)", parts[0]) } else { format!("({})", parts.join(", ")) }
}

/// A parsed profile file: what `doctor` reads (the name, port, host and `allow_hosts`) and what the `profiles` listing shows (the
/// routes, canvas routes, settle, aliases and readiness). Every other field is validated and then not needed.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Profile {
    pub name: String,
    pub port: i64,
    pub host: String,
    pub allow_hosts: Vec<String>,
    pub routes: Vec<String>,
    pub canvas_routes: Vec<String>,
    /// `float(settle)`.
    pub settle: f64,
    pub aliases: Vec<Vec<String>>,
    /// The canonical `ready` spec (`presence.parse`): `{text}` or `{role, name[, nth]}`, in the Python's key order.
    pub ready: Option<Value>,
    /// `ready_by_route` in the file's order: the route as written and its canonical spec.
    pub ready_by_route: Vec<(String, Value)>,
    /// `float(ready_timeout)`.
    pub ready_timeout: f64,
    /// `recur`: frame recurrence may refuse this app's settle (measured, declared, never a flag's default).
    pub recur: bool,
    /// `scrolls_horizontally`: `fail:overflow` does not speak about this app (`wide_by_design` in a verify).
    pub scrolls_horizontally: bool,
    /// `contrast` and `a11y`: the opt-in arms this app declares.
    pub contrast: bool,
    pub a11y: bool,
    /// `stay`: a document that ended on another path of its origin reads `unverified:moved`.
    pub stay: bool,
    /// `optional_requests`: exact request paths whose 404 is waived.
    pub optional_requests: Vec<String>,
    /// `states` (P8-41, `iris prove --state`): `(name, route, flow)` of each declared state, in the file's order. A route plus a recorded flow that opens it.
    pub states: Vec<(String, String, String)>,
    /// `http` or `https`: always `http` for a file that names no `scheme`. EMPTY only in a `Profile::default()` that no file produced (read it through [`Profile::scheme_or_http`]).
    pub scheme: String,
    /// The POWER `start` (format 2): the shell command that brings this app's dev server up. `None` when the file names none.
    pub start: Option<String>,
    /// The POWER `login` (format 2): where the sign-in form is, the recorded flow's NAME and the credential KEY (never a value).
    pub login: Option<Login>,
    /// The explicit remote marker (`"remote": true`, format 2), which a non-loopback `host` requires and which requires one. Remoteness is read off the host at run time.
    pub remote: bool,
    /// Which of the three powers this file uses, in the order `start`, `host`, `login` (`host` stands for any of `host`, `scheme` and `remote`).
    pub powers: Vec<&'static str>,
    /// The POWER `app` (format 2): the desktop app iris launches. `None` for every served profile; a profile with one has no `port`.
    pub app: Option<App>,
}

/// The `app` power: what iris runs, where its window lives and which of the app's own state variables go into the throwaway folder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct App {
    /// The Electron binary, an absolute path.
    pub exec: String,
    /// The app's folder (the positional argument and the working directory), or `None` for a binary that is the app.
    pub dir: Option<String>,
    /// `scheme://host/`: the one origin iris attaches to, navigates in and judges.
    pub origin: String,
    /// Variables of the app's own that name a place it keeps state: iris points each into the throwaway folder.
    pub isolate: Vec<String>,
}

/// `profiles.Login(flow=, cred=, route=)` for a profile FILE: the route the sign-in form is on, the NAME of the recorded flow and the credential KEY. Only names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Login {
    pub route: String,
    pub flow: String,
    pub cred: String,
}

impl Profile {
    /// `http` unless the file said `https`.
    #[must_use]
    pub fn scheme_or_http(&self) -> &str {
        if self.scheme.is_empty() { "http" } else { &self.scheme }
    }

    /// `Profile.ready_for(route)`: the condition declared for `route` (a route's own entry wins over the profile-wide `ready`), or `None`. A route asked with
    /// a query the profile did not declare falls back to the route without it, never to a declared query of another value.
    #[must_use]
    pub fn ready_for(&self, route: &str) -> Option<Value> {
        let exact = route_key_with(route, true);
        let bare = route_key_with(route, false);
        if let Some((_, spec)) = self.ready_by_route.iter().find(|(r, _)| route_key_with(r, true) == exact) {
            return Some(spec.clone());
        }
        if let Some((_, spec)) = self.ready_by_route.iter().find(|(r, _)| route_key_with(r, true) == bare && route_key_with(r, false) == route_key_with(r, true)) {
            return Some(spec.clone());
        }
        self.ready.clone()
    }
}

/// The canonical spec `presence.parse(raw)` returns for a raw that it accepted (non-loose): `{text}`, or `{role, name[, nth]}`.
fn canonical_spec(raw: &Value) -> Value {
    if let Some(t) = raw.get("text") {
        return Value::Dict(vec![("text".to_string(), t.clone())]);
    }
    let mut out = Vec::new();
    for k in ["role", "name", "nth"] {
        if let Some(v) = raw.get(k) {
            out.push((k.to_string(), v.clone()));
        }
    }
    Value::Dict(out)
}

/// The constructor checks of `profiles.Profile.__init__` that a document can still fail after the field checks above, in the
/// constructor's order, as the `ValueError` message (the caller wraps it as `refuse("profile", ...)`).
#[allow(clippy::too_many_arguments)]
fn constructor_checks(
    name: &str,
    routes: &[String],
    optional: &[String],
    ready: Option<&Value>,
    by_route: Option<&Value>,
    aliases: &[Vec<String>],
    states: &[(String, String, String)],
) -> Result<(), String> {
    let nm = pystr::str_repr(name);
    if ready.is_some() || by_route.is_some_and(|b| matches!(b, Value::Dict(d) if !d.is_empty())) {
        let outcome = (|| -> Result<(), String> {
            if let Some(r) = ready {
                presence_parse(r, "ready")?;
            }
            let served: Vec<String> = routes.iter().map(|r| route_key(r)).collect();
            let mut keyed: Vec<String> = Vec::new();
            if let Some(Value::Dict(entries)) = by_route {
                for (r, spec) in entries {
                    if !served.contains(&route_key(r)) {
                        return Err(format!(
                            "ready_by_route names {}, which is not one of this profile's routes. A route this profile does not serve is never visited, so the condition would be inert.",
                            pystr::str_repr(crate::pyprint::printable(r, Some(80)).as_str())
                        ));
                    }
                    if keyed.contains(&route_key(r)) {
                        return Err(format!(
                            "ready_by_route names the same route twice ({}): `graph`, `/graph` and `/graph/` are one route, so one of the conditions would be inert.",
                            pystr::str_repr(crate::pyprint::printable(r, Some(80)).as_str())
                        ));
                    }
                    keyed.push(route_key(r));
                    presence_parse(spec, &format!("ready_by_route[{}]", crate::pyprint::printable(r, Some(60)).as_str()))?;
                }
            }
            Ok(())
        })();
        if let Err(msg) = outcome {
            return Err(format!("profile {nm}: {msg}"));
        }
    }
    for p in optional {
        if !p.starts_with('/') {
            return Err(format!(
                "profile {nm}: optional_requests takes absolute request PATHS like '/app/custom/theme_variant.css', got {}. A bare filename would match wherever it appeared.",
                pystr::str_repr(p)
            ));
        }
        if p.contains('*') || p.contains('?') {
            return Err(format!(
                "profile {nm}: optional_requests entries are exact paths, not patterns, got {}. A glob here is an amnesty, not an exception: declare each path you mean.",
                pystr::str_repr(p)
            ));
        }
        if p.contains('#') {
            return Err(format!(
                "profile {nm}: optional_requests takes request paths, not routes, got {}. Everything from the '#' is a fragment the browser never sends, so this would match nothing at all.",
                pystr::str_repr(p)
            ));
        }
        if p != p.trim_matches(pystr::is_space) {
            return Err(format!(
                "profile {nm}: optional_requests entry {} has surrounding whitespace, which no url path carries, so it would match nothing.",
                pystr::str_repr(p)
            ));
        }
    }
    for group in aliases {
        let mut distinct: Vec<&String> = Vec::new();
        for g in group {
            if !distinct.contains(&g) {
                distinct.push(g);
            }
        }
        if distinct.len() < 2 {
            return Err(format!(
                "profile {nm}: an aliases group needs at least two DISTINCT routes, got {}. A group of one, or one route written twice, declares nothing and leaves the sweep reporting the pair it was written to excuse.",
                tuple_repr(group)
            ));
        }
        for r in group {
            if !routes.contains(r) {
                return Err(format!(
                    "profile {nm}: aliases names {}, which is not one of this profile's routes. A route this profile does not serve can never be compared, so the declaration would be inert and the sweep would go on reporting the pair it was written to excuse.",
                    pystr::str_repr(r)
                ));
            }
        }
    }
    let mut seen: Vec<&str> = Vec::new();
    for (sname, sroute, _flow) in states {
        if !routes.contains(sroute) {
            return Err(format!(
                "profile {nm}: state {} names route {}, which is not one of this profile's routes. A route this profile does not serve can never be visited, so the state would be inert and the sweep would report less coverage than the profile claims.",
                pystr::str_repr(sname),
                pystr::str_repr(sroute)
            ));
        }
        if seen.contains(&sname.as_str()) {
            return Err(format!(
                "profile {nm}: two states are both named {}. The name is the key a sweep row and `iris prove --state` are addressed by, so a duplicate makes one of them unreachable.",
                pystr::str_repr(sname)
            ));
        }
        let label = format!("{sroute} [state:{sname}]");
        if routes.contains(&label) {
            return Err(format!(
                "profile {nm}: route {} is spelled exactly like state {}'s label, so the two would share a key in a sweep and one picture would be filed under the other's name.",
                pystr::str_repr(&label),
                pystr::str_repr(sname)
            ));
        }
        seen.push(sname);
    }
    Ok(())
}

/// What the power keys of a format 2 document grant, validated.
struct Granted {
    host: String,
    scheme: String,
    remote: bool,
    start: Option<String>,
    login: Option<Login>,
    used: Vec<&'static str>,
}

/// A bare host name (letters, digits and hyphens in dot-separated labels) or an IPv4 address: no scheme, port, path, brackets, userinfo or wildcard. An IPv6 literal is
/// refused (review 2026-12-18): every URL builder writes `scheme://host:port/` with the host as given, so `::1` would be an unparseable `http://::1:5173/`; `localhost` and
/// `127.0.0.1` name the loopback.
fn host_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_HOST && s.split('.').all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'))
}

/// `[A-Za-z0-9][A-Za-z0-9_.-]{0,63}`: a credential KEY is a name, never a value.
fn cred_ok(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty() && b.len() <= MAX_CRED && b[0].is_ascii_alphanumeric() && b.iter().all(|c| c.is_ascii_alphanumeric() || matches!(*c, b'_' | b'.' | b'-'))
}

/// The three POWERS of a format 2 file: `start`, `host` (with `scheme` and `remote`) and `login`. Only reached with the keys present, which `parse` lets through for
/// format 2 alone; the GUARD ([`crate::guard`]) judges the file they came from, in [`read_with`].
fn powers(items: &[(String, Value)]) -> R<Granted> {
    let mut granted = Granted { host: "localhost".to_string(), scheme: "http".to_string(), remote: false, start: None, login: None, used: Vec::new() };
    let named = |k: &str| get(items, k).is_some();
    if let Some(v) = get(items, "start") {
        let cmd = text_item("start", v, MAX_START, "a start command")?;
        if cmd != cmd.trim_matches(pystr::is_space) {
            return refuse(Some("start"), "a start command has surrounding whitespace");
        }
        granted.start = Some(cmd);
        granted.used.push("start");
    }
    if named("host") || named("scheme") || named("remote") {
        granted.used.push("host");
    }
    let host_given = if let Some(v) = get(items, "host") {
        let host = text_item("host", v, MAX_HOST, "a host")?;
        if !host_ok(&host) {
            return refuse(
                Some("host"),
                format!("must be a bare host name or IPv4 address (letters, digits, hyphens and dots; use localhost or 127.0.0.1 for the loopback, an IPv6 literal cannot be written into a URL here): no scheme, port, path, brackets, userinfo or wildcard, got {}", qs(&host, 60)),
            );
        }
        granted.host = host;
        true
    } else {
        false
    };
    if let Some(v) = get(items, "scheme") {
        match v {
            Value::Str(sch) if sch == "http" || sch == "https" => granted.scheme.clone_from(sch),
            other => return refuse(Some("scheme"), format!("must be \"http\" or \"https\", got {}", q(other, 20))),
        }
    }
    let marker = match get(items, "remote") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(other) => return refuse(Some("remote"), format!("must be true or false, got {}", kind(other))),
    };
    let off_box = host_given && shipped::is_remote_host(&granted.host);
    match (off_box, marker) {
        (true, false) => {
            return refuse(
                Some("host"),
                format!(
                    "{} is not this box, and a file may say so only with \"remote\": true beside it: remoteness is two-sourced (the host AND the marker), so that no single edit can turn a remote app into a local one",
                    qs(&granted.host, 60)
                ),
            );
        }
        (false, true) => {
            return refuse(Some("remote"), "is true but the file names no host that is not this box: a remote profile has a non-loopback `host` and the marker, together");
        }
        _ => {}
    }
    granted.remote = marker;
    if granted.remote && granted.start.is_some() {
        return refuse(
            Some("start"),
            "a remote profile can never be started or stopped: a pid names a process on THIS box, so teardown of a remote profile would signal a stranger. Remove `start`, or the remote host",
        );
    }
    if let Some(v) = get(items, "login") {
        let Value::Dict(l) = v else {
            return refuse(Some("login"), format!("must be an object {{route, flow, cred}}, got {}", kind(v)));
        };
        let keys_ok = l.len() == 3 && ["route", "flow", "cred"].iter().all(|k| l.iter().any(|(lk, _)| lk == k));
        if !keys_ok {
            return refuse(Some("login"), "needs exactly route, flow and cred: the route the sign-in form is on, the NAME of a recorded flow and the credential KEY (the secret stays in credentials.json)");
        }
        let route_s = route("login", get(l, "route").expect("checked"))?;
        let flow_v = get(l, "flow").expect("checked");
        let flow = match flow_v {
            Value::Str(f) if flow_name_ok(f) => f.clone(),
            _ => return refuse(Some("login"), format!("a login's flow must be a flow NAME (letters, digits, - _ . and /, at most 200), got {}", q(flow_v, 40))),
        };
        let norm = normalize(&flow);
        if norm != flow || norm.starts_with("..") || path::is_absolute(&flow) || path::names(&flow).any(|p| p == "..") {
            return refuse(Some("login"), format!("a login's flow must be a plain relative name inside the flows directory, got {}", q(flow_v, 40)));
        }
        let cred_v = get(l, "cred").expect("checked");
        let cred = match cred_v {
            Value::Str(c) if cred_ok(c) => c.clone(),
            _ => return refuse(Some("login"), format!("a login's credential KEY must be a name (letters, digits, - _ and ., at most {MAX_CRED}), never a value, got {}", q(cred_v, 40))),
        };
        // EVERY profile, local or remote (owner's ruling, 2026-12-18): the guard proves who wrote the file and not who serves its port, so over plain http a
        // credential would go in cleartext to whatever holds the port (another user's listener on localhost, or anything on the path to a remote host)
        if granted.scheme != "https" {
            return refuse(Some("login"), "would type a credential over plain http, in cleartext, to whatever holds the port: set \"scheme\": \"https\" beside it");
        }
        granted.login = Some(Login { route: route_s, flow, cred });
        granted.used.push("login");
    }
    Ok(granted)
}

/// The `app` object: `{exec, dir?, origin, isolate?}`, a closed set.
fn app_power(value: &Value) -> R<App> {
    let Value::Dict(items) = value else {
        return refuse(Some("app"), format!("must be an object {{exec, dir, origin, isolate}}, got {}", kind(value)));
    };
    if let Some((k, _)) = items.iter().find(|(k, _)| !["exec", "dir", "origin", "isolate"].contains(&k.as_str())) {
        return refuse(Some("app"), format!("has no key {} (the closed set is exec, dir, origin, isolate): iris writes the app's command line and environment itself", qs(k, 40)));
    }
    let path = |key: &str, v: &Value| -> R<String> {
        let p = text_item("app", v, MAX_APP_PATH, &format!("`{key}`"))?;
        if !p.starts_with('/') {
            return refuse(Some("app"), format!("`{key}` must be an absolute path, got {}", qs(&p, 80)));
        }
        Ok(p)
    };
    let Some(exec) = get(items, "exec") else { return refuse(Some("app"), "needs `exec`, the absolute path of the app's Electron binary") };
    let exec = path("exec", exec)?;
    let dir = get(items, "dir").map(|v| path("dir", v)).transpose()?;
    let Some(origin) = get(items, "origin") else { return refuse(Some("app"), "needs `origin`, the `scheme://host/` the app's window is served from") };
    let origin = text_item("app", origin, MAX_HOST, "`origin`")?;
    if !app_origin_ok(&origin) {
        return refuse(
            Some("app"),
            format!("`origin` must be `scheme://host/` with a scheme of the app's own (lower case, never a web or browser scheme), with the final slash and nothing after it, got {}", qs(&origin, 80)),
        );
    }
    let mut isolate = Vec::new();
    if let Some(v) = get(items, "isolate") {
        let Value::List(names) = v else { return refuse(Some("app"), format!("`isolate` must be a list of variable names, got {}", kind(v))) };
        if names.len() > MAX_ISOLATE {
            return refuse(Some("app"), format!("`isolate` holds {} names, at most {MAX_ISOLATE} are read", names.len()));
        }
        for n in names {
            let ok = matches!(n, Value::Str(n) if env_name_ok(n) && !RESERVED_ENV.contains(&n.as_str()));
            let Value::Str(name) = n else { return refuse(Some("app"), "`isolate` names must be text") };
            if !ok {
                return refuse(Some("app"), format!("`isolate` takes the app's own variable names (capitals, digits and _), not one iris sets itself, got {}", qs(name, 40)));
            }
            isolate.push(name.clone());
        }
    }
    Ok(App { exec, dir, origin, isolate })
}

fn env_name_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_') && !s.starts_with(|c: char| c.is_ascii_digit())
}

fn app_origin_ok(origin: &str) -> bool {
    let Some((scheme, rest)) = origin.split_once("://") else { return false };
    let Some(host) = rest.strip_suffix('/') else { return false };
    let scheme_ok = scheme.starts_with(|c: char| c.is_ascii_lowercase()) && scheme.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'+' | b'-' | b'.'));
    scheme_ok && !NOT_AN_APP_SCHEME.contains(&scheme) && host_ok(host) && host.bytes().all(|c| !c.is_ascii_uppercase())
}

/// `parse(doc, stem)`: a profile from a parsed document, or the refusal naming the key.
pub fn parse(doc: &Value, stem: Option<&str>) -> R<Profile> {
    let Value::Dict(items) = doc else {
        return refuse(None, format!("the document must be a JSON object, got {}", kind(doc)));
    };
    // FORMAT 2 is the format of a file that uses a power: a format 2 document with none of the power keys is refused as it always was (the sentence below), so every
    // recorded refusal of a format stays the same bytes and a file that needs no power says format 1
    let powers_allowed = matches!(get(items, "format"), Some(Value::Int(n)) if *n == FORMAT_POWERS) && items.iter().any(|(k, _)| POWER_KEYS.contains(&k.as_str()));
    if let Some(f) = get(items, "format") {
        if !(matches!(f, Value::Int(n) if *n == FORMAT) || powers_allowed) {
            return refuse(Some("format"), format!("is {} and this iris reads format {FORMAT} only; it will not guess at the difference", q(f, 20)));
        }
    }
    for (key, _) in items {
        if powers_allowed && POWER_KEYS.contains(&key.as_str()) {
            continue;
        }
        if let Some(why) = refused_key(key) {
            return refuse(Some(key), why);
        }
        if !DATA_KEYS.contains(&key.as_str()) {
            return refuse(Some(key), format!("is not a key a profile file has (the closed set is {})", DATA_KEYS.join(", ")));
        }
    }
    let is_app = powers_allowed && get(items, "app").is_some();
    if is_app && let Some((key, _)) = items.iter().find(|(k, _)| NOT_FOR_APPS.contains(&k.as_str())) {
        return refuse(Some(key), "an app profile cannot declare this: an app has no served port, and iris gives it one look at one window (no second load, tab, film or sign-in)");
    }
    for key in REQUIRED_KEYS.iter().filter(|k| !(is_app && **k == "port")) {
        if get(items, key).is_none() {
            return refuse(Some(key), "is required");
        }
    }
    let name = check_name(items, stem)?;
    let port = match get(items, "port") {
        None => 0,
        Some(Value::Int(p)) if (1..65536).contains(p) => *p,
        Some(port_v) => return refuse(Some("port"), format!("must be a whole number from 1 to 65535, got {}", q(port_v, 20))),
    };
    let mut routes = Vec::new();
    for r in list(items, "routes", MAX_ROUTES)? {
        routes.push(route("routes", r)?);
    }
    let mut seen: Vec<&String> = Vec::new();
    for r in &routes {
        if seen.contains(&r) {
            return refuse(Some("routes"), "names a route twice, so one of them would be inert");
        }
        seen.push(r);
    }
    let mut canvas = Vec::new();
    for r in list(items, "canvas_routes", MAX_ROUTES)? {
        canvas.push(route("canvas_routes", r)?);
    }
    for c in &canvas {
        if !routes.contains(c) {
            return refuse(
                Some("canvas_routes"),
                format!("names {}, which is not one of the routes: a route the profile does not serve is never visited, so the declaration would be inert", qs(c, 40)),
            );
        }
    }
    let settle = number(items, "settle", MAX_SETTLE, 0.0)?;
    let mut optional = Vec::new();
    for p in list(items, "optional_requests", MAX_OPTIONAL_REQUESTS)? {
        optional.push(text_item("optional_requests", p, MAX_OPTIONAL_LENGTH, "an optional request path")?);
    }
    // `_ready`
    let ready = get(items, "ready").filter(|v| !matches!(v, Value::Null));
    if let Some(r) = ready {
        if !matches!(r, Value::Dict(_)) {
            return refuse(Some("ready"), format!("must be an object ({{role, name}} or {{text}}), got {}", kind(r)));
        }
    }
    let by_route = get(items, "ready_by_route").filter(|v| !matches!(v, Value::Null));
    if let Some(b) = by_route {
        let Value::Dict(entries) = b else {
            return refuse(Some("ready_by_route"), format!("must be {{route: condition}}, got {}", kind(b)));
        };
        if entries.len() > MAX_READY_ROUTES {
            return refuse(Some("ready_by_route"), format!("holds {} routes, at most {MAX_READY_ROUTES} are read", entries.len()));
        }
        for (r, _) in entries {
            route("ready_by_route", &Value::Str(r.clone()))?;
        }
    }
    let (max_wait, default_wait) = if is_app { (APP_MAX_READY_TIMEOUT, APP_READY_TIMEOUT) } else { (MAX_READY_TIMEOUT, 5.0) };
    let ready_timeout = number(items, "ready_timeout", max_wait, default_wait)?;
    let mut flags = std::collections::BTreeMap::new();
    for key in BOOL_KEYS {
        flags.insert(*key, bool_key(items, key)?);
    }
    let allow_hosts = match get(items, "allow_hosts") {
        None => Vec::new(),
        Some(v) => match hostlist::check(v, false, Some(hostlist::MAX_ENTRIES)) {
            Ok(h) => h,
            Err(e) => {
                let mut message = e.0.clone();
                if let Some(rest) = message.strip_prefix(&format!("{}: ", hostlist::STATE)) {
                    message = rest.to_string();
                }
                if message.contains("internal name") {
                    message.push_str(" (a profile file cannot opt in to internal hosts; a caller passes --allow-internal-hosts per call)");
                }
                return refuse(Some("allow_hosts"), crate::pyprint::printable(&message, Some(300)).into_string());
            }
        },
    };
    let mut aliases: Vec<Vec<String>> = Vec::new();
    for group in list(items, "aliases", MAX_ALIAS_GROUPS)? {
        let Value::List(g) = group else {
            return refuse(Some("aliases"), format!("each group is a list of 2 to {MAX_ALIAS_ROUTES} routes"));
        };
        if !(2..=MAX_ALIAS_ROUTES).contains(&g.len()) {
            return refuse(Some("aliases"), format!("each group is a list of 2 to {MAX_ALIAS_ROUTES} routes"));
        }
        let mut out = Vec::new();
        for r in g {
            out.push(route("aliases", r)?);
        }
        aliases.push(out);
    }
    let mut states: Vec<(String, String, String)> = Vec::new();
    for entry in list(items, "states", MAX_STATES)? {
        let exact = matches!(entry, Value::Dict(d) if d.len() == 3 && ["name", "route", "flow"].iter().all(|k| d.iter().any(|(dk, _)| dk == k)));
        if !exact {
            return refuse(Some("states"), "each state is an object with exactly name, route and flow");
        }
        let Value::Dict(d) = entry else { unreachable!() };
        let sname_v = get(d, "name").expect("checked");
        let Value::Str(sname) = sname_v else {
            return refuse(Some("states"), format!("a state's name must be letters, digits, - and _ (at most 64), got {}", q(sname_v, 40)));
        };
        if !state_name_ok(sname) {
            return refuse(Some("states"), format!("a state's name must be letters, digits, - and _ (at most 64), got {}", q(sname_v, 40)));
        }
        let sroute = route("states", get(d, "route").expect("checked"))?;
        let flow_v = get(d, "flow").expect("checked");
        let flow = match flow_v {
            Value::Str(f) if flow_name_ok(f) => f.clone(),
            _ => {
                return refuse(
                    Some("states"),
                    format!("a state's flow must be a flow NAME (letters, digits, - _ . and /, at most 200), got {}", q(flow_v, 40)),
                );
            }
        };
        let norm = normalize(&flow);
        if norm != flow || norm.starts_with("..") || path::is_absolute(&flow) || path::names(&flow).any(|p| p == "..") {
            return refuse(Some("states"), format!("a state's flow must be a plain relative name inside the flows directory, got {}", q(flow_v, 40)));
        }
        states.push((sname.clone(), sroute, flow));
    }
    let granted = powers(items)?;
    let app = match get(items, "app") {
        None => None,
        Some(v) => Some(app_power(v)?),
    };
    if app.is_some() && ready.is_none() && !by_route.is_some_and(|b| matches!(b, Value::Dict(d) if !d.is_empty())) {
        return refuse(Some("ready"), "an app profile needs a readiness condition (`ready` or `ready_by_route`): without one, the app's own start-up screen would be judged as the app");
    }
    if let Err(msg) = constructor_checks(&name, &routes, &optional, ready, by_route, &aliases, &states) {
        return refuse(Some("profile"), crate::pyprint::printable(&msg, Some(300)).into_string());
    }
    let ready_spec = ready.map(canonical_spec);
    let by_route_specs: Vec<(String, Value)> = match by_route {
        Some(Value::Dict(entries)) => entries.iter().map(|(r, spec)| (r.clone(), canonical_spec(spec))).collect(),
        _ => Vec::new(),
    };
    Ok(Profile {
        name,
        port,
        host: granted.host,
        allow_hosts,
        routes,
        canvas_routes: canvas,
        settle,
        aliases,
        ready: ready_spec,
        ready_by_route: by_route_specs,
        ready_timeout,
        recur: flags["recur"],
        scrolls_horizontally: flags["scrolls_horizontally"],
        contrast: flags["contrast"],
        a11y: flags["a11y"],
        stay: flags["stay"],
        optional_requests: optional,
        states,
        scheme: granted.scheme,
        start: granted.start,
        login: granted.login,
        remote: granted.remote,
        powers: if app.is_some() { vec!["app"] } else { granted.used },
        app,
    })
}

// ---------------------------------------------------------------------------------------------------------------------
// The directory, read.
// ---------------------------------------------------------------------------------------------------------------------

/// `_open_judged`: the bytes of one profile file after the file-level checks.
fn open_judged(path: &Path) -> R<Vec<u8>> {
    let file = files::open_read_no_follow(path);
    let file = match file {
        Ok(f) => f,
        Err(e) => {
            let n = e.raw_os_error().unwrap_or(0);
            if errno::classify(n) == Some(Errno::Loop) {
                return refuse(None, "is a symbolic link, which iris never reads a profile through");
            }
            return refuse(None, format!("cannot be opened ({})", crate::pyprint::printable(&files::strerror(n), Some(60)).as_str()));
        }
    };
    let meta = match file.metadata() {
        Ok(m) => m,
        Err(e) => return refuse(None, format!("cannot be opened ({})", crate::pyprint::printable(&files::strerror(e.raw_os_error().unwrap_or(0)), Some(60)).as_str())),
    };
    if !meta.file_type().is_file() {
        return refuse(None, "is not a regular file");
    }
    let me = account::effective_uid();
    if files::owner_uid(&meta) != me {
        return refuse(None, format!("is owned by uid {}, not this user (uid {me})", files::owner_uid(&meta)));
    }
    if files::permission_bits(&meta) & 0o022 != 0 {
        return refuse(None, format!("is writable by group or others (mode {:04o}): chmod 600 it", files::permission_bits(&meta)));
    }
    if meta.len() as usize > MAX_BYTES {
        return refuse(None, format!("is {} bytes, larger than the {MAX_BYTES} a profile file may be", meta.len()));
    }
    let mut body = Vec::new();
    let mut limited = file.take(MAX_BYTES as u64 + 1);
    if limited.read_to_end(&mut body).is_err() {
        return refuse(None, "cannot be opened (Input/output error)");
    }
    if body.len() > MAX_BYTES {
        return refuse(None, format!("grew past the {MAX_BYTES} bytes a profile file may be"));
    }
    Ok(body)
}

/// `_decode`.
pub fn decode(body: &[u8]) -> R<Value> {
    let Ok(text) = std::str::from_utf8(body) else { return refuse(None, "is not UTF-8 text") };
    match pyjson::loads(text) {
        Ok(v) => Ok(v),
        Err(JsonError::Refused { key, why }) => Err(Invalid { key, why }),
        Err(other) => refuse(None, pyjson::why_not_valid(&other).unwrap_or_default()),
    }
}

/// What a refused file still tells the barrier that no pid of a remote profile is ever signalled (`iris down`): read off the DOCUMENT, whatever refused the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    /// A document was read and does not say the app is remote (or the row is not a file: the "(N more)" row).
    Local,
    /// A document was read and says it is remote: `"remote"` is anything but `false`, or `host` names somewhere that is not this box. Refused at parse, by the guard or
    /// for any other reason, it is still a statement that this name is a remote app, and a conservative one: a marker that is not a plain `true` counts.
    Remote,
    /// The file was refused before any document came out of it (a mode, owner, link or size the file-level check refuses; not UTF-8; not JSON; JSON that is not an
    /// object): it cannot say it is NOT remote.
    Unread,
}

/// One refused file, as `doctor` lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvalidRow {
    pub file: String,
    pub stem: Option<String>,
    pub key: Option<String>,
    pub reason: String,
    /// What the file's document said about being remote, for [`Table::remote_standing`]. Not printed by `doctor`.
    pub standing: Standing,
    /// Only the "(N more)" row: the stems of the files that were not read because they sort past the first [`MAX_FILES`]. Not printed by `doctor`.
    pub past_cap: Vec<String>,
}

/// What one read of the profiles directory found.
#[derive(Clone, Debug, PartialEq)]
pub struct Table {
    pub dir: String,
    /// `absent`, `ok` or `unreadable`.
    pub state: &'static str,
    pub note: Option<String>,
    pub profiles: BTreeMap<String, Profile>,
    /// The loaded `app` profiles, apart from `profiles`: nothing that looks a served profile up ever finds one.
    pub apps: BTreeMap<String, Profile>,
    pub invalid: Vec<InvalidRow>,
    /// Every file that parsed AND uses a power, loaded or refused by the guard, in file-name order: what `iris doctor` lists. Empty when no file uses one.
    pub powered: Vec<PowerRow>,
    /// The listing stopped at the cap ([`MAX_LISTED`] profile files), so a name with no entry here may still have a file iris never saw: nothing can be said of it
    /// (see [`Table::unseen`]).
    pub listing_cut: bool,
}

/// One profile file that uses a power, and whether the guard let it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PowerRow {
    pub file: String,
    pub name: String,
    pub powers: Vec<&'static str>,
    /// The file says it is remote (`"remote": true`).
    pub remote: bool,
    /// `None` when the guard passed (the file is loaded), else the sentence that refused the whole file.
    pub refused: Option<String>,
}

/// A document says it is remote: `"remote"` present and not `false` (a `true`, but also a string or a number: a marker nobody can read as "local"), or a `host` that is
/// not this box. `None` for a document that is not an object, which has nowhere to say it.
fn says_remote(doc: &Value) -> Option<bool> {
    let Value::Dict(items) = doc else { return None };
    let marker = !matches!(get(items, "remote"), None | Some(Value::Bool(false)));
    let off_box = matches!(get(items, "host"), Some(Value::Str(h)) if shipped::is_remote_host(h));
    Some(marker || off_box)
}

fn invalid_row(filename: &str, stem: Option<&str>, e: &Invalid, standing: Standing) -> InvalidRow {
    InvalidRow {
        file: crate::pyprint::printable(filename, Some(80)).into_string(),
        stem: stem.map(str::to_string),
        key: e.key.as_ref().map(|k| crate::pyprint::printable(k, Some(40)).into_string()),
        reason: crate::pyprint::printable(&e.why, Some(400)).into_string(),
        standing,
        past_cap: Vec::new(),
    }
}

impl Table {
    /// What the refused files of this name say about it being a remote app: the worst standing among the files that carry it as their stem (a file is
    /// `<name>.json`, and `parse` refuses a document whose `name` is not its stem). `None` when no refused file has this name. A LOADED file is in `profiles`
    /// and is not read here.
    #[must_use]
    pub fn remote_standing(&self, name: &str) -> Option<Standing> {
        let mut found: Option<Standing> = None;
        for row in self.invalid.iter().filter(|r| r.stem.as_deref() == Some(name) || r.past_cap.iter().any(|s| s == name)) {
            // a file past the cap was never opened: it cannot say it is not remote
            let standing = if row.past_cap.iter().any(|s| s == name) { Standing::Unread } else { row.standing };
            found = Some(match (found, standing) {
                (Some(Standing::Remote), _) | (_, Standing::Remote) => Standing::Remote,
                (Some(Standing::Unread), _) | (_, Standing::Unread) => Standing::Unread,
                _ => Standing::Local,
            });
        }
        found
    }

    /// Could a file of this name exist that this read never saw? True only when the listing stopped at its cap and the name has no row of any kind (not loaded, not refused,
    /// not one of the files past [`MAX_FILES`]). A table that listed everything knows a name with no row has no file, and a name that was read is known whatever the cap did.
    #[must_use]
    pub fn unseen(&self, name: &str) -> bool {
        self.listing_cut && !self.profiles.contains_key(name) && !self.apps.contains_key(name) && self.remote_standing(name).is_none()
    }

    /// Is the file of this name one of those past the first [`MAX_FILES`], which were listed and never opened?
    #[must_use]
    pub fn is_past_cap(&self, name: &str) -> bool {
        self.invalid.iter().any(|r| r.past_cap.iter().any(|s| s == name))
    }
}

/// Is the path, or the deepest part of it that exists, a symlink whose target does not exist? Then the path is not absent: a link stands where the directory should be.
fn dangling_link(path: &Path) -> bool {
    path.ancestors().find(|p| fs::symlink_metadata(p).is_ok()).is_some_and(|p| fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink()) && fs::metadata(p).is_err())
}

/// `read(directory)`: the profiles directory, read ONCE. Never panics; an unreadable directory is a Table that says so.
#[must_use]
pub fn read(directory: &str) -> Table {
    read_with(directory, &crate::guard::RealFs)
}

/// [`read`] over a machine: the guard asks `fs` and nothing else, so a test can be another user or a platform with no owner bits.
#[must_use]
pub fn read_with(directory: &str, fs: &dyn crate::guard::Fs) -> Table {
    read_capped(directory, fs, MAX_LISTED)
}

/// [`read_with`] with the listing cap as a parameter, so a test hits it with a handful of files and not 4097.
#[must_use]
pub fn read_capped(directory: &str, fs: &dyn crate::guard::Fs, max_listed: usize) -> Table {
    let mut table = Table { dir: directory.to_string(), state: "ok", note: None, profiles: BTreeMap::new(), apps: BTreeMap::new(), invalid: Vec::new(), powered: Vec::new(), listing_cut: false };
    let meta = match fs::metadata(directory) {
        Ok(m) => m,
        Err(e) if matches!(e.kind(), std::io::ErrorKind::NotFound) || e.raw_os_error().and_then(errno::classify) == Some(Errno::NotDirectory) => {
            if dangling_link(Path::new(directory)) {
                // something is there and iris cannot read through it: not the same as nothing being there
                table.state = "unreadable";
                table.note = Some(DANGLING_LINK.to_string());
            } else {
                table.state = "absent";
            }
            return table;
        }
        Err(e) => {
            table.state = "unreadable";
            table.note = Some(format!("could not be listed ({})", crate::pyprint::printable(&files::strerror(e.raw_os_error().unwrap_or(0)), Some(60)).as_str()));
            return table;
        }
    };
    if !meta.is_dir() {
        table.state = "unreadable";
        table.note = Some("is not a directory".to_string());
        return table;
    }
    let mut names: Vec<(String, std::ffi::OsString)> = Vec::new();
    match fs::read_dir(directory) {
        Ok(entries) => {
            for entry in entries {
                match entry {
                    Ok(e) => {
                        let raw = e.file_name();
                        let name = crate::pyprint::fsdecode(&raw);
                        if name.ends_with(".json") {
                            names.push((name, raw));
                        }
                        if names.len() > max_listed {
                            // more files than iris reads: whatever sorts into the rest was never seen, and `down` must not read that as "no such file"
                            table.listing_cut = true;
                            table.note = Some(format!("only the first {max_listed} profile files were listed, so a profile file past them was never seen"));
                            break;
                        }
                    }
                    Err(e) => {
                        table.state = "unreadable";
                        table.note = Some(format!("could not be listed ({})", crate::pyprint::printable(&files::strerror(e.raw_os_error().unwrap_or(0)), Some(60)).as_str()));
                        return table;
                    }
                }
            }
        }
        Err(e) => {
            table.state = "unreadable";
            table.note = Some(format!("could not be listed ({})", crate::pyprint::printable(&files::strerror(e.raw_os_error().unwrap_or(0)), Some(60)).as_str()));
            return table;
        }
    }
    names.sort_by_key(|(name, _)| crate::pyprint::sort_key(name));
    for (index, (filename, raw_name)) in names.iter().enumerate() {
        if index >= MAX_FILES {
            table.invalid.push(InvalidRow {
                file: format!("({} more)", names.len() - MAX_FILES),
                stem: None,
                key: None,
                reason: format!("only the first {MAX_FILES} profile files are read"),
                standing: Standing::Local,
                past_cap: names[MAX_FILES..].iter().map(|(filename, _)| filename[..filename.len() - ".json".len()].to_string()).collect(),
            });
            break;
        }
        let stem = &filename[..filename.len() - ".json".len()];
        let shown_stem = name_ok(stem).then_some(stem);
        // the document is kept apart from the parse so a refusal of ANY kind can still say whether the file declared itself remote
        let read = if shown_stem.is_none() {
            refuse(None, "is not named <name>.json with a name of letters, digits, - and _ (at most 32)")
        } else {
            open_judged(&Path::new(directory).join(raw_name)).and_then(|body| decode(&body))
        };
        let (outcome, standing) = match read {
            Ok(doc) => {
                let standing = match says_remote(&doc) {
                    Some(true) => Standing::Remote,
                    Some(false) => Standing::Local,
                    None => Standing::Unread,
                };
                (parse(&doc, Some(stem)), standing)
            }
            Err(e) => (Err(e), Standing::Unread),
        };
        match outcome {
            Ok(p) if p.powers.is_empty() => {
                table.profiles.insert(p.name.clone(), p);
            }
            Ok(p) => {
                // a file that uses a power is judged by the guard, and refused WHOLE when it fails: never loaded with the power dropped (a dropped `host` would turn a
                // remote app into a localhost one, a verdict about the wrong host)
                let verdict = crate::guard::check(fs, Path::new(directory), raw_name);
                table.powered.push(PowerRow {
                    file: crate::pyprint::printable(filename, Some(80)).into_string(),
                    name: p.name.clone(),
                    powers: p.powers.clone(),
                    remote: p.remote,
                    refused: verdict.clone().err(),
                });
                match verdict {
                    Ok(()) if p.app.is_some() => {
                        table.apps.insert(p.name.clone(), p);
                    }
                    Ok(()) => {
                        table.profiles.insert(p.name.clone(), p);
                    }
                    Err(why) => {
                        let used = p.powers.join(" and ");
                        let e = Invalid {
                            key: Some(p.powers[0].to_string()),
                            why: format!("uses {used}, and a profile file may use that only from a guarded location: {why}. The whole file is refused, never loaded without {used}"),
                        };
                        table.invalid.push(invalid_row(filename, shown_stem, &e, standing));
                    }
                }
            }
            Err(e) => table.invalid.push(invalid_row(filename, shown_stem, &e, standing)),
        }
    }
    table
}

fn serves(prof_port: i64, prof_host: &str, host: &str, port: i64) -> bool {
    if prof_port != port {
        return false;
    }
    let norm = |h: &str| h.trim_matches(pystr::is_space).to_lowercase().trim_end_matches('.').to_string();
    let (ph, h) = (norm(prof_host), norm(host));
    ph == h || (shipped::LOCAL_HOSTS.contains(&ph.as_str()) && shipped::LOCAL_HOSTS.contains(&h.as_str()))
}

/// `profiles.origin_owner`: the profile a url-only lookup resolves this origin to, when it is not `name`.
pub fn origin_owner(table: &Table, port: i64, host: &str, name: &str) -> Option<String> {
    // `_effective`: the shipped table with a file standing in for the shipped profile of its name, then the local-only ones by name
    let mut order: Vec<(String, i64, String)> = Vec::new();
    for s in shipped::PROFILES {
        match table.profiles.get(s.name) {
            Some(local) => order.push((local.name.clone(), local.port, local.host.clone())),
            None => order.push((s.name.to_string(), i64::from(s.port), s.host.to_string())),
        }
    }
    for (n, p) in &table.profiles {
        if !shipped::PROFILES.iter().any(|s| s.name == n) {
            order.push((n.clone(), p.port, p.host.clone()));
        }
    }
    for (n, p, h) in order {
        if serves(p, &h, host, port) {
            return if n == name { None } else { Some(n) };
        }
    }
    None
}

/// `report(table)`: the doctor block: where the files live, what they added, shadowed or widened, what was refused.
#[must_use]
pub fn report(table: &Table) -> Value {
    let is_shipped = |n: &str| shipped::PROFILES.iter().any(|s| s.name == n);
    let shadowing: Vec<Value> = table.profiles.keys().filter(|n| is_shipped(n)).map(|n| Value::Str(n.clone())).collect();
    let mut collisions: Vec<(String, String, i64)> = Vec::new();
    for (n, p) in &table.profiles {
        if is_shipped(n) {
            continue;
        }
        if let Some(owner) = origin_owner(table, p.port, &p.host, n) {
            collisions.push((n.clone(), owner, p.port));
        }
    }
    let mut widening = Vec::new();
    for (n, p) in &table.profiles {
        if p.allow_hosts.is_empty() {
            continue;
        }
        let mut row = vec![
            ("name".to_string(), Value::Str(n.clone())),
            ("allow_hosts".to_string(), Value::List(p.allow_hosts.iter().cloned().map(Value::Str).collect())),
        ];
        if collisions.iter().any(|c| &c.0 == n) {
            row.push(("by_name_only".to_string(), Value::Bool(true)));
        }
        widening.push(Value::Dict(row));
    }
    let opt = |s: &Option<String>| s.clone().map_or(Value::Null, Value::Str);
    let mut block = Value::dict(vec![
        ("dir".to_string(), Value::Str(crate::pyprint::printable(&crate::pyprint::encode_real(&table.dir), None).into_string())),
        ("state".to_string(), Value::Str(table.state.to_string())),
        ("note".to_string(), opt(&table.note)),
        ("count".to_string(), Value::Int(table.profiles.len() as i64)),
        ("local_only".to_string(), Value::List(table.profiles.keys().filter(|n| !is_shipped(n)).map(|n| Value::Str(n.clone())).collect())),
        ("shadowing".to_string(), Value::List(shadowing)),
        ("widening".to_string(), Value::List(widening)),
        (
            "collisions".to_string(),
            Value::List(
                collisions
                    .into_iter()
                    .map(|(n, o, p)| Value::Dict(vec![("name".into(), Value::Str(n)), ("owner".into(), Value::Str(o)), ("port".into(), Value::Int(p))]))
                    .collect(),
            ),
        ),
        (
            "invalid".to_string(),
            Value::List(
                table
                    .invalid
                    .iter()
                    .map(|r| {
                        Value::Dict(vec![
                            ("file".into(), Value::Str(r.file.clone())),
                            ("stem".into(), opt(&r.stem)),
                            ("key".into(), opt(&r.key)),
                            ("reason".into(), Value::Str(r.reason.clone())),
                        ])
                    })
                    .collect(),
            ),
        ),
    ]);
    // the three powers: each file that uses one, which, and whether the guard let it (absent when no file uses one, so a box with none prints what it always printed)
    if !table.powered.is_empty() {
        let rows = table
            .powered
            .iter()
            .map(|r| {
                let mut row = vec![
                    ("file".to_string(), Value::Str(r.file.clone())),
                    ("name".to_string(), Value::Str(r.name.clone())),
                    ("powers".to_string(), Value::List(r.powers.iter().map(|p| Value::Str((*p).to_string())).collect())),
                    ("remote".to_string(), Value::Bool(r.remote)),
                    ("guard".to_string(), Value::Str(if r.refused.is_some() { "refused" } else { "passed" }.to_string())),
                ];
                if let Some(why) = &r.refused {
                    row.push(("reason".to_string(), Value::Str(crate::pyprint::printable(why, Some(400)).into_string())));
                }
                Value::Dict(row)
            })
            .collect();
        block.insert("powers", Value::List(rows));
    }
    block
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(text: &str) -> Value {
        pyjson::loads(text).unwrap()
    }

    fn bad(text: &str) -> (Option<String>, String) {
        let e = parse(&doc(text), None).unwrap_err();
        (e.key, e.why)
    }

    #[test]
    fn a_minimal_profile_parses_and_is_local() {
        let p = parse(&doc("{\"format\": 1, \"name\": \"mine\", \"port\": 39291, \"routes\": [\"/\", \"/about\"]}"), Some("mine")).unwrap();
        assert_eq!((p.name.as_str(), p.port, p.host.as_str()), ("mine", 39291, "localhost"));
    }

    fn app_doc(origin: &str, extra: &str) -> String {
        format!("{{\"format\": 2, \"name\": \"desk\", \"app\": {{\"exec\": \"/a/electron\", \"origin\": \"{origin}\"{extra}}}, \"ready\": {{\"text\": \"Hi\"}}}}")
    }

    #[test]
    fn an_app_profile_needs_no_port_and_takes_an_origin_of_its_own_scheme_only() {
        let p = parse(&doc(&app_doc("sample-desk://app/", ", \"dir\": \"/a\", \"isolate\": [\"SAMPLE_DESK_HOME\"]")), Some("desk")).unwrap();
        let app = p.app.clone().unwrap();
        assert_eq!((p.port, p.powers.clone(), p.ready_timeout), (0, vec!["app"], APP_READY_TIMEOUT));
        assert_eq!((app.exec.as_str(), app.dir.as_deref(), app.origin.as_str(), app.isolate), ("/a/electron", Some("/a"), "sample-desk://app/", vec!["SAMPLE_DESK_HOME".to_string()]));
        for origin in [
            "http://localhost/", "https://app/", "file://app/", "data://app/", "javascript://app/", "chrome://app/", "devtools://app/", "sample-desk://app", "sample-desk://app/x/",
            "sample-desk:///", "sample-desk://user@app/", "sample-desk://app:1/", "Sample://app/", "sample-desk://App/", "app/", "",
        ] {
            assert!(parse(&doc(&app_doc(origin, "")), Some("desk")).is_err(), "{origin} was accepted");
        }
    }

    #[test]
    fn an_app_names_a_closed_set_and_cannot_point_the_variables_iris_sets() {
        for extra in [", \"args\": [\"--remote-debugging-port=1\"]", ", \"env\": {}", ", \"isolate\": [\"HOME\"]", ", \"isolate\": [\"LD_PRELOAD=x\"]", ", \"isolate\": [\"a\"]", ", \"dir\": \"relative\""] {
            let e = parse(&doc(&app_doc("a://b/", extra)), Some("desk")).unwrap_err();
            assert_eq!(e.key.as_deref(), Some("app"), "{extra}: {}", e.why);
        }
        let (k, why) = bad("{\"format\": 1, \"name\": \"x\", \"port\": 1, \"app\": {}}");
        assert_eq!(k.as_deref(), Some("app"));
        assert!(why.contains("format 2"), "{why}");
    }

    #[test]
    fn keys_that_would_run_or_place_something_are_refused_by_name() {
        let (k, why) = bad("{\"format\": 1, \"name\": \"x\", \"port\": 1, \"start\": \"npm run dev\"}");
        assert_eq!(k.as_deref(), Some("start"));
        assert!(why.starts_with("it would be a program or a place iris runs or enters"));
        let (k, _) = bad("{\"format\": 1, \"name\": \"x\", \"port\": 1, \"host\": \"evil\"}");
        assert_eq!(k.as_deref(), Some("host"));
        let (k, why) = bad("{\"format\": 1, \"name\": \"x\", \"port\": 1, \"colour\": \"red\"}");
        assert_eq!(k.as_deref(), Some("colour"));
        assert!(why.starts_with("is not a key a profile file has (the closed set is format, name, port"));
    }

    #[test]
    fn no_name_is_reserved_because_iris_ships_no_profile() {
        // iris ships no built-in profile (2026-12-18), so a file may be called anything a profile may be called, in any case: the refusal of a file named for a remote
        // shipped profile guarded a row that is gone (the five names that were reserved load as files: `iris/tests/profile_powers.rs` and the private-config check)
        for name in ["remote-demo", "REMOTE-DEMO", "Remote_Demo", "demo"] {
            let doc = format!("{{\"format\": 1, \"name\": \"{name}\", \"port\": 443}}");
            let p = parse(&decode(doc.as_bytes()).unwrap(), Some(name)).unwrap_or_else(|e| panic!("{name}: {e:?}"));
            assert_eq!(p.name, name);
        }
    }

    #[test]
    fn field_refusals_carry_the_pythons_words() {
        assert_eq!(bad("[]").1, "the document must be a JSON object, got a list");
        assert_eq!(bad("{\"format\": 2, \"name\": \"x\", \"port\": 1}").1, "is '2' and this iris reads format 1 only; it will not guess at the difference");
        assert_eq!(bad("{\"format\": 1, \"name\": \"x\"}").0.as_deref(), Some("port"));
        assert_eq!(bad("{\"format\": 1, \"name\": \"x\", \"port\": 0}").1, "must be a whole number from 1 to 65535, got '0'");
        assert_eq!(bad("{\"format\": 1, \"name\": \"x\", \"port\": 1, \"routes\": [\"/a\", \"/a\"]}").1, "names a route twice, so one of them would be inert");
        assert_eq!(bad("{\"format\": 1, \"name\": \"x\", \"port\": 1, \"settle\": 99}").1, "must be from 0 to 60, got '99'");
        assert_eq!(bad("{\"format\": 1, \"name\": \"x\", \"port\": 1, \"recur\": 1}").1, "must be true or false, got a number");
        let (k, why) = bad("{\"format\": 1, \"name\": \"x\", \"port\": 1, \"allow_hosts\": [\"localhost\"]}");
        assert_eq!(k.as_deref(), Some("allow_hosts"));
        assert!(why.ends_with("(a profile file cannot opt in to internal hosts; a caller passes --allow-internal-hosts per call)"), "{why}");
    }

    #[test]
    fn the_constructor_checks_come_after_the_field_checks() {
        let (k, why) = bad("{\"format\": 1, \"name\": \"x\", \"port\": 1, \"routes\": [\"/a\"], \"optional_requests\": [\"nope\"]}");
        assert_eq!(k.as_deref(), Some("profile"));
        assert!(why.starts_with("profile 'x': optional_requests takes absolute request PATHS"), "{why}");
        let (_, why) = bad("{\"format\": 1, \"name\": \"x\", \"port\": 1, \"routes\": [\"/a\"], \"ready\": {\"role\": \"nonsense\", \"name\": \"x\"}}");
        assert!(why.starts_with("profile 'x': ready role 'nonsense' is not one iris reads."), "{why}");
        let (_, why) = bad("{\"format\": 1, \"name\": \"x\", \"port\": 1, \"routes\": [\"/a\"], \"aliases\": [[\"/a\", \"/b\"]]}");
        assert!(why.contains("aliases names '/b', which is not one of this profile's routes"), "{why}");
    }

    #[test]
    fn route_keys_fold_slashes_and_hash_routes() {
        assert_eq!(route_key("graph"), "/graph");
        assert_eq!(route_key("/graph/"), "/graph");
        assert_eq!(route_key("/#/map/"), "/#/map");
        assert_eq!(route_key("/graph#top"), "/graph");
        assert_eq!(route_key("/a?x=1"), "/a?x=1");
    }

    // ---- the three powers (format 2) ----------------------------------------------------------------------------------------

    fn ok(text: &str) -> Profile {
        parse(&doc(text), Some("demo")).unwrap_or_else(|e| panic!("{e:?}"))
    }

    fn bad2(text: &str) -> (Option<String>, String) {
        let e = parse(&doc(text), Some("demo")).unwrap_err();
        (e.key, e.why)
    }

    const LOCAL: &str = r#"{"format": 2, "name": "demo", "port": 5173, "routes": ["/"], "start": "npx vite --port 5173 --strictPort"}"#;
    const REMOTE: &str = r#"{"format": 2, "name": "demo", "port": 443, "routes": ["/app/"], "scheme": "https", "host": "remote-demo.example.test", "remote": true}"#;

    #[test]
    fn a_format_2_file_may_carry_a_start_and_says_it_uses_that_power() {
        let p = ok(LOCAL);
        assert_eq!(p.start.as_deref(), Some("npx vite --port 5173 --strictPort"));
        assert_eq!((p.host.as_str(), p.scheme_or_http(), p.remote), ("localhost", "http", false));
        assert_eq!(p.powers, vec!["start"]);
    }

    #[test]
    fn a_format_1_file_with_any_power_key_is_refused_with_the_sentence_it_always_had() {
        for (key, value) in [("start", "\"npm run dev\""), ("host", "\"a.example.test\""), ("scheme", "\"https\""), ("remote", "true"), ("login", "{}")] {
            let text = format!("{{\"format\": 1, \"name\": \"demo\", \"port\": 1, \"{key}\": {value}}}");
            let (k, why) = bad2(&text);
            assert_eq!(k.as_deref(), Some(key), "{key}");
            let old = refused_key(key).expect("a refused key");
            assert_eq!(why, old, "{key}");
        }
    }

    #[test]
    fn a_format_2_file_still_refuses_every_key_that_is_not_a_power() {
        for key in ["cmd", "command", "exec", "hostname", "url", "origin", "password", "token", "sandbox", "ca_file", "colour"] {
            // the `scheme` is only there so the document is a format 2 file at all
            let text = format!("{{\"format\": 2, \"name\": \"demo\", \"port\": 1, \"scheme\": \"http\", \"{key}\": \"x\"}}");
            let (k, _) = bad2(&text);
            assert_eq!(k.as_deref(), Some(key), "{key}");
        }
    }

    #[test]
    fn a_format_2_file_that_uses_no_power_and_every_other_format_keep_the_refusal_they_always_had() {
        for format in ["2", "3", "\"2\"", "2.0", "true"] {
            let (k, why) = bad2(&format!("{{\"format\": {format}, \"name\": \"demo\", \"port\": 1}}"));
            assert_eq!(k.as_deref(), Some("format"), "{format}");
            assert!(why.ends_with("and this iris reads format 1 only; it will not guess at the difference"), "{format}: {why}");
        }
    }

    #[test]
    fn a_remote_file_names_a_host_a_scheme_and_the_marker_and_cannot_start() {
        let p = ok(REMOTE);
        assert_eq!((p.host.as_str(), p.scheme.as_str(), p.remote, p.port), ("remote-demo.example.test", "https", true, 443));
        assert_eq!(p.powers, vec!["host"]);
        assert!(p.start.is_none());
        let both = r#"{"format": 2, "name": "demo", "port": 443, "scheme": "https", "host": "remote-demo.example.test", "remote": true, "start": "npm run dev"}"#;
        let (k, why) = bad2(both);
        assert_eq!(k.as_deref(), Some("start"));
        assert!(why.starts_with("a remote profile can never be started or stopped"), "{why}");
    }

    #[test]
    fn remoteness_is_two_sourced_in_a_file_a_host_without_the_marker_and_a_marker_without_a_host_are_both_refused() {
        let (k, why) = bad2(r#"{"format": 2, "name": "demo", "port": 443, "host": "remote-demo.example.test"}"#);
        assert_eq!(k.as_deref(), Some("host"));
        assert!(why.contains("is not this box") && why.contains("\"remote\": true"), "{why}");
        let (k, why) = bad2(r#"{"format": 2, "name": "demo", "port": 443, "remote": true}"#);
        assert_eq!(k.as_deref(), Some("remote"));
        assert!(why.contains("names no host that is not this box"), "{why}");
        let (k, _) = bad2(r#"{"format": 2, "name": "demo", "port": 443, "host": "localhost", "remote": true}"#);
        assert_eq!(k.as_deref(), Some("remote"));
        // an explicit false beside a loopback host is a statement, not a hole
        let p = ok(r#"{"format": 2, "name": "demo", "port": 443, "host": "127.0.0.1", "remote": false}"#);
        assert_eq!((p.host.as_str(), p.remote), ("127.0.0.1", false));
        // and a remote host with the marker FALSE is the same refusal as with none
        let (k, _) = bad2(r#"{"format": 2, "name": "demo", "port": 443, "host": "remote-demo.example.test", "remote": false}"#);
        assert_eq!(k.as_deref(), Some("host"));
    }

    #[test]
    fn a_host_is_a_bare_name_or_address_and_a_scheme_is_http_or_https() {
        for host in ["", "a b", "a/b", "a:443", "user@a.example.test", "a.example.test.", ".a.example.test", "a..example.test", "-a.example.test", "a_b.example.test", "http://a.example.test", "[::1]", "::1", "::", "fe80::1", "*.example.test"] {
            let text = format!("{{\"format\": 2, \"name\": \"demo\", \"port\": 1, \"host\": \"{host}\", \"remote\": true}}");
            let (k, _) = bad2(&text);
            assert_eq!(k.as_deref(), Some("host"), "{host:?}");
        }
        for scheme in ["ftp", "HTTP", "https://", ""] {
            let text = format!("{{\"format\": 2, \"name\": \"demo\", \"port\": 1, \"scheme\": \"{scheme}\"}}");
            let (k, _) = bad2(&text);
            assert_eq!(k.as_deref(), Some("scheme"), "{scheme:?}");
        }
        assert_eq!(ok(r#"{"format": 2, "name": "demo", "port": 1, "scheme": "https"}"#).scheme, "https");
        assert_eq!(ok(r#"{"format": 2, "name": "demo", "port": 1, "host": "127.0.0.1"}"#).host, "127.0.0.1");
    }

    #[test]
    fn a_login_names_a_route_a_flow_and_a_credential_key_and_nothing_else() {
        let p = ok(r#"{"format": 2, "name": "demo", "port": 443, "scheme": "https", "host": "remote-demo.example.test", "remote": true, "login": {"route": "/app/", "flow": "demo-login.json", "cred": "demo-dev"}}"#);
        assert_eq!(p.login, Some(Login { route: "/app/".into(), flow: "demo-login.json".into(), cred: "demo-dev".into() }));
        assert_eq!(p.powers, vec!["host", "login"]);
        // a LOCAL file may sign in too, over https only (see the next test)
        let local = ok(r#"{"format": 2, "name": "demo", "port": 5173, "scheme": "https", "login": {"route": "/", "flow": "demo-login.json", "cred": "demo-dev"}}"#);
        assert_eq!(local.powers, vec!["host", "login"]);
        for (login, why) in [
            (r#"{"route": "/", "flow": "f.json"}"#, "needs exactly route, flow and cred"),
            (r#"{"route": "/", "flow": "f.json", "cred": "k", "password": "x"}"#, "needs exactly route, flow and cred"),
            (r#"{"route": "/", "flow": "../f.json", "cred": "k"}"#, "a flow NAME"),
            (r#"{"route": "/", "flow": "/etc/f.json", "cred": "k"}"#, "a flow NAME"),
            (r#"{"route": "/", "flow": "a/../../f.json", "cred": "k"}"#, "plain relative name inside the flows directory"),
            (r#"{"route": "/ x", "flow": "f.json", "cred": "k"}"#, "whitespace"),
            (r#"{"route": "/", "flow": "f.json", "cred": "a b"}"#, "credential KEY"),
            (r#"{"route": "/", "flow": "f.json", "cred": ""}"#, "credential KEY"),
            (r#"{"route": "/", "flow": "f.json", "cred": 7}"#, "credential KEY"),
            (r#"["/", "f.json", "k"]"#, "must be an object"),
        ] {
            let text = format!("{{\"format\": 2, \"name\": \"demo\", \"port\": 1, \"login\": {login}}}");
            let (k, got) = bad2(&text);
            assert_eq!(k.as_deref(), Some("login"), "{login}");
            assert!(got.contains(why), "{login}: {got}");
        }
    }

    #[test]
    fn a_login_over_plain_http_is_refused_for_every_profile_local_or_remote() {
        // owner's ruling 2026-12-18: the guard proves who WROTE the file, not who serves the port, so a credential KEY is only ever typed into an https page
        for doc in [
            r#"{"format": 2, "name": "demo", "port": 80, "host": "remote-demo.example.test", "remote": true, "login": {"route": "/", "flow": "f.json", "cred": "k"}}"#,
            r#"{"format": 2, "name": "demo", "port": 80, "host": "remote-demo.example.test", "remote": true, "scheme": "http", "login": {"route": "/", "flow": "f.json", "cred": "k"}}"#,
            r#"{"format": 2, "name": "demo", "port": 5173, "login": {"route": "/", "flow": "f.json", "cred": "k"}}"#,
            r#"{"format": 2, "name": "demo", "port": 5173, "host": "localhost", "scheme": "http", "login": {"route": "/", "flow": "f.json", "cred": "k"}}"#,
            r#"{"format": 2, "name": "demo", "port": 5173, "host": "127.0.0.1", "remote": false, "login": {"route": "/", "flow": "f.json", "cred": "k"}}"#,
        ] {
            let (k, why) = bad2(doc);
            assert_eq!(k.as_deref(), Some("login"), "{doc}");
            assert!(why.contains("over plain http") && why.contains("\"scheme\": \"https\"") && why.contains("whatever holds the port"), "{doc}: {why}");
        }
    }

    #[test]
    fn a_remote_file_may_take_the_name_of_any_other_profile_there_is_no_shipped_one_to_replace() {
        let p = parse(&doc(REMOTE.replace("\"demo\"", "\"REMOTE-DEMO\"").as_str()), Some("REMOTE-DEMO")).unwrap();
        assert_eq!((p.name.as_str(), p.remote, p.host.as_str()), ("REMOTE-DEMO", true, "remote-demo.example.test"));
    }

    // ---- the guard, through `read` -------------------------------------------------------------------------------------------

    #[cfg(unix)]
    mod read_guarded {
        use super::super::*;
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

        struct Dir(std::path::PathBuf);

        impl Dir {
            fn new(tag: &str) -> Dir {
                let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
                let root = std::env::temp_dir().join(format!("iris-lp-{tag}-{}-{n:08x}", std::process::id()));
                std::fs::DirBuilder::new().recursive(true).mode(0o700).create(root.join("iris/profiles")).unwrap();
                Dir(root)
            }

            fn dir(&self) -> String {
                self.0.join("iris/profiles").to_string_lossy().into_owned()
            }

            fn put(&self, name: &str, body: &str, mode: u32) {
                let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(self.0.join("iris/profiles").join(name)).unwrap();
                std::io::Write::write_all(&mut f, body.as_bytes()).unwrap();
            }
        }

        impl Drop for Dir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        const START: &str = r#"{"format": 2, "name": "demo", "port": 5173, "routes": ["/"], "start": "npx vite --port 5173 --strictPort"}"#;
        const REMOTE: &str = r#"{"format": 2, "name": "remote-demo", "port": 443, "routes": ["/app/"], "scheme": "https", "host": "remote-demo.example.test", "remote": true}"#;
        const PLAIN: &str = r#"{"format": 1, "name": "plain", "port": 3999, "routes": ["/"]}"#;

        /// A machine whose every judgement fails: a file that uses no power must never be asked.
        struct Hostile;

        impl crate::guard::Fs for Hostile {
            fn euid(&self) -> Option<u32> {
                None
            }
            fn lstat(&self, _: &std::path::Path) -> Result<crate::guard::Stat, String> {
                Err("never asked".into())
            }
            fn realpath(&self, _: &std::path::Path) -> Result<std::path::PathBuf, String> {
                Err("never asked".into())
            }
        }

        #[test]
        fn a_guarded_file_with_a_start_and_a_remote_file_are_both_loaded_and_listed_with_their_powers() {
            let d = Dir::new("ok");
            d.put("demo.json", START, 0o600);
            d.put("remote-demo.json", REMOTE, 0o600);
            let t = read(&d.dir());
            assert!(t.invalid.is_empty(), "{:?}", t.invalid);
            assert_eq!(t.profiles["demo"].start.as_deref(), Some("npx vite --port 5173 --strictPort"));
            assert_eq!(t.profiles["remote-demo"].host, "remote-demo.example.test");
            assert_eq!(t.powered.iter().map(|r| (r.name.as_str(), r.powers.clone(), r.refused.clone())).collect::<Vec<_>>(), vec![("demo", vec!["start"], None), ("remote-demo", vec!["host"], None)]);
        }

        #[test]
        fn a_file_that_uses_no_power_is_never_judged_by_the_guard() {
            let d = Dir::new("plain");
            d.put("plain.json", PLAIN, 0o600);
            let t = read_with(&d.dir(), &Hostile);
            assert!(t.invalid.is_empty() && t.powered.is_empty(), "{:?}", t.invalid);
            assert!(t.profiles.contains_key("plain"));
        }

        #[test]
        fn a_group_writable_profiles_directory_refuses_a_power_file_whole_and_leaves_a_plain_one_alone() {
            let d = Dir::new("gw");
            d.put("demo.json", START, 0o600);
            d.put("plain.json", PLAIN, 0o600);
            std::fs::set_permissions(d.dir(), std::fs::Permissions::from_mode(0o770)).unwrap();
            let t = read(&d.dir());
            assert!(!t.profiles.contains_key("demo"), "never loaded with the power dropped");
            assert!(t.profiles.contains_key("plain"));
            let row = t.invalid.iter().find(|r| r.stem.as_deref() == Some("demo")).expect("the file is listed as refused");
            assert_eq!(row.key.as_deref(), Some("start"));
            assert!(row.reason.contains("uses start") && row.reason.contains("the profiles directory") && row.reason.contains("writable by group or others") && row.reason.contains("The whole file is refused"), "{}", row.reason);
            assert_eq!(t.powered.len(), 1);
            assert!(t.powered[0].refused.as_deref().is_some_and(|w| w.contains("writable by group or others")));
        }

        #[test]
        fn a_symlinked_profiles_directory_refuses_a_power_file_and_a_symlinked_file_is_refused_as_ever() {
            let d = Dir::new("sl");
            let real = d.0.join("elsewhere");
            std::fs::DirBuilder::new().mode(0o700).create(&real).unwrap();
            std::fs::write(real.join("remote-demo.json"), REMOTE).unwrap();
            std::fs::set_permissions(real.join("remote-demo.json"), std::fs::Permissions::from_mode(0o600)).unwrap();
            std::fs::remove_dir(d.dir()).unwrap();
            std::os::unix::fs::symlink(&real, d.dir()).unwrap();
            let t = read(&d.dir());
            assert!(!t.profiles.contains_key("remote-demo"));
            assert!(t.invalid.iter().any(|r| r.reason.contains("symbolic link or lies behind one")), "{:?}", t.invalid);
            // a link to a file is refused with the file-level words, for every file
            let e = Dir::new("sl2");
            std::fs::write(e.0.join("outside.json"), REMOTE).unwrap();
            std::os::unix::fs::symlink(e.0.join("outside.json"), e.0.join("iris/profiles/remote-demo.json")).unwrap();
            let t = read(&e.dir());
            assert!(t.invalid.iter().any(|r| r.reason.contains("is a symbolic link, which iris never reads a profile through")), "{:?}", t.invalid);
        }

        #[test]
        fn a_platform_that_cannot_read_owner_and_mode_refuses_the_powers_and_names_why() {
            let d = Dir::new("nowin");
            d.put("demo.json", START, 0o600);
            let t = read_with(&d.dir(), &Hostile);
            assert!(!t.profiles.contains_key("demo"));
            let row = &t.invalid[0];
            assert!(row.reason.contains("does not say which user this process runs as") && row.reason.contains("The whole file is refused"), "{}", row.reason);
        }

        /// A listing that stopped at its cap cannot say there is no file for a name it has no row for, and a table that read every file never claims that.
        #[test]
        fn a_listing_that_hit_its_cap_says_so_and_an_unseen_name_is_not_a_local_one() {
            let d = Dir::new("cap");
            for i in 0..3 {
                d.put(&format!("p{i}.json"), &PLAIN.replace("plain", &format!("p{i}")), 0o600);
            }
            let whole = read_capped(&d.dir(), &crate::guard::RealFs, 3);
            assert!(!whole.listing_cut, "exactly the cap is a whole listing");
            assert!(!whole.unseen("ghost"), "a table that read everything knows ghost has no file");
            d.put("p3.json", &PLAIN.replace("plain", "p3"), 0o600);
            d.put("p4.json", &PLAIN.replace("plain", "p4"), 0o600);
            let cut = read_capped(&d.dir(), &crate::guard::RealFs, 3);
            assert!(cut.listing_cut, "five files and a cap of three");
            assert!(cut.unseen("ghost"), "a name with no row may have a file past the cap");
            let seen: Vec<&String> = cut.profiles.keys().collect();
            assert!(!seen.is_empty() && seen.iter().all(|n| !cut.unseen(n)), "a name that was read is known: {seen:?}");
            assert!(cut.note.as_deref().is_some_and(|n| n.contains("3")), "doctor says why the table is partial: {:?}", cut.note);
            assert!(!read(&d.dir()).listing_cut, "the real cap is 4096");
        }

        /// A profiles directory that is a link to nowhere is not an absent one: something is there and iris could not read through it.
        #[test]
        fn a_profiles_directory_that_is_a_dangling_link_is_unreadable_and_a_missing_one_is_absent() {
            let d = Dir::new("dangling");
            let dir = d.0.join("iris/profiles");
            std::fs::remove_dir_all(&dir).unwrap();
            assert_eq!(read(&d.dir()).state, "absent", "no path and no link is a box with no profiles");
            std::os::unix::fs::symlink(d.0.join("nowhere"), &dir).unwrap();
            let t = read(&d.dir());
            assert_eq!((t.state, t.note.as_deref()), ("unreadable", Some(DANGLING_LINK)), "{t:?}");
            // a link higher up the path that points nowhere hides the directory just as well
            std::fs::remove_file(&dir).unwrap();
            std::fs::remove_dir(d.0.join("iris")).unwrap();
            std::os::unix::fs::symlink(d.0.join("nowhere"), d.0.join("iris")).unwrap();
            let t = read(&d.dir());
            assert_eq!((t.state, t.note.as_deref()), ("unreadable", Some(DANGLING_LINK)), "{t:?}");
            // a link that resolves, to a directory that has no `profiles`, is a directory that is absent
            std::fs::remove_file(d.0.join("iris")).unwrap();
            std::fs::create_dir(d.0.join("elsewhere")).unwrap();
            std::os::unix::fs::symlink(d.0.join("elsewhere"), d.0.join("iris")).unwrap();
            assert_eq!(read(&d.dir()).state, "absent");
        }

        #[test]
        fn a_file_in_format_1_with_a_power_key_is_listed_refused_with_the_old_sentence() {
            let d = Dir::new("old");
            d.put("demo.json", &START.replace("\"format\": 2", "\"format\": 1"), 0o600);
            let t = read(&d.dir());
            assert_eq!(t.invalid[0].key.as_deref(), Some("start"));
            assert!(t.invalid[0].reason.starts_with("it would be a program or a place iris runs or enters"), "{}", t.invalid[0].reason);
            assert!(t.powered.is_empty());
        }

        #[test]
        fn the_doctor_block_lists_powers_and_the_guard_and_keeps_its_old_shape_when_no_file_uses_one() {
            let d = Dir::new("rep");
            d.put("plain.json", PLAIN, 0o600);
            let t = read(&d.dir());
            assert!(report(&t).get("powers").is_none(), "no file uses a power, so the block is the shape it always had");
            d.put("demo.json", START, 0o600);
            d.put("remote-demo.json", REMOTE, 0o600);
            std::fs::set_permissions(d.dir(), std::fs::Permissions::from_mode(0o770)).unwrap();
            let r = report(&read(&d.dir()));
            let Some(Value::List(rows)) = r.get("powers") else { panic!("{r:?}") };
            assert_eq!(rows.len(), 2);
            assert_eq!(rows[0].get("name"), Some(&Value::Str("demo".into())));
            assert_eq!(rows[0].get("powers"), Some(&Value::List(vec![Value::Str("start".into())])));
            assert_eq!(rows[0].get("guard"), Some(&Value::Str("refused".into())));
            assert!(matches!(rows[0].get("reason"), Some(Value::Str(w)) if w.contains("writable by group or others")));
            std::fs::set_permissions(d.dir(), std::fs::Permissions::from_mode(0o700)).unwrap();
            let r = report(&read(&d.dir()));
            let Some(Value::List(rows)) = r.get("powers") else { panic!() };
            assert_eq!(rows[1].get("guard"), Some(&Value::Str("passed".into())));
            assert_eq!(rows[1].get("remote"), Some(&Value::Bool(true)));
            assert!(rows[1].get("reason").is_none());
        }
    }

    #[test]
    fn an_origin_owned_by_another_profile_is_a_collision_by_name_only() {
        let mut t = Table { dir: "/d".into(), state: "ok", note: None, profiles: BTreeMap::new(), apps: BTreeMap::new(), invalid: Vec::new(), powered: Vec::new(), listing_cut: false };
        t.profiles.insert("first".into(), Profile { name: "first".into(), port: 8100, host: "localhost".into(), ..Profile::default() });
        t.profiles.insert("mine".into(), Profile { name: "mine".into(), port: 8100, host: "localhost".into(), allow_hosts: vec!["cdn.example.com".into()], ..Profile::default() });
        let r = report(&t);
        let Some(Value::List(c)) = r.get("collisions") else { panic!() };
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].get("owner"), Some(&Value::Str("first".into())));
        let Some(Value::List(w)) = r.get("widening") else { panic!() };
        assert_eq!(w[0].get("by_name_only"), Some(&Value::Bool(true)));
    }
}
