//! `iris/credentials.py`: the credentials a login flow substitutes in, resolved by KEY at use time (P8-39, SPEC I-5, Q-8).
//!
//! A profile names a KEY, never a value. The values live in `~/.config/iris/credentials.json` (the committed defaults table is empty), and a
//! MISSING KEY IS A REFUSAL, never an anonymous run: iris signing in "as nobody" photographs the logged-out shell under a `pass`.
//!
//! **The secret type ([`Secret`]) has no `Debug`, no `Display`, no `Clone`, no `PartialEq` and no serializer** (SPEC I-5). The only door to the text is
//! [`Secret::expose`], so a password cannot reach a log line, a `{:?}` of a struct that holds one, a reason or a transcript by accident: a struct
//! that derives `Debug` over a `Secret` does not compile. `tests/secret_type.rs` pins the absence in both directions (a trait-absence check that fails to
//! build if one is added, and the doctests below, which are `compile_fail`). The memory is overwritten when the value is dropped.
//!
//! The control (a `compile_fail` block passes for ANY reason, so the crate and the door it uses are shown to resolve):
//!
//! ```
//! let s = iris_script::credentials::Secret::new("hunter2".to_string());
//! assert_eq!(s.expose(), "hunter2");
//! ```
//!
//! ```compile_fail
//! let s = iris_script::credentials::Secret::new("hunter2".to_string());
//! println!("{:?}", s);
//! ```
//!
//! ```compile_fail
//! let s = iris_script::credentials::Secret::new("hunter2".to_string());
//! println!("{}", s);
//! ```
//!
//! ```compile_fail
//! let s = iris_script::credentials::Secret::new("hunter2".to_string());
//! let t = s.clone();
//! ```
//!
//! **Q-8 is OPEN and this file does not answer it.** The frozen `credentials.config_path()` reads `$XDG_CONFIG_HOME` whatever it holds (a RELATIVE value
//! is honoured and resolves against the process's working directory at read time), where `paths.config_flows_dir` and the profile and sandbox
//! readers ignore a relative one. [`config_path`] reproduces the credentials behaviour exactly; `tests/credentials_differential.rs` pins it against the
//! frozen Python and names Q-8.

use iris_state::dirs::{Env, DirsError, Platform};
use iris_verdict::Value;

use crate::pyjson::{self, LoadError};
use crate::pyrepr::str_repr;

/// A credential value (a password). See the module docs: no `Debug`, no `Display`, no `Clone`, no `PartialEq`, no serializer.
pub struct Secret {
    text: String,
}

impl Secret {
    /// Wrap a value read from `credentials.json` (or a test's canary).
    #[must_use]
    pub fn new(text: String) -> Secret {
        Secret { text }
    }

    /// The text, for the ONE caller that types it or hands it to a scrubber. Never print the result.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.text
    }

    /// Is the value empty (it is never, for a usable credential)?
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }
}

impl Secret {
    /// Overwrite the bytes in place.
    fn wipe(&mut self) {
        wipe_string(&mut self.text);
    }
}

/// Overwrite a string's bytes in place (a volatile write, so the optimiser cannot drop it as a dead store). A zero byte is valid UTF-8, so the `String` stays valid. A copy the allocator
/// made when the string grew, and any other copy of it, is not reached: this wipes the buffer it is given.
pub fn wipe_string(text: &mut String) {
    // SAFETY: the buffer is owned by this String and valid for `len` bytes; 0 is a valid UTF-8 byte.
    unsafe {
        for b in text.as_mut_vec().iter_mut() {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
}

/// Credential values held as plain strings because the scrubs take `&str` (`secrets_for`: the password of a login and every value the browser remembers having typed), kept in a type that
/// OVERWRITES them when it goes (security audit F5 of P8-39) and that never prints them: its `Debug` says how many it holds. It reads as a slice of strings and cannot be built from a
/// borrowed one, so a copy is a decision made where it is made.
#[derive(Default)]
pub struct Wiped(Vec<String>);

impl Wiped {
    /// Take ownership of values that were already copied out of a [`Secret`] or typed.
    #[must_use]
    pub fn new(values: Vec<String>) -> Wiped {
        Wiped(values)
    }
}

impl std::ops::Deref for Wiped {
    type Target = [String];

    fn deref(&self) -> &[String] {
        &self.0
    }
}

impl std::fmt::Debug for Wiped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Wiped({} value(s))", self.0.len())
    }
}

impl Drop for Wiped {
    fn drop(&mut self) {
        for s in &mut self.0 {
            wipe_string(s);
        }
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// `(user, password)`: the pair a key resolves to.
pub struct Credential {
    pub user: String,
    pub password: Secret,
}

/// Why a key did not resolve, or why the file could not be read.
#[derive(Debug)]
pub enum Failure {
    /// `MissingCredential`: nothing defines the key. `message` is the sentence; the frozen `str(exc)` of a `KeyError` subclass is its `repr`, see [`Failure::str_of`].
    Missing { message: String },
    /// `MalformedCredential` (a `MissingCredential` subclass): the key is defined as something that is not a credential. The message names the key and the file, never a value.
    Malformed { message: String },
    /// The override file could not be read: a `ValueError` (not JSON, not an object) or an `OSError`. NOT a `MissingCredential`, so nothing in the frozen
    /// Python turns it into a refusal and it propagates.
    Unreadable { class: &'static str, message: String },
}

impl Failure {
    /// `str(exc)`: a `KeyError` subclass prints the `repr` of its one argument, so the sentence arrives QUOTED and escaped; a `ValueError` or `OSError` prints its message.
    #[must_use]
    pub fn str_of(&self) -> String {
        match self {
            Failure::Missing { message } | Failure::Malformed { message } => str_repr(message),
            Failure::Unreadable { message, .. } => message.clone(),
        }
    }

    /// Is this a `MissingCredential` (what `signin.perform` turns into a refusal)?
    #[must_use]
    pub fn is_missing(&self) -> bool {
        matches!(self, Failure::Missing { .. } | Failure::Malformed { .. })
    }
}

/// `os.path.join(base, "iris", "credentials.json")`.
fn join_config(base: &str) -> String {
    let mut out = base.to_string();
    for part in ["iris", "credentials.json"] {
        if out.ends_with('/') {
            out.push_str(part);
        } else {
            out.push('/');
            out.push_str(part);
        }
    }
    out
}

/// `credentials.config_path()`: where a per-box override lives. `$XDG_CONFIG_HOME` when it is non-empty, WHATEVER IT HOLDS (a relative value is kept as the
/// Python keeps it, Q-8), else `os.path.expanduser("~/.config")`.
///
/// The macOS and Windows locations are the table's claim (`iris_state::dirs`), not this file's: the frozen Python reads `~/.config` on every platform and the
/// rows that own the other two decide what iris does there (P8-24, P8-25).
///
/// # Errors
/// No home to expand `~` against, or a variable that is set but not UTF-8.
pub fn config_path(platform: Platform, env: &dyn Env) -> Result<String, DirsError> {
    match platform {
        Platform::Linux => {
            if env.not_unicode("XDG_CONFIG_HOME") {
                return Err(DirsError::NotUnicode("XDG_CONFIG_HOME"));
            }
            if let Some(base) = env.get("XDG_CONFIG_HOME").filter(|b| !b.is_empty()) {
                return Ok(join_config(&base));
            }
            let home = iris_state::dirs::home(env)?;
            Ok(join_config(&format!("{}/.config", home.trim_end_matches('/'))))
        }
        Platform::MacOs | Platform::Windows => iris_state::dirs::config_dir(platform, env).map(|d| format!("{d}/credentials.json")),
    }
}

/// A credential `{user, password}` with both fields non-empty strings.
fn usable(entry: &Value) -> bool {
    matches!(entry, Value::Dict(_)) && ["user", "password"].iter().all(|f| matches!(entry.get(f), Some(Value::Str(s)) if !s.is_empty()))
}

/// Python truthiness of a JSON value.
fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Int(n) => *n != 0,
        Value::BigInt(_) => true,
        Value::Float(f) => *f != 0.0,
        Value::Str(s) => !s.is_empty(),
        Value::List(l) => !l.is_empty(),
        Value::Dict(d) => !d.is_empty(),
    }
}

fn strerror(n: i32) -> String {
    // SAFETY: `strerror` returns a NUL-terminated string valid until the next call on this thread; copied at once.
    unsafe {
        let p = libc::strerror(n);
        if p.is_null() { String::new() } else { std::ffi::CStr::from_ptr(p).to_string_lossy().into_owned() }
    }
}

fn os_class(n: i32) -> &'static str {
    match n {
        libc::ENOENT => "FileNotFoundError",
        libc::EACCES | libc::EPERM => "PermissionError",
        libc::ENOTDIR => "NotADirectoryError",
        libc::EISDIR => "IsADirectoryError",
        _ => "OSError",
    }
}

/// The table `_table()` builds: the committed defaults (empty) updated with the file's entries, in file order.
///
/// `Ok(vec![])` for a file that does not exist; `Err` for one that cannot be read, is not JSON, or is not an object: the frozen `_overrides` RAISES rather than falling
/// back to the defaults, because someone who wrote that file meant to use it.
fn table(path: &str) -> Result<Vec<(String, Value)>, Failure> {
    if !std::path::Path::new(path).exists() {
        return Ok(Vec::new());
    }
    let body = std::fs::read(path).map_err(|e| {
        let n = e.raw_os_error().unwrap_or(0);
        Failure::Unreadable { class: os_class(n), message: format!("[Errno {n}] {}: {}", strerror(n), str_repr(path)) }
    })?;
    let loaded = match pyjson::loads_text(&body) {
        Ok(v) => v,
        Err(LoadError::Message(m)) => {
            return Err(Failure::Unreadable {
                class: "ValueError",
                message: format!("{path} is not valid JSON ({m}); iris will not fall back to its committed defaults, because you asked for these"),
            })
        }
        Err(LoadError::Recursion) => return Err(Failure::Unreadable { class: "RecursionError", message: "maximum recursion depth exceeded".to_string() }),
    };
    match loaded {
        Value::Dict(items) => Ok(items),
        _ => Err(Failure::Unreadable { class: "ValueError", message: format!("{path} must be an object of {{key: {{user, password}}}}") }),
    }
}

/// `credentials.passwords()`: every configured password, for a scrubber and for nothing else. Never fails: a file iris cannot read holds nothing to scrub.
///
/// The one function that returns a secret without being asked for a key, so it exists for `signin.scrub_known` alone: an error answer is built where nobody
/// knows which credential was in flight, and the only safe move is to remove all of them.
#[must_use]
pub fn passwords(platform: Platform, env: &dyn Env) -> Vec<Secret> {
    let Ok(path) = config_path(platform, env) else { return Vec::new() };
    let Ok(entries) = table(&path) else { return Vec::new() };
    entries
        .iter()
        .filter(|(_, v)| usable(v))
        .filter_map(|(_, v)| match v.get("password") {
            Some(Value::Str(p)) => Some(Secret::new(p.clone())),
            _ => None,
        })
        .collect()
}

/// `credentials.known()`: the key names iris can resolve, sorted. Names ONLY, never values.
///
/// # Errors
/// What `_table()` raises.
pub fn known(platform: Platform, env: &dyn Env) -> Result<Vec<String>, Failure> {
    let path = config_path(platform, env).map_err(no_home)?;
    let mut names: Vec<String> = table(&path)?.into_iter().filter(|(_, v)| usable(v)).map(|(k, _)| k).collect();
    names.sort();
    Ok(names)
}

fn no_home(e: DirsError) -> Failure {
    Failure::Unreadable { class: "RuntimeError", message: format!("cannot name the credentials file: {e:?}") }
}

/// `credentials.resolve(key)`: `(user, password)` for a key.
///
/// An entry that is present but not `{"user": <non-empty str>, "password": <non-empty str>}` is refused as [`Failure::Malformed`] before any value is read out of it
/// (a blank field would otherwise sign iris in as nobody, the anonymous run this module exists to refuse). An absent entry, and one that is falsy (`{}`, `null`, `0`, `""`),
/// is [`Failure::Missing`], naming the keys iris DOES know so a typo is one line to spot.
///
/// # Errors
/// [`Failure`].
pub fn resolve(platform: Platform, env: &dyn Env, key: &str) -> Result<Credential, Failure> {
    let path = config_path(platform, env).map_err(no_home)?;
    let entries = table(&path)?;
    // `dict.update`: a repeated key keeps the position of its first appearance and the value of its last
    let mut flat: Vec<(String, Value)> = Vec::new();
    for (k, v) in entries {
        match flat.iter_mut().find(|(have, _)| *have == k) {
            Some(slot) => slot.1 = v,
            None => flat.push((k, v)),
        }
    }
    let entry = flat.iter().find(|(k, _)| k == key).map(|(_, v)| v);
    if let Some(entry) = entry.filter(|e| truthy(e)) {
        if !usable(entry) {
            // NOT a repr of the entry: the value is the secret
            return Err(Failure::Malformed {
                message: format!(
                    "the credential {} in {path} must be an object whose 'user' and 'password' are non-empty strings, so iris cannot sign in with it and will not sign in anonymously",
                    str_repr(key)
                ),
            });
        }
        let text = |f: &str| match entry.get(f) {
            Some(Value::Str(s)) => s.clone(),
            _ => String::new(),
        };
        return Ok(Credential { user: text("user"), password: Secret::new(text("password")) });
    }
    let mut have: Vec<&String> = flat.iter().filter(|(k, v)| k != key && usable(v)).map(|(k, _)| k).collect();
    have.sort();
    let listed = if have.is_empty() { String::new() } else { format!(". iris knows: {}", have.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")) };
    Err(Failure::Missing {
        message: format!(
            "no credential named {}; define it in {path} as {{\"{key}\": {{\"user\": \"...\", \"password\": \"...\"}}}}{listed}. iris will not sign in anonymously: a profile that declares a login and runs without one photographs the logged-out shell and calls it a pass.",
            str_repr(key)
        ),
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_wiped_string_is_all_zero_bytes_and_still_a_valid_string() {
        let mut s = "hunter2-ünï".to_string();
        let len = s.len();
        wipe_string(&mut s);
        assert_eq!(s.len(), len);
        assert!(s.bytes().all(|b| b == 0), "{:?}", s.as_bytes());
    }

    #[test]
    fn held_values_never_print_and_read_as_a_slice() {
        let held = Wiped::new(vec!["hunter2".to_string(), "other".to_string()]);
        let shown = format!("{held:?}");
        assert_eq!(shown, "Wiped(2 value(s))");
        assert!(!shown.contains("hunter2"));
        assert_eq!(held.iter().map(String::as_str).collect::<Vec<_>>(), ["hunter2", "other"]);
        assert!(held.contains(&"other".to_string()) && !held.is_empty());
    }

    use super::*;
    use std::collections::HashMap;

    fn env(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs.iter().map(|(k, v)| ((*k).to_string(), (*v).to_string())).collect()
    }

    #[test]
    fn a_relative_xdg_config_home_is_honoured_as_the_frozen_credentials_module_does_q8() {
        // Q-8 (OPEN, not answered here): credentials.py reads the variable whatever it holds, where flows, profiles and sandboxes ignore a relative one
        let e = env(&[("HOME", "/h"), ("XDG_CONFIG_HOME", "rel/dir")]);
        assert_eq!(config_path(Platform::Linux, &e).unwrap(), "rel/dir/iris/credentials.json");
        assert_eq!(iris_state::dirs::config_dir(Platform::Linux, &e).unwrap(), "/h/.config/iris", "the other readers ignore it");
        let e = env(&[("HOME", "/h/"), ("XDG_CONFIG_HOME", "")]);
        assert_eq!(config_path(Platform::Linux, &e).unwrap(), "/h/.config/iris/credentials.json");
        let e = env(&[("HOME", "/"), ("XDG_CONFIG_HOME", "/c/")]);
        assert_eq!(config_path(Platform::Linux, &e).unwrap(), "/c/iris/credentials.json");
    }

    #[test]
    fn a_usable_entry_has_two_non_empty_string_fields() {
        let ok = Value::Dict(vec![("user".into(), Value::Str("u".into())), ("password".into(), Value::Str("p".into()))]);
        assert!(usable(&ok));
        for bad in [
            Value::Dict(vec![("user".into(), Value::Str(String::new())), ("password".into(), Value::Str("p".into()))]),
            Value::Dict(vec![("user".into(), Value::Str("u".into())), ("password".into(), Value::Int(5))]),
            Value::Str("u:p".into()),
            Value::Null,
        ] {
            assert!(!usable(&bad));
        }
    }

    #[test]
    fn a_wipe_zeroes_every_byte_and_leaves_the_length() {
        let mut s = Secret::new("hunter2-never-printed".to_string());
        s.wipe();
        assert_eq!(s.expose().len(), 21);
        assert!(s.expose().bytes().all(|b| b == 0));
    }

    #[test]
    fn a_keyerror_prints_the_repr_of_its_sentence() {
        let f = Failure::Missing { message: "no credential named 'x'".into() };
        assert_eq!(f.str_of(), "\"no credential named 'x'\"");
    }
}
