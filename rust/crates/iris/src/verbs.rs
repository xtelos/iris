//! The verbs that need no browser (P8-22): `profiles`, `sessions`, `ports` and `flow validate`, each a port of its `cmd_*` in the
//! frozen `iris/cli.py` with the answer the Python gives for every key.
//!
//! **READ-ONLY, ALL FOUR** (invariant I-10: a tool that changes anything claims nothing). `iris_sessions`, `iris_profiles` and the rest
//! keep a `readOnlyHint` only because the claim was measured, and `rust/crates/iris/tests/verbs_native.rs` repeats the measurement
//! for these implementations. What is written (nothing, except what the entry reaper does to a registry it can act on):
//!
//! * `cli.main` reaps on the way in, for every verb (`doctor::entry`): the reaper writes nothing when nothing is due (a lock-free
//!   view first), acts only on a record it can CONFIRM, and never acts on a view that is a fallback (missing, unreadable, corrupt,
//!   newer-format, previous boot). A record with no process behind it (expired or not) is one the registry would drop, so the Python
//!   and this port both rewrite the registry without it and make the lock sidecar: write-free holds only where the reaper has nothing
//!   to do (see `verbs_native.rs` and `docs/gotchas/sessions-processes-state.md`);
//! * `sessions` reads the registry and measures the slot pool (`/proc/locks` and `lstat`): no lock taken, no file made;
//! * `profiles` lists a directory and opens files for reading, and reads `sandboxes.json`;
//! * `ports` runs `lsof` and writes nothing;
//! * `flow validate` reads one file.

use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use iris_script::flow::{self, FlowRoots, PathError};
use iris_script::pyrepr;
use iris_script::sandboxes::{self, Resolved};
use iris_script::screenplay;
use iris_session::listing::{self, shipped_row, ProfileView, SHIPPED_ROWS};
use iris_session::localprofiles::{self, Table};
use iris_state::dirs::{self, Env, Platform, ProcessEnv};
use iris_verdict::text;
use iris_verdict::{pystr, Value};

use crate::doctor;
use crate::route::Answer;

fn failure(message: String) -> Answer {
    Answer { stdout: String::new(), stderr: format!("{message}\n"), code: 1 }
}

fn config_dir(env: &dyn Env) -> Result<String, Answer> {
    dirs::config_dir(Platform::current(), env).map_err(|e| failure(format!("iris: no configuration location ({e:?})")))
}

/// Every verb reaps on the way in (`cli.main`, after the parse and before the verb). A location the reaper cannot compute is no
/// failure of the verb: the Python's reaper catches everything and the verb goes on.
pub(crate) fn reap() {
    let _ = doctor::here(|w| doctor::entry(w, false));
}

// ---------------------------------------------------------------------------------------------------------------------
// profiles
// ---------------------------------------------------------------------------------------------------------------------

fn view_of(name: &str, table: &Table) -> Option<ProfileView> {
    table.profiles.get(name).map(ProfileView::local).or_else(|| shipped_row(name).map(ProfileView::shipped))
}

/// `profiles.known()`: every name a caller may use, the shipped ones and the valid local ones, sorted.
fn known(table: &Table) -> Vec<String> {
    let mut names: std::collections::BTreeSet<String> = SHIPPED_ROWS.iter().map(|r| r.name.to_string()).collect();
    names.extend(table.profiles.keys().cloned());
    names.into_iter().collect()
}

/// `profiles.unknown_reason(name)`: the sentence for a repo nothing answers to, naming a local file that was refused for it.
pub(crate) fn unknown_reason(name: &str, table: &Table) -> String {
    unknown_reason_of(Some(name), table)
}

/// [`unknown_reason`] for a repo that may not have been given at all: the Python formats `None` with `%r`, so a run that named no repo says `unknown repo None`.
pub(crate) fn unknown_reason_of(name: Option<&str>, table: &Table) -> String {
    if let Some(app) = name.filter(|n| table.apps.contains_key(*n)) {
        return format!("{} is an app profile: only `iris verify {app} ROUTE` and `iris session open --repo {app}` (`iris_open` over MCP) run it. Serving, sweeping, look, contrast, baselines, film and recurrence are not available for an app yet", pystr::str_repr(app));
    }
    let mut shown = format!("unknown repo {}; known: {}", name.map_or_else(|| "None".to_string(), pystr::str_repr), known(table).join(", "));
    if !table.apps.is_empty() {
        shown.push_str(&format!("; app profiles (verify and session open only): {}", table.apps.keys().cloned().collect::<Vec<_>>().join(", ")));
    }
    for row in table.invalid.iter().filter(|r| name.is_some() && r.stem.as_deref() == name) {
        let problem = match &row.key {
            Some(k) => format!("{k}: {}", row.reason),
            None => row.reason.clone(),
        };
        shown.push_str(&format!("; a local profile file for it ({}) was skipped: {problem}", row.file));
    }
    shown
}

/// `profiles.url_for(profiles.get(name), route)` for a name that is not a sandbox copy: a valid local file replaces the shipped profile of its name WHOLE, and the port is
/// always emitted. `None` for a name nothing answers to.
pub(crate) fn profile_url(name: &str, route: &str, table: &Table) -> Option<String> {
    let path = if route.starts_with('/') { route.to_string() } else { format!("/{route}") };
    if let Some(local) = table.profiles.get(name) {
        return Some(format!("{}://{}:{}{path}", local.scheme_or_http(), local.host, local.port));
    }
    shipped_row(name).map(|row| format!("{}://{}:{}{path}", row.scheme, row.host, row.port))
}

/// `iris profiles [--repo NAME] [--json]`.
#[must_use]
pub fn profiles(repo: Option<&str>, as_json: bool) -> Answer {
    reap();
    let env = ProcessEnv;
    let config = match config_dir(&env) {
        Ok(c) => c,
        Err(a) => return a,
    };
    let profiles_dir = iris_os::path::separated(&config, "profiles");
    let sandboxes_file = iris_os::path::separated(&config, "sandboxes.json");
    // `resolve_once`: the profiles directory read ONCE for the run, and the sandbox a name asks for resolved before the verb runs
    let table = localprofiles::read(&profiles_dir);
    let repo = repo.filter(|r| !r.is_empty());
    if let Some(name) = repo {
        let emit = |payload: Value, code: i32| Answer { stdout: doctor::render_flat(payload, as_json), stderr: String::new(), code };
        if name.contains('@') {
            match sandboxes::resolve(name, &sandboxes_file) {
                Err(e) => {
                    let payload = Value::Dict(vec![
                        ("verdict".to_string(), Value::Str("unverified".to_string())),
                        ("state".to_string(), Value::Str("refused:sandbox".to_string())),
                        ("reason".to_string(), Value::Str(format!("sandbox profile refused: {}", e.0))),
                    ]);
                    return emit(payload, 1);
                }
                Ok(Resolved::Found(sbx)) => {
                    let base = view_of(&sbx.base, &table).expect("a resolved sandbox names a profile");
                    let row = listing::listing(&ProfileView::sandbox(&base, &sbx.name, sbx.port));
                    return Answer { stdout: doctor::render_rows(rows_payload(vec![row]), "profiles", as_json), stderr: String::new(), code: 0 };
                }
                Ok(Resolved::NotASandbox) => {}
            }
        }
        return match table.apps.get(name).and_then(listing::app_listing).or_else(|| view_of(name, &table).map(|v| listing::listing(&v))) {
            Some(row) => Answer { stdout: doctor::render_rows(rows_payload(vec![row]), "profiles", as_json), stderr: String::new(), code: 0 },
            None => emit(
                Value::Dict(vec![
                    ("state".to_string(), Value::Str("unknown-repo".to_string())),
                    ("repo".to_string(), Value::Str(crate::types::typed(name))),
                    ("reason".to_string(), Value::Str(unknown_reason(name, &table))),
                ]),
                1,
            ),
        };
    }
    let mut rows: Vec<Value> = known(&table).iter().filter_map(|n| view_of(n, &table)).map(|v| listing::listing(&v)).collect();
    rows.extend(table.apps.values().filter_map(listing::app_listing));
    // declared sandboxes follow the shipped rows, same fixed shape; a broken file costs these rows and never the shipped ones
    for (_, sbx) in sandboxes::names(&sandboxes_file) {
        if let Some(base) = view_of(&sbx.base, &table) {
            rows.push(listing::listing(&ProfileView::sandbox(&base, &sbx.name, sbx.port)));
        }
    }
    Answer { stdout: doctor::render_rows(rows_payload(rows), "profiles", as_json), stderr: String::new(), code: 0 }
}

fn rows_payload(rows: Vec<Value>) -> Value {
    Value::Dict(vec![("count".to_string(), Value::Int(rows.len() as i64)), ("profiles".to_string(), Value::List(rows))])
}

// ---------------------------------------------------------------------------------------------------------------------
// sessions
// ---------------------------------------------------------------------------------------------------------------------

/// `policy._effective(url)`: what Chrome's URL parser starts from: the ends stripped of C0 controls and spaces, tab and newline gone.
fn effective(url: &str) -> String {
    let stripped = url.trim_matches(|c: char| (c as u32) <= 0x20);
    stripped.chars().filter(|c| !matches!(c, '\t' | '\n' | '\r')).collect()
}

/// `re.sub(r"(//)[^/?#\\]*@", r"\1***@", s)`.
fn sub_userinfo(s: &str) -> String {
    let c: Vec<char> = s.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < c.len() {
        if c[i] == '/' && c.get(i + 1) == Some(&'/') {
            let from = i + 2;
            let mut end = from;
            while end < c.len() && !matches!(c[end], '/' | '?' | '#' | '\\') {
                end += 1;
            }
            if let Some(at) = (from..end).rev().find(|&k| c[k] == '@') {
                out.push_str("//***@");
                i = at + 1;
                continue;
            }
        }
        out.push(c[i]);
        i += 1;
    }
    out
}

/// `re.sub(r"[^/:@\s?#\\]+:[^/@\s?#\\]*@", "***@", s)`.
fn sub_secret(s: &str) -> String {
    let c: Vec<char> = s.chars().collect();
    let first = |ch: char| !matches!(ch, '/' | ':' | '@' | '?' | '#' | '\\') && !pystr::is_space(ch);
    let rest = |ch: char| !matches!(ch, '/' | '@' | '?' | '#' | '\\') && !pystr::is_space(ch);
    let mut out = String::new();
    let mut i = 0;
    while i < c.len() {
        if first(c[i]) {
            let mut k = i;
            while k < c.len() && first(c[k]) {
                k += 1;
            }
            if c.get(k) == Some(&':') {
                let mut m = k + 1;
                while m < c.len() && rest(c[m]) {
                    m += 1;
                }
                if c.get(m) == Some(&'@') {
                    out.push_str("***@");
                    i = m + 1;
                    continue;
                }
            }
            out.extend(&c[i..k]);
            i = k;
        } else {
            out.push(c[i]);
            i += 1;
        }
    }
    out
}

/// `policy.redact(url, limit)`: a url safe to print: user information replaced, control characters escaped, length bounded.
#[must_use]
pub fn redact(url: &Value, limit: usize) -> String {
    let Value::Str(s) = url else { return String::new() };
    let replaced = sub_secret(&sub_userinfo(&effective(s)));
    text::printable(&replaced, Some(limit)).into_string()
}

/// `iris sessions [--json]` (the same function as `iris session list`).
#[must_use]
pub fn sessions(as_json: bool) -> Answer {
    let viewed = doctor::here(|w| {
        let view = doctor::entry(w, true)?.ok_or_else(|| "iris: no state location".to_string())?;
        let slots = doctor::slots_report(w, &view.file, view.rows.len());
        Ok::<_, String>((view, slots))
    });
    let (view, slots) = match viewed {
        Ok(v) => v,
        Err(message) => return failure(message),
    };
    let mut rows = view.rows;
    for row in &mut rows {
        // a recorded url may carry credentials (`http://user:pass@host`); a listing shows none (P6-23)
        if let Value::Dict(cells) = row {
            for (k, v) in cells.iter_mut() {
                if k == "url" && !matches!(v, Value::Null) {
                    *v = Value::Str(redact(v, 2048));
                }
            }
        }
    }
    let payload = Value::Dict(vec![
        ("count".to_string(), Value::Int(rows.len() as i64)),
        ("state_file".to_string(), Value::Str(view.file)),
        ("slots".to_string(), slots),
        ("sessions".to_string(), Value::List(rows)),
    ]);
    Answer { stdout: doctor::render_rows(payload, "sessions", as_json), stderr: String::new(), code: 0 }
}

// ---------------------------------------------------------------------------------------------------------------------
// ports
// ---------------------------------------------------------------------------------------------------------------------

/// `int(text)` as argparse's `type=int` reads it, as a value that may pass the machine's range (the Python's int is unbounded).
fn py_int_value(s: &str) -> Option<Value> {
    let mut mapped = String::with_capacity(s.len());
    for c in s.chars() {
        let cp = c as u32;
        if cp < 127 {
            mapped.push(c);
        } else if pystr::is_space(c) {
            mapped.push(' ');
        } else if let Some(v) = pystr::decimal_value(c) {
            mapped.push(char::from(b'0' + v as u8));
        } else {
            return None;
        }
    }
    let trimmed = mapped.trim_matches(|c: char| matches!(c, ' ' | '\t' | '\n' | '\u{b}' | '\u{c}' | '\r'));
    let (negative, body) = match trimmed.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, trimmed.strip_prefix('+').unwrap_or(trimmed)),
    };
    let mut digits = String::new();
    let mut prev_digit = false;
    for c in body.chars() {
        if c == '_' {
            if !prev_digit {
                return None;
            }
            prev_digit = false;
        } else if c.is_ascii_digit() {
            digits.push(c);
            prev_digit = true;
        } else {
            return None;
        }
    }
    if !prev_digit || digits.len() > 4300 {
        return None;
    }
    Value::int_from_decimal(&format!("{}{digits}", if negative { "-" } else { "" }))
}

/// What `iris ports` read of one port.
enum PortRead {
    /// `lsof` that could not LOOK (absent, could not be started, killed at its bound, or a status that is neither 0, "listed", nor 1, "found none"): the
    /// Python's `except (OSError, SubprocessError): return []` ran that together with "nobody holds it", and `iris ports` printed `free` for a port it never read.
    Unreadable,
    /// `lsof` ran and named no pid, and the kernel's socket tables list a `LISTEN` socket on the port: something holds it that `lsof` may not look at (another
    /// user's process, a service, a docker-published port, a `hidepid` `/proc`). `lsof -ti` ends 1 with no output for that exactly as it does for a free port.
    HeldUnseen,
    /// `lsof` ran and these are the pids it listed (none, and no listener in the kernel's table: nobody holds the port).
    Read(Vec<Value>),
}

/// `preflight.listeners(port)`: the pids with a TCP socket on `port`, from `lsof -ti tcp:PORT`, which is bounded at five seconds. `port` is already in
/// `1..=65535` (the caller refuses anything else BEFORE this runs: `lsof` rejects `tcp:-1`, `tcp:0` and `tcp:65536` with status 1, which would read as "found
/// none"). A [`PortRead`] is the same three-way answer as `iris_ritual::servers::Listeners`.
fn listeners(port: u16) -> PortRead {
    let spawned = Command::new("lsof").arg("-ti").arg(format!("tcp:{port}")).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn();
    let Ok(mut child) = spawned else { return PortRead::Unreadable };
    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(out) = stdout.as_mut() {
            let _ = out.read_to_end(&mut buf);
        }
        buf
    });
    let drain = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(err) = stderr.as_mut() {
            let _ = err.read_to_end(&mut buf);
        }
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let out = reader.join().unwrap_or_default();
    let _ = drain.join();
    if !status.is_some_and(|s| matches!(s.code(), Some(0 | 1))) {
        return PortRead::Unreadable;
    }
    let pids: Vec<Value> = String::from_utf8_lossy(&out)
        .split(pystr::is_space)
        .filter(|t| !t.is_empty())
        .filter(|t| t.chars().all(|c| pystr::decimal_value(c).is_some()))
        .filter_map(|t| Value::int_from_decimal(&t.chars().map(|c| char::from(b'0' + pystr::decimal_value(c).unwrap_or(0) as u8)).collect::<String>()))
        .collect();
    if pids.is_empty() && iris_proc::procnet::is_listening(port) {
        return PortRead::HeldUnseen;
    }
    PortRead::Read(pids)
}

/// The port a value names: a whole number in `1..=65535`, else `None` (the same range `iris_ritual::servers::port_arg` holds a recorded port to).
fn port_number(port: &Value) -> Option<u16> {
    match port {
        Value::Int(n) => u16::try_from(*n).ok().filter(|p| *p >= 1),
        _ => None,
    }
}

/// `iris ports PORT [--json]`: what is listening on a port. Answers `free` only for a port `lsof` read and found nobody on with no listener in the kernel's table;
/// `unknown` for one it could not read; `in-use` with `listeners: null` for one the kernel says is listening that `lsof` could not name; and refuses a value that is not a port.
#[must_use]
pub fn ports(port_text: &str, as_json: bool) -> Answer {
    reap();
    let Some(port) = py_int_value(port_text) else {
        return failure("iris: the port is not a number".to_string());
    };
    // A value that is not a port never reaches `lsof`: it rejects `tcp:-1`, `tcp:0`, `tcp:65536` and a huge number with status 1, the answer for "found none", and the
    // verb answered `free` for them. Nothing is asked, so nothing can be read as free.
    let Some(number) = port_number(&port) else {
        return failure("iris: the port is out of range: a port is a whole number from 1 to 65535".to_string());
    };
    let mut payload = match listeners(number) {
        PortRead::Read(found) => {
            let state = if found.is_empty() { "free" } else { "in-use" };
            Value::Dict(vec![("port".to_string(), port), ("listeners".to_string(), Value::List(found)), ("state".to_string(), Value::Str(state.to_string()))])
        }
        // `lsof` named nobody and the kernel lists a listener: the port is held and iris cannot say by whom, so `in-use` (not `free`), no list of listeners (an empty
        // one would say "nobody" in the other key) and the reason beside it
        PortRead::HeldUnseen => Value::Dict(vec![
            ("port".to_string(), port),
            ("listeners".to_string(), Value::Null),
            ("state".to_string(), Value::Str("in-use".to_string())),
            (
                "reason".to_string(),
                Value::Str(format!("`lsof` could not name what holds :{number} (a process of another user, a service or a container is not one it may look at), but the kernel lists a socket listening on it, so the port is in use")),
            ),
        ]),
        // `lsof` could not look: `free` would be a claim about a port nobody read, and an empty `listeners` would say the same thing in the other key,
        // so the list is `null` (not known) and the state is its own word, with the reason beside it
        PortRead::Unreadable => {
            let shown = pyrepr::repr_or_big(&port);
            Value::Dict(vec![
                ("port".to_string(), port),
                ("listeners".to_string(), Value::Null),
                ("state".to_string(), Value::Str("unknown".to_string())),
                (
                    "reason".to_string(),
                    Value::Str(format!("`lsof` could not be read (it is absent, could not be started, was killed at its five-second bound, or ended with a status other than listed or none found), so whether anything holds :{shown} is not known")),
                ),
            ])
        }
    };
    // `cmd_ports` stamps the arm itself, before it prints, so the human form carries `arm  None` as the JSON carries `"arm": null`
    iris_verdict::arms::stamp(&mut payload);
    Answer { stdout: doctor::render_flat(payload, as_json), stderr: String::new(), code: 0 }
}

// ---------------------------------------------------------------------------------------------------------------------
// flow validate
// ---------------------------------------------------------------------------------------------------------------------

/// `iris flow validate PATH [--json]`: check a screenplay without a session, a browser or a clock.
#[must_use]
pub fn flow_validate(path_arg: &str, as_json: bool) -> Answer {
    reap();
    let env = ProcessEnv;
    let config = match config_dir(&env) {
        Ok(c) => c,
        Err(a) => return a,
    };
    let checkout = doctor::checkout().map(|c| c.join("flows").to_string_lossy().into_owned());
    let roots = FlowRoots { config: iris_os::path::separated(&config, "flows"), checkout };
    let path = match flow::flow_path(path_arg, &roots) {
        Ok(p) => Ok(p),
        Err(PathError::Refused(why)) => Err(why),
    };
    let loaded = path.and_then(|path| flow::load(&path).map(|doc| (path, doc)));
    let (path, doc) = match loaded {
        Ok(v) => v,
        Err(why) => {
            // `unreadable`, NOT `invalid`: a typo'd path is not a claim that the DOCUMENT is wrong
            let payload = Value::Dict(vec![
                ("state".to_string(), Value::Str("unreadable".to_string())),
                ("path".to_string(), Value::Str(path_arg.to_string())),
                ("problems".to_string(), Value::List(vec![Value::Str(why.clone())])),
                ("reason".to_string(), Value::Str(why)),
                ("pacing".to_string(), Value::List(Vec::new())),
            ]);
            return Answer { stdout: doctor::render_flat(payload, as_json), stderr: String::new(), code: 1 };
        }
    };
    let verdict = screenplay::validate(&doc);
    let mut out = verdict.to_value();
    out.insert("path", Value::Str(path));
    out.insert("pacing", Value::List(screenplay::pacing(&doc)));
    Answer { stdout: doctor::render_flat(out, as_json), stderr: String::new(), code: i32::from(!verdict.valid) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_session::localprofiles::Profile;

    fn table_of(profiles: Vec<Profile>) -> Table {
        Table { dir: String::new(), state: "ok", note: None, profiles: profiles.into_iter().map(|p| (p.name.clone(), p)).collect(), apps: Default::default(), invalid: Vec::new(), powered: Vec::new(), listing_cut: false }
    }

    #[test]
    fn a_profile_files_url_carries_the_scheme_and_host_its_powers_gave_it() {
        let table = table_of(vec![
            Profile { name: "remote-demo".into(), port: 443, host: "remote-demo.example.test".into(), scheme: "https".into(), remote: true, ..Profile::default() },
            Profile { name: "demo".into(), port: 5173, host: "localhost".into(), scheme: "http".into(), ..Profile::default() },
            // a `Profile::default()` that no file produced has no scheme: it reads as http
            Profile { name: "bare".into(), port: 3999, host: "localhost".into(), ..Profile::default() },
        ]);
        assert_eq!(profile_url("remote-demo", "/app/", &table).as_deref(), Some("https://remote-demo.example.test:443/app/"));
        assert_eq!(profile_url("demo", "x", &table).as_deref(), Some("http://localhost:5173/x"));
        assert_eq!(profile_url("bare", "/", &table).as_deref(), Some("http://localhost:3999/"));
        assert_eq!(profile_url("no-such", "/", &table), None, "iris ships no profile: a name with no file is none");
    }
}
