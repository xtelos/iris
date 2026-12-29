//! `iris serve REPO` and `iris down [REPO] [--sessions]` (P8-32): dev servers supervised as trees, and the take-the-box-down verb. Ports of
//! `cmd_serve` and `cmd_down` in the frozen `iris/cli.py` over [`iris_ritual::servers`] (the tree: `start`, `stop`, the listener checks) and
//! [`iris_state::doors::Doors`] (the session registry).
//!
//! **`serve`** resolves the profile exactly as `cli.run_verb` does (a profile file replaces the shipped profile of its name WHOLE, a
//! `<remote>@<sandbox>` name resolves from `sandboxes.json` or is refused `refused:sandbox` and never degrades to the shipped profile), then
//! starts its server. It prints `profile_source` beside the result (`cli._provenance`), and exits 0 for `started` and `already-up` only:
//! `started-unrecorded` is deliberately not a success. A remote profile is never started (I-13).
//!
//! **`down`** is `teardown_only`: it dials nothing, resolves no sandbox, and stops local things for whoever started them. Sessions go first
//! (a browser outliving the server it points at can wedge or serve a stale frame), each through the registry's own refusals (a record whose
//! identity cannot be confirmed is refused and KEPT), then the server of REPO, and on Linux the children it moved out of its group are ended
//! through their pins. The reap on entry is `session.reap_expired`, the front's, for every verb.

use iris_ritual::servers::{self, Ctx, DevProfile, RealClock, START_TIMEOUT};
use iris_script::sandboxes::{self, Resolved};
use iris_session::localprofiles;
use iris_state::contain::TempRoot;
use iris_state::dirs::{self, Env, Platform, ProcessEnv};
use iris_state::doors::{Answer as DoorAnswer, Doors};
use iris_state::identity::LinuxProc;
use iris_state::registry::Fallback;
use iris_state::signals::ProcSignals;
use iris_verdict::Value;

use crate::doctor;
use crate::route::Answer;
use crate::verbs;

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

fn pair(k: &str, v: Value) -> (String, Value) {
    (k.to_string(), v)
}

/// `cli.sandbox_refusal(exc)`, emitted by `cli.main` (outside the run, so no `profile_source`): exit 1.
pub(crate) fn sandbox_refusal(message: &str, as_json: bool) -> Answer {
    let payload = Value::Dict(vec![pair("verdict", s("unverified")), pair("state", s("refused:sandbox")), pair("reason", Value::Str(format!("sandbox profile refused: {message}")))]);
    Answer { stdout: doctor::render_flat(payload, as_json), stderr: String::new(), code: 1 }
}

use crate::profile_run::source_of;

/// `iris serve REPO [--json]`.
#[must_use]
pub fn serve(repo: &str, as_json: bool) -> Answer {
    verbs::reap();
    let env = ProcessEnv;
    serve_in(&env, repo, as_json, START_TIMEOUT)
}

/// [`serve`] over an environment, with the start timeout a test may shorten.
#[must_use]
pub fn serve_in(env: &dyn Env, repo: &str, as_json: bool, timeout: f64) -> Answer {
    let config = match dirs::config_dir(Platform::current(), env) {
        Ok(c) => c,
        Err(e) => return Answer { stdout: String::new(), stderr: format!("iris: no configuration location ({e:?})\n"), code: 1 },
    };
    // `resolve_once`: the profiles directory read ONCE for the run, and the sandbox a name asks for resolved before the verb runs
    let table = localprofiles::read(&iris_os::path::separated(&config, "profiles"));
    let profile = if repo.contains('@') {
        match sandboxes::resolve(repo, &iris_os::path::separated(&config, "sandboxes.json")) {
            Err(e) => return sandbox_refusal(&e.0, as_json),
            Ok(Resolved::Found(sbx)) => Some(DevProfile { name: repo.to_string(), port: sbx.port, host: sbx.base_host.clone(), scheme: sbx.base_scheme.clone(), start: None }),
            Ok(Resolved::NotASandbox) => None,
        }
    } else if let Some(local) = table.profiles.get(repo) {
        Some(DevProfile::of_file(local))
    } else {
        DevProfile::shipped(repo)
    };
    let source = source_of(repo, &table);
    let Some(profile) = profile else {
        let mut payload = vec![pair("state", s("unknown-repo")), pair("repo", s(&crate::types::typed(repo))), pair("port", Value::Null), pair("reason", Value::Str(verbs::unknown_reason(repo, &table)))];
        if let Some(src) = source {
            payload.push(pair("profile_source", s(src)));
        }
        return Answer { stdout: doctor::render_flat(Value::Dict(payload), as_json), stderr: String::new(), code: 1 };
    };
    let ctx = Ctx { env, clock: &RealClock };
    let mut out = servers::start(&ctx, &profile, timeout);
    if let (Value::Dict(items), Some(src)) = (&mut out, source) {
        items.push(pair("profile_source", s(src)));
    }
    // started-unrecorded is deliberately NOT a success: the server is up and iris cannot track it, so a caller chaining on `iris serve` has to stop
    // and look.
    let ok = matches!(out.get("state").and_then(Value::as_str), Some("started" | "already-up"));
    Answer { stdout: doctor::render_flat(out, as_json), stderr: String::new(), code: i32::from(!ok) }
}

/// `dict.update`: the keys of `other` replace in place or append, in `other`'s order.
fn update(into: &mut Vec<(String, Value)>, other: Value) {
    let Value::Dict(items) = other else { return };
    for (k, v) in items {
        match into.iter_mut().find(|(name, _)| *name == k) {
            Some(slot) => slot.1 = v,
            None => into.push((k, v)),
        }
    }
}

fn text_of(v: Option<&Value>) -> Option<String> {
    v.and_then(Value::as_str).map(str::to_string)
}

/// One `session._res(state, sid, url, reason, holder=..., owner=...)` row, in `RESULT_KEYS` order, for what a close answered.
fn session_row(a: &DoorAnswer, url: Value, owner: Value) -> Value {
    let keys = [
        "state", "arm", "session", "url", "reason", "pid", "artifact_dir", "deadline", "holder", "login", "blackhole", "moved", "owner", "open_sessions", "busy",
        "slots_unavailable", "dialog_open", "allow_hosts", "resolver_rule", "isolation", "device", "keep_tabs", "downloads", "uploads", "allow_host_sources",
        "live_take",
    ];
    let mut row: Vec<(String, Value)> = keys.iter().map(|k| ((*k).to_string(), Value::Null)).collect();
    let mut set = |k: &str, v: Value| {
        if let Some(slot) = row.iter_mut().find(|(name, _)| name == k) {
            slot.1 = v;
        }
    };
    set("state", s(&a.state));
    set("session", a.session.as_deref().map_or(Value::Null, s));
    set("url", url);
    set("reason", s(&a.reason));
    set("holder", a.holder.as_deref().map_or(Value::Null, s));
    set("owner", owner);
    Value::Dict(row)
}

/// `iris down [REPO] [--sessions] [--json]`.
#[must_use]
pub fn down(repo: Option<&str>, sessions: bool, as_json: bool) -> Answer {
    verbs::reap();
    let env = ProcessEnv;
    down_in(&env, repo, sessions, as_json)
}

/// [`down`] over an environment.
#[must_use]
pub fn down_in(env: &dyn Env, repo: Option<&str>, sessions: bool, as_json: bool) -> Answer {
    let mut payload: Vec<(String, Value)> = Vec::new();
    let mut rc = 0;
    if sessions {
        // `everyone=True`, and it is not an oversight: `iris down` is the take-the-box-down verb, so scoping only the browsers would be half a teardown
        // and would leave someone else's browser pointed at a server this command just stopped. The scoped verb is `iris session close --all`.
        let rows = close_everyone(env);
        let bad: Vec<&str> = rows.iter().filter(|(a, _)| !a.is_gone()).map(|(a, _)| a.state.as_str()).collect();
        let answers: Vec<DoorAnswer> = rows.iter().map(|(a, _)| a.clone()).collect();
        let (state, reason, closed) = Doors::down_sessions_summary(&answers);
        let any_bad = !bad.is_empty();
        payload.push(pair("state", Value::Str(state)));
        payload.push(pair("reason", Value::Str(reason)));
        payload.push(pair("sessions_closed", Value::Int(closed as i64)));
        payload.push(pair("sessions", Value::List(rows.into_iter().map(|(a, (url, owner))| session_row(&a, url, owner)).collect())));
        let mut v = Value::Dict(payload);
        iris_verdict::arms::stamp(&mut v);
        payload = match v {
            Value::Dict(d) => d,
            _ => Vec::new(),
        };
        if any_bad {
            rc = 1;
        }
    }
    if let Some(repo) = repo {
        // Captured BEFORE the merge: `payload.update(res)` on its own let a clean server stop overwrite a refused session teardown
        let sessions_state = text_of(payload.iter().find(|(k, _)| k == "state").map(|(_, v)| v));
        let sessions_reason = text_of(payload.iter().find(|(k, _)| k == "reason").map(|(_, v)| v));
        let gone = |st: &str| matches!(st, "terminated" | "killed" | "already-gone" | "closed");
        let sessions_bad = sessions_state.as_deref().is_some_and(|st| !gone(st));
        let ctx = Ctx { env, clock: &RealClock };
        let mut res = servers::stop(&ctx, repo, true);
        // the repo is the caller's text, printed: encoded here (the lookup and the reasons above it saw it as typed)
        if res.get("repo").is_some() {
            res.insert("repo", Value::Str(crate::types::typed(repo)));
        }
        let server_state = text_of(res.get("state")).unwrap_or_default();
        let server_reason = text_of(res.get("reason")).filter(|r| !r.is_empty()).unwrap_or_else(|| server_state.clone());
        let server_bad = !gone(&server_state);
        update(&mut payload, res);
        if sessions_bad {
            // Worst-first: the session refusal is the answer, and the server's outcome rides along in the reason rather than replacing it.
            if let Some(st) = &sessions_state {
                update(&mut payload, Value::Dict(vec![pair("state", s(st))]));
            }
            update(&mut payload, Value::Dict(vec![pair("reason", Value::Str(format!("{}; the server: {server_reason}", sessions_reason.unwrap_or_default())))]));
        }
        let mut v = Value::Dict(payload);
        iris_verdict::arms::stamp(&mut v);
        payload = match v {
            Value::Dict(d) => d,
            _ => Vec::new(),
        };
        if server_bad || sessions_bad {
            rc = 1;
        }
    }
    if payload.is_empty() {
        let v = Value::Dict(vec![pair("state", s("nothing-asked-for")), pair("reason", s("name a repo, or pass --sessions, or both"))]);
        return Answer { stdout: doctor::render_flat(v, as_json), stderr: String::new(), code: 2 };
    }
    let has_rows = payload.iter().any(|(k, _)| k == "sessions");
    let v = Value::Dict(payload);
    let stdout = if has_rows { doctor::render_rows(v, "sessions", as_json) } else { doctor::render_flat(v, as_json) };
    Answer { stdout, stderr: String::new(), code: rc }
}

/// `session.close_scoped(everyone=True)`: every recorded session through `close_session`, so a refusal stays a refusal; each with the `url` and the
/// `owner` its record carried (read before the close, as the Python reads them off the record).
fn close_everyone(env: &dyn Env) -> Vec<(DoorAnswer, (Value, Value))> {
    let (Ok(sessions_file), Ok(servers_file), Ok(tmp_dir)) =
        (dirs::sessions_file(Platform::current(), env), dirs::servers_file(Platform::current(), env), dirs::temp_dir(env))
    else {
        return Vec::new();
    };
    let Some(tmp) = TempRoot::new(&tmp_dir) else { return Vec::new() };
    let procs = LinuxProc::default();
    let signals = ProcSignals::new();
    let clock = iris_state::testclock::arm(env);
    let now = || match &clock {
        Some(c) => c.time(),
        None => std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64()),
    };
    let doors = Doors::new(&sessions_file, &servers_file, tmp, &procs, &signals, &now);
    let view = doors.sessions().read();
    let unreadable = matches!(view.fallback, Some(Fallback::Unreadable | Fallback::Corrupt | Fallback::UnsupportedVersion));
    let mut known: Vec<(String, (Value, Value))> = Vec::new();
    for (sid, rec) in view.registry.records().iter().chain(view.registry.held().iter()) {
        let url = rec.get("url").cloned().unwrap_or(Value::Null);
        known.push((sid.clone(), (url, doctor::owner_label(rec.get("holder")))));
    }
    doors
        .close_all_everyone()
        .into_iter()
        .map(|a| {
            let extra = if unreadable { None } else { a.session.as_ref().and_then(|sid| known.iter().find(|(k, _)| k == sid)).map(|(_, e)| e.clone()) };
            // not-recorded and unreadable answers carry no url and no owner
            let extra = if matches!(a.state.as_str(), "not-recorded" | "state-unreadable") { None } else { extra };
            (a, extra.unwrap_or((Value::Null, Value::Null)))
        })
        .collect()
}
