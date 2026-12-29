//! `iris observe (--session SID | --url URL | --repo REPO) [--route R] [--budget N] [--settle S] [--dpr N] [--allow-scheme S] [--json]` (P8-35): a port of `cmd_observe`
//! over [`iris_ritual::observe`].
//!
//! **WHICH FORMS ARE NATIVE FROM THE CLI (T-25).** A session is real only in the process that holds its CDP pipe, and the MCP server (the one process that does,
//! beside `session open --hold`, which runs no verb) stays Python until P8-40. So from a shell:
//!
//! * `--url` and `--repo` are the one-shot composite a CLI process can honestly offer (open, observe, close, inside one process): NATIVE, on the same browser,
//!   the same slot pool, the same resolver rule and the same teardown as `baseline`.
//! * `--session` is never live in this process, whatever the registry says: the answer is the registry's, one of two named refusals
//!   (`refused:not-live-here` for a record, `no-such-session` for a name nobody recorded), NATIVE too. Observing a session that really is live is the MCP
//!   server's (`iris_observe`, P8-40), which reads the same [`iris_ritual::observe`].
//! * An EMPTY target is "not given", as the Python's truthiness reads it (P8-48c stage 4): `--session ""` and `--url ""` fall through to the profile lookup, and `unknown repo None` (or
//!   `unknown repo ''` for an empty `--repo`) is the answer. A `--budget` too large for a 64-bit integer clamps for the work and is printed back EXACT (`types::py_int_text`), as the Python's
//!   unbounded integers print it.
//! * A `--repo` that names a sandbox copy (`<remote>@<name>`) and a `--url` on the shared remote host's name are NATIVE since P8-39, and take the D-14 pin like every launch for a
//!   sandbox (the private certificate store and the leaf check, in [`iris_ritual::sessions::Host::open`]): a sandbox served under a certificate the pin did not sign is
//!   `refused:sandbox`, never an observation (`tests/sandbox_pin_doors.rs`).

use iris_browser::discover::Mode;
use iris_ritual::observe::{self, RefTable};
use iris_ritual::oneshot::World;
use iris_ritual::sessions::{self, OpenRequest};
use iris_ritual::settle::RealClock;
use iris_session::localprofiles::{self, Table};
use iris_session::policy;
use iris_state::dirs::{self, Platform, ProcessEnv};
use iris_verdict::{pystr, Value};

use crate::argparse::Parsed;
use crate::profile_run;
use crate::route::Answer;

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

/// The exact decimal text of an integer option that does not fit 64 bits (Python integers do not overflow, and `types::py_int` saturates), or `None` for one that fits or is not a number. A run that
/// prints the number back (the `budget` of an observation, the grid a look refuses) prints THIS text; the work itself is done with the saturated value, which is past every bound.
pub(crate) fn big_text(parsed: &Parsed, flag: &str) -> Option<String> {
    parsed.value(flag).and_then(crate::types::py_int_text).filter(|digits| digits.parse::<i64>().is_err())
}

/// Decide who answers `iris observe`: Rust, for every argv the parse accepts (P8-48c stage 4 removed the last hand-overs: an empty target and an integer past 64 bits).
#[must_use]
pub fn decide(parsed: &Parsed, discovery: Mode) -> Answer {
    answer(parsed, discovery)
}

/// What `_session_url` resolved: the URL a one-shot opens, or the refusal result (`unknown-repo`). A target is read by TRUTHINESS, as the Python reads it: an empty `--url` is not a url,
/// and a run that names no repo (or an empty one) says `unknown repo None` (or `''`).
pub(crate) fn session_url(parsed: &Parsed, table: &Table, pin: Option<&iris_script::sandboxes::Sandbox>) -> Result<String, (String, String)> {
    if let Some(url) = parsed.truthy("--url") {
        return Ok(url.to_string());
    }
    if let Some(sbx) = pin.filter(|_| parsed.value("--repo").is_some_and(|r| r.contains('@'))) {
        return Ok(crate::sandbox_run::url_for(sbx, parsed.value("--route").unwrap_or("/")));
    }
    let repo = parsed.truthy("--repo");
    match repo.and_then(|r| crate::verbs::profile_url(r, parsed.value("--route").unwrap_or("/"), table)) {
        Some(url) => Ok(url),
        None => Err(("unknown-repo".to_string(), crate::verbs::unknown_reason_of(parsed.value("--repo"), table))),
    }
}

/// The world a one-shot opens in, from this process's own environment.
pub(crate) fn world_of<'a>(env: &'a ProcessEnv, discovery: Mode) -> World<'a> {
    World {
        env,
        chrome_override: std::env::var_os(iris_browser::discover::IRIS_CHROME_ENV),
        platform: Platform::current(),
        target: iris_browser::pin::Target::current(),
        discovery,
        scheme_env: std::env::var_os(policy::ENV).map(|v| v.to_string_lossy().into_owned()),
    }
}

/// `--dpr` as the Python reads it, the LAUNCH ratio of a one-shot: `observe` and `look` take `_dpr_arg` (a whole number from 1 to 4, a usage error otherwise), and `measure`
/// takes a bare `int` with NO range, whose value is launched as given (`--force-device-scale-factor=-2`) and whose answer reports the ratio the browser then holds.
pub(crate) fn dpr_of(parsed: &Parsed) -> i64 {
    parsed.value("--dpr").and_then(crate::types::py_int).unwrap_or(1)
}

/// `cli._emit_observation`'s print: `--json` is the whole result, the human form prints every key but the listing and the nodes, then the listing.
fn render(res: Value, as_json: bool) -> String {
    if as_json {
        return crate::doctor::render_flat(res, true);
    }
    let mut res = iris_verdict::userinfo::seal_value(&res);
    iris_verdict::arms::stamp(&mut res);
    let Value::Dict(items) = &res else { return String::new() };
    let mut out = String::new();
    for (k, v) in items {
        if k == "listing" || k == "nodes" {
            continue;
        }
        let shown = match v {
            Value::Str(text) => text.clone(),
            other => iris_script::pyrepr::str_of(other),
        };
        out.push_str(&format!("{k:<16} {shown}\n"));
    }
    if let Some(Value::Str(listing)) = res.get("listing").filter(|l| !matches!(l, Value::Str(t) if t.is_empty())) {
        out.push('\n');
        out.push_str(listing);
        out.push('\n');
    }
    out
}

/// `session._recorded_isolation` and `_recorded_blackhole` of the record a refusal names: the policy the RECORD says, not the one-shot default (a widened session
/// refused here is still a widened session).
fn recorded_policy(row: &Value) -> (Value, Value) {
    (row.get("blackhole").cloned().unwrap_or(Value::Null), row.get("isolation").cloned().unwrap_or(Value::Null))
}

/// Answer `iris observe` from this process's own environment.
#[must_use]
pub fn answer(parsed: &Parsed, discovery: Mode) -> Answer {
    crate::verbs::reap();
    let as_json = parsed.flags.contains(&"--json");
    let env = ProcessEnv;
    let config = dirs::config_dir(Platform::current(), &env).unwrap_or_default();
    let table = localprofiles::read(&iris_os::path::separated(&config, "profiles"));
    // `run_verb`'s `resolve_once`: the sandbox this run names, resolved before anything else
    let pin = match crate::sandbox_run::resolve_once(parsed.value("--repo"), parsed.value("--url"), &iris_os::path::separated(&config, "sandboxes.json")) {
        Ok(p) => p,
        Err(message) => return crate::serve::sandbox_refusal(&message, as_json),
    };
    let repo = parsed.value("--repo");
    // `_emit_observation` at the print boundary: `_provenance` (`profile_source`, and a positive state over a profile iris did not honour is demoted, which
    // `run_verb` makes the exit code follow)
    let emit = |mut res: Value, code: i32| {
        let mut demoted = false;
        if let Some(r) = repo {
            profile_run::stamp(&mut res, r, &table);
            demoted = profile_run::demote_fallback(&mut res, r, &table);
        }
        Answer { stdout: render(res, as_json), stderr: String::new(), code: if demoted && code == 0 { 1 } else { code } }
    };
    if let Some(sid) = parsed.truthy("--session") {
        // a session dies with the process holding its CDP pipe: none is live in this one
        let row = match crate::snap_cli::recorded_row(sid) {
            Ok(r) => r,
            Err(message) => return Answer { stdout: String::new(), stderr: format!("{message}\n"), code: 1 },
        };
        let mut res = match &row {
            Some(_) => observe::result(
                "refused:not-live-here",
                &format!(
                    "session {} is recorded but was opened by another process, and a session cannot be driven from outside the process holding its CDP pipe. Observe it from there (iris_observe over MCP), or use `iris observe --url` for a one-shot.",
                    pystr::str_repr(sid)
                ),
                vec![("session", s(&crate::types::typed(sid)))],
            ),
            None => observe::result("no-such-session", &format!("iris has no record of a session {}", pystr::str_repr(sid)), vec![("session", s(&crate::types::typed(sid)))]),
        };
        if let Some(row) = &row {
            let (blackhole, isolation) = recorded_policy(row);
            iris_ritual::result::set(&mut res, "blackhole", blackhole);
            iris_ritual::result::set(&mut res, "isolation", isolation);
        }
        return emit(res, 1);
    }
    let url = match session_url(parsed, &table, pin.as_ref()) {
        Ok(u) => u,
        Err((state, reason)) => return emit(observe::result(&state, &reason, vec![]), 1),
    };
    let host = match crate::mcp::shared::host(world_of(&env, discovery)) {
        Ok(h) => h,
        Err(message) => return Answer { stdout: String::new(), stderr: format!("{message}\n"), code: 1 },
    };
    let opened = host.open(&one_shot_request(parsed, &url));
    if opened.get("state").and_then(Value::as_str) != Some("opened") {
        // Verbatim, never renamed: `unreachable` means the same thing here as everywhere else in iris
        let get = |k: &str| opened.get(k).cloned().unwrap_or(Value::Null);
        return emit(observe::result(opened.get("state").and_then(Value::as_str).unwrap_or(""), opened.get("reason").and_then(Value::as_str).unwrap_or(""), vec![("url", s(&crate::types::typed(&url))), ("blackhole", get("blackhole")), ("isolation", get("isolation"))]), 1);
    }
    let sid = opened.get("session").and_then(Value::as_str).unwrap_or("").to_string();
    let budget = parsed.value("--budget").and_then(crate::types::py_int).unwrap_or(observe::DEFAULT_BUDGET);
    let settle = parsed.value("--settle").and_then(pystr::float_from_str).unwrap_or(observe::DEFAULT_SETTLE);
    let clock = RealClock::new();
    let big_budget = big_text(parsed, "--budget");
    let looked = host.with_session(&sid, |sess| {
        let mut refs = RefTable::default();
        refs.budget_print = big_budget.clone();
        observe::observe(sess.browser(), sess.page(), &mut refs, budget, observe::TIMEOUT, settle, None, &clock)
    });
    let closed = host.close(&sid, "close");
    let Some(mut res) = looked else { return Answer { stdout: String::new(), stderr: format!("iris: the session {sid} was not held by this process\n"), code: 1 } };
    // THE POLICY THE ONE-SHOT'S BROWSER WAS OPENED UNDER (P6-29 round 2), not observe.result's constant
    iris_ritual::result::set(&mut res, "blackhole", opened.get("blackhole").cloned().unwrap_or(Value::Null));
    iris_ritual::result::set(&mut res, "isolation", opened.get("isolation").cloned().unwrap_or(Value::Null));
    let closed_state = closed.get("state").and_then(Value::as_str).unwrap_or("").to_string();
    iris_ritual::result::set(&mut res, "session", Value::Str(sid));
    iris_ritual::result::set(&mut res, "teardown", s(&closed_state));
    // The observation's own answer is kept on its own axis before `state` is allowed to become anything else
    let observation = res.get("state").cloned().unwrap_or(Value::Null);
    iris_ritual::result::set(&mut res, "observation", observation.clone());
    if !is_gone(&closed_state) {
        // A browser iris could not close is a leaked process, and it outranks a perfectly good listing
        let reason = format!(
            "the browser could not be closed ({closed_state}): {}. The observation itself was {}: {}",
            closed.get("reason").and_then(Value::as_str).unwrap_or("None"),
            pystr::str_repr(observation.as_str().unwrap_or("")),
            res.get("reason").and_then(Value::as_str).unwrap_or("None")
        );
        iris_ritual::result::set(&mut res, "state", s("leaked-browser"));
        iris_ritual::result::set(&mut res, "reason", Value::Str(reason));
        iris_verdict::arms::stamp(&mut res);
    }
    let code = i32::from(res.get("state").and_then(Value::as_str) != Some("observed"));
    emit(res, code)
}

/// `cli._GONE`: teardown states that mean "nothing of it is running any more".
pub(crate) fn is_gone(state: &str) -> bool {
    matches!(state, "terminated" | "killed" | "already-gone" | "closed")
}

/// `session.open_session(url, ttl=args.ttl, dpr=args.dpr, held=False, allow_schemes=...)`: the open a one-shot makes, WITH the registry record the frozen Python writes
/// for the length of the call (a concurrent `iris sessions` lists it, and it is taken out with the handle).
pub(crate) fn one_shot_request(parsed: &Parsed, url: &str) -> OpenRequest {
    OpenRequest {
        url: url.to_string(),
        ttl: Some(Value::Float(parsed.value("--ttl").and_then(pystr::float_from_str).unwrap_or(sessions::DEFAULT_TTL))),
        dpr: dpr_of(parsed),
        window: None,
        allow_all_hosts: false,
        owner: None,
        held: false,
        allow_schemes: parsed.all("--allow-scheme"),
        ..OpenRequest::default()
    }
}
