//! `iris baseline record|compare NAME (--session SID | --url URL | --repo REPO)` (P8-33): a port of `cmd_baseline` over [`iris_ritual::baseline`].
//!
//! Two modes, for the same reason `observe` has two: a session dies with the process holding its CDP pipe, so `--session` is really "the MCP server calling
//! `iris_baseline` between `iris_open` and `iris_close`", and a shell can never satisfy it: from the CLI it is a named refusal (`no-such-session`,
//! `refused:not-live-here`). `--url` / `--repo` is the composite a one-shot process CAN honestly offer: open, record or compare, close, inside one process.
//!
//! **Q-2 IS OPEN AND IS NOT DECIDED HERE.** What is recorded carries an environment stamp that includes `iris_version`, and this build's differs from the frozen
//! Python's (C-19): a baseline recorded by one and compared by the other is `unverified:baseline-env` naming `iris_version`, which is the Python's rule applied as
//! written. Every case a Python-recorded baseline would hit is in `docs/gotchas/pixel-look-effect.md`.
//!
//! **A sandbox is native here since P8-39, and pinned.** A `--repo` that names a sandbox copy (`<remote>@<name>`) and a `--url` on the shared remote host's name are answered by
//! this binary, and the one-shot takes the D-14 pin (the private certificate store and the leaf check, in [`iris_ritual::oneshot::open_for_session`]): a sandbox served under a
//! certificate the pin did not sign is `refused:sandbox`, never `recorded` or `visual-match` (security audit F1, `tests/sandbox_pin_doors.rs`). A one-shot widened by a profile file's `allow_hosts` for its origin is refused here, as the
//! Python refuses it: a baseline recorded with third-party hosts allowed and compared by a one-shot (which always blackholes) measured the policy, not the page.

use iris_browser::discover::Mode;
use iris_ritual::baseline::{self, DEFAULT_CHANNEL_TOLERANCE, DEFAULT_PIXEL_FRACTION};
use iris_session::hostlist;
use iris_session::localprofiles::{self, Table};
use iris_state::dirs::{self, Platform, ProcessEnv};
use iris_state::outpath::Door;
use iris_verdict::{pystr, Value};

use crate::argparse::Parsed;
use crate::profile_run;
use crate::route::Answer;

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

/// `_BASELINE_OK`: the states that exit 0.
fn ok_state(state: &str) -> bool {
    matches!(state, "recorded" | "visual-match")
}

/// Decide who answers `iris baseline`: Rust, for every argv the parse accepts (a sandbox name and a remote-host url are native since P8-39, and an empty target since P8-48c stage 4: it is read by
/// truthiness, as the Python reads it, so `--session ""` and `--url ""` fall through to `unknown repo None`).
#[must_use]
pub fn decide(parsed: &Parsed, discovery: Mode) -> Answer {
    answer(parsed, discovery)
}

/// What `_session_url` resolved: the URL a one-shot opens, or the error result.
fn session_url(parsed: &Parsed, table: &Table, pin: Option<&iris_script::sandboxes::Sandbox>) -> Result<String, Value> {
    if let Some(url) = parsed.truthy("--url") {
        return Ok(url.to_string());
    }
    if let Some(sbx) = pin.filter(|_| parsed.value("--repo").is_some_and(|r| r.contains('@'))) {
        return Ok(crate::sandbox_run::url_for(sbx, parsed.value("--route").unwrap_or("/")));
    }
    match parsed.truthy("--repo").and_then(|r| crate::verbs::profile_url(r, parsed.value("--route").unwrap_or("/"), table)) {
        Some(url) => Ok(url),
        None => Err(baseline::result("unknown-repo", &crate::verbs::unknown_reason_of(parsed.value("--repo"), table), vec![])),
    }
}

/// Answer `iris baseline` from this process's own environment.
#[must_use]
pub fn answer(parsed: &Parsed, discovery: Mode) -> Answer {
    crate::verbs::reap();
    let as_json = parsed.flags.contains(&"--json");
    let env = ProcessEnv;
    let config = dirs::config_dir(Platform::current(), &env).unwrap_or_default();
    let table = localprofiles::read(&iris_os::path::separated(&config, "profiles"));
    // `run_verb`'s `resolve_once` (P8-39): the sandbox this run names, resolved before anything else
    let pin = match crate::sandbox_run::resolve_once(parsed.value("--repo"), parsed.value("--url"), &iris_os::path::separated(&config, "sandboxes.json")) {
        Ok(p) => p,
        Err(message) => return crate::serve::sandbox_refusal(&message, as_json),
    };
    let repo = parsed.value("--repo");
    // `cli._emit` at the print boundary: `profile_source` on the result of a verb that resolved a profile by name, and a positive state over a profile iris did not
    // honour is demoted (and `run_verb` makes the exit code follow: 0 stays 0 only when nothing was demoted)
    let emit = |mut res: Value, code: i32| {
        let mut demoted = false;
        if let Some(r) = repo {
            profile_run::stamp(&mut res, r, &table);
            demoted = profile_run::demote_fallback(&mut res, r, &table);
        }
        Answer { stdout: crate::doctor::render_flat(res, as_json), stderr: String::new(), code: if demoted && code == 0 { 1 } else { code } }
    };
    // A PER-CALL VIEWPORT (P7-26) is checked before any session or browser. In a session `--dpr` is the override's ratio; in a one-shot it stays the LAUNCH ratio
    // (whole, as ever) and only the size is an override.
    let asked = match crate::snap_cli::viewport_of(parsed, parsed.truthy("--session").is_some()) {
        Ok(a) => a,
        Err(bad) => return emit(baseline::result("refused:viewport", &bad, vec![]), 1),
    };
    if let Some(sid) = parsed.truthy("--session") {
        // a session dies with the process holding its CDP pipe: none is live in this one
        let known = match crate::snap_cli::recorded(sid) {
            Ok(k) => k,
            Err(message) => return Answer { stdout: String::new(), stderr: format!("{message}\n"), code: 1 },
        };
        let (state, reason) = if known {
            (
                "refused:not-live-here",
                format!(
                    "session {} is recorded but was opened by another process, and a session cannot be driven from outside the process holding its CDP pipe. Use it from there (iris_baseline over MCP), or pass --url for a one-shot.",
                    pystr::str_repr(sid)
                ),
            )
        } else {
            ("no-such-session", format!("iris has no record of a session {}", pystr::str_repr(sid)))
        };
        return emit(baseline::result(state, &reason, vec![]), 1);
    }
    let url = match session_url(parsed, &table, pin.as_ref()) {
        Ok(u) => u,
        Err(res) => return emit(res, 1),
    };
    // A ONE-SHOT LOADS AT THE ASKED SIZE (P7-26, round 2): the browser is LAUNCHED at the window, so the page is born at that size and its load-time decisions (an
    // `innerWidth` check at init, a `srcset` pick, a server's answer) are the ones a visitor at that size gets. An override applied after the load would photograph
    // a page that decided at 1280. The stamp says which it was (`applied: launch`); a session can only resize.
    let sized: Option<(i64, i64)> = (asked.0.is_some() || asked.1.is_some() || asked.2.is_some()).then(|| (int_of(asked.0.as_ref()).unwrap_or(1280), int_of(asked.1.as_ref()).unwrap_or(800)));
    let dpr_launch = parsed.value("--dpr").and_then(crate::types::py_int).map_or(1, |n| u32::try_from(n).unwrap_or(1));
    // THROUGH THE HOST, as the frozen Python's `open_session(held=False)` is: the one-shot's record is written for the length of the call and taken out with the handle, so
    // the registry FILE exists afterwards (a later `sessions` says `persisted: true`), which a launch that never touched it did not
    let host = match crate::mcp::shared::host(crate::observe_cli::world_of(&env, discovery)) {
        Ok(h) => h,
        Err(message) => return Answer { stdout: String::new(), stderr: format!("{message}\n"), code: 1 },
    };
    let mut request = crate::observe_cli::one_shot_request(parsed, &url);
    request.ttl = Some(Value::Float(parsed.value("--ttl").and_then(pystr::float_from_str).unwrap_or(iris_ritual::sessions::DEFAULT_TTL)));
    request.dpr = i64::from(dpr_launch);
    request.window = sized;
    let opened = host.open(&request);
    if opened.get("state").and_then(Value::as_str) != Some("opened") {
        // Verbatim, never renamed: `unreachable` means the same thing here as everywhere else in iris
        return emit(baseline::result(opened.get("state").and_then(Value::as_str).unwrap_or(""), opened.get("reason").and_then(Value::as_str).unwrap_or(""), vec![]), 1);
    }
    let sid = opened.get("session").and_then(Value::as_str).unwrap_or("").to_string();
    let isolation = opened.get("isolation").and_then(Value::as_str).unwrap_or("default").to_string();
    if isolation != "default" {
        // THE ONE-SHOT'S RULE IS WIDENED TOO (P6-29 round 2): a profile file's `allow_hosts` for this origin is in the browser's resolver rule, and a baseline taken
        // under it measured the policy, not the page (the file is read on every call and can change between a record and its compare)
        let hosts: Vec<String> = match opened.get("allow_hosts") {
            Some(Value::List(items)) => items.iter().filter_map(|v| v.as_str().map(str::to_string)).collect(),
            _ => Vec::new(),
        };
        let said = hostlist::say(&hosts);
        let teardown = host.close(&sid, "close").get("state").and_then(Value::as_str).unwrap_or("").to_string();
        let reason = format!(
            "the one-shot would run under a widened resolver rule (isolation: {isolation}; hosts allowed: {said}), and a baseline must be captured under the same resolver policy every compare uses (third-party hosts blackholed). A local profile file's allow_hosts for this origin widened it: remove them, or baseline another origin"
        );
        return emit(baseline::result("refused:widened-session", &reason, vec![("teardown", s(&teardown))]), 1);
    }
    let looked = host.with_session(&sid, |sess| match sized {
        Some(window) => {
            let launched = iris_ritual::emulation::launch_record(sess.browser(), sess.page(), window, i64::from(dpr_launch), None);
            one_shot_core(sess.browser(), sess.page(), parsed, &env, Some(launched))
        }
        None => one_shot_core(sess.browser(), sess.page(), parsed, &env, None),
    });
    let teardown = host.close(&sid, "close").get("state").and_then(Value::as_str).unwrap_or("").to_string();
    let Some(mut res) = looked else { return Answer { stdout: String::new(), stderr: format!("iris: the session {sid} was not held by this process\n"), code: 1 } };
    // The visual answer is kept on its own axis before `state` is allowed to become anything else
    let comparison = res.get("state").cloned().unwrap_or(Value::Null);
    iris_ritual::result::set(&mut res, "session", Value::Str(sid));
    iris_ritual::result::set(&mut res, "teardown", s(&teardown));
    iris_ritual::result::set(&mut res, "comparison", comparison);
    let state = res.get("state").and_then(Value::as_str).unwrap_or("").to_string();
    let code = i32::from(!ok_state(&state));
    emit(res, code)
}

fn int_of(v: Option<&Value>) -> Option<i64> {
    match v {
        Some(Value::Int(n)) => Some(*n),
        _ => None,
    }
}

/// `_baseline_on(b, args, None, launched=launched)` and `_baseline_core`: the one-shot's record or compare on the page it opened.
fn one_shot_core(b: &baseline::Browser, page: &baseline::Page, parsed: &Parsed, env: &ProcessEnv, launched: Option<iris_ritual::emulation::Viewport>) -> Value {
    let Some(vp) = launched else { return core(b, page, parsed, env) };
    let mut res = if vp.read_back == Some(true) { core(b, page, parsed, env) } else { baseline::result("unverified:viewport", &iris_ritual::emulation::describe_viewport(&vp), vec![]) };
    iris_ritual::result::set(&mut res, "viewport", vp.to_value());
    res
}

/// `cli._baseline_core`: record or compare on `b`.
pub(crate) fn core(b: &baseline::Browser, page: &baseline::Page, parsed: &Parsed, env: &ProcessEnv) -> Value {
    let door = Door::new(env);
    let outside = parsed.flags.contains(&"--outside-root");
    // A CALLER's `--dir` is judged like any other output: a relative one means the same directory to a record and to a compare (under the artifact root, or the
    // cwd with --outside-root), and an absolute one outside the root and the baseline store needs the flag. The default store is iris's own, beside the session state.
    let name = parsed.value("name").unwrap_or("");
    let directory = match parsed.value("--dir").filter(|d| !d.is_empty()) {
        Some(d) => match door.out_target(d, outside) {
            Ok(t) => t,
            Err(why) => {
                return baseline::result("refused:out", &format!("could not resolve --dir {} ({why})", crate::types::typed(d)), vec![("name", s(&crate::types::typed(name))), ("out_error", Value::Str(why))]);
            }
        },
        None => door.baselines_root(),
    };
    if parsed.value("action") == Some("record") {
        return baseline::record(b, page, &door, &directory, name, outside, &[door.baselines_root()]);
    }
    let channel = parsed.value("--channel-tolerance").and_then(crate::types::py_int_text).and_then(|t| Value::int_from_decimal(&t)).unwrap_or(Value::Int(DEFAULT_CHANNEL_TOLERANCE));
    let fraction = parsed.value("--pixel-fraction").and_then(pystr::float_from_str).unwrap_or(DEFAULT_PIXEL_FRACTION);
    let (channel, fraction, note) = baseline::sane_tolerances(&channel, fraction);
    let mut res = baseline::compare(b, page, &door, &directory, name, channel, fraction, parsed.value("--out"), 30.0, outside);
    if !note.is_empty() {
        let reason = res.get("reason").and_then(Value::as_str).unwrap_or("").to_string();
        iris_ritual::result::set(&mut res, "reason", Value::Str(format!("{reason} ({note})")));
    }
    res
}
