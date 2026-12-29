//! `iris measure (--session SID | --url URL | --repo REPO) [--ref R]... [--selector CSS]... [--style P]... [--snapshot] [--route R] [--settle S] [--dpr N] [--allow-scheme S] [--json]`
//! (P8-35): a port of `cmd_measure` over [`iris_ritual::measure`]. Where things are, in the viewport's own CSS pixels, and whether they render: a reading, no verdict.
//!
//! The forms are `observe`'s (see [`crate::observe_cli`]): `--url` and `--repo` are native one-shots, `--session` is the registry's refusal, and every refusal of what
//! the caller CHOSE (`--snapshot`, a style name, a target, a request too large to answer) is decided before a browser or a session is touched, in the Python's order.
//! A role and name LOCATOR (`--role`, `--name`, `--nth`) is native since P8-36. Nothing is handed to the Python (P8-48c stage 4): an empty `--session`, `--url` or `--repo` is "not given", as the
//! Python's truthiness reads it, and an integer past 64 bits is read exact (`--nth` is judged against its range and never printed; `--dpr` is launched as the Python's unbounded integer, text and all).

use iris_browser::discover::Mode;
use iris_ritual::measure::{self, MEASURED};
use iris_ritual::observe::RefTable;
use iris_session::localprofiles;
use iris_state::dirs::{self, Platform, ProcessEnv};
use iris_verdict::{pystr, Value};

use crate::argparse::Parsed;
use crate::observe_cli::{big_text, is_gone, one_shot_request, session_url, world_of};
use crate::profile_run;
use crate::route::Answer;

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

/// Decide who answers `iris measure`: Rust, for every argv the parse accepts.
#[must_use]
pub fn decide(parsed: &Parsed, discovery: Mode) -> Answer {
    answer(parsed, discovery)
}

/// What `cmd_measure` decides from the caller's own words before it touches a session or a browser, in the Python's order: the snapshot form, the style names, the targets, the size of the
/// request. `Err` is the refusal result.
pub(crate) fn prelude(parsed: &Parsed) -> Result<(Vec<String>, Vec<measure::Target>), Value> {
    if parsed.flags.contains(&"--snapshot") {
        return Err(measure::result(
            "refused:snapshot-not-built",
            "the whole-document snapshot form is not built: a 25,000-node page is megabytes of reply and needs its own cap; measure the targets you need by ref, locator or selector",
            vec![],
        ));
    }
    // everything a caller chose is checked BEFORE a browser is touched
    let styles = measure::check_styles(&parsed.all("--style")).map_err(|why| measure::result("refused:target", &why, vec![]))?;
    // `measure.nth_arg`: a whole number, else the text itself, which `check_nth` then refuses (`nan` is not "no nth")
    let nth = parsed.value("--nth").map(|t| crate::types::py_int(t).map_or_else(|| Value::Str(t.to_string()), Value::Int));
    let targets = measure::targets_from_flags(&parsed.all("--ref"), &parsed.all("--selector"), parsed.value("--role"), parsed.value("--name"), nth.as_ref()).map_err(|why| measure::result("refused:target", &why, vec![]))?;
    if let Some(too_large) = measure::check_size(&targets, &styles) {
        return Err(measure::result("refused:too-large", &too_large, vec![]));
    }
    Ok((styles, targets))
}

/// `numeric.clamped("settle", args.settle, 0.0, 0.0, 30.0)`: a number out of range is clamped, anything else is the default.
pub(crate) fn settle_of(parsed: &Parsed) -> f64 {
    parsed.value("--settle").and_then(pystr::float_from_str).filter(|v| v.is_finite()).map_or(0.0, |v| v.clamp(0.0, 30.0))
}

/// Answer `iris measure` from this process's own environment.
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
    let emit = |mut res: Value, code: i32| {
        let mut demoted = false;
        if let Some(r) = repo {
            profile_run::stamp(&mut res, r, &table);
            demoted = profile_run::demote_fallback(&mut res, r, &table);
        }
        Answer { stdout: crate::doctor::render_flat(res, as_json), stderr: String::new(), code: if demoted && code == 0 { 1 } else { code } }
    };
    let (styles, targets) = match prelude(parsed) {
        Ok(v) => v,
        Err(refusal) => return emit(refusal, 1),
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
                    "session {} is recorded but was opened by another process, and a session cannot be measured from outside the process holding its CDP pipe. Measure it from there (iris_measure over MCP), or use `iris measure --url` for a one-shot.",
                    pystr::str_repr(sid)
                ),
            )
        } else {
            ("no-such-session", format!("iris has no record of a session {}", pystr::str_repr(sid)))
        };
        return emit(measure::result(state, &reason, vec![("session", s(&crate::types::typed(sid)))]), 1);
    }
    let url = match session_url(parsed, &table, pin.as_ref()) {
        Ok(u) => u,
        Err((state, reason)) => return emit(measure::result(&state, &reason, vec![]), 1),
    };
    let host = match crate::mcp::shared::host(world_of(&env, discovery)) {
        Ok(h) => h,
        Err(message) => return Answer { stdout: String::new(), stderr: format!("{message}\n"), code: 1 },
    };
    let mut request = one_shot_request(parsed, &url);
    // a `--dpr` past 64 bits is launched as the Python's unbounded integer prints it (`dpr` saturates)
    request.dpr_text = big_text(parsed, "--dpr");
    let opened = host.open(&request);
    if opened.get("state").and_then(Value::as_str) != Some("opened") {
        let get = |k: &str| opened.get(k).cloned().unwrap_or(Value::Null);
        return emit(measure::result(opened.get("state").and_then(Value::as_str).unwrap_or(""), opened.get("reason").and_then(Value::as_str).unwrap_or(""), vec![("url", s(&crate::types::typed(&url))), ("blackhole", get("blackhole")), ("isolation", get("isolation"))]), 1);
    }
    let sid = opened.get("session").and_then(Value::as_str).unwrap_or("").to_string();
    // `numeric.clamped("settle", args.settle, 0.0, 0.0, 30.0)`: a number out of range is clamped, anything else is the default
    let settle = settle_of(parsed);
    let looked = host.with_session(&sid, |sess| {
        let mut refs = RefTable::default();
        measure::read(sess.browser(), sess.page(), &mut refs, &targets, &styles, settle, measure::DEADLINE)
    });
    let closed = host.close(&sid, "close");
    let Some(mut res) = looked else { return Answer { stdout: String::new(), stderr: format!("iris: the session {sid} was not held by this process\n"), code: 1 } };
    for (k, v) in [("url", s(&crate::types::typed(&url))), ("blackhole", opened.get("blackhole").cloned().unwrap_or(Value::Null)), ("isolation", opened.get("isolation").cloned().unwrap_or(Value::Null))] {
        iris_ritual::result::set(&mut res, k, v);
    }
    let closed_state = closed.get("state").and_then(Value::as_str).unwrap_or("").to_string();
    if !is_gone(&closed_state) {
        // ONE RESULT, AND THE LEAK OUTRANKS IT: a second document from a `finally` would make the output unparseable
        let measured_state = res.get("state").cloned().unwrap_or(Value::Null);
        let reason = format!(
            "iris measured and could not close the browser it opened: {}. The measurement itself was {}: {}",
            closed.get("reason").and_then(Value::as_str).unwrap_or("None"),
            pystr::str_repr(measured_state.as_str().unwrap_or("")),
            res.get("reason").and_then(Value::as_str).unwrap_or("None")
        );
        iris_ritual::result::set(&mut res, "state", s("leaked-browser"));
        res.insert("measured_state", measured_state);
        iris_ritual::result::set(&mut res, "reason", Value::Str(reason));
        iris_verdict::arms::stamp(&mut res);
    }
    let code = i32::from(res.get("state").and_then(Value::as_str) != Some(MEASURED));
    emit(res, code)
}
