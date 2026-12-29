//! `iris look (--session SID | --url URL | --repo REPO) [--route R] [--out PATH] [--outside-root] [--grid N] [--budget N] [--settle S] [--dpr N] [--allow-scheme S] [--json]`
//! (P8-35): a port of `cmd_look` and `_look_with` over [`iris_ritual::look`]. A capture with a grid and a box on every ref, and nothing else: iris DRAWS AND THE AGENT
//! READS, so nothing here mints a verdict or feeds one.
//!
//! The forms are `observe`'s (see [`crate::observe_cli`]): `--url` and `--repo` are native one-shots, and `--session` is never live in a CLI process. A look's refusal
//! of a session is ALWAYS `no-such-session`, recorded or not (the Python's `cmd_look` never reads the registry), which is not what `observe` and `measure` say.
//! Nothing is handed to the Python (P8-48c stage 4). A call that names no target is the Python's `unknown-repo` over `None` (an empty `--session`, `--url` or `--repo` is read by truthiness, as the
//! Python reads it), an `--at` or a `--grid` past 64 bits is read and printed exact, and a `--repo` that resolves with no `--route` is the one place the frozen verb ends in a traceback
//! (`url_for(profile, None)` raises `AttributeError`): the answer is `unverified:no-target` in look's own shape, naming the missing route, which the Python cannot give (listed as an intended difference). Over MCP the frozen server answers the same input as a TOOL ERROR (`_call` lists `AttributeError`), so [`mcp_refusal`] does too, and never a normal result.

use iris_browser::discover::Mode;
use iris_ritual::baseline::{Browser, Page};
use iris_ritual::look as look_mod;
use iris_ritual::observe::{self, RefTable};
use iris_ritual::settle::RealClock;
use iris_session::localprofiles;
use iris_state::dirs::{self, Platform, ProcessEnv};
use iris_state::outpath::Door;
use iris_verdict::{pystr, Value};

use crate::argparse::Parsed;
use crate::observe_cli::{big_text, is_gone, one_shot_request, session_url, world_of};
use crate::profile_run;
use crate::route::Answer;

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

/// Decide who answers `iris look`: Rust, for every argv the parse accepts.
#[must_use]
pub fn decide(parsed: &Parsed, discovery: Mode) -> Answer {
    answer(parsed, discovery)
}

/// `cli._parse_point(text)` with Python's unbounded integers: `"640,320"` to `(640, 320)` as `Value`s (a coordinate past 64 bits stays exact), or the sentence for what is wrong.
fn parse_point(text: &str) -> Result<(Value, Value), String> {
    let parts: Vec<&str> = text.split(',').map(|p| p.trim_matches(pystr::is_space)).collect();
    if parts.len() != 2 {
        return Err(format!("--at takes x,y in CSS pixels, e.g. 640,320; got {}", pystr::str_repr(text)));
    }
    let mut out = Vec::with_capacity(2);
    for part in parts {
        let value = crate::types::py_int_text(part).and_then(|digits| Value::int_from_decimal(&digits));
        out.push(value.ok_or_else(|| format!("--at takes whole numbers of CSS pixels, got {}", pystr::str_repr(part)))?);
    }
    let y = out.pop().unwrap_or(Value::Null);
    let x = out.pop().unwrap_or(Value::Null);
    Ok((x, y))
}

/// `cli._look_with(b, refs, args, url=, emit=False)` WITHOUT the out-path tail (`finish`): what a look does on a browser it is given, over the table it is given (a one-shot's
/// own, or a held session's).
pub(crate) fn look_with(b: &Browser, page: &Page, refs: &mut RefTable, parsed: &Parsed, url: Option<&str>) -> Value {
    // `is not None`, NOT TRUTHINESS: `--budget 0` and `--grid 0` are requests a caller can make
    let budget = parsed.value("--budget").and_then(crate::types::py_int).unwrap_or(observe::DEFAULT_BUDGET);
    let settle = parsed.value("--settle").and_then(pystr::float_from_str).unwrap_or(0.0);
    let grid = parsed.value("--grid").and_then(crate::types::py_int).unwrap_or(look_mod::GRID);
    // a grid past 64 bits saturates for every comparison and is refused with its exact digits (the Python's unbounded integer)
    let big_grid = big_text(parsed, "--grid").and_then(|t| Value::int_from_decimal(&t));
    let clock = RealClock::new();
    if let Some(text) = parsed.value("--at") {
        // `--at`: what sits under a point, and nothing dispatched; the form returns before the overlay's own out-path
        return match parse_point(text) {
            Err(why) => look_mod::result("unverified:no-target", &format!("invalid --at: {why}"), vec![]),
            Ok((x, y)) => {
                let mut res = look_mod::describe_at(b, page, &x, &y, look_mod::TIMEOUT);
                res.insert("url", url.map_or(Value::Null, s));
                res
            }
        };
    }
    let seen = observe::observe(b, page, refs, budget, observe::TIMEOUT, settle, None, &clock);
    let nodes: Vec<Value> = match seen.get("nodes") {
        Some(Value::List(n)) => n.clone(),
        _ => Vec::new(),
    };
    // THE RECTS ARE READ FIRST AND THE PHOTOGRAPH IS TAKEN AFTER: `rects_for` is N round trips, so photographing first meant every box described a layout read
    // up to 0.4 s later
    let rects = look_mod::rects_for(b, page, &nodes, look_mod::TIMEOUT);
    let png = iris_ritual::visual::screenshot(b, page, 30.0).unwrap_or_default();
    if let Some(grid) = big_grid {
        return look_mod::refused_grid(&grid, url);
    }
    look_mod::look(b, page, &nodes, &png, url, grid, seen.get("state").and_then(Value::as_str), &rects)
}

/// `_look_with`'s tail: the overlay's picture goes through the out-path door, or is not returned at all.
pub(crate) fn finish(mut res: Value, parsed: &Parsed, env: &ProcessEnv) -> Value {
    let out_path = parsed.value("--out").filter(|p| !p.is_empty());
    let looked = res.get("state").and_then(Value::as_str) == Some("looked");
    match (looked, out_path) {
        (true, Some(path)) => {
            let outside = parsed.flags.contains(&"--outside-root");
            let door = Door::new(env);
            let encoded = res.get("out").and_then(Value::as_str).unwrap_or("").to_string();
            let write_error = match iris_ritual::visual::b64_decode(&encoded) {
                Some(bytes) => door.write_out(path, &bytes, outside, &[]),
                None => Some("Incorrect padding".to_string()),
            };
            match write_error {
                None => {
                    let named = door.named_out(path, outside, false, &[]);
                    iris_ritual::result::set(&mut res, "out", Value::Str(named.out));
                    if named.outside_root {
                        res.insert("outside_root", Value::Bool(true));
                    }
                    if let Some(note) = named.note.filter(|n| !n.is_empty()) {
                        res.insert("note", Value::Str(note));
                    }
                }
                Some(error) => {
                    iris_ritual::result::set(&mut res, "state", s("refused:out"));
                    iris_ritual::result::set(&mut res, "reason", Value::Str(format!("iris drew the picture and could not write it: {error}")));
                    // AND `out` IS CLEARED, or the failure path is the one that returns the picture's bytes through a terminal and an MCP response
                    iris_ritual::result::set(&mut res, "out", Value::Null);
                    iris_verdict::arms::stamp(&mut res);
                }
            }
        }
        // NO PATH, NO FILE, and the base64 is not returned either: a picture nobody asked to keep is not worth putting through a terminal
        (true, None) => iris_ritual::result::set(&mut res, "out", Value::Null),
        (false, _) => {}
    }
    res
}

/// The sentence of `unverified:no-target` on the command line.
const NO_TARGET_REASON: &str = "--repo names a profile and no page of it: pass --route ROUTE (or --url URL) to say which page to look at";

/// The one `look` the frozen verb ends in a traceback: no session, no `--url`, a `--repo` that RESOLVES, and no `--route` (`profiles.url_for(profile, None)` raises `AttributeError`). An unknown
/// repo is `unknown-repo` in both, so it is not this.
fn is_no_target(parsed: &Parsed, table: &localprofiles::Table, pin: Option<&iris_script::sandboxes::Sandbox>) -> bool {
    parsed.truthy("--session").is_none() && parsed.truthy("--url").is_none() && parsed.truthy("--repo").is_some() && parsed.value("--route").is_none() && session_url(parsed, table, pin).is_ok()
}

/// What the MCP server answers for [`is_no_target`] (P8-48c review F1). The frozen server runs `cmd_look` inside `_call`, which lists `AttributeError` among the exceptions a tool is expected to raise, so
/// over MCP the Python's traceback is a TOOL ERROR (`isError`, `iris_look failed: AttributeError: 'NoneType' object has no attribute 'startswith'`), not a payload. Here it is a tool error too, with the true
/// sentence in place of the Python's accident, and never a normal result a client would read as a look that happened. `None` for every other call. Reads the profiles and the sandbox table, writes nothing.
#[must_use]
pub fn mcp_refusal(parsed: &Parsed) -> Option<String> {
    let env = ProcessEnv;
    let config = dirs::config_dir(Platform::current(), &env).ok()?;
    let table = localprofiles::read(&iris_os::path::separated(&config, "profiles"));
    let pin = crate::sandbox_run::resolve_once(parsed.value("--repo"), parsed.value("--url"), &iris_os::path::separated(&config, "sandboxes.json")).ok()?;
    is_no_target(parsed, &table, pin.as_ref()).then(|| {
        "iris_look failed: unverified:no-target: repo names a profile and no page of it: pass route (or url) to say which page to look at".to_string()
    })
}

/// Answer `iris look` from this process's own environment.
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
    if let Some(sid) = parsed.truthy("--session") {
        // a session dies with the process holding its CDP pipe: none is live in this one, and a look does not say whether the registry knows the name
        return emit(look_mod::result("no-such-session", &format!("iris has no record of a live session {} in this process", pystr::str_repr(sid)), vec![]), 1);
    }
    // THE ONE TRACEBACK OF `look`: `--repo` that resolves, no `--url` and no `--route` (`profiles.url_for(profile, None)` raises `AttributeError` in the Python). Named here in look's own shape
    if is_no_target(parsed, &table, pin.as_ref()) {
        return emit(look_mod::result("unverified:no-target", NO_TARGET_REASON, vec![]), 1);
    }
    let url = match session_url(parsed, &table, pin.as_ref()) {
        Ok(u) => u,
        Err((state, reason)) => return emit(look_mod::result(&state, &reason, vec![]), 1),
    };
    let host = match crate::mcp::shared::host(world_of(&env, discovery)) {
        Ok(h) => h,
        Err(message) => return Answer { stdout: String::new(), stderr: format!("{message}\n"), code: 1 },
    };
    let mut request = one_shot_request(parsed, &url);
    // `look`'s own default idle TTL is 120 seconds, not the CLI's 600
    request.ttl = Some(Value::Float(parsed.value("--ttl").and_then(pystr::float_from_str).unwrap_or(120.0)));
    let opened = host.open(&request);
    if opened.get("state").and_then(Value::as_str) != Some("opened") {
        let get = |k: &str| opened.get(k).cloned().unwrap_or(Value::Null);
        return emit(look_mod::result(opened.get("state").and_then(Value::as_str).unwrap_or(""), opened.get("reason").and_then(Value::as_str).unwrap_or(""), vec![("url", s(&crate::types::typed(&url))), ("blackhole", get("blackhole")), ("isolation", get("isolation"))]), 1);
    }
    let sid = opened.get("session").and_then(Value::as_str).unwrap_or("").to_string();
    let looked = host.with_session(&sid, |sess| {
        let mut refs = RefTable::default();
        look_with(sess.browser(), sess.page(), &mut refs, parsed, Some(&url))
    });
    let closed = host.close(&sid, "close");
    let Some(res) = looked else { return Answer { stdout: String::new(), stderr: format!("iris: the session {sid} was not held by this process\n"), code: 1 } };
    let mut res = if parsed.value("--at").is_some() { res } else { finish(res, parsed, &env) };
    iris_ritual::result::set(&mut res, "blackhole", opened.get("blackhole").cloned().unwrap_or(Value::Null));
    iris_ritual::result::set(&mut res, "isolation", opened.get("isolation").cloned().unwrap_or(Value::Null));
    let closed_state = closed.get("state").and_then(Value::as_str).unwrap_or("").to_string();
    if !is_gone(&closed_state) {
        // ONE RESULT, AND THE LEAK OUTRANKS IT, which is `cmd_observe`'s shape line for line
        let judged = res.get("state").cloned().unwrap_or(Value::Null);
        let reason = format!(
            "iris drew the picture and could not close the browser it opened: {}. The picture itself was {}: {}",
            closed.get("reason").and_then(Value::as_str).unwrap_or("None"),
            pystr::str_repr(judged.as_str().unwrap_or("")),
            res.get("reason").and_then(Value::as_str).unwrap_or("None")
        );
        iris_ritual::result::set(&mut res, "state", s("leaked-browser"));
        res.insert("judged", judged);
        iris_ritual::result::set(&mut res, "reason", Value::Str(reason));
        iris_verdict::arms::stamp(&mut res);
    }
    let code = i32::from(res.get("state").and_then(Value::as_str) != Some("looked"));
    emit(res, code)
}
