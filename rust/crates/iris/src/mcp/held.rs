//! The session branch of the reading verbs, over a session THIS process holds (P8-40, stage 4): `observe`, `look`, `measure`, `check`, `wait`, `pause`, `tabs`, `tab`, `snap`
//! and `baseline`, each the `session.live(...)` half of the frozen `cmd_*`, which a CLI process can never reach (T-25) and the MCP server is the one process that does.
//!
//! The shape of every one is the Python's: the arguments the caller chose are judged first where the Python judges them first, then `session.require_live` (a session being
//! reaped, or holding a dialog, is a named refusal and the browser is not touched), then the verb over the session's browser and its OWN ref table, the session's `blackhole` and
//! `isolation` laid over the answer, a step logged where the Python logs one, and the answer scrubbed of every credential typed into the session (`scrub_result`).
//!
//! A session that is not live HERE never reaches this module: the argv goes on to the CLI forms, whose native answer is the registry's refusal (`refused:not-live-here` for a record,
//! `no-such-session` for a name nobody recorded, and `look` says `no-such-session` for both, as the Python does).
//!
//! **The locks.** The calls on one session are serialised by the server's gate, so the session's [`shared::SessionState`] is held for a whole call and never contended. The host's
//! per-session lock (`Host::with_session`) is held for the verb and nothing else of the host is touched inside it: `require_live` and the lease are taken BEFORE it.

use iris_ritual::act::real::RealDrive;
use iris_ritual::act::steps::{ledger_verdict, scrub_result, step_result, CALLER_READING_KEYS};
use iris_ritual::baseline::{self, Browser, Page};
use iris_ritual::emulation;
use iris_ritual::look as look_mod;
use iris_ritual::measure;
use iris_ritual::observe;
use iris_ritual::settle::RealClock;
use iris_ritual::sessions::{Host, Session, Step};
use iris_ritual::tabs::{self, TabSession};
use iris_ritual::{check, visual, wait};
use iris_script::locators as script_locators;
use iris_session::hostlist;
use iris_state::dirs::ProcessEnv;
use iris_state::outpath::Door;
use iris_verdict::{pystr, text, Value};

use crate::argparse::Parsed;
use crate::mcp::shared::{self, SessionState};

/// An exception the verb raises where the Python's would (a tool error, `<tool> failed: <exc>: <detail>`). An EMPTY `exc` is not an exception: it is a named refusal of a call
/// with no native path (`refused:not-native`), whose `detail` is the whole text.
pub struct Raised {
    pub exc: &'static str,
    pub detail: String,
}

type Out = Result<Value, Raised>;

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

fn set(res: &mut Value, key: &str, value: Value) {
    iris_ritual::result::set(res, key, value);
}

/// The verbs this module answers over a held session.
#[must_use]
pub fn handles(path: &str) -> bool {
    matches!(path, "observe" | "look" | "measure" | "check" | "wait" | "pause" | "tabs" | "tab switch" | "tab close" | "snap" | "baseline")
}

/// The session a parsed call names, when this process holds it: `Some(sid)` only for a verb this module answers and a handle that exists now.
#[must_use]
pub fn live_target<'p>(host: &Host<'_>, parsed: &'p Parsed) -> Option<&'p str> {
    if !handles(parsed.path) && !crate::mcp::acting::handles(parsed) {
        return None;
    }
    let sid = parsed.value("--session").filter(|t| !t.is_empty())?;
    host.live_ids().iter().any(|l| l == sid).then_some(sid)
}

/// `session.require_live`, and the state of a session it says is gone dropped with it.
pub(crate) fn gate(host: &Host<'_>, sid: &str, dialog_ok: bool) -> Option<(String, String)> {
    // a session whose open has not answered yet (its sign-in is running) is refused as an id nobody holds, and that says nothing about its state: the sign-in's typed values are
    // written to it just before the open answers, and a state forgotten here would leave the session unscrubbed of the credential the sign-in typed
    let pending = host.is_unrevealed(sid);
    let gone = host.require_live(sid, dialog_ok);
    if !pending && matches!(&gone, Some((state, _)) if state == "no-such-session") {
        shared::forget(sid);
    }
    gone
}

/// The answer for a handle that went between `require_live` and the verb (a close that raced it): the Python's `no-such-session` of a reaped session.
pub(crate) fn vanished(sid: &str) -> (String, String) {
    ("no-such-session".to_string(), format!("this process holds no live handle for a session {}", pystr::str_repr(sid)))
}

/// Answer one verb over the held session `sid`.
///
/// # Errors
/// The exception the Python's verb raises (a `--nth` that is not a whole number).
pub fn answer(host: &Host<'_>, parsed: &Parsed, sid: &str) -> Out {
    // never the session's lock for a session whose open has not answered: its sign-in holds it, and the call must be refused at once, not queued behind it
    let app = !host.is_unrevealed(sid) && host.with_session(sid, |sess| sess.app.is_some()) == Some(true);
    if !app {
        return answer_held(host, parsed, sid);
    }
    let refusal = |state: &str, why: &str| step_result(state, Some(parsed.path), why, vec![("session", s(sid))]);
    if let Some(what) = not_for_an_app(parsed) {
        return Ok(refusal("refused:use", &format!("refused:use: {what} is not available on a session over an app profile, so nothing was done")));
    }
    // THE ONE ORIGIN, held before the verb reads or drives anything and again after it, so nothing of another document is answered
    let problem = || host.with_session(sid, |sess| sess.app_problem()).flatten();
    if let Some(why) = problem() {
        return Ok(refusal("refused:target", &why));
    }
    let out = answer_held(host, parsed, sid)?;
    Ok(match problem() {
        Some(why) => refusal("refused:target", &why),
        None => out,
    })
}

/// What an app's session does not offer, by name: everything that needs a scratch tab (an app has its own windows and no other), that runs several inputs
/// between two looks at the origin, or that moves the window's size.
fn not_for_an_app(parsed: &Parsed) -> Option<String> {
    let flag = |f: &str| parsed.value(f).is_some();
    match parsed.path {
        "look" | "tabs" | "tab switch" | "tab close" | "upload" | "baseline" => Some(parsed.path.to_string()),
        "act" if flag("--steps") => Some("act with steps".to_string()),
        "flow" if parsed.value("action") == Some("run") => Some("flow run".to_string()),
        "snap" => ["--width", "--height", "--dpr"].into_iter().find(|f| flag(f)).map(|f| format!("snap with {}", f.trim_start_matches('-'))),
        _ => None,
    }
}

fn answer_held(host: &Host<'_>, parsed: &Parsed, sid: &str) -> Out {
    if crate::mcp::acting::handles(parsed) {
        return crate::mcp::acting::answer(host, parsed, sid);
    }
    match parsed.path {
        "observe" => Ok(observe_held(host, parsed, sid)),
        "look" => Ok(look_held(host, parsed, sid)),
        "measure" => Ok(measure_held(host, parsed, sid)),
        "check" => check_held(host, parsed, sid),
        "wait" => Ok(wait_held(host, parsed, sid)),
        "pause" => Ok(pause_held(host, parsed, sid)),
        "tabs" => Ok(tabs_held(host, parsed, sid, None)),
        "tab switch" => Ok(tabs_held(host, parsed, sid, Some(true))),
        "tab close" => Ok(tabs_held(host, parsed, sid, Some(false))),
        "snap" => Ok(snap_held(host, parsed, sid)),
        "baseline" => Ok(baseline_held(host, parsed, sid)),
        other => Err(Raised { exc: "RuntimeError", detail: format!("no held form for {other}") }),
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// observe, look, measure
// ---------------------------------------------------------------------------------------------------------------------

/// `cmd_observe` over a held session.
fn observe_held(host: &Host<'_>, parsed: &Parsed, sid: &str) -> Value {
    if let Some((state, reason)) = gate(host, sid, false) {
        return observe::result(&state, &reason, vec![("session", s(&crate::types::typed(sid)))]);
    }
    let budget = parsed.value("--budget").and_then(crate::types::py_int).unwrap_or(observe::DEFAULT_BUDGET);
    let settle = parsed.value("--settle").and_then(pystr::float_from_str).unwrap_or(observe::DEFAULT_SETTLE);
    let state = shared::state_of(sid);
    let mut st = state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let st = &mut *st;
    host.with_session(sid, |sess| {
        let clock = RealClock::new();
        let mut res = observe::observe(sess.browser(), sess.page(), &mut st.refs, budget, observe::TIMEOUT, settle, None, &clock);
        // THE SESSION'S POLICY, overriding observe.result's constant True
        set(&mut res, "blackhole", Value::Bool(sess.blackhole));
        set(&mut res, "isolation", s(sess.isolation()));
        // remembered so a later `iris act` can derive a locator with an honest nth
        st.last_nodes = res.get("nodes").cloned().unwrap_or(Value::Null);
        set(&mut res, "session", s(sid));
        let field = |k: &str| res.get(k).cloned().unwrap_or(Value::Null);
        let fields = vec![("state", field("state")), ("shown", field("shown")), ("omitted", field("omitted")), ("generation", field("generation"))];
        sess.log_step_with("observe", fields);
        // THE LISTING IS THE PAGE'S: what is PRINTED is scrubbed of every typed credential, and `last_nodes` above stays the raw listing a locator is derived from
        let drive = RealDrive::new(sess.browser(), sess.page(), &mut st.act);
        scrub_result(&drive, &res, &[])
    })
    .unwrap_or_else(|| {
        let (state, reason) = vanished(sid);
        observe::result(&state, &reason, vec![("session", s(&crate::types::typed(sid)))])
    })
}

/// `cmd_look` over a held session.
fn look_held(host: &Host<'_>, parsed: &Parsed, sid: &str) -> Value {
    if let Some((state, reason)) = gate(host, sid, false) {
        return look_mod::result(&state, &reason, vec![]);
    }
    let state = shared::state_of(sid);
    let mut st = state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let st = &mut *st;
    let env = ProcessEnv;
    host.with_session(sid, |sess| {
        let mut res = crate::look_cli::look_with(sess.browser(), sess.page(), &mut st.refs, parsed, None);
        if parsed.value("--at").is_none() {
            res = crate::look_cli::finish(res, parsed, &env);
        }
        set(&mut res, "blackhole", Value::Bool(sess.blackhole));
        set(&mut res, "isolation", s(sess.isolation()));
        // `--at` describes the element under a point in the page's own words, and `out` is the CALLER's
        let drive = RealDrive::new(sess.browser(), sess.page(), &mut st.act);
        scrub_result(&drive, &res, &CALLER_READING_KEYS)
    })
    .unwrap_or_else(|| {
        let (state, reason) = vanished(sid);
        look_mod::result(&state, &reason, vec![])
    })
}

/// `cmd_measure` over a held session: what the caller chose is judged first, then the session.
fn measure_held(host: &Host<'_>, parsed: &Parsed, sid: &str) -> Value {
    let (styles, targets) = match crate::measure_cli::prelude(parsed) {
        Ok(v) => v,
        Err(refusal) => return refusal,
    };
    let settle = crate::measure_cli::settle_of(parsed);
    if let Some((state, reason)) = gate(host, sid, false) {
        return measure::result(&state, &reason, vec![("session", s(&crate::types::typed(sid)))]);
    }
    let state = shared::state_of(sid);
    let mut st = state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let st = &mut *st;
    host.with_session(sid, |sess| {
        let mut res = measure::read(sess.browser(), sess.page(), &mut st.refs, &targets, &styles, settle, measure::DEADLINE);
        for (k, v) in [("session", s(sid)), ("url", s(&crate::types::typed(&sess.url))), ("blackhole", Value::Bool(sess.blackhole)), ("isolation", s(sess.isolation()))] {
            set(&mut res, k, v);
        }
        let measured = res.get("measured").cloned().unwrap_or(Value::Null);
        sess.log_step_with("measure", vec![("targets", Value::Int(i64::try_from(targets.len()).unwrap_or(i64::MAX))), ("measured", measured)]);
        let drive = RealDrive::new(sess.browser(), sess.page(), &mut st.act);
        scrub_result(&drive, &res, &[])
    })
    .unwrap_or_else(|| {
        let (state, reason) = vanished(sid);
        measure::result(&state, &reason, vec![("session", s(&crate::types::typed(sid)))])
    })
}

// ---------------------------------------------------------------------------------------------------------------------
// check, wait, pause
// ---------------------------------------------------------------------------------------------------------------------

/// `_NO_NAME_FOR_MODE`.
const NO_NAME_FOR_MODE: &str = "name_mode says how a role and a name are compared and none was given, so it would be dropped; give a role and a name, or remove name_mode";

fn text_arg(parsed: &Parsed, flag: &str) -> Value {
    parsed.value(flag).map_or(Value::Null, s)
}

/// `step.get("sensitive")` is truthy, and the ledger's verdict laid on a step's own answer: `dict(res, session_verdict=, session_worst_step=)`.
fn with_ledger(sess: &Session, mut res: Value) -> Value {
    let (verdict, worst) = ledger_verdict(&sess.ledger());
    res.insert("session_verdict", Value::Str(verdict));
    res.insert("session_worst_step", worst.and_then(|w| w.get("n").cloned()).unwrap_or(Value::Null));
    res
}

/// `cmd_check` over a held session.
fn check_held(host: &Host<'_>, parsed: &Parsed, sid: &str) -> Out {
    let name = parsed.value("--check").unwrap_or("");
    if let Some((state, reason)) = gate(host, sid, false) {
        return Ok(check::result(&state, name, &reason, vec![]));
    }
    let role = parsed.value("--role");
    let named = parsed.value("--name");
    let name_mode = parsed.value("--name-mode");
    if name_mode.is_some() && role.is_none() && named.is_none() {
        // A MODE FOR A COMPARISON THAT IS NOT MADE: refused by name, before the page is read
        return Ok(check::result("unverified:assert", name, NO_NAME_FOR_MODE, vec![]));
    }
    let locator = if role.is_some() || named.is_some() {
        let nth = match parsed.value("--nth") {
            None => None,
            Some(t) => match crate::types::py_int(t) {
                Some(n) => Some(n),
                None => return Err(Raised { exc: "ValueError", detail: format!("invalid literal for int() with base 10: {}", pystr::str_repr(t)) }),
            },
        };
        let role_value = script_locators::canonical_role(&text_arg(parsed, "--role"));
        let mode = name_mode.map(s);
        Some(iris_ritual::locators::locator(&role_value, &text_arg(parsed, "--name"), nth, mode.as_ref()))
    } else {
        None
    };
    let expected = parsed.value("--expected").map(s);
    let deadline = parsed.value("--deadline").and_then(pystr::float_from_str).map_or(Value::Float(check::DEFAULT_DEADLINE), Value::Float);
    let state = shared::state_of(sid);
    let mut st = state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let st = &mut *st;
    let out = host.with_session(sid, |sess| {
        let url = sess.url.clone();
        let res = {
            let mut drive = RealDrive::new(sess.browser(), sess.page(), &mut st.act);
            let mut ask = check::Ask::new(name, &deadline);
            ask.locator = locator.as_ref();
            ask.expected = expected.as_ref();
            ask.target_url = Some(&url);
            check::check(&mut drive, Some(&mut st.refs), &ask)
        };
        // P6-05: a check of a credential field's value logs no expectation (it IS the credential); an EMPTY expectation is not one
        let given = expected.as_ref().is_some_and(|e| e.as_str() != Some(""));
        let sealed = res.get("sensitive").is_some_and(iris_ritual::act::truthy) && given;
        // AN EXPECTATION OF A FIELD IRIS NEVER READ may be the password it was meant to compare: it is kept only where the element was read and was no credential field
        // (a locator check other than `count`; a page-level check names no field)
        let read = matches!(name, "text" | "attr") && matches!(res.get("state").and_then(Value::as_str), Some("assert-ok" | "fail:assert")) && res.get("actual").and_then(Value::as_str) != Some("absent");
        let unread = given && !sealed && !read && locator.is_some() && name != "count";
        let mut fields = vec![
                ("check", s(name)),
                ("locator", locator.clone().unwrap_or(Value::Null)),
                ("state", res.get("state").cloned().unwrap_or(Value::Null)),
                ("expected", if sealed || unread { Value::Null } else { expected.clone().unwrap_or(Value::Null) }),
                ("sensitive", Value::Bool(sealed)),
                ("reason", res.get("reason").cloned().unwrap_or(Value::Null)),
        ];
        if unread {
            fields.push(("value_withheld", Value::Bool(true)));
        }
        sess.log_step_with("check", fields);
        with_ledger(sess, res)
    });
    Ok(out.unwrap_or_else(|| {
        let (state, reason) = vanished(sid);
        check::result(&state, name, &reason, vec![])
    }))
}

/// `cmd_wait` over a held session.
fn wait_held(host: &Host<'_>, parsed: &Parsed, sid: &str) -> Value {
    let step = |state: &str, reason: &str| step_result(state, Some("wait"), reason, vec![]);
    if let Some((state, reason)) = gate(host, sid, false) {
        return step(&state, &reason);
    }
    let (role, named, mode) = (parsed.value("--role"), parsed.value("--name"), parsed.value("--name-mode"));
    if mode.is_some() && role.is_none() && named.is_none() {
        return step("unverified:bad-value", &format!("iris cannot run this wait: {NO_NAME_FOR_MODE}; nothing was waited for"));
    }
    let mut raw: Vec<(String, Value)> = vec![("kind".to_string(), s("wait")), ("until".to_string(), text_arg(parsed, "--until"))];
    if role.is_some() || named.is_some() {
        let mut loc = vec![("role".to_string(), script_locators::canonical_role(&text_arg(parsed, "--role"))), ("name".to_string(), text_arg(parsed, "--name"))];
        if let Some(m) = mode {
            loc.push(("name_mode".to_string(), s(m)));
        }
        if let Some(t) = parsed.value("--nth") {
            match crate::types::py_int(t) {
                Some(n) => loc.push(("nth".to_string(), Value::Int(n))),
                None => {
                    return step(
                        "unverified:bad-value",
                        &format!("--nth must be a whole number, got {}; nothing was waited for", pystr::str_repr(text::printable(t, Some(40)).as_str())),
                    );
                }
            }
        }
        raw.push(("locator".to_string(), Value::Dict(loc)));
    }
    for (flag, key, float) in [("--text", "text", false), ("--url", "url", false), ("--idle-ms", "idle_ms", true), ("--timeout", "timeout", true)] {
        if let Some(t) = parsed.value(flag) {
            let v = if float { pystr::float_from_str(t).map_or(Value::Null, Value::Float) } else { s(t) };
            raw.push((key.to_string(), v));
        }
    }
    let spec = match wait::parse(&Value::Dict(raw)) {
        Ok(spec) => spec,
        Err(why) => return step("unverified:bad-value", &format!("iris cannot run this wait: {why}; nothing was waited for")),
    };
    let state = shared::state_of(sid);
    let mut st = state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let st = &mut *st;
    host.with_session(sid, |sess| {
        let res = {
            let mut drive = RealDrive::new(sess.browser(), sess.page(), &mut st.act);
            wait::run(&mut drive, &spec, None, None)
        };
        // a wait that matched a typed credential is logged sealed
        let typed: Vec<&String> = st.act.secrets.iter().filter(|t| !t.is_empty()).collect();
        let sealed = typed.iter().any(|sec| spec.text.as_deref().unwrap_or("").contains(sec.as_str()) || spec.url.as_deref().unwrap_or("").contains(sec.as_str()));
        let field = |k: &str| res.get(k).cloned().unwrap_or(Value::Null);
        let mut fields = vec![
            ("until", s(&spec.until)),
            ("state", field("state")),
            ("reason", field("reason")),
            ("elapsed", field("elapsed")),
            ("polls", field("polls")),
            ("timeout", Value::Float(spec.timeout)),
            ("sensitive", Value::Bool(sealed)),
        ];
        if !sealed {
            if let Some(l) = &spec.locator {
                fields.push(("locator", l.clone()));
            }
            if let Some(t) = &spec.text {
                fields.push(("text", s(t)));
            }
            if let Some(u) = &spec.url {
                fields.push(("url", s(u)));
            }
            if let Some(i) = spec.idle_ms {
                fields.push(("idle_ms", Value::Int(i)));
            }
        }
        sess.log_step_with("wait", fields);
        with_ledger(sess, res)
    })
    .unwrap_or_else(|| {
        let (state, reason) = vanished(sid);
        step(&state, &reason)
    })
}

/// `cmd_pause` over a held session: a pause touches no browser.
fn pause_held(host: &Host<'_>, parsed: &Parsed, sid: &str) -> Value {
    if let Some((state, reason)) = gate(host, sid, false) {
        return step_result(&state, Some("pause"), &reason, vec![]);
    }
    let seconds = parsed.value("--seconds").and_then(pystr::float_from_str).map_or(Value::Null, Value::Float);
    // the hold ends the moment the call is cancelled (every `Deadline` runs out at once then)
    let (held, res) = wait::pause(&seconds, wait::hold_for);
    host.with_session(sid, |sess| sess.log_step_with("pause", vec![("seconds", Value::Float(held)), ("state", s("paused"))]));
    res
}

// ---------------------------------------------------------------------------------------------------------------------
// tabs
// ---------------------------------------------------------------------------------------------------------------------

/// What a tab verb needs of the session: its id, its url, its step log and what it held about the page it leaves.
struct HeldTabs<'a> {
    sid: String,
    url: &'a mut String,
    steps: &'a mut Vec<Step>,
    state: &'a mut SessionState,
}

impl TabSession for HeldTabs<'_> {
    fn sid(&self) -> String {
        self.sid.clone()
    }

    fn set_url(&mut self, url: &str) {
        *self.url = url.to_string();
    }

    /// `tabs._retire_page`: refs (a new generation), the observation, the pointer; and the act state bound to the page.
    fn retire_page(&mut self) {
        self.state.refs.new_generation();
        self.state.last_nodes = Value::Null;
        self.state.pointer = iris_ritual::act::pointer::Pointer::new();
        self.state.act.retire_page();
    }

    fn log_step(&mut self, name: &str, tab: &str) {
        let n = self.steps.len() + 1;
        let at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64());
        self.steps.push(Step { n, action: name.to_string(), at, url: None, fields: vec![("tab".to_string(), s(tab))] });
    }
}

/// `cmd_tabs` (`switch` is `None`), `cmd_tab switch` (`Some(true)`) and `cmd_tab close` (`Some(false)`) over a held session.
fn tabs_held(host: &Host<'_>, parsed: &Parsed, sid: &str, switch: Option<bool>) -> Value {
    let shown = text::printable(sid, Some(80)).into_string();
    if let Some((state, reason)) = gate(host, sid, switch.is_none()) {
        return tabs::result(&state, &shown, &reason, vec![]);
    }
    let state = shared::state_of(sid);
    let mut st = state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let st = &mut *st;
    let tab = parsed.value("tab");
    let out = host.with_session(sid, |sess| {
        // what the typed credentials are, taken once and wiped after: the tab verbs scrub every row of a page's own words
        let mut secrets = st.act.secrets.clone();
        let res = match switch {
            None => tabs::listing(sess.browser(), sess.page(), sid, &secrets),
            Some(is_switch) => {
                let (browser, page, url, steps) = sess.parts_mut();
                let mut held = HeldTabs { sid: sid.to_string(), url, steps, state: st };
                if is_switch {
                    tabs::switch(browser, page, &mut held, tab.unwrap_or(""), &secrets)
                } else {
                    tabs::close(browser, page, &mut held, tab, &secrets)
                }
            }
        };
        for secret in &mut secrets {
            iris_script::credentials::wipe_string(secret);
        }
        res
    });
    out.unwrap_or_else(|| {
        let (state, reason) = vanished(sid);
        tabs::result(&state, &shown, &reason, vec![])
    })
}

// ---------------------------------------------------------------------------------------------------------------------
// snap, baseline
// ---------------------------------------------------------------------------------------------------------------------

fn capture(b: &Browser, page: &Page) -> Option<Vec<u8>> {
    visual::screenshot(b, page, 30.0).ok()
}

/// `cmd_snap` over a held session: photograph it WHERE IT ALREADY IS.
fn snap_held(host: &Host<'_>, parsed: &Parsed, sid: &str) -> Value {
    let snap = |state: &str, url: Value, reason: Option<&str>, extra: Vec<(&str, Value)>| crate::snap_cli::snap_res_full(state, s(sid), url, reason, extra);
    let asked = match crate::snap_cli::viewport_of(parsed, true) {
        Ok(a) => a,
        Err(bad) => return snap("refused:viewport", Value::Null, Some(&bad), vec![]),
    };
    if let Some((state, reason)) = gate(host, sid, false) {
        return snap(&state, Value::Null, Some(&reason), vec![]);
    }
    let env = ProcessEnv;
    let outside = parsed.flags.contains(&"--outside-root");
    host.with_session(sid, |sess| {
        let (png, vp) = {
            let (png, rec) = emulation::viewport_override(sess.browser(), sess.page(), &asked, None, None, |vp| {
                if vp.is_none_or(|v| v.read_back == Some(true) && v.settled == Some(true)) { capture(sess.browser(), sess.page()) } else { None }
            });
            let mut rec = rec;
            if let (Some(r), Some(p)) = (rec.as_mut(), png.as_deref()) {
                emulation::check_capture(r, p);
            }
            (png, rec)
        };
        let url = s(&crate::types::typed(&sess.url));
        let mut policy: Vec<(&str, Value)> = vec![("blackhole", Value::Bool(sess.blackhole)), ("isolation", s(sess.isolation()))];
        let clause = vp.as_ref().map(emulation::restore_clause).unwrap_or_default();
        if let Some(v) = &vp {
            policy.push(("viewport", v.to_value()));
            if v.read_back != Some(true) {
                return snap("unverified:viewport", url, Some(&format!("{}{clause}", emulation::describe_viewport(v))), policy);
            }
            if v.settled != Some(true) {
                return snap("unverified:unsettled", url, Some(&format!("{}{clause}", emulation::describe_unsettled(v))), policy);
            }
        }
        // an app's window is looked at again BEFORE anything of the capture is written: it may have left the origin since the look that let this call in
        if let Some(why) = sess.app_problem() {
            return snap("refused:target", url, Some(&why), policy);
        }
        let Some(png) = png else {
            return snap("failed", url, Some(&format!("the browser did not answer with a capture{clause}")), policy);
        };
        let out_flag = parsed.value("--out").filter(|p| !p.is_empty());
        let artifact = (!sess.artifact_dir.is_empty()).then(|| sess.artifact_dir.clone());
        let out_path = match (out_flag, &artifact) {
            (Some(p), _) => Some(p.to_string()),
            (None, Some(dir)) => Some(iris_os::path::separated(iris_os::path::trim_trailing_separators(dir), &format!("snap-{}.png", sess.steps.len() + 1))),
            (None, None) => None,
        };
        let Some(out_path) = out_path else {
            return snap(
                "refused:out",
                url,
                Some(&format!("nowhere to write the picture: pass --out, or open the session somewhere iris can make an artifact directory{clause}")),
                policy,
            );
        };
        let own: Vec<String> = if out_flag.is_none() { artifact.clone().into_iter().collect() } else { Vec::new() };
        let door = Door::new(&env);
        if let Some(error) = door.write_out(&out_path, &png, outside, &own) {
            return snap("refused:out", url, Some(&format!("iris took the picture and could not write it: {error}{clause}")), policy);
        }
        let named = door.named_out(&out_path, outside, false, &own);
        sess.log_step_with("snap", vec![("url", s(&sess.url.clone())), ("out", s(&named.out))]);
        // `bytes=len(png), **dict(policy, **where)`: `bytes` first, the policy next, `where` last
        let mut extra: Vec<(&str, Value)> = vec![("bytes", Value::Int(i64::try_from(png.len()).unwrap_or(i64::MAX)))];
        extra.extend(policy);
        extra.push(("out", s(&named.out)));
        if named.outside_root {
            extra.push(("outside_root", Value::Bool(true)));
        }
        if let Some(note) = named.note.as_deref().filter(|n| !n.is_empty()) {
            extra.push(("note", s(note)));
        }
        snap("snapped", url, if clause.is_empty() { None } else { Some(&clause) }, extra)
    })
    .unwrap_or_else(|| {
        let (state, reason) = vanished(sid);
        snap(&state, Value::Null, Some(&reason), vec![])
    })
}

/// `cmd_baseline` over a held session.
fn baseline_held(host: &Host<'_>, parsed: &Parsed, sid: &str) -> Value {
    let asked = match crate::snap_cli::viewport_of(parsed, true) {
        Ok(a) => a,
        Err(bad) => return baseline::result("refused:viewport", &bad, vec![]),
    };
    // a baseline must be captured under the resolver policy every compare uses: a widened session is refused by name, and BEFORE `require_live`
    let widened = host.with_session(sid, |sess| {
        (sess.isolation() != "default").then(|| {
            let hosts = if sess.allow_hosts.is_empty() { String::new() } else { format!("; hosts allowed: {}", hostlist::say(&sess.allow_hosts)) };
            format!(
                "session {} was opened with a widened resolver rule (isolation: {}{hosts}), and a baseline must be captured under the same resolver policy every compare uses (third-party hosts blackholed). Open a session without --allow-all-hosts or --allow-host for baseline work.",
                pystr::str_repr(sid),
                sess.isolation()
            )
        })
    });
    if let Some(Some(reason)) = widened {
        return baseline::result("refused:widened-session", &reason, vec![]);
    }
    if let Some((state, reason)) = gate(host, sid, false) {
        return baseline::result(&state, &reason, vec![]);
    }
    let env = ProcessEnv;
    host.with_session(sid, |sess| {
        let (mut res, vp) = {
            let (res, vp) = emulation::viewport_override(sess.browser(), sess.page(), &asked, None, None, |vp| match vp {
                Some(v) if v.read_back != Some(true) => baseline::result("unverified:viewport", &emulation::describe_viewport(v), vec![]),
                Some(v) if v.settled != Some(true) => baseline::result("unverified:unsettled", &emulation::describe_unsettled(v), vec![]),
                _ => crate::baseline_cli::core(sess.browser(), sess.page(), parsed, &env),
            });
            (res, vp)
        };
        if let Some(v) = vp {
            set(&mut res, "viewport", v.to_value());
            let clause = emulation::restore_clause(&v);
            if !clause.is_empty() {
                let reason = res.get("reason").and_then(Value::as_str).unwrap_or("").to_string();
                set(&mut res, "reason", s(&format!("{reason}{clause}")));
            }
        }
        sess.log_step_with(
            "baseline",
            vec![("name", text_arg(parsed, "name")), ("state", res.get("state").cloned().unwrap_or(Value::Null)), ("reason", res.get("reason").cloned().unwrap_or(Value::Null))],
        );
        res
    })
    .unwrap_or_else(|| {
        let (state, reason) = vanished(sid);
        baseline::result(&state, &reason, vec![])
    })
}
