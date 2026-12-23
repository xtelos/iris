//! `iris prove` (P8-41), a port of `iris/prove.py` and of `cli.cmd_prove`'s loop: break the page on purpose and check that iris notices.
//!
//! A `pass` whose arms were never shown to fire is a green nobody measured. Before trusting one, iris loads the clean page (the BASELINE), then arms a
//! fault at the BROWSER level (`Page.addScriptToEvaluateOnNewDocument` and `Network.setBlockedURLs` both persist across navigations), runs the ordinary
//! ritual untouched and removes the fault. Nothing about the verdict path is special-cased for proving, which is the only way the result says anything
//! about the real one. A fault has these outcomes, and the rule that files one is [`judge_fault`] (pure, so it is testable without a browser):
//!
//! * `proven`: the expected arm fired;
//! * `outranked`: a DIFFERENT non-pass arm that sits above it in `ARM_ORDER` fired first, so iris did notice (this arm was not the one that spoke);
//! * `NOT-PROVEN`: the verdict is still `pass`: iris did not notice at all, which is the finding this command exists to produce;
//! * `blind`: the fault run says nothing about the arm. **`unreachable` and `fail:status` are `blind`, never `outranked`** ([`DID_NOT_REACH`]): they rank 0
//!   and 1 in `ARM_ORDER`, so they outrank every expected arm and used to be filed `outranked`, which COUNTS TOWARD `proven`. Measured with the target answering
//!   `unreachable` after the baseline, the run reported "every one of the 4 fault(s) changed the verdict" at exit 0, having applied zero faults to any page. Every
//!   fault here is client-side and cannot change what a server answers, so a status that moved is the target changing underneath the run. An `unverified*` or
//!   `unverifiable*` verdict is `blind` for the same reason (iris could not look is the opposite of iris noticed), and so is one that does not outrank the arm;
//! * `inert`, `did-not-bite`, `could-not-inject`, `not-attempted`: the fault could not be tried, or took no hold, and the row says which.
//!
//! The browser half (one browser for the whole run, the tab away first on every look) is [`crate::oneshot::Proving`]; this module is the faults, the rules
//! and the loop. A fault's script is injected through the page-world door (`apply_fault` is named in `iris_cdp::worlds::MAIN_WORLD_SITES`: it runs in the
//! page's own world ON PURPOSE and measures nothing).

use std::time::{Duration, Instant};

use iris_cdp::{codec, Browser, CdpError, Deadline, Page};
use iris_verdict::arms;
use iris_verdict::states::ARM_ORDER;
use iris_verdict::text;
use iris_verdict::Value;

use crate::oneshot::{failure_text, Proving, Stop, World};
use crate::verify::DomState;
use crate::{closed, emulation, moved, netwatch, seam, status};

/// One fault: what it breaks, the arm it should prove, and how it is armed.
#[derive(Clone, Copy, Debug)]
pub struct Fault {
    pub name: &'static str,
    pub breaks: &'static str,
    /// The verdict word the fault should draw.
    pub expect: &'static str,
    /// The ARM it proves when that is not the verdict word (`unverified:dialog`: `judge` returns plain `unverified` for every `unverified:*` label).
    pub arm: Option<&'static str>,
    /// The script injected into every new document.
    pub script: Option<&'static str>,
    /// The url patterns `Network.setBlockedURLs` is given.
    pub block: &'static [&'static str],
    /// Can this fault do anything to the page as it stands: a page-side predicate.
    pub applies: Option<&'static str>,
    /// Did the fault take hold: a page-side predicate.
    pub took: Option<&'static str>,
    /// The fault bit only if the page it was armed against is EMPTY now.
    pub took_empty: bool,
    /// Only meaningful where a bounce runs.
    pub needs_bounce: bool,
    /// Its own `did-not-bite` sentence.
    pub unbitten: Option<&'static str>,
}

// The scripts and probes are the frozen Python's strings, byte for byte, carried as the pinned assets of P8-15 (`rust/crates/iris-js/assets/prove/`, hashed in `MANIFEST.json`
// and checked by `bin/vendor-check`): `tests/page_scripts.rs` compares what each fault sends with the SHA-256 of what the frozen Python sent (`SITES.json`: `prove:apply_fault#1.source`,
// `prove:can_bite#1`, `prove:took_hold#1`), so a same-length edit to one of them is a red test.
const THROW: &str = include_str!("../../iris-js/assets/prove/THROW.js");
const DIALOG: &str = include_str!("../../iris-js/assets/prove/DIALOG.js");
const EMPTY_BODY: &str = include_str!("../../iris-js/assets/prove/EMPTY_BODY.js");
const HIDE_ALL: &str = include_str!("../../iris-js/assets/prove/HIDE_ALL.js");
const KILL_CANVAS: &str = include_str!("../../iris-js/assets/prove/KILL_CANVAS.js");
/// `FAULTS['hidden-content']['took']`.
const TOOK_HIDDEN: &str = include_str!("../../iris-js/assets/prove/FAULTS.1.js");
/// `FAULTS['dead-canvas']['applies']`.
const APPLIES_CANVAS: &str = include_str!("../../iris-js/assets/prove/FAULTS.2.js");
/// `FAULTS['blocked-scripts']['applies']`.
const APPLIES_SCRIPTS: &str = include_str!("../../iris-js/assets/prove/FAULTS.3.js");
/// `can_bite`'s wrapper, `'JSON.stringify(!!(%s))' % probe`: the probe's answer is `"true"` or `"false"` or a reading iris could not make.
const CAN_BITE: &str = include_str!("../../iris-js/assets/prove/can_bite.js");
/// `took_hold`'s wrapper, the same text in its own asset.
const TOOK_HOLD: &str = include_str!("../../iris-js/assets/prove/took_hold.js");

const BASE: Fault = Fault {
    name: "",
    breaks: "",
    expect: "",
    arm: None,
    script: None,
    block: &[],
    applies: None,
    took: None,
    took_empty: false,
    needs_bounce: false,
    unbitten: None,
};

/// The faults, in the order `sorted(FAULTS.items())` gives (so is the report). The scripts and the probes are the frozen Python's, character for character
/// (pinned by `tests/prove_faults.rs`, which reads `iris/prove.py`, and `tests/page_scripts.rs`, which holds each to the SHA-256 of what the Python sent).
pub const FAULTS: [Fault; 6] = [
    Fault {
        name: "blocked-scripts",
        breaks: r#"every .js request the page makes"#,
        expect: "fail:blank",
        block: &["*.js"],
        applies: Some(APPLIES_SCRIPTS),
        took_empty: true,
        unbitten: Some("the scripts were blocked and the page kept its content: the fault cannot be proven on a server-rendered page"),
        ..BASE
    },
    Fault {
        name: "dead-canvas",
        breaks: r#"getContext on every mount after the first, so the scene dies on remount"#,
        expect: "fail:remount",
        script: Some(KILL_CANVAS),
        applies: Some(APPLIES_CANVAS),
        needs_bounce: true,
        ..BASE
    },
    Fault {
        name: "dialog-on-load",
        breaks: r#"a JavaScript alert on every document"#,
        expect: "unverified",
        arm: Some("unverified:dialog"),
        script: Some(DIALOG),
        ..BASE
    },
    Fault {
        name: "emptied-body",
        breaks: r#"the page's whole body, removed after DOMContentLoaded"#,
        expect: "fail:blank",
        script: Some(EMPTY_BODY),
        ..BASE
    },
    Fault {
        name: "hidden-content",
        breaks: r#"everything painted, while the DOM keeps its content"#,
        expect: "fail:invisible",
        script: Some(HIDE_ALL),
        took: Some(TOOK_HIDDEN),
        ..BASE
    },
    Fault {
        name: "thrown-error",
        breaks: r#"an uncaught exception on every document"#,
        expect: "fail:console",
        script: Some(THROW),
        ..BASE
    },
];

/// `FAULTS[name]`.
#[must_use]
pub fn fault(name: &str) -> Option<&'static Fault> {
    FAULTS.iter().find(|f| f.name == name)
}

/// Verdicts that say iris never reached a faulted page (`DID_NOT_REACH`). See [`judge_fault`].
pub const DID_NOT_REACH: [&str; 2] = ["unreachable", "fail:status"];

/// The arm of a run that ended because the CALL's wall-clock budget was spent (`BUDGET_ARM`), shared with `sweep`.
pub const BUDGET_ARM: &str = "unverified:budget";

/// `cli.CALL_BUDGET_SECONDS`: one `sweep` or `prove` call's wall-clock budget. A conformance build can be handed another literal (`cli.CALL_BUDGET_SECONDS=...`).
pub const CALL_BUDGET_SECONDS: f64 = 600.0;

/// The budget in force: [`CALL_BUDGET_SECONDS`], unless a conformance build was handed another.
#[must_use]
pub fn call_budget() -> f64 {
    seam::constant("cli", "CALL_BUDGET_SECONDS").and_then(|lit| lit.trim().parse::<f64>().ok()).unwrap_or(CALL_BUDGET_SECONDS)
}

/// The keys of a result, in the order `RESULT_KEYS` gives.
const RESULT_KEYS: [&str; 9] = ["state", "arm", "url", "reason", "baseline", "faults", "unproven", "proved_state", "profile_source"];

fn s(text: &str) -> Value {
    Value::Str(text.to_string())
}

/// `prove.result(state, url, reason, **extra)`: the full-shaped answer, stamped with its arms.
#[must_use]
pub fn result(state: &str, url: &str, reason: &str, baseline: Option<Value>, faults: Vec<Value>, unproven: Vec<String>, arm: Option<&str>) -> Value {
    let mut out: Vec<(String, Value)> = RESULT_KEYS.iter().map(|k| ((*k).to_string(), Value::Null)).collect();
    let mut put = |key: &str, value: Value| {
        if let Some(slot) = out.iter_mut().find(|(k, _)| k == key) {
            slot.1 = value;
        }
    };
    put("state", s(state));
    put("url", s(url));
    put("reason", s(reason));
    put("baseline", baseline.unwrap_or(Value::Null));
    put("faults", Value::List(faults));
    put("unproven", Value::List(unproven.iter().map(|n| s(n)).collect()));
    if let Some(arm) = arm {
        put("arm", s(arm));
    }
    let mut value = Value::Dict(out);
    arms::stamp(&mut value);
    value
}

/// `prove.applicable(bounced)`: the faults worth running for this route. The order is stable, so is the report.
#[must_use]
pub fn applicable(bounced: bool) -> Vec<&'static Fault> {
    FAULTS.iter().filter(|f| bounced || !f.needs_bounce).collect()
}

/// `_outranks(verdict, expect)`: does `verdict` really sit ABOVE `expect` in `ARM_ORDER`? `ARM_ORDER` labels the blindness arms separately (`unverified:login`) while the
/// emitted verdict is plain `unverified`, so a bare verdict matches the first label that starts with it.
#[must_use]
pub fn outranks(verdict: &str, expect: &str) -> bool {
    let rank = |v: &str| ARM_ORDER.iter().position(|arm| arm.word() == v || arm.word().strip_prefix(v).is_some_and(|rest| rest.starts_with(':'))).unwrap_or(ARM_ORDER.len());
    rank(verdict) < rank(expect)
}

/// One row of a result's `faults`.
fn row(name: &str, state: &str, expected: &str, verdict: Option<&str>, reason: String) -> Value {
    Value::Dict(vec![
        ("fault".into(), s(name)),
        ("state".into(), s(state)),
        ("expected".into(), s(expected)),
        ("verdict".into(), verdict.map_or(Value::Null, s)),
        ("reason".into(), Value::Str(reason)),
    ])
}

/// `ritual_attribution.dialog_demotes` over a logged dialog as a result carries it (a dict with `type` and `own_navigation`).
#[must_use]
pub fn dialog_demotes(entry: &Value) -> bool {
    if !matches!(entry, Value::Dict(_)) {
        return false;
    }
    if entry.get("type").and_then(Value::as_str) == Some("beforeunload") {
        return !matches!(entry.get("own_navigation"), Some(Value::Bool(true)));
    }
    true
}

/// `judge_fault`: what one fault proved. Pure, so the rule is testable without a browser.
///
/// `dialogs` is the fault run's own `dialogs` key: a fault that names an `arm` is proven by its EVIDENCE and never by the verdict word alone (`unverified` is what a
/// failed sign-in, a document that was a file and a dozen other arms read). `state_unreachable` says the run was against a `--state` and the fault stopped the flow
/// opening it: still `blind`, but the REASON says which kind of blind (a fault that removes the control a flow clicks makes the state unreachable BY DESIGN).
#[must_use]
pub fn judge_fault(name: &str, fault: &Fault, verdict: &str, state_unreachable: bool, dialogs: Option<&Value>) -> Value {
    let expect = fault.expect;
    if verdict == "pass" {
        return row(name, "NOT-PROVEN", expect, Some(verdict), format!("iris broke {} and still returned `pass`, so nothing in the verdict can see this failure on this app", fault.breaks));
    }
    if let Some(arm) = fault.arm {
        let evidence = match dialogs {
            Some(Value::List(list)) => list.iter().any(dialog_demotes),
            _ => false,
        };
        if verdict == expect && evidence {
            return row(name, "proven", arm, Some(verdict), format!("broke {} and iris said {arm} (it answered the dialog and named it)", fault.breaks));
        }
    } else if verdict == expect {
        return row(name, "proven", expect, Some(verdict), format!("broke {} and iris said {verdict}", fault.breaks));
    }
    if DID_NOT_REACH.contains(&verdict) {
        // IRIS NEVER GOT TO A FAULTED PAGE AT ALL, so this says nothing about the arm (see the module's note)
        return row(
            name,
            "blind",
            expect,
            Some(verdict),
            format!(
                "broke {} and iris said {verdict}, which is a fact about whether iris reached the page at all rather than about what the fault did to it: every fault here is client-side and cannot change what a server answers, so the target moved underneath the run and this proves nothing about {expect}",
                fault.breaks
            ),
        );
    }
    if verdict.starts_with("unverified") || verdict.starts_with("unverifiable") {
        // IRIS COULD NOT LOOK IS THE OPPOSITE OF IRIS NOTICED
        if state_unreachable {
            return row(
                name,
                "blind",
                expect,
                Some(verdict),
                format!(
                    "broke {}, which also stopped the flow opening this state, so iris answered {verdict} about a page that is not the state. That proves nothing about {expect}, and it is what a DESTRUCTIVE fault does to a state by design rather than a defect: only the arms that survive the flow still running can be proved this way",
                    fault.breaks
                ),
            );
        }
        return row(
            name,
            "blind",
            expect,
            Some(verdict),
            format!("broke {} and iris answered {verdict}, which means it could not look rather than that it noticed; this proves nothing about {expect}", fault.breaks),
        );
    }
    if !outranks(verdict, fault.arm.unwrap_or(expect)) {
        return row(
            name,
            "blind",
            expect,
            Some(verdict),
            format!("broke {} and iris said {verdict}, which does NOT outrank {expect} in ARM_ORDER, so this says nothing about whether that arm works", fault.breaks),
        );
    }
    row(
        name,
        "outranked",
        expect,
        Some(verdict),
        format!("broke {} and iris said {verdict} rather than {expect}. It noticed; a higher arm spoke first, which ARM_ORDER makes ordinary rather than suspicious", fault.breaks),
    )
}

/// `inert(name, fault)`: a fault that cannot bite this page proves nothing, and says so.
#[must_use]
pub fn inert(fault: &Fault) -> Value {
    row(
        fault.name,
        "inert",
        fault.expect,
        None,
        format!("this page gives the fault nothing to break ({}), so it proves nothing either way", fault.applies.unwrap_or("")),
    )
}

/// `not_attempted(name, fault, why)`.
#[must_use]
pub fn not_attempted(fault: &Fault, why: &str) -> Value {
    row(fault.name, "not-attempted", fault.expect, None, why.to_string())
}

/// `budget_sentence(seconds)`: what a result says when the call's wall-clock budget ended it.
#[must_use]
pub fn budget_sentence(seconds: f64) -> String {
    format!("the call's wall-clock budget ({} s) was spent, so it stopped and what it did not reach was not looked at", emulation::fmt_g(seconds))
}

/// `server_landing(events, asked)`: where the SERVER sent the target document, the last hop of its redirect chain, or `None`.
///
/// Read from the network record, never from `location.href`: the document's own url moves under the app's JS (`history.replaceState`, `location.replace`, a router's
/// `<Navigate>`), and a fault that stops that script changes where the page ENDS without changing what the server sent. The chain is the first top-level `Document`
/// request whose first url is the asked one (Chrome adds the root slash and drops the fragment), which skips a sign-in page the run visited on the way. `None` when no
/// such request was recorded: an unreadable landing never makes a difference.
#[must_use]
pub fn server_landing(events: &[std::sync::Arc<iris_cdp::log::EventData>], asked: &str) -> Option<String> {
    let mut chains: Vec<(String, String, String)> = Vec::new();
    for event in events {
        if event.method != "Network.requestWillBeSent" {
            continue;
        }
        let params = &event.params;
        let Some(rid) = params.get("requestId").and_then(Value::as_str).filter(|r| !r.is_empty()) else { continue };
        let Some(url) = params.get("request").and_then(|r| r.get("url")).and_then(Value::as_str) else { continue };
        if params.get("type").and_then(Value::as_str) != Some("Document") {
            continue;
        }
        match chains.iter_mut().find(|(id, _, _)| id == rid) {
            Some(chain) => chain.2 = url.to_string(),
            None => chains.push((rid.to_string(), url.to_string(), url.to_string())),
        }
    }
    chains.into_iter().find(|(_, first, _)| status::same_document(first, Some(asked))).map(|(_, _, last)| last)
}

type LandingKey = ((Option<String>, Option<String>, Option<String>), String);

/// `_landing_key(url)`: what names a page for the comparison, origin and normalised path, no query, no fragment (`moved_between`'s own notion of the same page).
fn landing_key(url: &str) -> Option<LandingKey> {
    let origin = netwatch::origin_of(url);
    let path = netwatch::path_of(url);
    if origin.1.as_deref().is_none_or(str::is_empty) {
        return None;
    }
    Some((origin, moved::normal_path(&path?)))
}

/// `moved_differs(baseline_landing, landing)`: did the server send this fault run to a different page than the clean baseline? Never true when either landing is unreadable.
#[must_use]
pub fn moved_differs(baseline_landing: Option<&str>, landing: Option<&str>) -> bool {
    let (Some(base), Some(run)) = (baseline_landing.and_then(landing_key), landing.and_then(landing_key)) else { return false };
    base != run
}

/// `moved_row`: the `blind` row for a fault run whose server landing was not the baseline's.
#[must_use]
pub fn moved_row(fault: &Fault, baseline_landing: &str, landing: &str, res: &Value) -> Value {
    row(
        fault.name,
        "blind",
        fault.expect,
        res.get("verdict").and_then(Value::as_str),
        format!(
            "broke {} and the server sent the document to {}, where the baseline's went to {}, so this run is about another page and proves nothing about {}",
            fault.breaks,
            text::printable(landing, Some(200)).into_string(),
            text::printable(baseline_landing, Some(200)).into_string(),
            fault.expect
        ),
    )
}

/// `summarise(url, baseline, rows, planned, budget)`: the whole run. `state` is `proven` only when no fault went unnoticed.
///
/// `planned` is every fault that was APPLICABLE, so a run that stopped early names the ones it never reached instead of quietly shrinking its own denominator.
/// `budget` is the call's wall-clock budget in seconds WHEN IT ENDED the run, else `None`: the faults never reached say so, and an `unverified` run carries the arm
/// `unverified:budget`.
#[must_use]
pub fn summarise(url: &str, baseline: Value, rows: Vec<Value>, planned: &[&Fault], budget: Option<f64>) -> Value {
    let mut rows = rows;
    let seen: Vec<String> = rows.iter().filter_map(|r| r.get("fault").and_then(Value::as_str).map(str::to_string)).collect();
    let why = match budget {
        Some(b) => format!("the call's wall-clock budget ({} s) was spent before this fault", emulation::fmt_g(b)),
        None => "the run stopped before reaching this fault".to_string(),
    };
    for f in planned {
        if !seen.iter().any(|n| n == f.name) {
            rows.push(not_attempted(f, &why));
        }
    }
    let state_of = |r: &Value| r.get("state").and_then(Value::as_str).unwrap_or("").to_string();
    let name_of = |r: &Value| r.get("fault").and_then(Value::as_str).unwrap_or("").to_string();
    let unproven: Vec<String> = rows.iter().filter(|r| state_of(r) == "NOT-PROVEN").map(name_of).collect();
    let blind: Vec<String> = rows.iter().filter(|r| ["could-not-inject", "inert", "blind", "not-attempted", "did-not-bite"].contains(&state_of(r).as_str())).map(name_of).collect();
    let (state, mut reason) = if !unproven.is_empty() {
        (
            "not-proven",
            format!(
                "{} of {} fault(s) left the verdict a `pass`: {}. iris cannot see those failures on this app, so a `pass` here is weaker than it looks",
                unproven.len(),
                rows.len(),
                unproven.join(", ")
            ),
        )
    } else if !blind.is_empty() {
        (
            "unverified",
            format!(
                "{} of {} fault(s) could not be run against this page ({}), so those arms are UNPROVEN rather than proven: nothing here says they work and nothing says they do not",
                blind.len(),
                rows.len(),
                blind.join(", ")
            ),
        )
    } else {
        ("proven", format!("every one of the {} fault(s) changed the verdict, so each of those arms is live on this app. That says nothing about the app itself", rows.len()))
    };
    let mut arm = None;
    if let Some(b) = budget {
        reason = format!("{}. {reason}", budget_sentence(b));
        if state == "unverified" {
            arm = Some(BUDGET_ARM);
        }
    }
    result(state, url, &reason, Some(baseline), rows, unproven, arm)
}

fn secs(seconds: f64) -> Deadline {
    Deadline::after(Duration::from_secs_f64(seconds.max(0.0)))
}

/// `wrapper % predicate`: the text a probe sends (`'JSON.stringify(!!(%s))' % probe`, `%s` filled once, nothing else in the predicate is read as a format).
fn wrapped(wrapper: &str, predicate: &str) -> String {
    wrapper.replacen("%s", predicate, 1)
}

/// What `can_bite` sends for this fault, `None` for one with no probe.
#[must_use]
pub fn can_bite_script(fault: &Fault) -> Option<String> {
    fault.applies.map(|p| wrapped(CAN_BITE, p))
}

/// What `took_hold` sends for this fault, `None` for one with no probe of its own.
#[must_use]
pub fn took_hold_script(fault: &Fault) -> Option<String> {
    fault.took.map(|p| wrapped(TOOK_HOLD, p))
}

/// `"true"` and `"false"` are the only answers the probe `JSON.stringify(!!(...))` gives; anything else is a reading iris could not make.
fn probe_bool(b: &Browser, page: &Page, expression: &str, timeout: f64) -> Option<bool> {
    match closed::probe_top(b, page, expression, timeout) {
        Ok(Value::Str(answer)) => match answer.as_str() {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

/// `can_bite(b, fault)`: can this fault do anything to the page as it stands? `Some(true)`, `Some(false)` or `None` ("iris could not ask", which is neither an excuse
/// nor a proof: the fault runs and its result is reported for what it is).
///
/// THE DISTINCTION THIS DRAWS IS THE WHOLE POINT OF THE COMMAND: "iris did not notice the break" and "there was no break to notice" are different facts.
#[must_use]
pub fn can_bite(b: &Browser, page: &Page, fault: &Fault) -> Option<bool> {
    match fault.applies {
        None => Some(true),
        Some(_) => can_bite_script(fault).and_then(|expression| probe_bool(b, page, &expression, 15.0)),
    }
}

/// `took_hold(b, fault)`: did the fault actually BITE the page? `Some(false)` is a fault silently prevented (a page CSP that blocked the injected style): not iris being
/// blind. `None` is "cannot tell".
#[must_use]
pub fn took_hold(b: &Browser, page: &Page, fault: &Fault) -> Option<bool> {
    if fault.took_empty {
        // The fault bit only if the page it was armed against is EMPTY now: the precondition for `fail:blank`. "unread" is not empty either.
        return crate::verify::dom_reading(b, page).ok().map(|d| d.state == DomState::Empty);
    }
    took_hold_script(fault).and_then(|expression| probe_bool(b, page, &expression, 15.0))
}

/// What arming a fault left behind, to take it out again.
#[derive(Clone, Debug, Default)]
pub struct Handle {
    script: Option<String>,
    blocked: bool,
}

/// `apply_fault`: arm one fault at the BROWSER level. Fails if the browser will not take it, which the caller turns into an honest "iris could not inject this" rather
/// than a proof.
///
/// # Errors
/// The browser's refusal of the script or of the block.
pub fn apply_fault(b: &Browser, page: &Page, fault: &Fault) -> Result<Handle, CdpError> {
    let mut handle = Handle::default();
    if let Some(script) = fault.script {
        // A deliberate fault in the page's OWN world, which the raw door refuses without a world named: this is the one site that says so on purpose
        let method = seam::cdp_method("prove", "Page.addScriptToEvaluateOnNewDocument");
        let out = b.page_world(Some(&page.session), &method, codec::dict(vec![("source", s(script))]), secs(15.0))?;
        handle.script = out.get("identifier").and_then(Value::as_str).map(str::to_string);
    }
    if !fault.block.is_empty() {
        let urls = Value::List(fault.block.iter().map(|u| s(u)).collect());
        b.call(Some(&page.session), "Network.setBlockedURLs", codec::dict(vec![("urls", urls)]), secs(15.0))?;
        handle.blocked = true;
    }
    Ok(handle)
}

/// `clear_fault`: disarm. Never fails: a fault iris could not clear is reported, not thrown. `true` when the browser confirmed both halves. A `false` matters: every later
/// fault in the run would be measuring a page carrying this one too, so the caller stops rather than reporting proofs it cannot attribute.
#[must_use]
pub fn clear_fault(b: &Browser, page: &Page, handle: &Handle) -> bool {
    let mut ok = true;
    if let Some(id) = &handle.script {
        ok &= b.call(Some(&page.session), "Page.removeScriptToEvaluateOnNewDocument", codec::dict(vec![("identifier", s(id))]), secs(15.0)).is_ok();
    }
    if handle.blocked {
        ok &= b.call(Some(&page.session), "Network.setBlockedURLs", codec::dict(vec![("urls", Value::List(Vec::new()))]), secs(15.0)).is_ok();
    }
    ok
}

/// What `cmd_prove` was asked, beyond the browser it was given.
#[derive(Clone, Copy, Debug)]
pub struct Asked {
    /// The route is a canvas route (`--bounce`, or the profile's `is_canvas_route`): `dead-canvas` runs only where a bounce does.
    pub bounce: bool,
    /// A `--state` was named: a flow that did not open the state is `state_unreachable`.
    pub state: bool,
    /// When the call began (before the browser was started): the budget is the whole call's.
    pub began: Instant,
    /// The call's wall-clock budget in seconds.
    pub budget: f64,
}

fn text_of(v: Option<&Value>) -> String {
    v.map(iris_script::pyrepr::str_of).unwrap_or_default()
}

/// `cmd_prove`'s loop over an open [`Proving`]: the baseline, the probes against the clean page, then every applicable fault, and the summary. The answer is the result
/// before the print boundary stamps the state and the profile on it.
#[must_use]
pub fn run(p: &mut Proving, world: &World<'_>, asked: &Asked) -> Value {
    let url = p.url().to_string();
    let mut rows: Vec<Value> = Vec::new();
    let failed = |rows: Vec<Value>, stop: &Stop| {
        let n = rows.len();
        match stop {
            Stop::Browser(why) => result("unverified", &url, &format!("the browser failed after {n} fault(s): {why}"), None, rows, Vec::new(), None),
            // D-14: a document that came under a certificate the pin did not sign ends the run, whatever look it was, and nothing it loaded is a finding. The rows taken before it are kept.
            Stop::Sandbox(why) => result("refused:sandbox", &url, &format!("sandbox profile refused: {why}"), None, rows, Vec::new(), None),
        }
    };
    let baseline = match p.run(world, true) {
        Ok(v) => v,
        Err(stop) => return failed(rows, &stop),
    };
    // WHERE THE SERVER SENT THE TARGET, read now: the next run clears the buffer
    let base_landing = server_landing(&p.browser().evidence().0, &url);
    let verdict = baseline.get("verdict").and_then(Value::as_str).unwrap_or("").to_string();
    if verdict != "pass" {
        // A FAULT CANNOT BE TOLD FROM A FAILURE THAT WAS ALREADY THERE
        let reason = format!(
            "the baseline verdict is {verdict} ({}), so a deliberate fault cannot be told apart from the failure already present; fix or explain that first",
            text_of(baseline.get("reason"))
        );
        return result("refused:not-passing", &url, &reason, Some(baseline), Vec::new(), Vec::new(), None);
    }
    let planned = applicable(asked.bounce);
    // EVERY PROBE AGAINST THE CLEAN BASELINE PAGE, before any fault is armed: faults run alphabetically, and `dead-canvas`'s probe used to read the page `blocked-scripts`
    // had just broken
    let bites: Vec<Option<bool>> = planned.iter().map(|f| can_bite(p.browser(), p.page(), f)).collect();
    let mut budget_ended = None;
    for (fault, bite) in planned.iter().zip(bites) {
        if asked.began.elapsed().as_secs_f64() >= asked.budget {
            // THE CALL'S BUDGET: this fault and the rest are named, never run
            budget_ended = Some(asked.budget);
            break;
        }
        if bite == Some(false) {
            rows.push(inert(fault));
            continue;
        }
        let handle = match apply_fault(p.browser(), p.page(), fault) {
            Ok(h) => h,
            Err(e) => {
                rows.push(row(fault.name, "could-not-inject", fault.expect, None, format!("iris could not inject this fault: {}", failure_text(&e, Duration::from_secs(15)))));
                continue;
            }
        };
        let ran = p.run(world, false);
        let (landing, bit) = match &ran {
            Ok(_) => (server_landing(&p.browser().evidence().0, &url), took_hold(p.browser(), p.page(), fault)),
            Err(_) => (None, None),
        };
        let cleared = clear_fault(p.browser(), p.page(), &handle);
        if !cleared {
            rows.push(row(
                fault.name,
                "could-not-inject",
                fault.expect,
                None,
                "iris could not remove this fault, so it stopped rather than measuring later faults through it".to_string(),
            ));
        }
        let res = match ran {
            Ok(res) => res,
            // the browser raised: the fault was cleared (or its failure said) on the way out, and the run ends as the Python's `except BrowserError`
            Err(stop) => return failed(rows, &stop),
        };
        if !cleared {
            break;
        }
        let res_verdict = res.get("verdict").and_then(Value::as_str).unwrap_or("").to_string();
        if let (Some(base), Some(now)) = (base_landing.as_deref(), landing.as_deref()) {
            if moved_differs(Some(base), Some(now)) {
                // THE FAULT RUN DID NOT LOAD THE BASELINE'S PAGE: whatever verdict it returned is about another page and says nothing about the arm
                rows.push(moved_row(fault, base, now, &res));
                continue;
            }
        }
        if bit == Some(false) {
            // SILENTLY PREVENTED IS NOT BLIND: a page CSP can block the injected style outright, and blaming iris for a fault that never landed is the false finding this
            // command exists to avoid producing
            let why = fault.unbitten.unwrap_or("the fault was injected and did not take hold on this page (a CSP or the app undoing it), so it proves nothing either way");
            rows.push(row(fault.name, "did-not-bite", fault.expect, Some(&res_verdict), why.to_string()));
            continue;
        }
        // WAS IT THE FAULT THAT MADE THE STATE UNREACHABLE: only asked when a state was asked for, and only when the flow did not open
        let unreachable = asked.state && res.get("after").and_then(|a| a.get("state")).and_then(Value::as_str) != Some("opened");
        rows.push(judge_fault(fault.name, fault, &res_verdict, unreachable, res.get("dialogs")));
    }
    summarise(&url, baseline, rows, &planned, budget_ended)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(name: &str) -> &'static Fault {
        fault(name).expect("a fault")
    }

    fn state_of(v: &Value) -> &str {
        v.get("state").and_then(Value::as_str).unwrap()
    }

    fn judged(name: &str, verdict: &str) -> Value {
        judge_fault(name, f(name), verdict, false, None)
    }

    #[test]
    fn the_faults_are_in_the_sorted_order_the_report_is() {
        // every script, probe and sentence is compared with the frozen Python's text, byte for byte, by `tests/prove_faults.rs` (read from `iris/prove.py` when the test runs) and
        // `tests/page_scripts.rs` (the SHA-256 of what the Python sent): this is only the order, which needs no Python
        let names: Vec<&str> = FAULTS.iter().map(|x| x.name).collect();
        let mut sorted = names.clone();
        sorted.sort_unstable();
        assert_eq!(names, sorted, "the report order is the sorted one");
        assert_eq!(f("blocked-scripts").block, &["*.js"]);
    }

    #[test]
    fn the_verdict_decides_the_outcome() {
        assert_eq!(state_of(&judged("thrown-error", "pass")), "NOT-PROVEN");
        assert_eq!(state_of(&judged("thrown-error", "fail:console")), "proven");
        assert_eq!(state_of(&judged("thrown-error", "fail:blank")), "outranked");
        // `fail:contrast` ranks below `fail:console`: not an arm that outranks it
        assert_eq!(state_of(&judged("thrown-error", "fail:contrast")), "blind");
    }

    #[test]
    fn unreachable_and_fail_status_are_blind_never_outranked() {
        // they rank 0 and 1 in ARM_ORDER, so they outrank every expected arm: filing them `outranked` COUNTS TOWARD `proven`
        // the two words are written out here, never read from `DID_NOT_REACH`: a test that iterated the constant would pass over a constant that had lost one
        for verdict in ["unreachable", "fail:status"] {
            for fault in FAULTS {
                for state_unreachable in [false, true] {
                    let row = judge_fault(fault.name, &fault, verdict, state_unreachable, Some(&Value::List(vec![])));
                    assert_eq!(state_of(&row), "blind", "{verdict} against {} (state unreachable: {state_unreachable})", fault.name);
                    assert!(row.get("reason").and_then(Value::as_str).unwrap().contains("client-side"), "{verdict}");
                }
            }
            assert!(outranks(verdict, "fail:console"), "{verdict} does sit above every expected arm, which is why the rule has to name it");
        }
        assert_eq!(DID_NOT_REACH, ["unreachable", "fail:status"]);
    }

    #[test]
    fn a_run_that_could_not_look_is_blind_and_a_state_says_so() {
        for verdict in ["unverified", "unverifiable:hover", "unverified:login"] {
            assert_eq!(state_of(&judged("emptied-body", verdict)), "blind", "{verdict}");
        }
        let plain = judge_fault("emptied-body", f("emptied-body"), "unverified", false, None);
        let gone = judge_fault("emptied-body", f("emptied-body"), "unverified", true, None);
        assert!(!plain.get("reason").and_then(Value::as_str).unwrap().contains("stopped the flow"));
        let reason = gone.get("reason").and_then(Value::as_str).unwrap();
        assert!(reason.starts_with("broke the page's whole body, removed after DOMContentLoaded, which also stopped the flow opening this state, so iris answered unverified"), "{reason}");
    }

    #[test]
    fn the_dialog_fault_is_proven_by_its_evidence_and_never_by_the_word() {
        let dialog = |kind: &str, own: bool| Value::List(vec![Value::Dict(vec![("type".into(), s(kind)), ("own_navigation".into(), Value::Bool(own))])]);
        let judge = |dialogs: Option<&Value>| judge_fault("dialog-on-load", f("dialog-on-load"), "unverified", false, dialogs);
        let proven = judge(Some(&dialog("alert", true)));
        assert_eq!(state_of(&proven), "proven");
        assert_eq!(proven.get("expected").and_then(Value::as_str), Some("unverified:dialog"));
        // a bare `unverified` with no dialog on the result proves nothing (a login that refused reads it too)
        assert_eq!(state_of(&judge(None)), "blind");
        assert_eq!(state_of(&judge(Some(&Value::List(vec![])))), "blind");
        // a `beforeunload` iris's own navigation raised does not demote
        assert_eq!(state_of(&judge(Some(&dialog("beforeunload", true)))), "blind");
    }

    #[test]
    fn a_verdict_that_ranks_below_is_not_an_outrank() {
        assert!(outranks("fail:blank", "fail:console"));
        assert!(!outranks("fail:console", "fail:blank"));
        assert!(!outranks("fail:console", "fail:console"));
        // a bare verdict matches the first label that starts with it
        assert!(outranks("unverified", "fail:console"));
        // a word that names no arm ranks last
        assert!(!outranks("nonsense", "fail:console"));
    }

    #[test]
    fn dead_canvas_runs_only_where_a_bounce_does() {
        assert!(applicable(false).iter().all(|x| x.name != "dead-canvas"));
        assert_eq!(applicable(true).len(), FAULTS.len());
        assert_eq!(applicable(false).len(), FAULTS.len() - 1);
    }

    fn baseline_row(name: &str, state: &str) -> Value {
        row(name, state, "fail:blank", None, "x".to_string())
    }

    #[test]
    fn a_run_is_proven_only_when_nothing_went_unnoticed() {
        let all: Vec<&Fault> = applicable(false);
        let rows: Vec<Value> = all.iter().map(|x| baseline_row(x.name, "proven")).collect();
        let out = summarise("http://x/", Value::Null, rows.clone(), &all, None);
        assert_eq!(state_of(&out), "proven");
        let mut mixed = rows.clone();
        mixed[0] = baseline_row(all[0].name, "NOT-PROVEN");
        mixed[1] = baseline_row(all[1].name, "blind");
        let out = summarise("http://x/", Value::Null, mixed, &all, None);
        assert_eq!(state_of(&out), "not-proven", "an unnoticed fault outranks one that could not run");
        assert_eq!(out.get("unproven"), Some(&Value::List(vec![s(all[0].name)])));
        let mut blind = rows;
        blind[2] = baseline_row(all[2].name, "outranked");
        blind[3] = baseline_row(all[3].name, "inert");
        assert_eq!(state_of(&summarise("http://x/", Value::Null, blind, &all, None)), "unverified");
    }

    #[test]
    fn a_run_that_stopped_early_names_the_faults_it_never_reached() {
        let all: Vec<&Fault> = applicable(false);
        let out = summarise("http://x/", Value::Null, vec![baseline_row(all[0].name, "proven")], &all, None);
        assert_eq!(state_of(&out), "unverified");
        let Some(Value::List(rows)) = out.get("faults") else { panic!("faults") };
        assert_eq!(rows.len(), all.len(), "the denominator is every applicable fault, never the rows that ran");
        assert!(rows[1..].iter().all(|r| state_of(r) == "not-attempted"));
        assert_eq!(rows[1].get("reason").and_then(Value::as_str), Some("the run stopped before reaching this fault"));
    }

    #[test]
    fn a_budget_that_ended_the_run_is_said_and_carries_its_arm() {
        let all: Vec<&Fault> = applicable(false);
        let out = summarise("http://x/", Value::Null, vec![baseline_row(all[0].name, "proven")], &all, Some(600.0));
        assert_eq!(out.get("arm").and_then(Value::as_str), Some(BUDGET_ARM));
        let reason = out.get("reason").and_then(Value::as_str).unwrap();
        assert!(reason.starts_with("the call's wall-clock budget (600 s) was spent, so it stopped and what it did not reach was not looked at. "), "{reason}");
        let Some(Value::List(rows)) = out.get("faults") else { panic!("faults") };
        assert_eq!(rows[1].get("reason").and_then(Value::as_str), Some("the call's wall-clock budget (600 s) was spent before this fault"));
        // a plain `unverified` with no budget reads `unknown`
        let plain = summarise("http://x/", Value::Null, vec![baseline_row(all[0].name, "proven")], &all, None);
        assert_eq!(plain.get("arm").and_then(Value::as_str), Some("unknown"));
    }

    #[test]
    fn the_result_has_the_pythons_keys_in_the_pythons_order() {
        let out = result("refused:no-state", "", "why", None, Vec::new(), Vec::new(), None);
        let Value::Dict(items) = &out else { panic!("dict") };
        let keys: Vec<&str> = items.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, RESULT_KEYS);
    }

    fn event(rid: &str, url: &str, kind: &str) -> std::sync::Arc<iris_cdp::log::EventData> {
        std::sync::Arc::new(iris_cdp::log::EventData {
            method: "Network.requestWillBeSent".to_string(),
            session: None,
            params: Value::Dict(vec![
                ("requestId".into(), s(rid)),
                ("request".into(), Value::Dict(vec![("url".into(), s(url))])),
                ("type".into(), s(kind)),
            ]),
        })
    }

    #[test]
    fn the_landing_is_the_last_hop_of_the_asked_documents_chain() {
        let events = vec![
            event("1", "http://h/login", "Document"),
            event("2", "http://h/app", "Document"),
            event("2", "http://h/app/home", "Document"),
            event("3", "http://h/app", "Script"),
        ];
        assert_eq!(server_landing(&events, "http://h/app").as_deref(), Some("http://h/app/home"));
        assert_eq!(server_landing(&events, "http://h/elsewhere"), None);
        assert_eq!(server_landing(&[], "http://h/app"), None);
    }

    #[test]
    fn a_landing_differs_on_origin_or_normalised_path_and_never_on_a_query() {
        assert!(!moved_differs(Some("http://h/a?state=1"), Some("http://h/a?state=2")));
        assert!(!moved_differs(Some("http://h/a/"), Some("http://h/a")));
        assert!(!moved_differs(Some("http://h/a/index.html"), Some("http://h/a")));
        assert!(moved_differs(Some("http://h/a"), Some("http://h/b")));
        assert!(moved_differs(Some("http://h/a"), Some("http://other/a")));
        assert!(!moved_differs(None, Some("http://h/b")), "an unreadable landing never makes a difference");
        assert!(!moved_differs(Some("http://h/a"), None));
    }

    #[test]
    fn the_budget_is_six_hundred_seconds_unless_a_conformance_build_says_otherwise() {
        assert!((call_budget() - 600.0).abs() < f64::EPSILON);
    }
}
