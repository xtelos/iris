//! VERIFY A STATE THAT IS NOT THE INITIAL LOAD (`iris/after.py`; P8-39): `--after <flow>` replays a recorded flow between the navigation and the capture, so the whole vocabulary points
//! at the state the flow opened instead of at the front door.
//!
//! This is [`crate::signin::perform`] generalised, and deliberately the weaker half of it: signin carries a CREDENTIAL, so it has a wall of refusals this does not need. What replaces them here
//! is the ACTIONABILITY PRECONDITIONS, not trust: a click that landed on nothing is not reported as `acted` (`fail:locator` for a control that is not there, a refusal for a node that is
//! detached, invisible, unstable, disabled or not hit-testable), so a step that did not work fails, and `stop_on_failure` means the ones after it never run.
//!
//! * `opened` says every recorded step reported doing what it was asked: a fact about the dispatch, not about the app's reaction to it. A caller who wants the stronger claim records a `check` at
//!   the end, and then a state that did not arrive is `failed` here rather than a clean capture of the wrong thing.
//! * A FAILURE IS `unverified`, NEVER A PASS AND NEVER A `fail:`: the evidence does not say whose fault it is (an older build, a control that moved, an app that is broken, a slow mount).
//! * IT CANNOT RESCUE `unverified:unsettled`: the flow completes BEFORE the settle watch begins.
//! * IT RUNS AFTER ANY BOUNCE, which is the one ordering decision with teeth: a bounce navigates away and back, so a flow replayed before it would have its state destroyed by it.
//! * A flow with no step that can change the page (`act` or `navigate`) is refused: replaying it would report a clean `acted` over having done nothing at all.

use iris_script::flow::{self as script_flow, FlowRoots, PathError};
use iris_script::pyrepr;
use iris_verdict::Value;

use crate::act::acts::StepHooks;
use crate::act::{truthy, vs, Drive, R};
use crate::flow::{self, RunOpts};
use crate::observe::RefTable;
use crate::pydict;

/// How many failed steps a reason names before it stops listing.
pub const MAX_NAMED: usize = 3;
/// The step kinds that can open a state (P7-25): an `act` dispatches, and a `navigate` loads a page. A `wait` reads and changes nothing.
pub const CHANGES_THE_PAGE: [&str; 2] = ["act", "navigate"];
/// The kinds a refusal may name by their word; anything else is counted as `other`, so a hostile `kind` string never reaches a sentence.
const NAMED_KINDS: [&str; 6] = ["check", "wait", "pause", "dialog", "act", "navigate"];

/// `after._kinds_held(steps)`: `2 check step(s)`, or `1 check step(s), 1 wait step(s)`: what a flow that cannot change the page holds, by kind.
fn kinds_held(steps: &[Value]) -> String {
    let mut counts: Vec<(String, usize)> = Vec::new();
    for step in steps {
        let kind = match step.get("kind") {
            Some(Value::Str(k)) if NAMED_KINDS.contains(&k.as_str()) => k.clone(),
            _ => "other".to_string(),
        };
        match counts.iter_mut().find(|(k, _)| *k == kind) {
            Some(slot) => slot.1 += 1,
            None => counts.push((kind, 1)),
        }
    }
    counts.sort();
    counts.iter().map(|(kind, n)| format!("{n} {kind} step(s)")).collect::<Vec<_>>().join(", ")
}

/// `after._drift_note(res)`: nothing, or the environment disagreement `flow.run` already computed.
fn drift_note(res: &Value) -> String {
    let fields = match res.get("environment") {
        Some(Value::List(l)) if !l.is_empty() => l,
        _ => return String::new(),
    };
    let names: Vec<String> = fields.iter().take(MAX_NAMED).map(|f| if matches!(f, Value::Dict(_)) { pyrepr::str_of(f.get("field").unwrap_or(&Value::Null)) } else { pyrepr::str_of(f) }).collect();
    format!("; note the environment disagrees with the recording in {} field(s) ({}), which is the likeliest explanation if a step behaved oddly", fields.len(), names.join(", "))
}

/// `after._failure_reason(path, res)`: name the step. "step 3 could not find the Filters button" is a recording that needs re-making or a control that moved.
fn failure_reason(path: &str, res: &Value) -> String {
    let rows = match res.get("steps") {
        Some(Value::List(l)) => l.clone(),
        _ => vec![],
    };
    let worst = rows.last().cloned().unwrap_or_else(|| Value::Dict(vec![]));
    let said = |w: &Value| [w.get("reason"), w.get("state")].into_iter().flatten().find(|v| truthy(v)).cloned().unwrap_or(Value::Null);
    let place = if let Some(failed) = res.get("failed_step").filter(|v| truthy(v)) {
        format!(" at step {} ({})", pyrepr::str_of(failed), pyrepr::str_of(&said(&worst)))
    } else if !rows.is_empty() {
        // `failed_step` is None when the replay ended without a step iris can point at: name the last step that ran, and say that is what it is, because a field called `failed_step` must name a
        // failure or name nothing.
        format!(" (last step to run was {} {}: {})", pyrepr::str_of(worst.get("n").unwrap_or(&Value::Null)), pyrepr::str_of(worst.get("kind").unwrap_or(&Value::Null)), pyrepr::str_of(&said(&worst)))
    } else {
        String::new()
    };
    format!(
        "the flow {path} did not complete{place}, so iris never reached the state it was asked about. It will not photograph whatever the page happens to be showing and call that a verdict about the state: the failure fits a recording made against an older build, a control that moved and an app that is genuinely broken, and iris cannot tell them apart"
    )
}

fn refusal(reason: String) -> Value {
    pydict! {"state" => vs("refused"), "flow" => Value::Null, "reason" => Value::Str(reason)}
}

/// `after.perform(b, path, refs, target_url, current_header)`: replay `path` to open a state. Never raises for app reasons.
///
/// Returns `{state: opened|refused|failed, flow, reason}`. Only `opened` lets a capture be read as a claim about the state; the other two are `unverified` and neither may be rounded down to a pass.
/// `refused` is a defect in the RECORDING or in what iris was handed (an unreadable file, a step that is not an object, an unsubstituted credential placeholder); `failed` is a replay that ran and
/// did not complete. `target_url` is threaded because `network_ok` needs it and refuses honestly without it.
///
/// # Errors
/// What a door raises that nothing under it catches.
pub fn perform(d: &mut dyn Drive, hooks: &mut dyn StepHooks, roots: &FlowRoots, path: &str, refs: Option<&mut RefTable>, target_url: Option<&str>, current_header: Option<&Value>) -> R<Value> {
    let mut shown = path.to_string();
    let loaded = match script_flow::flow_path(path, roots) {
        Ok(p) => {
            shown = p.clone();
            script_flow::load(&p)
        }
        Err(PathError::Refused(why)) => Err(why),
    };
    let doc = match loaded {
        Ok(doc) => doc,
        Err(exc) => return Ok(refusal(format!("iris could not read the flow {shown} ({exc})"))),
    };
    let steps: Vec<Value> = match doc.get("steps") {
        Some(Value::List(l)) => l.clone(),
        _ => vec![],
    };
    if steps.iter().any(|s| !matches!(s, Value::Dict(_))) {
        // `flow.load` validates that `steps` is a LIST and not what is in it.
        return Ok(refusal(format!("the flow {shown} has a step that is not an object; iris will not guess at what it meant")));
    }
    if !steps.iter().any(|s| matches!(s.get("kind"), Some(Value::Str(k)) if CHANGES_THE_PAGE.contains(&k.as_str()))) {
        // A flow with no steps opens no state; KEYED ON `kind` act or navigate, the kinds that dispatch: a pause-only flow and a check-only flow both satisfied the guards an earlier
        // version drew, and `ritual` gates the route's verdict on `after.state != "opened"`.
        let held = if steps.is_empty() { "no steps at all".to_string() } else { format!("{} and nothing else", kinds_held(&steps)) };
        return Ok(refusal(format!(
            "the flow {shown} has no step that can change the page ({held}), so replaying it cannot open any state; iris will not report a capture of the front door as a capture of something else"
        )));
    }
    let mut fresh = RefTable::default();
    let table: &mut RefTable = match refs {
        Some(r) => r,
        None => &mut fresh,
    };
    let opts = RunOpts { current_header, target_url, stop_on_failure: true, ..RunOpts::default() };
    let res = flow::run(d, table, hooks, &doc, &opts)?;
    if res.get("state").and_then(Value::as_str) == Some("refused:unsubstituted") {
        // `flow.run` refuses this BEFORE dispatching anything, and its reason is the specific one about typing a placeholder being a successful type: passed through verbatim.
        let reason = res.get("reason").cloned().unwrap_or(Value::Null);
        return Ok(pydict! {"state" => vs("refused"), "flow" => res, "reason" => reason});
    }
    let drift = drift_note(&res);
    if res.get("state").and_then(Value::as_str) != Some("replayed") || res.get("verdict").and_then(Value::as_str) != Some("acted") {
        let reason = format!("{}{drift}", failure_reason(&shown, &res));
        return Ok(pydict! {"state" => vs("failed"), "flow" => res, "reason" => Value::Str(reason)});
    }
    // THE DRIFT TEXT IS THE ONLY PLACE THE ENVIRONMENT DISAGREEMENT LIVES.
    Ok(pydict! {"state" => vs("opened"), "flow" => res, "reason" => Value::Str(format!("replayed {} step(s) of {shown}{drift}", steps.len()))})
}

#[cfg(test)]
mod tests {
    use super::*;

    fn step(kind: &str) -> Value {
        Value::Dict(vec![("kind".to_string(), Value::Str(kind.to_string()))])
    }

    #[test]
    fn a_flow_that_cannot_change_the_page_names_what_it_holds_by_kind() {
        assert_eq!(kinds_held(&[step("check"), step("check"), step("wait"), step("pause"), Value::Dict(vec![("kind".into(), Value::Str("evil\nkind".into()))])]), "2 check step(s), 1 other step(s), 1 pause step(s), 1 wait step(s)");
    }

    #[test]
    fn the_drift_note_names_at_most_three_fields() {
        let res = Value::Dict(vec![(
            "environment".to_string(),
            Value::List((0..5).map(|i| Value::Dict(vec![("field".to_string(), Value::Str(format!("f{i}")))])).collect()),
        )]);
        assert_eq!(drift_note(&res), "; note the environment disagrees with the recording in 5 field(s) (f0, f1, f2), which is the likeliest explanation if a step behaved oddly");
        assert_eq!(drift_note(&Value::Dict(vec![])), "");
    }
}
