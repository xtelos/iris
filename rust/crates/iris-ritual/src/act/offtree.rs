//! The off-tree door (`iris/actions_offtree.py` `act_offtree`): drive a clickable node that carries no addressable role, found by selector and text (`reach.address`).
//!
//! THREE PROPERTIES, ALL LOAD-BEARING: it is NAMED SEPARATELY FROM A REF (a caller has to say "this thing is not accessible and I want to drive it anyway"; no ref out of
//! `observe`'s listing ever reaches this path, so refs stay exactly as trustworthy as they were); it INCRIMINATES ITSELF (the ref it mints is stamped, `act` turns the stamp into
//! `unverified:offtree`, and the sticky ledger keeps that as the session's verdict: driving one cannot buy a clean run); it SKIPS NOTHING (`act` still runs the whole
//! actionability gate). `nodes` is deliberately not a parameter: no observation issued this ref, so a locator derived for it would be a durable-looking handle no locator can resolve.

use iris_verdict::{pystr, Value};

use super::acts::{act, ActArgs, StepHooks};
use super::hold::hold_refusal;
use super::steps::step_result;
use super::vocab::VERBS;
use super::{vs, Drive, R};
use crate::observe::RefTable;
use crate::reach;

/// `actions.offtree_name(selector, text)`: how an off-tree ref names itself in a reason string: ONE field, not two, because a name that itself carries quotes parses to nothing.
#[must_use]
pub fn offtree_name(selector: &str, text: &str) -> String {
    if text.is_empty() { selector.to_string() } else { format!("{selector}: {text}") }
}

/// `actions.act_offtree(b, refs, selector, verb, text, nth, value, fast, deadline, timeout, hold)`. Never raises (but a `KeyboardInterrupt`).
pub fn act_offtree(d: &mut dyn Drive, refs: &mut RefTable, selector: &Value, text: Option<&Value>, nth: Option<&Value>, args: &ActArgs, hooks: &mut dyn StepHooks) -> R<Value> {
    let verb = args.verb.as_str();
    if !VERBS.contains(&verb) {
        return Ok(step_result("unverified:unknown-verb", Some(verb), &format!("iris has no verb {}; known: {}", pystr::str_repr(verb), VERBS.join(", ")), vec![]));
    }
    if let Some(bad) = hold_refusal(verb, args.hold.as_ref()) {
        return Ok(step_result("unverified:bad-value", Some(verb), &bad, vec![]));
    }
    let w = match reach::want(selector, text, nth) {
        Ok(w) => w,
        Err(why) => return Ok(step_result("unverified:no-target", Some(verb), &format!("iris could not read that off-tree target: {why}"), vec![])),
    };
    let found = match d.real() {
        Some((b, page)) => reach::address(b, page, &w, args.timeout),
        None => Value::Dict(vec![("state".to_string(), vs("unverified:offtree")), ("reason".to_string(), vs("there is no browser to read the page with"))]),
    };
    if found.get("state").and_then(Value::as_str) != Some("addressed") {
        return Ok(step_result(
            found.get("state").and_then(Value::as_str).unwrap_or(""),
            Some(verb),
            found.get("reason").and_then(Value::as_str).unwrap_or(""),
            vec![("drove_offtree", w)],
        ));
    }
    let backend = match found.get("backend_node_id") {
        Some(Value::Int(n)) => Some(*n),
        _ => None,
    };
    let name = offtree_name(w.get("selector").and_then(Value::as_str).unwrap_or(""), w.get("text").and_then(Value::as_str).unwrap_or(""));
    let token = refs.add_stamped(backend, "offtree", &name, Some(w), None).token.clone();
    // `act(b, refs, ref.token, verb, value=value, fast=fast, deadline=deadline, timeout=timeout, nodes=None, hold=hold)`: nothing else of the caller's reaches it (no destination,
    // no cadence, no speed, no withhold, no locator, no credential refusal), so a fresh set of args and not the caller's whole struct
    let mut inner = ActArgs::new(verb);
    inner.value = args.value.clone();
    inner.fast = args.fast;
    inner.deadline = args.deadline;
    inner.timeout = args.timeout;
    inner.hold = args.hold.clone();
    act(d, refs, &token, &inner, None, hooks)
}
