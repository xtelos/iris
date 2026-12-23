//! The actionability gate and the landing check (`iris/actions_gate.py`): `check` and its five preconditions, the measurement, the refusals, and [`Landing`], which re-takes the
//! gate where the pointer is about to press. NOTHING IS DISPATCHED FROM `check` under any outcome (an action that fires at an element iris could not vouch for is the failure
//! this module exists to prevent, and a gate that acts is not a gate); but it SCROLLS first on every path, so it moves the page.
//!
//! The five preconditions, each polled to a deadline: ATTACHED, VISIBLE, STABLE (identical box across two animation frames), ENABLED, HIT-TESTABLE. A refusal is EVIDENCE: the
//! hit test names what is in the way. `fail:actionability` means iris LOOKED and the control really is unclickable; `unverified:*` means iris COULD NOT LOOK or could not be sure it
//! was looking at the right thing.

use iris_script::pyrepr;
use iris_verdict::numeric::{self, Finite};
use iris_verdict::{arms, text, Value};

use super::input::mouse;
use super::readbacks::on_element;
use super::receipt::{Receipt, Target};
use super::{truthy, vs, Drive, Pt, Raise, R};
use crate::measure::py_round;
use crate::observe::{self, RefTable};
use crate::{pagejs, pydict};

/// `actions.PRECONDITIONS`: the order they are reported in, cheapest and most fundamental first.
pub const PRECONDITIONS: [&str; 5] = ["attached", "visible", "stable", "enabled", "hit-testable"];
/// `actions.DEFAULT_DEADLINE`.
pub const DEFAULT_DEADLINE: f64 = 3.0;
/// `actions._POLL_INTERVAL`.
pub const POLL_INTERVAL: f64 = 0.1;
/// `actions.MAX_DEADLINE`: an enormous finite value is the same hang as a non-finite one wearing a legal number.
pub const MAX_DEADLINE: f64 = 60.0;
/// `actions.REGATE_DEADLINE`.
pub const REGATE_DEADLINE: f64 = 1.0;
/// `actions.MAX_LANDING_MOVES`.
pub const MAX_LANDING_MOVES: i64 = 3;
/// `actions.RESULT_KEYS`: every key an actionability result carries, on EVERY path.
pub const RESULT_KEYS: [&str; 9] = ["state", "arm", "reason", "ref", "failed", "checked", "point", "top", "waited"];

/// `actions.result(state, reason, **extra)`.
#[must_use]
pub fn result(state: &str, reason: &str, extra: Vec<(&str, Value)>) -> Value {
    let mut out = Value::Dict(RESULT_KEYS.iter().map(|k| ((*k).to_string(), Value::Null)).collect());
    out.insert("state", vs(state));
    out.insert("reason", vs(reason));
    out.insert("checked", Value::Dict(vec![]));
    for (k, v) in extra {
        out.insert(k, v);
    }
    arms::stamp(&mut out);
    out
}

/// `actions._describe_ref(ref)`: `role "name"`, the name taken VERBATIM (already bounded by `as_dict`).
#[must_use]
pub fn describe_ref(r: &Value) -> String {
    let role = pyrepr::str_of(r.get("role").unwrap_or(&Value::Null));
    let name = match r.get("name") {
        Some(v) if truthy(v) => pyrepr::str_of(v),
        _ => String::new(),
    };
    format!("{role} \"{name}\"")
}

/// `actions._failing(reading, ignore)`: the first precondition that is not satisfied, or `None`. Absent is NOT satisfied.
#[must_use]
pub fn failing(reading: &Value, ignore: &[&str]) -> Option<&'static str> {
    PRECONDITIONS.iter().copied().filter(|n| !ignore.contains(n)).find(|name| {
        let key = if *name == "hit-testable" { "hit" } else { name };
        reading.get(key) != Some(&Value::Bool(true))
    })
}

/// `actions.sane_deadline(deadline)`: a deadline iris can actually count down. Never raises: a non-finite one is 0.0, and a huge finite one is capped.
#[must_use]
pub fn sane_deadline(deadline: f64) -> f64 {
    numeric::capped_seconds(&Value::Float(deadline), Finite::new(MAX_DEADLINE).expect("finite")).get()
}

/// `actions._page_disabled(b, backend_node_id, timeout)`: the page's own `disabled` for an element, from the PAGE's world (the one page-world door in the gate).
pub fn page_disabled(d: &mut dyn Drive, backend_node_id: i64, timeout: f64) -> R<Value> {
    on_element(d, backend_node_id, pagejs::act_read_page_disabled(), timeout, None, true)
}

/// `actions._measure(b, backend_node_id, timeout)`: scroll into view, then measure all five preconditions in one round trip. The scroll comes FIRST and its failure is not fatal:
/// `scrollIntoViewIfNeeded` raises for a node that is not rendered, which is exactly the case `attached` and `visible` report properly.
pub fn measure(d: &mut dyn Drive, backend_node_id: i64, timeout: f64) -> R<Value> {
    match d.call("DOM.scrollIntoViewIfNeeded", Some(pydict! {"backendNodeId" => Value::Int(backend_node_id)}), Some(timeout), &[]) {
        Ok(_) => {}
        Err(e) if e.is_browser_error() => {}
        Err(e) => return Err(e),
    }
    let node = d.resolve_node(backend_node_id, timeout, false)?;
    let object_id = node.get("object").and_then(|o| o.get("objectId")).and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string);
    let Some(object_id) = object_id else {
        return Err(Raise::browser(format!("no live object for backendNodeId {backend_node_id}")));
    };
    let res = d.call(
        "Runtime.callFunctionOn",
        Some(pydict! {"objectId" => vs(&object_id), "functionDeclaration" => vs(&pagejs::act_measure()), "returnByValue" => Value::Bool(true), "awaitPromise" => Value::Bool(true)}),
        Some(timeout),
        &[],
    );
    // released explicitly: a long-lived MCP session polling this every 100ms would pin every element it ever measured
    match d.call("Runtime.releaseObject", Some(pydict! {"objectId" => vs(&object_id)}), Some(timeout), &[]) {
        Ok(_) => {}
        Err(e) if e.is_browser_error() => {}
        Err(e) => return Err(e),
    }
    let res = res?;
    if let Some(details) = res.get("exceptionDetails").filter(|v| truthy(v)) {
        let said = details.get("text").and_then(Value::as_str).map_or(String::new(), |t| text::printable(t, None).into_string());
        return Err(Raise::browser(format!("measuring threw: {said}")));
    }
    let unreadable = || Raise::browser("the page returned an unreadable measurement");
    let Some(Value::Str(raw)) = res.get("result").and_then(|r| r.get("value")) else { return Err(unreadable()) };
    let mut reading = iris_state::json::loads_probe(raw.as_bytes()).map_err(|_| unreadable())?;
    if !matches!(reading, Value::Dict(_)) {
        return Err(unreadable());
    }
    if reading.get("enabled") == Some(&Value::Bool(true)) && reading.get("native_disabled") == Some(&Value::Bool(false)) {
        // THE PAGE'S OWN `disabled`: it can only REFUSE. A read that fails is a failed measurement, not an enabled control.
        let page = page_disabled(d, backend_node_id, timeout)?;
        if page.get("disabled") != Some(&Value::Bool(false)) {
            reading.insert("enabled", Value::Bool(false));
            reading.insert("disabled_from_page", Value::Bool(true));
        }
    }
    Ok(reading)
}

fn point_text(reading: &Value) -> String {
    pyrepr::repr_or_big(reading.get("point").unwrap_or(&Value::Null))
}

/// `actions._refuse(ref, reading, failed, waited)`: turn the last reading into a refusal that names its evidence.
#[must_use]
pub fn refuse(r: &Value, reading: &Value, failed: &str, waited: f64) -> Value {
    let described = describe_ref(r);
    let point = reading.get("point").cloned().unwrap_or(Value::Null);
    if failed == "hit-testable" && !reading.get("in_viewport").is_some_and(truthy) {
        // NOT interception: `elementFromPoint` returns null outside the viewport
        return result(
            "unverified:offscreen",
            &format!("{described} is at {}, which is outside the viewport even after scrolling, so iris cannot hit-test it and will not guess", point_text(reading)),
            vec![("ref", r.clone()), ("checked", reading.clone()), ("point", point), ("waited", Value::Float(waited))],
        );
    }
    if failed == "hit-testable" {
        let top = reading.get("top").cloned().unwrap_or(Value::Null);
        return result(
            "fail:actionability",
            &format!("hit test at {} resolved to {}, not {described}", point_text(reading), text::listing(&pyrepr::str_of(&top)).as_str()),
            vec![("ref", r.clone()), ("checked", reading.clone()), ("point", point), ("top", top), ("failed", vs(failed)), ("waited", Value::Float(waited))],
        );
    }
    let detail = match failed {
        "attached" => "is not in the document".to_string(),
        "visible" => format!("has no visible box (size {})", pyrepr::repr_or_big(reading.get("box").unwrap_or(&Value::Null))),
        "stable" => "was still moving across two animation frames".to_string(),
        _ => {
            if reading.get("disabled_from_page").is_some_and(truthy) {
                "is disabled by the page's own `disabled` property".to_string()
            } else {
                "is disabled".to_string()
            }
        }
    };
    result(
        "fail:actionability",
        &format!("{described} {detail}, still true after {waited:.1}s"),
        vec![("ref", r.clone()), ("checked", reading.clone()), ("point", point), ("failed", vs(failed)), ("waited", Value::Float(waited))],
    )
}

/// `actions.check(b, refs, token, deadline, timeout, ignore)`: can this ref receive an action right now? Never raises, never dispatches. States: `actionable`, `fail:actionability`,
/// `unverified:stale-ref`, `unverified:offscreen`, `unverified:actionability`, `unverified:pixel`, `unverified:cross-frame`.
pub fn check(d: &mut dyn Drive, refs: &RefTable, token: &str, deadline: f64, timeout: f64, ignore: &[&str]) -> Value {
    // A PIXEL REF NAMES NO NODE, AND SAYING SO IS THE POINT
    if let Some(minted) = refs.lookup(token).1 {
        if let Some(spot) = &minted.pixel {
            let shown = |k: &str| pyrepr::str_of(spot.get(k).unwrap_or(&Value::Null));
            return result(
                "unverified:pixel",
                &format!(
                    "ref {} names the POINT ({}, {}), not an element, so there is nothing here to gate on or to re-read. Aim at it again with --at, or name the control with a locator.",
                    pyrepr::str_repr(token),
                    shown("x"),
                    shown("y")
                ),
                vec![("ref", minted.as_dict())],
            );
        }
    }
    let stale = match d.real() {
        Some((b, page)) => observe::resolve(b, page, refs, token, timeout),
        None => pydict! {"state" => vs("resolve-failed"), "reason" => vs("no browser to read the ref in"), "ref" => Value::Null},
    };
    if stale.get("state").and_then(Value::as_str) != Some("current") {
        // a ref that no longer names what it named is iris's blindness, never the app's fault
        return result("unverified:stale-ref", stale.get("reason").and_then(Value::as_str).unwrap_or(""), vec![("ref", stale.get("ref").cloned().unwrap_or(Value::Null))]);
    }
    let deadline = sane_deadline(deadline);
    let r = stale.get("ref").cloned().unwrap_or(Value::Null);
    if r.get("frame").is_some_and(truthy) {
        // REFUSED RATHER THAN MEASURED WRONG: a frame's coordinates are the frame's own
        let frame = pyrepr::str_of(r.get("frame").unwrap_or(&Value::Null));
        return result(
            "unverified:cross-frame",
            &format!(
                "{} is inside frame {}, and iris measures a frame in that frame's own coordinates, so any point it reported would name a different place in the top document",
                describe_ref(&r),
                text::listing(&frame).as_str()
            ),
            vec![("ref", r)],
        );
    }
    let began = d.monotonic();
    let backend = match r.get("backend_node_id") {
        Some(Value::Int(n)) => *n,
        _ => 0,
    };
    #[allow(unused_assignments)]
    let mut last = Value::Dict(vec![]);
    let failed;
    loop {
        let reading = match measure(d, backend, timeout) {
            Ok(v) => v,
            Err(e) if e.is_browser_error() => {
                let waited = py_round(d.monotonic() - began, 2);
                return result("unverified:actionability", &format!("iris could not measure {}: {}", describe_ref(&r), e.message()), vec![("ref", r), ("waited", Value::Float(waited))]);
            }
            Err(e) => {
                return result("unverified:actionability", &format!("iris could not measure {}: {}", describe_ref(&r), e.message()), vec![("ref", r)]);
            }
        };
        last = reading.clone();
        match failing(&reading, ignore) {
            None => {
                let waited = py_round(d.monotonic() - began, 2);
                let point = reading.get("point").cloned().unwrap_or(Value::Null);
                return result(
                    "actionable",
                    &format!("{} is attached, visible, stable, enabled and hit-testable", describe_ref(&r)),
                    vec![("ref", r), ("checked", reading), ("point", point), ("waited", Value::Float(waited))],
                );
            }
            Some(name) => {
                if d.monotonic() - began >= deadline {
                    failed = name;
                    break;
                }
            }
        }
        d.sleep(POLL_INTERVAL);
    }
    let waited = py_round(d.monotonic() - began, 2);
    refuse(&r, &last, failed, waited)
}

/// `actions._Landing`: put the pointer on the target and re-take the gate THERE, then say where it is safe to press. The gate certifies at an instant and the `mouseMoved` that
/// precedes every press is the one thing that can change what a page is doing (a real move flips `:hover`, opens the mega-menu), so a cover that appears on hover must be found
/// BEFORE the press. IT DOES NOT ASK `stable`: a control that animates only while hovered is never still once the pointer is on it.
pub struct Landing<'a> {
    refs: &'a RefTable,
    token: String,
    timeout: f64,
    pub gate: Value,
    pub moves: i64,
    pub at: Option<Pt>,
}

impl<'a> Landing<'a> {
    #[must_use]
    pub fn new(refs: &'a RefTable, token: &str, timeout: f64, gate: Value) -> Landing<'a> {
        Landing { refs, token: token.to_string(), timeout, gate, moves: 0, at: None }
    }

    /// `_Landing.__call__(point)`: the point to press, or `Covered`.
    pub fn land(&mut self, d: &mut dyn Drive, point: Pt) -> R<Pt> {
        let mut point = point;
        let mut regate = Value::Null;
        for _ in 0..MAX_LANDING_MOVES {
            mouse(d, "mouseMoved", point, self.timeout, 1, "left", &[])?;
            self.moves += 1;
            self.at = Some(point);
            regate = check(d, self.refs, &self.token, REGATE_DEADLINE, self.timeout, &["stable"]);
            if regate.get("state").and_then(Value::as_str) != Some("actionable") {
                return Err(Raise::Covered { gate: regate, at: point });
            }
            self.gate = regate.clone();
            let pt = regate.get("point");
            let at = |i: usize| match pt {
                Some(Value::List(l)) => match l.get(i) {
                    Some(Value::Int(n)) => *n as f64,
                    Some(Value::Float(f)) => *f,
                    _ => 0.0,
                },
                _ => 0.0,
            };
            let new = (at(0), at(1));
            if (new.0 - point.0).abs() < 1.0 && (new.1 - point.1).abs() < 1.0 {
                return Ok(new);
            }
            if regate.get("checked").and_then(|c| c.get("stable")) == Some(&Value::Bool(false)) {
                return Ok(new);
            }
            point = new;
        }
        // THE POINTER IS AT `self.at`, the last point dispatched, and not at `point`, which the final re-gate only suggested
        let mut gate = regate;
        gate.insert("state", vs("fail:actionability"));
        gate.insert("reason", Value::Str(format!("the control kept moving as the pointer followed it ({} moves without it holding still under the cursor)", self.moves)));
        arms::stamp(&mut gate);
        Err(Raise::Covered { gate, at: self.at.unwrap_or(point) })
    }
}

/// `actions._unlanded(b, timeout)`: the `land` of a caller with no gate to re-take: move, and press where it was given.
pub fn unlanded(d: &mut dyn Drive, timeout: f64, point: Pt) -> R<Pt> {
    mouse(d, "mouseMoved", point, timeout, 1, "left", &[])?;
    Ok(point)
}

/// `actions._on_page(b, fn, args, timeout)`: run a function declaration in the page with no element bound. Returns its parsed JSON.
pub fn on_page(d: &mut dyn Drive, function: &str, args: &Value, timeout: f64) -> R<Value> {
    let raw = d.probe(&pagejs::act_on_page(function, args), timeout, false)?;
    match raw {
        Value::Str(s) => iris_state::json::loads_probe(s.as_bytes()).map_err(|_| Raise::ValueError("the page returned text that is not JSON".to_string())),
        _ => Err(Raise::ValueError("the page returned no JSON text".to_string())),
    }
}

/// `actions._receipt_for(b, backend_node_id, timeout, kind, want)`: a `Receipt` armed on this element's own realm.
pub fn receipt_for(d: &mut dyn Drive, backend_node_id: i64, timeout: f64, kind: &str, want: Vec<(String, i64)>) -> Receipt {
    Receipt::new(d, Target::Element { backend_node_id, timeout }, kind, Some(want), None)
}

/// `actions._with_receipt(detail, got)`: the detail dict with the receipt on it, under `receipt` and as `received_by`.
#[must_use]
pub fn with_receipt_detail(mut detail: Value, got: &Value) -> Value {
    detail.insert("receipt", got.clone());
    detail.insert("received_by", got.get("received_by").cloned().unwrap_or(Value::Null));
    detail
}

#[cfg(test)]
mod failing_tests {
    use super::*;

    fn reading(pairs: &[(&str, Value)]) -> Value {
        Value::Dict(pairs.iter().map(|(k, v)| ((*k).to_string(), v.clone())).collect())
    }

    #[test]
    fn a_precondition_that_is_absent_or_not_true_is_not_satisfied() {
        let all = [("attached", Value::Bool(true)), ("visible", Value::Bool(true)), ("stable", Value::Bool(true)), ("enabled", Value::Bool(true)), ("hit", Value::Bool(true))];
        assert_eq!(failing(&reading(&all), &[]), None, "every precondition true is the one way through");
        // ABSENT is NOT satisfied: a reading that never said is not a control that passed
        assert_eq!(failing(&reading(&[]), &[]), Some("attached"));
        for (missing, name) in [("attached", "attached"), ("visible", "visible"), ("stable", "stable"), ("enabled", "enabled"), ("hit", "hit-testable")] {
            let without: Vec<(&str, Value)> = all.iter().filter(|(k, _)| *k != missing).cloned().collect();
            assert_eq!(failing(&reading(&without), &[]), Some(name), "{missing} absent");
            let null: Vec<(&str, Value)> = all.iter().map(|(k, v)| (*k, if *k == missing { Value::Null } else { v.clone() })).collect();
            assert_eq!(failing(&reading(&null), &[]), Some(name), "{missing} null");
            let falsy: Vec<(&str, Value)> = all.iter().map(|(k, v)| (*k, if *k == missing { Value::Bool(false) } else { v.clone() })).collect();
            assert_eq!(failing(&reading(&falsy), &[]), Some(name), "{missing} false");
        }
        // `ignore` skips exactly the named precondition and no other
        let hidden = [("attached", Value::Bool(true)), ("visible", Value::Bool(true)), ("stable", Value::Bool(true)), ("enabled", Value::Bool(true))];
        assert_eq!(failing(&reading(&hidden), &["hit-testable"]), None);
        assert_eq!(failing(&reading(&hidden), &["stable"]), Some("hit-testable"));
    }
}
