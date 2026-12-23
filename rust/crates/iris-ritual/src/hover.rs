//! The hover visit (P8-30; `iris/ritual_hover.py` `hover_visit`): go and LOOK at what a plain `:hover` rule reveals, with a real mouse move.
//!
//! Measured, and the reason this exists at all: a real `Input.dispatchMouseEvent` `mouseMoved` drives `.m:hover .d { display: block }` from none to
//! block, while the identical rule inside `@media (hover: hover)` stays none because the media query is false in a browser launched as iris launches it
//! (the launch asks for no hover and no pointer, `iris_cdp::launch::NO_HOVER_BLINK_SETTINGS`; Chrome for Testing 161 reports hover and a fine pointer
//! without it, and the scan script then returns before it reads a stylesheet, which `verify::hover_arm` answers with `unverifiable:hover`, never a pass).
//! NOBODY REACHES FOR `Emulation.setEmulatedMedia` FOR HOVER: setting the hover, any-hover, pointer and any-pointer features returns `ok` and changes
//! NOTHING on 151 or on 161, which is precisely how someone "fixes" `unverifiable:hover`, sees a successful response, and ships a change that does nothing.
//! Only a launch switch moves them.
//!
//! A selector is `verified` only when the elements the gate called HIDDEN AT REST were seen to become visible, each one after a real move onto the
//! element that carries its `:hover`. Anything iris could not aim at, or that stayed hidden, is `still_hidden`, with the reason in `why`. `sampled` names
//! a selector whose targets exceeded `HOVER_INSTANCE_CAP` and `not_gated` one whose every `:hover` part was read and has nothing hidden left to reveal
//! (a part iris did not read is `unexamined`, never this). Only PLAIN selectors are visited: a media-gated one cannot be reached by any mouse move, so
//! trying would be theatre.
//!
//! R-04: the pointer is parked off the page afterwards and a frame yielded, so the readings that follow (`occlusion` above all) do not see the panel iris
//! opened. Every probe runs in iris's isolated world.

use std::time::Duration;

use iris_cdp::{codec, Browser, CdpError, Deadline, Page};
use iris_verdict::Value;

use crate::{closed, pagejs};

/// `HOVER_INSTANCE_CAP`: how many hover targets of ONE selector the visit goes to (30 is a measured cost, about 50 ms a target that reveals).
pub const HOVER_INSTANCE_CAP: usize = 30;
/// `HOVER_VISIT_BUDGET`: mouse moves one shoot spends on visits, so a page with hundreds of gated selectors cannot make the ritual take minutes.
pub const HOVER_VISIT_BUDGET: usize = 120;
/// Where the pointer is parked: NOT `(0, 0)` (a corner holds a skip link, a logo, a fixed header), off the viewport reads as a leave.
const PARK: (f64, f64) = (-1.0, -1.0);

fn secs(s: f64) -> Deadline {
    Deadline::after(Duration::from_secs_f64(s.max(0.0)))
}

/// `_hover_spread(total, allow)`: the `allow` indices of `total` targets a visit goes to, evenly spread, first and last included.
#[must_use]
pub fn spread(total: usize, allow: usize) -> Vec<usize> {
    let allow = allow.min(total).max(1);
    if allow >= total {
        return (0..total).collect();
    }
    let mut picks: Vec<usize> = Vec::new();
    for q in 0..allow {
        let at = if allow > 1 { ((q * (total - 1)) as f64 / (allow - 1) as f64 + 0.5) as usize } else { 0 };
        if !picks.contains(&at) {
            picks.push(at);
        }
    }
    picks
}

/// `_hover_cap(totals, budget)`: the per-selector visit count that lets EVERY remaining selector be looked at.
#[must_use]
pub fn cap(totals: &[usize], budget: i64) -> usize {
    let mut cap = HOVER_INSTANCE_CAP.max(1);
    while cap > 1 && totals.iter().map(|t| (*t).min(cap)).sum::<usize>() as i64 > budget {
        cap -= 1;
    }
    cap
}

/// `_hover_total(record)`: how many hover targets a selector has to be visited on (0: nothing to aim at).
fn total_of(record: Option<&Value>) -> usize {
    let Some(r) = record.filter(|r| matches!(r, Value::Dict(_))) else { return 0 };
    if crate::ax::truthy(r.get("error")) || crate::ax::truthy(r.get("pseudo")) {
        return 0;
    }
    if !crate::ax::truthy(r.get("hidden")) || !crate::ax::truthy(r.get("related")) {
        return 0;
    }
    let n = match r.get("total_aims") {
        Some(v) if crate::ax::truthy(Some(v)) => crate::readings::count(Some(v)),
        _ => crate::readings::count(r.get("aims")),
    };
    n.max(0) as usize
}

/// `_hover_read`: the page's JSON answer to `expression`, `None` for an empty one.
fn read(b: &Browser, page: &Page, expression: &str) -> Result<Option<Value>, CdpError> {
    let raw = closed::probe_top(b, page, expression, 15.0)?;
    match raw {
        Value::Str(s) if !s.is_empty() => Ok(iris_state::json::loads_probe(s.as_bytes()).ok()),
        _ => Ok(None),
    }
}

/// `_hover_await`: one `Runtime.evaluate` in the isolated world that waits for the promise, bounded by `timeout`. It goes through
/// `worlds.evaluate_raw`, which does not retry: a hover that NAVIGATED the page leaves the remembered context stale, and that is a `BrowserError` (the
/// selector reads `browser-error`), never an answer from the next document's fresh world (`no-plan`, which would read "a real mouse move did not reveal").
fn await_top(b: &Browser, page: &Page, expression: &str, timeout: f64) -> Result<Option<Value>, CdpError> {
    let frame = b.top_frame(&page.session, secs(timeout))?;
    let world = b.world(&page.session, &frame, secs(timeout))?;
    let raw = b.probe_once(&world, expression, true, secs(timeout))?;
    match raw {
        Value::Str(s) if !s.is_empty() => Ok(iris_state::json::loads_probe(s.as_bytes()).ok()),
        _ => Ok(None),
    }
}

/// `_hover_move`: a real `mouseMoved`.
fn move_to(b: &Browser, page: &Page, x: &Value, y: &Value) -> Result<(), CdpError> {
    b.call(
        Some(&page.session),
        "Input.dispatchMouseEvent",
        codec::dict(vec![("type", Value::Str("mouseMoved".into())), ("x", x.clone()), ("y", y.clone()), ("modifiers", Value::Int(0))]),
        secs(15.0),
    )
    .map(|_| ())
}

/// `_hover_park`: move the pointer off the page, give the page a frame, wait out any fade-out. A reading that failed is not an error to the caller:
/// this is tidying, and what it protects is not evidence the visit itself produced.
fn park(b: &Browser, page: &Page, watched: Option<(&str, i64)>) -> Result<(), CdpError> {
    move_to(b, page, &Value::Float(PARK.0), &Value::Float(PARK.1))?;
    await_top(b, page, pagejs::hover_frames(), 5.0)?;
    if let Some((selector, index)) = watched {
        await_top(b, page, &pagejs::hover_watch(selector, index, "hidden"), 5.0)?;
    }
    Ok(())
}

#[derive(Default)]
struct State {
    moved: bool,
    last: Option<(String, i64)>,
    visits: usize,
}

/// `_hover_visit_aim`: hover ONE target and say whether the elements it gates became visible: `(revealed, why)`. Only a failure carries a `why`.
fn visit_aim(b: &Browser, page: &Page, selector: &str, index: i64, state: &mut State) -> Result<(bool, Option<String>), CdpError> {
    let result = (|| {
        let mut aimed = read(b, page, &pagejs::hover_aim(selector, index))?;
        let was_open = |a: &Option<Value>| a.as_ref().is_some_and(|a| matches!(a, Value::Dict(_)) && !crate::ax::truthy(a.get("err")) && a.get("pre_hidden") == Some(&Value::Bool(false)));
        if was_open(&aimed) {
            // The previous visit left this open (a second rule on the same hover target, inside the panel the first opened). A reveal can only be told
            // from a state that was hidden, so close it and look again.
            park(b, page, Some((selector, index)))?;
            aimed = read(b, page, &pagejs::hover_aim(selector, index))?;
        }
        let Some(aimed) = aimed.filter(|a| matches!(a, Value::Dict(_))) else { return Ok((false, Some("unreadable".to_string()))) };
        if let Some(err) = aimed.get("err").filter(|e| crate::ax::truthy(Some(e))) {
            return Ok((false, Some(iris_script::pyrepr::str_of(err))));
        }
        if aimed.get("pre_hidden") != Some(&Value::Bool(true)) {
            return Ok((false, Some("not-hidden-at-rest".to_string())));
        }
        let (x, y) = (aimed.get("x").cloned().unwrap_or(Value::Null), aimed.get("y").cloned().unwrap_or(Value::Null));
        move_to(b, page, &x, &y)?;
        state.moved = true;
        state.last = Some((selector.to_string(), index));
        let seen = await_top(b, page, &pagejs::hover_watch(selector, index, "visible"), 5.0)?;
        if seen.as_ref().is_some_and(|s| matches!(s, Value::Dict(_)) && crate::ax::truthy(s.get("ok"))) {
            return Ok((true, None));
        }
        Ok((false, Some("stayed-hidden".to_string())))
    })();
    let _ = closed::probe_top(b, page, pagejs::hover_restore(), 15.0);
    result
}

/// `_hover_visit_selector`: `(status, why)` for one gated selector: `verified`, `still_hidden` or `not_gated`.
///
/// `not_gated` is the ONE status that counts for nothing and is read as a pass, so it holds a selector only when every `:hover` part was READ and nothing
/// under any of them is hidden at rest. Anything hidden and not exercised, and anything iris did not read, is `still_hidden`.
fn visit_selector(b: &Browser, page: &Page, selector: &str, record: Option<&Value>, state: &mut State, allow: Option<usize>) -> Result<(&'static str, Option<String>), CdpError> {
    let Some(r) = record.filter(|r| matches!(r, Value::Dict(_))) else { return Ok(("still_hidden", Some("unreadable".into()))) };
    if crate::ax::truthy(r.get("error")) {
        return Ok(("still_hidden", Some("unreadable-selector".into())));
    }
    if crate::ax::truthy(r.get("pseudo")) {
        // a ::before/::after `content` tooltip: there is no element to watch
        return Ok(("still_hidden", Some("pseudo-element".into())));
    }
    if !crate::ax::truthy(r.get("parts")) || r.get("unexamined") != Some(&Value::Int(0)) {
        // a part the plan did not examine reads as "nothing hidden" if it is let through, and so does a selector split into no `:hover` part at all
        return Ok(("still_hidden", Some("unexamined".into())));
    }
    if crate::ax::truthy(r.get("nested")) {
        // a `:hover` inside `:has(...)`: the mouse would have to land on a descendant, which the aim does not look for
        return Ok(("still_hidden", Some("nested-hover".into())));
    }
    if !crate::ax::truthy(r.get("hidden")) {
        // every :hover part was read and nothing it names is hidden at rest any more: the rule gates nothing the capture omits
        return Ok(("not_gated", None));
    }
    if !crate::ax::truthy(r.get("related")) {
        // hidden matches exist, but none sits under (or after) an element the rule's `:hover` could be on
        return Ok(("still_hidden", Some("unrelated".into())));
    }
    let total = total_of(Some(r));
    for index in spread(total, allow.unwrap_or(total)) {
        if state.visits >= HOVER_VISIT_BUDGET {
            return Ok(("still_hidden", Some("budget".into())));
        }
        state.visits += 1;
        let (revealed, why) = visit_aim(b, page, selector, index as i64, state)?;
        if !revealed {
            return Ok(("still_hidden", why));
        }
    }
    Ok(("verified", None))
}

/// `hover_gated(b)`: the stylesheets read for content this binary structurally cannot render. `None` when the page answered something that is not a
/// reading (never a clean zero).
///
/// # Errors
/// The probe could not be asked: the Python's `BrowserError`, which `hover_gated` does not catch.
pub fn gated(b: &Browser, page: &Page) -> Result<Option<Value>, iris_cdp::CdpError> {
    Ok(Some(closed::probe_top(b, page, &pagejs::hover_gated(), 15.0)?).filter(|v| matches!(v, Value::Dict(_))))
}

/// `hover_visit(b, gated)`: the gathering with `verified`, `still_hidden`, `not_gated`, `why` and `sampled` filled in.
pub fn visit(b: &Browser, page: &Page, gated: &Value) -> Value {
    let mut out = gated.clone();
    for k in ["plain", "media"] {
        if out.get(k).is_none() {
            out.insert(k, Value::List(Vec::new()));
        }
    }
    let selectors: Vec<String> = match out.get("plain") {
        Some(Value::List(l)) => l.iter().filter_map(|v| v.as_str().map(str::to_string)).collect(),
        _ => Vec::new(),
    };
    if b.emulated().device.is_some() && !selectors.is_empty() {
        // A PHONE HAS NO MOUSE (P6-28). Measured: under `--device` a real `mouseMoved` still reveals a plain `:hover` rule, exactly as on the desktop
        // (`verified` identical on iphone-15 and pixel-8), so the visit would stamp a desktop answer on a phone. Whether a TAP reaches the same state is the
        // site's (Android Chrome emulates hover on a tap, iOS Safari does it only for an element with a click handler), and iris does not tap, so under a
        // device nothing is visited and every plain selector stays `still_hidden` with its own reason: `unverifiable:hover`, never a `pass`.
        out.insert("verified", Value::List(Vec::new()));
        out.insert("not_gated", Value::List(Vec::new()));
        out.insert("sampled", Value::Dict(Vec::new()));
        out.insert("still_hidden", Value::List(selectors.iter().map(|s| Value::Str(s.clone())).collect()));
        out.insert("why", Value::Dict(selectors.iter().map(|s| (s.clone(), Value::Str("touch-device".to_string()))).collect()));
        crate::emulation::skip(b, "hover-reveal", &why_sentence("touch-device"));
        return out;
    }
    let (mut verified, mut still_hidden, mut not_gated): (Vec<String>, Vec<String>, Vec<String>) = (Vec::new(), Vec::new(), Vec::new());
    let (mut why, mut sampled): (Vec<(String, Value)>, Vec<(String, Value)>) = (Vec::new(), Vec::new());
    let mut state = State::default();
    if !selectors.is_empty() {
        let plan = read(b, page, &pagejs::hover_plan(&selectors)).ok().flatten().filter(|p| matches!(p, Value::Dict(_)));
        let records: Vec<Option<&Value>> = selectors.iter().map(|s| plan.as_ref().and_then(|p| p.get(s))).collect();
        let totals: Vec<usize> = records.iter().map(|r| total_of(*r)).collect();
        for (at, selector) in selectors.iter().enumerate() {
            let (record, total) = (records[at], totals[at]);
            let allow = if total > 0 {
                let remaining: Vec<usize> = totals[at..].iter().copied().filter(|t| *t > 0).collect();
                cap(&remaining, HOVER_VISIT_BUDGET as i64 - state.visits as i64)
            } else {
                0
            };
            let (status, reason) = visit_selector(b, page, selector, record, &mut state, Some(allow)).unwrap_or(("still_hidden", Some("browser-error".to_string())));
            if total > 0 && allow < total {
                sampled.push((selector.clone(), Value::List(vec![Value::Int(allow as i64), Value::Int(total as i64)])));
            }
            match status {
                "verified" => verified.push(selector.clone()),
                "not_gated" => not_gated.push(selector.clone()),
                _ => {
                    still_hidden.push(selector.clone());
                    why.push((selector.clone(), reason.map_or(Value::Null, Value::Str)));
                }
            }
        }
        // R-04. Only when iris actually moved the mouse: a page with nothing gated gets no real mouse event at all.
        if state.moved {
            let last = state.last.clone();
            let _ = park(b, page, last.as_ref().map(|(s, i)| (s.as_str(), *i)).or(None));
        }
        let _ = closed::probe_top(b, page, pagejs::hover_cleanup(), 15.0);
    }
    let strs = |v: Vec<String>| Value::List(v.into_iter().map(Value::Str).collect());
    out.insert("verified", strs(verified));
    out.insert("still_hidden", strs(still_hidden));
    out.insert("not_gated", strs(not_gated));
    out.insert("why", Value::Dict(why));
    out.insert("sampled", Value::Dict(sampled));
    out
}

/// What each `hover.why` cause says in the `unverifiable:hover` sentence (P7-11 review F4). Only `stayed-hidden` names a mouse move that happened.
#[must_use]
pub fn why_sentence(cause: &str) -> String {
    match cause {
        "stayed-hidden" => "that a real mouse move did not reveal".to_string(),
        "touch-device" => "not visited: this device has no mouse, and iris does not tap, so whether a tap reaches the same state is not read".to_string(),
        "budget" => format!("not visited (the shoot's budget of {HOVER_VISIT_BUDGET} mouse moves was spent)"),
        "unrelated" => "with nothing to aim at (the element carrying :hover has no box)".to_string(),
        "pseudo-element" => "::before/::after tooltip(s), which have no element to watch".to_string(),
        "nested-hover" => "whose :hover sits inside :has(), which iris does not aim into, so no mouse move was tried".to_string(),
        "unexamined" => "whose :hover part iris could not read, so no mouse move was tried".to_string(),
        "unreadable-selector" => "whose selector iris could not read, so no mouse move was tried".to_string(),
        "no-aim" => "that iris found no point to hover (covered or out of reach), so no move was tried".to_string(),
        "not-hidden-at-rest" => "already shown after the pointer was parked, so a reveal could not be told apart".to_string(),
        other => format!("that iris could not visit ({other})"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_capped_selector_is_visited_on_a_spread_with_the_ends_in() {
        assert_eq!(spread(5, 5), vec![0, 1, 2, 3, 4]);
        assert_eq!(spread(100, 1), vec![0]);
        assert_eq!(spread(100, 2), vec![0, 99]);
        assert_eq!(spread(10, 4), vec![0, 3, 6, 9]);
        assert_eq!(spread(3, 0), vec![0], "at least one is visited");
    }

    #[test]
    fn a_tight_budget_thins_every_selector_evenly() {
        assert_eq!(cap(&[200], 120), 30);
        assert_eq!(cap(&[200, 200, 200, 200, 200], 120), 24);
        assert_eq!(cap(&[3, 2], 120), 30);
        assert_eq!(cap(&[200, 200], 1), 1, "never below one target each");
    }

    #[test]
    fn the_sentences_are_the_pythons() {
        assert_eq!(why_sentence("stayed-hidden"), "that a real mouse move did not reveal");
        assert_eq!(why_sentence("budget"), "not visited (the shoot's budget of 120 mouse moves was spent)");
        assert_eq!(why_sentence("browser-error"), "that iris could not visit (browser-error)");
    }

    #[test]
    fn a_selector_with_nothing_to_aim_at_has_no_total() {
        let rec = |pairs: Vec<(&str, Value)>| Value::dict(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect());
        assert_eq!(total_of(None), 0);
        assert_eq!(total_of(Some(&rec(vec![("hidden", Value::Int(2)), ("related", Value::Int(2)), ("aims", Value::Int(2))]))), 2);
        assert_eq!(total_of(Some(&rec(vec![("hidden", Value::Int(2)), ("related", Value::Int(2)), ("aims", Value::Int(2)), ("total_aims", Value::Int(40))]))), 40);
        assert_eq!(total_of(Some(&rec(vec![("hidden", Value::Int(2)), ("related", Value::Int(0)), ("aims", Value::Int(2))]))), 0);
        assert_eq!(total_of(Some(&rec(vec![("hidden", Value::Int(2)), ("related", Value::Int(2)), ("pseudo", Value::Bool(true))]))), 0);
    }
    #[test]
    fn a_spread_rounds_each_stop_to_the_nearest_target() {
        // `int(q * (total - 1) / (allow - 1) + 0.5)`: 3.5 rounds UP to 4, so the middle stop is 4 and not 3
        assert_eq!(spread(8, 3), vec![0, 4, 7]);
        assert_eq!(spread(6, 4), vec![0, 2, 3, 5]);
        assert_eq!(spread(12, 5), vec![0, 3, 6, 8, 11]);
    }
}
