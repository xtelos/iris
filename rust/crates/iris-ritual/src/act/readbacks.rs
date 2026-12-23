//! The readbacks (`iris/actions_readbacks.py`): the in-page readers a verb and its effect verdict use (`on_element`, `read_state`, the scroll and select readers, `focus`),
//! and `effect_verdict`, which decides whether a step `acted`. Every reader runs on the element resolved INTO iris's isolated world (I-7); the two that ask the PAGE's world
//! (`read_state`'s second read, `gate::page_disabled`) are listed in `iris_cdp::worlds::MAIN_WORLD_SITES` and the page's answer is marked `*_from_page`, which
//! `effect_verdict` never lets lift a step to `acted`.

use iris_script::pyrepr;
use iris_verdict::{text, withhold, Value};

use super::receipt;
use super::vocab::INTERCEPTED_STATE;
use super::{truthy, vs, Drive, Raise, R};
use crate::{pagejs, pydict};

/// `actions._EFFECT_SETTLE_SECONDS`: how long to wait after a dispatch before reading the effect.
pub const EFFECT_SETTLE_SECONDS: f64 = 0.2;
/// `actions.SCROLL_SETTLE_MAX`.
pub const SCROLL_SETTLE_MAX: f64 = 2.0;
/// `actions.SCROLL_SETTLE_POLL`.
pub const SCROLL_SETTLE_POLL: f64 = 0.05;
/// `actions._NOT_FOCUSABLE`: what Chrome answers `DOM.focus` for a node that cannot take focus (measured for all three shapes).
pub const NOT_FOCUSABLE: &str = "Element is not focusable";
/// `actions._OPTION_LABELS_SHOWN`.
pub const OPTION_LABELS_SHOWN: usize = 8;
/// `actions._OPTION_LABEL_CHARS`.
pub const OPTION_LABEL_CHARS: usize = 40;

fn unreadable() -> Raise {
    Raise::browser("the page returned an unreadable state")
}

/// `actions._on_element`: run a function with `this` bound to the element; its JSON back. The element is resolved into iris's isolated world, where `this` is the DOM node as
/// the browser has it with none of the accessors, expandos or patched prototypes the page put on its own wrapper. `main` is the one exception (the page's own state).
pub fn on_element(d: &mut dyn Drive, backend_node_id: i64, function: &str, timeout: f64, args: Option<&[Value]>, main: bool) -> R<Value> {
    let node = d.resolve_node(backend_node_id, timeout, main)?;
    let object_id = node.get("object").and_then(|o| o.get("objectId")).and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string);
    let Some(object_id) = object_id else {
        return Err(Raise::browser(format!("no live object for backendNodeId {backend_node_id}")));
    };
    let mut params = pydict! {"objectId" => vs(&object_id), "functionDeclaration" => vs(function), "returnByValue" => Value::Bool(true)};
    if let Some(args) = args {
        params.insert("arguments", Value::List(args.iter().map(|a| pydict! {"value" => a.clone()}).collect()));
    }
    let res = d.call("Runtime.callFunctionOn", Some(params), Some(timeout), &[]);
    // released explicitly, on every way out: a long-lived session polling this would pin every element it ever read
    let released = d.call("Runtime.releaseObject", Some(pydict! {"objectId" => vs(&object_id)}), Some(timeout), &[]);
    if let Err(e) = released {
        if !e.is_browser_error() {
            return Err(e);
        }
    }
    let res = res?;
    if let Some(details) = res.get("exceptionDetails").filter(|v| truthy(v)) {
        let said = details.get("text").and_then(Value::as_str).map_or(String::new(), |t| text::printable(t, None).into_string());
        return Err(Raise::browser(format!("reading the element threw: {said}")));
    }
    match res.get("result").and_then(|r| r.get("value")) {
        Some(Value::Str(raw)) => iris_state::json::loads_probe(raw.as_bytes()).map_err(|_| unreadable()),
        _ => Err(unreadable()),
    }
}

fn dict_of(v: Option<&Value>) -> &Value {
    static EMPTY: Value = Value::Dict(Vec::new());
    v.unwrap_or(&EMPTY)
}

/// `actions._read_state`: value, checked, readonly and tag, so a verb can report what it DID. Read in iris's world; an element with no native text surface is asked once more
/// in the page's, and what that gives is marked `value_from_page`. `checked` (the `check` verb) asks the page for the box's state too when the element has no native one.
/// A reading iris could not take is `{}`, never a reading of "unchanged".
pub fn read_state(d: &mut dyn Drive, backend_node_id: i64, timeout: f64, checked: bool) -> R<Value> {
    let mut state = match on_element(d, backend_node_id, &pagejs::act_read_state(), timeout, None, false) {
        Ok(s) => s,
        Err(e) if e.is_browser_error() => return Ok(Value::Dict(vec![])),
        Err(e) => return Err(e),
    };
    if !matches!(state, Value::Dict(_)) {
        return Ok(state);
    }
    let null = |k: &str| matches!(state.get(k), None | Some(Value::Null));
    let need_value = null("value") && null("editable_text") && !state.get("credential_field").is_some_and(truthy);
    let need_checked = checked && null("checked");
    if need_value || need_checked {
        let page = match on_element(d, backend_node_id, pagejs::act_read_page_state(), timeout, None, true) {
            Ok(p) => Some(p),
            Err(e) if e.is_browser_error() || matches!(e, Raise::ValueError(_)) => None,
            Err(e) => return Err(e),
        };
        if let Some(page @ Value::Dict(_)) = page {
            if need_value && !matches!(page.get("value"), None | Some(Value::Null)) {
                state.insert("value", page.get("value").cloned().unwrap_or(Value::Null));
                state.insert("value_from_page", Value::Bool(true));
            }
            if need_checked {
                if let Some(Value::Bool(b)) = page.get("checked") {
                    state.insert("checked", Value::Bool(*b));
                    state.insert("checked_from_page", Value::Bool(true));
                }
            }
        }
    }
    Ok(state)
}

/// `actions._from_page(*states)`.
#[must_use]
pub fn from_page(states: &[&Value]) -> Vec<(&'static str, Value)> {
    if states.iter().any(|s| s.get("value_from_page") == Some(&Value::Bool(true))) {
        vec![("value_from_page", Value::Bool(true))]
    } else {
        vec![]
    }
}

/// `actions._from_page_of(*states)`.
#[must_use]
pub fn from_page_of(states: &[&Value]) -> Vec<(&'static str, Value)> {
    if states.iter().any(|s| s.get("checked_from_page") == Some(&Value::Bool(true))) {
        vec![("checked_from_page", Value::Bool(true))]
    } else {
        vec![]
    }
}

fn is_str(v: Option<&Value>) -> bool {
    matches!(v, Some(Value::Str(_)))
}

fn is_empty_dict(v: &Value) -> bool {
    matches!(v, Value::Null) || matches!(v, Value::Dict(d) if d.is_empty())
}

/// `actions._text_surface`: can this element hold text iris could read back? `Some(true)` / `Some(false)` / `None` (iris could not read it at all). A STRING, not merely
/// non-None: a numeric `value` gave `text_surface: true` and `landed: null` together, which read `acted`.
#[must_use]
pub fn text_surface(state: &Value) -> Option<bool> {
    if is_empty_dict(state) || state.get("tag").is_none() {
        return None;
    }
    Some(is_str(state.get("value")) || is_str(state.get("editable_text")))
}

/// `actions._text_emptied`: is the element empty NOW, as far as iris can read it? `None` is "iris could not tell".
#[must_use]
pub fn text_emptied(after: &Value) -> Option<bool> {
    if is_empty_dict(after) || after.get("tag").is_none() {
        return None;
    }
    for key in ["value", "editable_text"] {
        if let Some(Value::Str(s)) = after.get(key) {
            return Some(s.is_empty());
        }
    }
    None
}

/// `actions._text_landed`: did the field end up holding what iris was asked to type? CONTAINMENT AND CHANGE; "contains it and did not change" is AMBIGUOUS (a select-on-focus
/// retype looks like a field that rejected every key), so it is measured with `mid`, the state after the FIRST character, and without one the answer is `None`.
#[must_use]
pub fn text_landed(wanted: &str, before: &Value, after: &Value, mid: Option<&Value>) -> Option<bool> {
    if wanted.is_empty() {
        return Some(true);
    }
    for key in ["value", "editable_text"] {
        let was = before.get(key);
        let now = after.get(key);
        if let Some(Value::Str(now_s)) = now {
            if !now_s.contains(wanted) {
                return Some(false);
            }
            if now != was {
                return Some(true);
            }
            let Some(Value::Str(midway)) = mid.and_then(|m| m.get(key)) else { return None };
            return Some(was != Some(&Value::Str(midway.clone())));
        }
    }
    None
}

/// `actions._scroll_state`: window and container scroll offsets, or `None` if unreadable.
pub fn scroll_state(d: &mut dyn Drive, backend_node_id: i64, timeout: f64) -> R<Option<Value>> {
    match on_element(d, backend_node_id, pagejs::act_scroll_state(), timeout, None, false) {
        Ok(v) => Ok(Some(v)),
        Err(e) if e.is_browser_error() || matches!(e, Raise::ValueError(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// `actions._settled_scroll`: the scroll position AFTER any smooth animation has finished. `scroll-behavior: smooth` is why this polls rather than reading once.
pub fn settled_scroll(d: &mut dyn Drive, backend_node_id: i64, timeout: f64) -> R<Option<Value>> {
    let end = d.monotonic() + SCROLL_SETTLE_MAX;
    let mut last = scroll_state(d, backend_node_id, timeout)?;
    while d.monotonic() < end {
        d.sleep(SCROLL_SETTLE_POLL);
        let now = scroll_state(d, backend_node_id, timeout)?;
        if match (&now, &last) { (Some(a), Some(b)) => super::py_eq(a, b), (None, None) => true, _ => false } {
            return Ok(now);
        }
        last = now;
    }
    Ok(last)
}

/// `actions._select_option`.
pub fn select_option(d: &mut dyn Drive, backend_node_id: i64, want: &Value, timeout: f64) -> R<Value> {
    let arg = if matches!(want, Value::Null) { String::new() } else { pyrepr::str_of(want) };
    on_element(d, backend_node_id, pagejs::act_select_option(), timeout, Some(&[Value::Str(arg)]), false)
}

/// `actions._select_refusal`: the `_Refusal` for a `select` that took nothing, with the page's text escaped. Three different facts, and none is the browser failing to answer.
#[must_use]
pub fn select_refusal(value: &Value, out: &Value) -> Raise {
    let printable = |s: &str, n: usize| text::printable(s, Some(n)).into_string();
    let str_of_or = |v: Option<&Value>| match v {
        None | Some(Value::Null) => String::new(),
        Some(Value::Bool(false)) => String::new(),
        Some(Value::Str(s)) if s.is_empty() => String::new(),
        Some(other) => pyrepr::str_of(other),
    };
    let tag = printable(&str_of_or(out.get("tag")), 20);
    if out.get("tag").and_then(Value::as_str) != Some("select") {
        let shown = if tag.is_empty() { "this element".to_string() } else { tag.clone() };
        return Raise::Refusal {
            state: "unverified:not-a-select".to_string(),
            reason: format!("{shown} is not a <select>, so iris will not assign a value to it; open it and click the option instead. Nothing was selected."),
            detail: Some(pydict! {"tag" => vs(&tag)}),
        };
    }
    if let Some(Value::Int(i)) = out.get("index") {
        if *i >= 0 {
            // AN OPTION MATCHED: `took: false` here means the PAGE'S OWN CODE put the selection back
            let wanted = printable(&pyrepr::str_of(value), 80);
            let label = printable(&str_of_or(out.get("label")), OPTION_LABEL_CHARS);
            let now = match out.get("selected") {
                None | Some(Value::Null) => None,
                Some(v) => Some(printable(&pyrepr::str_of(v), 80)),
            };
            return Raise::Refusal {
                state: "unverified:select-reverted".to_string(),
                reason: format!(
                    "the <select> has an option matching \"{wanted}\" (\"{label}\"), and iris selected it and dispatched input and change, but the page's own code put the selection back, so the field does not hold it (it now reads {}). The page DID receive those events, and a retry runs its handlers again.",
                    now.as_ref().map_or("no value".to_string(), |n| format!("\"{n}\""))
                ),
                detail: Some(pydict! {
                    "wanted" => vs(&wanted), "label" => vs(&label), "reverted_to" => now.as_deref().map_or(Value::Null, vs),
                    "dispatched" => Value::List(vec![vs("input"), vs("change")])
                }),
            };
        }
    }
    let options: Vec<String> = match out.get("options") {
        Some(Value::List(l)) => l.iter().map(|o| printable(&pyrepr::str_of(o), OPTION_LABEL_CHARS)).collect(),
        _ => vec![],
    };
    let more = options.len() as i64 - OPTION_LABELS_SHOWN as i64;
    let listed = options.iter().take(OPTION_LABELS_SHOWN).map(|o| format!("\"{o}\"")).collect::<Vec<_>>().join(", ");
    let wanted = printable(&pyrepr::str_of(value), 80);
    Raise::Refusal {
        state: "unverified:no-option".to_string(),
        reason: format!(
            "the <select> has no option matching \"{wanted}\" by value or by visible label, so nothing was selected and the field is unchanged. {} option(s){}{}",
            options.len(),
            if options.is_empty() { "" } else { ": " },
            listed + &if more > 0 { format!(", ...(+{more} more)") } else { String::new() }
        ),
        detail: Some(pydict! {
            "wanted" => vs(&wanted), "option_count" => Value::Int(options.len() as i64),
            "options" => Value::List(options.iter().take(OPTION_LABELS_SHOWN).map(|o| vs(o)).collect())
        }),
    }
}

/// `actions._focus`: focus the node, or say precisely that it cannot take focus. ONLY the browser's own "not focusable" answer is named; any other failure is still a
/// `BrowserError` (a browser that stopped answering is exactly what `unverified:dispatch-failed` means).
pub fn focus(d: &mut dyn Drive, backend_node_id: i64, timeout: f64, verb: &str) -> R<()> {
    match d.call("DOM.focus", Some(pydict! {"backendNodeId" => Value::Int(backend_node_id)}), Some(timeout), &[]) {
        Ok(_) => Ok(()),
        Err(Raise::Browser { timeout: false, message }) if message.starts_with("DOM.focus failed") && message.contains(NOT_FOCUSABLE) => Err(Raise::Refusal {
            state: "unverified:not-focusable".to_string(),
            reason: format!(
                "{verb} needs the element focused first and the browser says it cannot take focus ({NOT_FOCUSABLE}): it is not natively focusable and has no tabindex, or it is no longer attached to the page. No key, text or value was dispatched."
            ),
            detail: None,
        }),
        Err(other) => Err(other),
    }
}

fn readback_key(verb: &str) -> Option<&'static str> {
    match verb {
        "type" => Some("landed"),
        "clear" => Some("cleared"),
        "check" | "select" => Some("took"),
        "contextmenu" => Some("iris_listener_ran"),
        _ => None,
    }
}

fn get_or_dict<'a>(v: &'a Value, key: &str) -> &'a Value {
    dict_of(v.get(key))
}

/// `actions._effect_verdict`: `(state, note)`. `acted` only when the effect iris can read actually happened. The state is `unverified:effect`, not a fail: iris dispatched real
/// events and then could not confirm the result, and it cannot tell its own keystrokes going astray from an app that legitimately transformed them.
#[must_use]
pub fn effect_verdict(verb: &str, detail: &Value) -> (String, String) {
    if !matches!(detail, Value::Dict(_)) {
        return ("acted".to_string(), String::new());
    }
    let sensitive = detail.get("sensitive").is_some_and(truthy);
    // THE SECOND LOCK: a detail marked sensitive carries no value into the reason below
    let withheld;
    let detail = if sensitive {
        withheld = withhold::withhold_detail(detail);
        &withheld
    } else {
        detail
    };
    // THE RECEIPT OUTRANKS EVERY READBACK BELOW
    if let Some(rcpt @ Value::Dict(_)) = detail.get("receipt") {
        if rcpt.get("on_target") != Some(&Value::Bool(true)) {
            return (INTERCEPTED_STATE.to_string(), receipt::note(rcpt, verb));
        }
    }
    // THE PAGE'S OWN WORD IS NEVER ENOUGH FOR `acted`
    let mut claimed: Vec<&str> = match detail {
        Value::Dict(items) => items.iter().filter(|(k, v)| k.ends_with("_from_page") && *v == Value::Bool(true)).map(|(k, _)| k.as_str()).collect(),
        _ => vec![],
    };
    claimed.sort_unstable();
    if !claimed.is_empty() {
        return (
            "unverified:effect".to_string(),
            format!(
                "; the {verb} can only be read from the page's own word about itself ({}){}, which a page can forge and the browser does not confirm, so iris will not report it as having worked",
                claimed.join(", "),
                if detail.get("clicked") == Some(&Value::Bool(false)) { "; iris did not click, because the page says it is already in that state" } else { "" }
            ),
        );
    }
    if verb == "type" || verb == "clear" {
        if matches!(detail.get("read_after"), None | Some(Value::Null)) {
            return (
                "unverified:effect".to_string(),
                format!("; the {verb} was dispatched and iris could not read the element back afterwards, so whether it took is unknown (the page may have navigated or replaced it mid-step)"),
            );
        }
        if verb == "type" && detail.get("text").is_some_and(truthy) && detail.get("landed") == Some(&Value::Bool(true)) {
            return ("acted".to_string(), String::new());
        }
        match detail.get("text_surface") {
            None | Some(Value::Null) => {
                return ("unverified:effect".to_string(), format!("; the {verb} was dispatched and iris could not read the element back at all, so whether it landed is unknown"));
            }
            Some(Value::Bool(false)) => {
                let tag = detail.get("tag").filter(|t| truthy(t)).and_then(Value::as_str).unwrap_or("?");
                return (
                    "unverified:effect".to_string(),
                    format!(
                        "; the {verb} was dispatched at a <{}>, which holds no text for iris to read back, so this cannot be reported as a {verb} that worked",
                        text::printable(tag, Some(20)).as_str()
                    ),
                );
            }
            Some(_) => {}
        }
    }
    if verb == "wheel" {
        return match detail.get("moved") {
            None | Some(Value::Null) => ("unverified:effect".to_string(), "; the wheel was dispatched and iris could not read the scroll position back, so whether anything moved is unknown".to_string()),
            Some(m) if !truthy(m) => {
                let before = get_or_dict(detail, "scroll_before");
                let shown = |k: &str| pyrepr::str_of(before.get(k).unwrap_or(&Value::Null));
                (
                    "unverified:effect".to_string(),
                    format!(
                        "; the wheel was dispatched and nothing scrolled (window at {}, container at {} both before and after). Dispatching a wheel is not scrolling: the page may swallow the event, or it may already be at the end in that direction",
                        shown("window_y"),
                        shown("container_y")
                    ),
                )
            }
            Some(_) => ("acted".to_string(), String::new()),
        };
    }
    if verb == "drag" {
        return match detail.get("landed_on") {
            None | Some(Value::Null) => ("unverified:effect".to_string(), "; the drag was dispatched and iris could not read what is at the destination afterwards, so what it landed on is unknown".to_string()),
            Some(landed) => ("acted".to_string(), format!("; released over {}", pyrepr::str_of(landed))),
        };
    }
    let Some(key) = readback_key(verb) else { return ("acted".to_string(), String::new()) };
    match detail.get(key) {
        None | Some(Value::Null) => ("acted".to_string(), String::new()),
        Some(answer) if truthy(answer) => ("acted".to_string(), String::new()),
        Some(_) => {
            let shown: Vec<String> = ["value_before", "value_after", "checked_before", "checked_after", "text"]
                .iter()
                .filter_map(|k| match detail.get(k) {
                    None | Some(Value::Null) => None,
                    Some(v) => Some(format!("{k}={}", pyrepr::repr_or_big(v))),
                })
                .collect();
            (
                "unverified:effect".to_string(),
                format!("; the {verb} was dispatched and the element does not show it ({})", if shown.is_empty() { "no readable state".to_string() } else { shown.join(", ") }),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(pairs: Vec<(&str, Value)>) -> Value {
        Value::Dict(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
    }

    #[test]
    fn a_receipt_that_missed_outranks_a_readback_that_says_it_worked() {
        let detail = d(vec![("took", Value::Bool(true)), ("receipt", d(vec![("on_target", Value::Bool(false)), ("received_by", vs("div#cover")), ("judged", Value::List(vec![vs("pointerdown")])), ("events", Value::List(vec![]))]))]);
        let (state, note) = effect_verdict("check", &detail);
        assert_eq!(state, INTERCEPTED_STATE);
        assert!(note.contains("div#cover"), "{note}");
    }

    #[test]
    fn a_text_surface_is_a_string_not_just_something() {
        assert_eq!(text_surface(&d(vec![("tag", vs("div")), ("value", Value::Int(0))])), Some(false));
        assert_eq!(text_surface(&d(vec![("tag", vs("input")), ("value", vs(""))])), Some(true));
        assert_eq!(text_surface(&d(vec![])), None);
    }

    #[test]
    fn typed_text_already_present_is_ambiguous_until_the_middle_is_read() {
        let same = d(vec![("tag", vs("input")), ("value", vs("2025"))]);
        assert_eq!(text_landed("5", &same, &same, None), None);
        let mid_changed = d(vec![("value", vs("5"))]);
        assert_eq!(text_landed("5", &same, &same, Some(&mid_changed)), Some(true));
        assert_eq!(text_landed("5", &same, &same, Some(&same)), Some(false));
    }

    #[test]
    fn a_page_claimed_value_never_reads_acted() {
        let detail = d(vec![("took", Value::Bool(true)), ("checked_from_page", Value::Bool(true))]);
        assert_eq!(effect_verdict("check", &detail).0, "unverified:effect");
    }
}
