//! Reach: the clickable nodes that are not in the accessibility tree (`iris/reach.py` `read`, `count`, `incomplete`, `summary`, `_handlers`; P8-35).
//!
//! `observed` means iris read everything the page EXPOSES TO THE ACCESSIBILITY TREE, and a careful caller read that as "everything". A page whose whole
//! category picker is `<div onclick>` with no role has twelve nodes in the tree and a dozen clickable cards outside it, so `observe` counts them: a
//! reading that could not be taken is `None`, which is NOT zero and never renders as one.
//!
//! **THE ONE PAGE-WORLD READ.** Which elements hold a click handler PROPERTY is the page's own word: the handlers are stored per JavaScript world and the
//! isolated world sees none (`onclick` reads null there). [`send_handlers`] is therefore the one place in this module that runs in the page's world, and
//! it is listed in [`iris_cdp::worlds::MAIN_WORLD_SITES`] and pinned by `iris-cdp/tests/worlds_sites.rs`. The page's world dispatches a private event (a
//! fresh name nobody can guess) at each element holding a handler and an isolated-world listener collects them, so the sweep that follows gets the
//! ELEMENTS themselves. A hostile page can hide its handlers; it cannot make the sweep read clean over a set that came up short (`sent` against
//! `arrived`, a thrown dispatch, a walk cut at the limit are all `handoff_short`, which makes the reading `truncated`).
//!
//! The walk that runs in the page's world is deliberately hand-written and expands no prelude piece (C-10, `docs/gotchas/browser-cdp.md#78`): a
//! script's own top-level `class Element {}` or `function Node(){}` replaces the globals the pieces bind `irisDom` from in THAT world.
//!
//! NOT HERE: `reach.address` / `want` / `reidentify`, the addressing of one off-tree node for `act --offtree` (P8-36). A one-shot listing never holds an
//! off-tree ref, so [`crate::observe::resolve`] hands an off-tree ref's re-check to that row.

use std::time::Duration;

use iris_cdp::{Browser, CdpError, Deadline, Page};
use iris_script::pyrepr;
use iris_verdict::{text, Value};

use crate::closed;
use crate::pagejs;

pub use crate::pagejs::{REACH_MAX_NAMED as MAX_NAMED, REACH_SCAN_LIMIT as SCAN_LIMIT};

/// `reach.RESULT_KEYS`.
pub const RESULT_KEYS: [&str; 10] = ["clickable", "n_clickable", "wrapped", "nested", "cursor_only", "handler", "examined", "truncated", "unread_scopes", "handoff_short"];

fn secs(s: f64) -> Deadline {
    Deadline::after(Duration::from_secs_f64(s.max(0.0)))
}

/// A fresh event name nobody can guess: `"iris-handler-" + os.urandom(6).hex()`.
fn fresh_kind() -> String {
    use ring::rand::SecureRandom;
    let mut bytes = [0u8; 6];
    // a failed system generator is a defect of the box; the name is then the clock's, which a page cannot know either before it runs
    if ring::rand::SystemRandom::new().fill(&mut bytes).is_err() {
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64);
        bytes.copy_from_slice(&t.to_le_bytes()[..6]);
    }
    format!("iris-handler-{}", bytes.iter().map(|b| format!("{b:02x}")).collect::<String>())
}

/// THE ONLY PAGE-WORLD EVALUATE OF THIS MODULE (`reach._handlers`'s `main=True`): the page's world dispatches `kind` at each element holding a click
/// handler property. A page-world read is the page's word, and what comes back is judged by [`handlers`] (`sent` against `arrived`), never taken as a count.
fn send_handlers(b: &Browser, page: &Page, kind: &str, timeout: f64) -> Result<Value, CdpError> {
    // `Browser.evaluate(expression)`: `{expression, returnByValue}` and NO `awaitPromise`, as the frozen Python sends it (`reach._handlers` -> `worlds.probe(main=True)` -> `b.evaluate`). The script is
    // synchronous, so nothing is awaited; a stand-in that replays the Python's questions (P8-44: the rehearsal cases) sees the same one
    let params = iris_cdp::codec::dict(vec![("expression", Value::Str(pagejs::reach_handler_send(kind))), ("returnByValue", Value::Bool(true))]);
    let v = b.page_world(Some(&page.session), "Runtime.evaluate", params, secs(timeout))?;
    if let Some(details) = v.get("exceptionDetails") {
        let text = details.get("text").and_then(Value::as_str).unwrap_or("(no text)");
        return Err(CdpError::Threw(iris_verdict::text::printable(text, Some(300)).into_string()));
    }
    Ok(v.get("result").and_then(|r| r.get("value")).cloned().unwrap_or(Value::Null))
}

fn probe(b: &Browser, page: &Page, expression: &str, timeout: f64) -> Result<Value, CdpError> {
    closed::probe_top(b, page, expression, timeout)
}

fn is_int(v: Option<&Value>) -> bool {
    matches!(v, Some(Value::Int(_) | Value::BigInt(_)))
}

/// `reach._handlers`: hand the page's click-handler elements to the isolated world. `true` when the set is COMPLETE.
///
/// `false` means the set may be short (the page's world found more than the walk limit, an element it named threw, or one did not arrive), and the sweep
/// then reports itself `truncated` with `handoff_short`: a zero over an incomplete set is not a clean zero.
///
/// # Errors
/// Either world cannot be asked, which is "iris could not look"; and the page's world gave no readable list (a page that nests the reply past what
/// `json` parses has given none either: unread, not a crash).
pub fn handlers(b: &Browser, page: &Page, timeout: f64) -> Result<bool, CdpError> {
    let kind = fresh_kind();
    probe(b, page, &pagejs::reach_handler_arm(&kind), timeout)?;
    let sent = send_handlers(b, page, &kind, timeout);
    // the listener is taken down on EVERY path out, and a disarm that fails replaces what came before it, as the Python's `finally` does
    let arrived = probe(b, page, &pagejs::reach_handler_disarm(&kind), timeout);
    let sent = sent?;
    let arrived = arrived?;
    let unreadable = || CdpError::Refused("the page's world gave no readable list of its click handlers".to_string());
    let Value::Str(raw) = &sent else { return Err(unreadable()) };
    let parsed = iris_state::json::loads_probe(raw.as_bytes()).map_err(|_| unreadable())?;
    if !matches!(parsed, Value::Dict(_)) || !is_int(parsed.get("sent")) {
        return Err(unreadable());
    }
    match parsed.get("failed") {
        None | Some(Value::Null) => {}
        Some(Value::Int(0)) => {}
        Some(_) => return Ok(false),
    }
    let cut = matches!(parsed.get("cut"), Some(v) if truthy(v));
    let same = match (&arrived, parsed.get("sent")) {
        (Value::Int(a), Some(Value::Int(s))) => a == s,
        (Value::Float(a), Some(Value::Int(s))) => *a == *s as f64,
        _ => false,
    };
    Ok(!cut && same)
}

fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Int(n) => *n != 0,
        Value::BigInt(_) => true,
        Value::Float(f) => *f != 0.0,
        Value::Str(s) => !s.is_empty(),
        Value::List(l) => !l.is_empty(),
        Value::Dict(d) => !d.is_empty(),
    }
}

/// `reach.read`: the clickable nodes with no addressable role, or `None` if it could not be asked. `None` is "iris could not ask", never "there are
/// none", and `observe` renders the two differently. Never fails.
#[must_use]
pub fn read(b: &Browser, page: &Page, timeout: f64) -> Option<Value> {
    let complete = handlers(b, page, timeout).ok()?;
    let raw = probe(b, page, &pagejs::reach_read(), timeout).ok()?;
    let Value::Str(raw) = raw else { return None };
    let mut out = iris_state::json::loads_probe(raw.as_bytes()).ok()?;
    if !matches!(out, Value::Dict(_)) {
        return None;
    }
    if !complete {
        // THE HAND-OFF MAY BE SHORT, so a zero is a floor. Said as what it is: the walk did not stop, the page's own list of handlers came up short.
        out.insert("truncated", Value::Bool(true));
        out.insert("handoff_short", Value::Bool(true));
    }
    if out.get("handoff_short").is_none() {
        out.insert("handoff_short", Value::Bool(false));
    }
    // A payload that is a dict but not THIS dict is not a reading
    if !matches!(out.get("n_clickable"), Some(Value::Int(_) | Value::BigInt(_))) {
        return None;
    }
    Some(Value::Dict(RESULT_KEYS.iter().map(|k| ((*k).to_string(), out.get(k).cloned().unwrap_or(Value::Null))).collect()))
}

/// `reach.count`: how many clickable nodes iris cannot address, or `None` if unread.
#[must_use]
pub fn count(reading: Option<&Value>) -> Option<i64> {
    match reading?.get("n_clickable") {
        Some(Value::Int(n)) => Some(*n),
        _ => None,
    }
}

/// `reach.incomplete`: did iris fail to look at the whole page, so a zero is a floor. SEPARATE FROM THE COUNT, because a truncated sweep's zero and a
/// clean zero are the same number and must not be the same claim. `unread_scopes` is deliberately NOT in here: an iframe's accessibility tree IS read by
/// `observe`, so the gap is only the off-tree clickables inside it, STATED and not partial.
#[must_use]
pub fn incomplete(reading: Option<&Value>) -> bool {
    reading.and_then(|r| r.get("truncated")).is_some_and(truthy)
}

fn int_of(v: Option<&Value>) -> i64 {
    match v {
        Some(Value::Int(n)) => *n,
        Some(Value::Float(f)) => *f as i64,
        Some(Value::Bool(b)) => i64::from(*b),
        _ => 0,
    }
}

/// `text.listing(value, coerce=True)`: `str(value)`, escaped.
fn coerced(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => "None".to_string(),
        Some(other) => text::listing(&pyrepr::str_of(other)).into_string(),
    }
}

/// `reach.summary`: the clause `observe` appends to its listing, or `""` when there is nothing. THE CAVEATS DO NOT HANG OFF THE COUNT: a caveat is
/// worth most on exactly the readings that found nothing.
#[must_use]
pub fn summary(reading: Option<&Value>) -> String {
    let n = count(reading);
    let mut bits: Vec<String> = Vec::new();
    if let (Some(n), Some(r)) = (n.filter(|n| *n != 0), reading) {
        let named: Vec<&Value> = match r.get("clickable") {
            Some(Value::List(l)) => l.iter().collect(),
            _ => Vec::new(),
        };
        let mut how: Vec<String> = Vec::new();
        if r.get("handler").is_some_and(truthy) {
            how.push(format!("{} by a click handler", int_of(r.get("handler"))));
        }
        if r.get("cursor_only").is_some_and(truthy) {
            how.push(format!("{} by cursor:pointer alone", int_of(r.get("cursor_only"))));
        }
        let mut head = format!(
            "{n} clickable node(s) carry no role, tabindex or href, so they are not in the accessibility tree and are NOT in the listing above ({})",
            if how.is_empty() { "no affordance recorded".to_string() } else { how.join("; ") }
        );
        if !named.is_empty() {
            // ESCAPED. Both fields are page text and this sentence reaches the listing and the `reason`
            let shown: Vec<String> = named
                .iter()
                .take(MAX_NAMED as usize)
                .map(|e| {
                    let words = e.get("text").filter(|t| truthy(t)).map(|t| format!(" \"{}\"", coerced(Some(t)))).unwrap_or_default();
                    format!("{}{words}", coerced(e.get("name")))
                })
                .collect();
            head.push_str(": ");
            head.push_str(&shown.join(", "));
            if (named.len() as i64) < n {
                head.push_str(&format!(", and {} more", n - named.len() as i64));
            }
        }
        if r.get("wrapped").is_some_and(truthy) {
            head.push_str(&format!("; a further {} wrap something addressable and are reachable through it", int_of(r.get("wrapped"))));
        }
        // SAID ONCE, AT THE END, and not per node
        head.push_str("; `act` with `offtree` can drive one by the name and text above, and marks the session unverified for having done so");
        bits.push(head);
    }
    if let Some(r) = reading {
        if r.get("truncated").is_some_and(truthy) {
            let tail = if n.is_some_and(|n| n != 0) { "there may be more it never looked at" } else { "that zero is a floor rather than a total" };
            let short = r.get("handoff_short").is_some_and(truthy);
            if short {
                // NOT "the sweep stopped": it ran to its end. What came up short is the page's own list of which elements hold a click handler
                bits.push(format!("the page's own list of click handlers came up short, so {tail}"));
            }
            if !short || int_of(r.get("examined")) >= SCAN_LIMIT {
                bits.push(format!("the sweep for them stopped after {} element(s), so {tail}", int_of(r.get("examined"))));
            }
        }
        if r.get("unread_scopes").is_some_and(truthy) {
            bits.push(format!("{} frame(s) were NOT crossed by this reading, so anything clickable inside one is uncounted", int_of(r.get("unread_scopes"))));
        }
    }
    bits.join("; ")
}


// ---------------------------------------------------------------------------------------------------------------------
// addressing one off-tree node (`act --offtree`, P8-36)
// ---------------------------------------------------------------------------------------------------------------------

/// `reach.TEXT_CHARS`.
pub const TEXT_CHARS: usize = 40;
/// `reach.ADDRESS_KEYS`: every key an address result carries, on EVERY path.
pub const ADDRESS_KEYS: [&str; 14] = [
    "state", "reason", "backend_node_id", "want", "matches", "candidates", "n_clickable", "truncated", "examined", "unread_scopes", "still_present", "now_addressable", "still_visible", "handoff_short",
];

/// `reach.want(selector, text, nth)`: the identity of one off-tree candidate, as [`address`] matches it. `text` is compared as the sweep reports it (stripped and cut to
/// [`TEXT_CHARS`]), so a caller who pasted a node's full text gets the match they expect instead of a silent miss on character 41. `Err` is what `int(nth)` raises.
pub fn want(selector: &Value, text: Option<&Value>, nth: Option<&Value>) -> Result<Value, String> {
    let cut: String = match text {
        None | Some(Value::Null) => String::new(),
        Some(t) => pyrepr::str_of(t).trim_matches(iris_verdict::pystr::is_space).chars().take(TEXT_CHARS).collect(),
    };
    let nth = match nth {
        None | Some(Value::Null) => Value::Null,
        Some(Value::Int(n)) => Value::Int(*n),
        Some(Value::Bool(b)) => Value::Int(i64::from(*b)),
        Some(Value::Float(f)) if f.is_finite() => Value::Int(f.trunc() as i64),
        Some(Value::Str(t)) => match crate::act::pacing_int(t) {
            Some(n) => Value::Int(n),
            None => return Err(format!("invalid literal for int() with base 10: {}", iris_verdict::pystr::str_repr(t))),
        },
        Some(other) => return Err(format!("int() argument must be a string, a bytes-like object or a real number, not '{}'", pyrepr::type_name(other))),
    };
    Ok(Value::Dict(vec![("selector".to_string(), Value::Str(pyrepr::str_of(selector))), ("text".to_string(), Value::Str(cut)), ("nth".to_string(), nth)]))
}

/// `reach.describe_want(w)`: a want as a reason string names it. Page text is escaped.
#[must_use]
pub fn describe_want(w: &Value) -> String {
    let mut base = text::listing(&pyrepr::str_of(w.get("selector").unwrap_or(&Value::Null))).into_string();
    if let Some(t) = w.get("text").filter(|t| truthy(t)) {
        base.push_str(&format!(" \"{}\"", text::listing(&pyrepr::str_of(t)).as_str()));
    }
    match w.get("nth") {
        Some(Value::Int(n)) => format!("{base} (nth={n})"),
        _ => base,
    }
}

fn candidate_list(common: &Value, matches: i64) -> String {
    let found: Vec<&Value> = match common.get("candidates") {
        Some(Value::List(l)) => l.iter().collect(),
        _ => vec![],
    };
    if found.is_empty() {
        return "positions iris could not report".to_string();
    }
    let num = |c: &Value, k: &str| match c.get(k) {
        Some(Value::Int(n)) => n.to_string(),
        Some(other) => pyrepr::str_of(other),
        None => "None".to_string(),
    };
    let mut said = found.iter().map(|c| format!("nth={} {}x{} at ({},{})", num(c, "nth"), num(c, "w"), num(c, "h"), num(c, "x"), num(c, "y"))).collect::<Vec<_>>().join("; ");
    if matches > found.len() as i64 {
        said.push_str(&format!(", and {} more (nth runs to {})", matches - found.len() as i64, matches - 1));
    }
    said
}

fn address_result(state: &str, reason: &str, extra: Vec<(&str, Value)>) -> Value {
    let mut out = Value::Dict(ADDRESS_KEYS.iter().map(|k| ((*k).to_string(), Value::Null)).collect());
    out.insert("state", Value::Str(state.to_string()));
    out.insert("reason", Value::Str(reason.to_string()));
    out.insert("matches", Value::Int(0));
    out.insert("candidates", Value::List(vec![]));
    for (k, v) in extra {
        out.insert(k, v);
    }
    out
}

fn release(b: &Browser, page: &Page, object_id: Option<&str>, timeout: f64) {
    if let Some(o) = object_id.filter(|o| !o.is_empty()) {
        let _ = b.call(Some(&page.session), "Runtime.releaseObject", iris_cdp::codec::dict(vec![("objectId", Value::Str(o.to_string()))]), secs(timeout));
    }
}

/// `reach._sweep_for(b, w, timeout)`: run the addressing sweep. `(report, backend node id)`; `Err` is what the page or the browser could not give, so every caller has exactly
/// one failure path to render.
fn sweep_for(b: &Browser, page: &Page, w: &Value, timeout: f64) -> Result<(Value, Option<i64>), String> {
    let expression = pagejs::reach_address(
        &pyrepr::str_of(w.get("selector").unwrap_or(&Value::Null)),
        &pyrepr::str_of(w.get("text").unwrap_or(&Value::Null)),
        match w.get("nth") {
            Some(Value::Int(n)) => Some(*n),
            _ => None,
        },
    );
    let complete = handlers(b, page, timeout).map_err(|e| e.to_string())?;
    let frame = b.top_frame(&page.session, secs(timeout)).map_err(|e| e.to_string())?;
    let world = b.world(&page.session, &frame, secs(timeout)).map_err(|e| e.to_string())?;
    let res = b
        .call(
            Some(&page.session),
            "Runtime.evaluate",
            iris_cdp::codec::dict(vec![("expression", Value::Str(expression)), ("returnByValue", Value::Bool(false)), ("contextId", Value::Int(world.context_id()))]),
            secs(timeout),
        )
        .map_err(|e| e.to_string())?;
    if let Some(d) = res.get("exceptionDetails").filter(|d| truthy(d)) {
        let said = d.get("text").and_then(Value::as_str).map(|t| text::printable(t, None).into_string()).filter(|t| !t.is_empty()).unwrap_or_else(|| "no detail".to_string());
        return Err(format!("the addressing sweep threw: {said}"));
    }
    let holder = res.get("result").and_then(|r| r.get("objectId")).and_then(Value::as_str).filter(|o| !o.is_empty()).map(str::to_string);
    let Some(holder) = holder else { return Err("the page returned no addressing result".to_string()) };
    let mut element: Option<String> = None;
    let out: Result<(Value, Option<i64>), String> = (|| {
        let props = b
            .call(Some(&page.session), "Runtime.getProperties", iris_cdp::codec::dict(vec![("objectId", Value::Str(holder.clone())), ("ownProperties", Value::Bool(true))]), secs(timeout))
            .map_err(|e| e.to_string())?;
        let mut raw: Option<String> = None;
        if let Some(Value::List(entries)) = props.get("result") {
            for entry in entries {
                let value = entry.get("value");
                match entry.get("name").and_then(Value::as_str) {
                    Some("report") => raw = value.and_then(|v| v.get("value")).and_then(Value::as_str).map(str::to_string),
                    Some("el") => element = value.and_then(|v| v.get("objectId")).and_then(Value::as_str).map(str::to_string),
                    _ => {}
                }
            }
        }
        let mut report = match raw {
            Some(r) => iris_state::json::loads_probe(r.as_bytes()).map_err(|_| "the page returned an unreadable addressing".to_string())?,
            None => return Err("the page returned an unreadable addressing".to_string()),
        };
        if !matches!(report, Value::Dict(_)) {
            return Err("the page returned an unreadable addressing".to_string());
        }
        if !complete {
            report.insert("truncated", Value::Bool(true));
            report.insert("handoff_short", Value::Bool(true));
        }
        let mut node_id = None;
        if let Some(el) = &element {
            let node = b.call(Some(&page.session), "DOM.describeNode", iris_cdp::codec::dict(vec![("objectId", Value::Str(el.clone()))]), secs(timeout)).map_err(|e| e.to_string())?;
            match node.get("node").and_then(|n| n.get("backendNodeId")) {
                Some(Value::Int(id)) if *id != 0 => node_id = Some(*id),
                _ => return Err("the browser gave no backendNodeId for the node it picked".to_string()),
            }
        }
        Ok((report, node_id))
    })();
    release(b, page, element.as_deref(), timeout);
    release(b, page, Some(&holder), timeout);
    out
}

/// `reach.address(b, w, timeout)`: find the one off-tree candidate this want names, on the page as it is NOW. States, with the split `locators.resolve`'s verdict line applied
/// verbatim: exactly one (or `nth` in range) is `addressed`; zero over a COMPLETE sweep with nothing by that description on the page is `fail:offtree`; zero but a node of that
/// description now ADDRESSABLE is `unverified:offtree` (somebody fixed the markup); more than one with no `nth` is `unverified:ambiguous` and NOTHING is minted; zero over a
/// TRUNCATED sweep is `unverified:offtree` (a truncated zero is a floor). NOTHING IS DISPATCHED FROM HERE, and nothing is minted either.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn address(b: &Browser, page: &Page, w: &Value, timeout: f64) -> Value {
    let described = describe_want(w);
    let (report, node_id) = match sweep_for(b, page, w, timeout) {
        Ok(r) => r,
        Err(why) => {
            return address_result("unverified:offtree", &format!("iris could not read this page's DOM, so it cannot say whether {described} is on it: {why}"), vec![("want", w.clone())]);
        }
    };
    let keys = ["matches", "candidates", "n_clickable", "truncated", "examined", "unread_scopes", "still_present", "now_addressable", "still_visible", "handoff_short"];
    let common = Value::Dict(keys.iter().map(|k| ((*k).to_string(), report.get(k).cloned().unwrap_or(Value::Null))).collect());
    let pairs = |c: &Value| -> Vec<(&str, Value)> { keys.iter().map(|k| (*k, c.get(k).cloned().unwrap_or(Value::Null))).collect() };
    let with_want = |mut p: Vec<(&'static str, Value)>| {
        p.insert(0, ("want", w.clone()));
        p
    };
    let int_of = |k: &str| match common.get(k) {
        Some(Value::Int(n)) => *n,
        _ => 0,
    };
    let matches = int_of("matches");
    let nth = match w.get("nth") {
        Some(Value::Int(n)) => Some(*n),
        _ => None,
    };
    if let Some(id) = node_id {
        let mut p = with_want(pairs(&common));
        p.insert(0, ("backend_node_id", Value::Int(id)));
        return address_result("addressed", &format!("{described} is one clickable node with no addressable role, at backendNodeId {id}"), p);
    }
    if let (true, Some(n)) = (matches != 0, nth) {
        return address_result(
            "fail:offtree",
            &format!("{described} named position {n}, and this page has only {matches} clickable node(s) with no addressable role matching that description, so the one it meant is gone"),
            with_want(pairs(&common)),
        );
    }
    if matches > 1 {
        return address_result(
            "unverified:ambiguous",
            &format!("{described} matches {matches} clickable node(s) with no addressable role and the want carries no nth, so iris cannot tell which was meant and will not guess. They are at {}. Pass nth to choose one.", candidate_list(&common, matches)),
            with_want(pairs(&common)),
        );
    }
    if int_of("now_addressable") != 0 {
        return address_result(
            "unverified:offtree",
            &format!("{described} IS on this page ({} node(s) match) and {} of them now carry an addressable role, so it is not a hole any more and this door is the wrong one. Call observe and act on the ref it gives.", int_of("still_present"), int_of("now_addressable")),
            with_want(pairs(&common)),
        );
    }
    if int_of("still_present") != 0 && int_of("still_visible") == 0 {
        return address_result(
            "fail:offtree",
            &format!("{described} is on this page ({} node(s) match) and none of them is rendered, so there is no clickable surface to drive", int_of("still_present")),
            with_want(pairs(&common)),
        );
    }
    if int_of("still_present") != 0 {
        return address_result(
            "unverified:offtree",
            &format!("{described} is on this page ({} node(s) match, rendered) and none of them is counted as clickable surface iris cannot address. That is one of the sweep's exclusions: it sits inside something addressable, it wraps something addressable and is reachable through it, it is disabled, or it declares no click affordance of its own. Call observe: the thing you want may already have a ref.", int_of("still_present")),
            with_want(pairs(&common)),
        );
    }
    if common.get("truncated").is_some_and(truthy) {
        let short = common.get("handoff_short").is_some_and(truthy) && int_of("examined") < SCAN_LIMIT;
        let because = if short { "the page's own list of click handlers came up short".to_string() } else { format!("the sweep stopped after {} element(s)", int_of("examined")) };
        return address_result(
            "unverified:offtree",
            &format!("{described} is not among the clickable nodes iris swept, and {because}, so iris cannot tell an absent node from one it never looked at"),
            with_want(pairs(&common)),
        );
    }
    address_result(
        "fail:offtree",
        &format!("{described} is not on this page; iris swept it and found {} clickable node(s) with no addressable role", int_of("n_clickable")),
        with_want(pairs(&common)),
    )
}

/// `reach.reidentify(b, backend_node_id, w, timeout)`: is the off-tree node this ref named still there, and still itself? `{state, reason}` in `observe.RESOLVE_STATES`' vocabulary.
/// THE COMPARISON IS THE WHOLE SWEEP, not a selector match: the want still resolves to exactly one candidate (or the recorded nth), to the SAME backendNodeId, and it is still a
/// COUNTED CANDIDATE. A stale backendNodeId cannot answer here the way it can through `getPartialAXTree`, because nothing is asked OF the stored id.
#[must_use]
pub fn reidentify(b: &Browser, page: &Page, backend_node_id: i64, w: &Value, timeout: f64) -> Value {
    let found = address(b, page, w, timeout);
    let said = |k: &str| pyrepr::str_of(found.get(k).unwrap_or(&Value::Null));
    let described = describe_want(w);
    let pair = |state: &str, reason: String| Value::Dict(vec![("state".to_string(), Value::Str(state.to_string())), ("reason".to_string(), Value::Str(reason))]);
    match found.get("state").and_then(Value::as_str) {
        Some("addressed") => match found.get("backend_node_id") {
            Some(Value::Int(id)) if *id == backend_node_id => pair("current", format!("the off-tree node {described} is still there and still itself")),
            other => pair(
                "stale-mismatch",
                format!("{described} named backendNodeId {backend_node_id} and that description now names {}, so acting on it would act on something else", other.map_or("None".to_string(), pyrepr::str_of)),
            ),
        },
        Some("fail:offtree") => {
            if found.get("still_present").is_some_and(truthy) {
                pair("stale-detached", format!("the off-tree node {described} is present and no longer rendered: {}", said("reason")))
            } else {
                pair("stale-detached", format!("the off-tree node {described} is no longer on this page: {}", said("reason")))
            }
        }
        Some("unverified:ambiguous") => pair("stale-mismatch", format!("{described} no longer names one node: {}", said("reason"))),
        _ => pair("resolve-failed", said("reason")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_cdp::codec;

    fn reading(extra: Vec<(&str, Value)>) -> Value {
        let mut base = vec![
            ("clickable", Value::List(vec![])),
            ("n_clickable", Value::Int(0)),
            ("wrapped", Value::Int(0)),
            ("nested", Value::Int(0)),
            ("cursor_only", Value::Int(0)),
            ("handler", Value::Int(0)),
            ("examined", Value::Int(10)),
            ("truncated", Value::Bool(false)),
            ("unread_scopes", Value::Int(0)),
            ("handoff_short", Value::Bool(false)),
        ];
        for (k, v) in extra {
            base.iter_mut().find(|(key, _)| *key == k).unwrap().1 = v;
        }
        codec::dict(base)
    }

    #[test]
    fn a_clean_reading_says_nothing_and_a_missing_one_is_not_a_count() {
        assert_eq!(summary(Some(&reading(vec![]))), "");
        assert_eq!(count(None), None);
        assert_eq!(count(Some(&reading(vec![]))), Some(0));
        assert!(!incomplete(None));
        assert!(incomplete(Some(&reading(vec![("truncated", Value::Bool(true))]))));
    }

    #[test]
    fn a_truncated_zero_is_a_floor_and_a_short_hand_off_is_not_the_sweep_stopping() {
        let r = reading(vec![("truncated", Value::Bool(true)), ("examined", Value::Int(4000))]);
        assert_eq!(summary(Some(&r)), "the sweep for them stopped after 4000 element(s), so that zero is a floor rather than a total");
        let short = reading(vec![("truncated", Value::Bool(true)), ("handoff_short", Value::Bool(true))]);
        assert_eq!(summary(Some(&short)), "the page's own list of click handlers came up short, so that zero is a floor rather than a total");
        // a short hand-off AND a sweep that ran to its limit say both
        let both = reading(vec![("truncated", Value::Bool(true)), ("handoff_short", Value::Bool(true)), ("examined", Value::Int(SCAN_LIMIT))]);
        assert!(summary(Some(&both)).contains("; the sweep for them stopped after 50000 element(s)"));
    }

    #[test]
    fn named_nodes_are_escaped_and_the_overflow_is_counted() {
        let named = Value::List(vec![codec::dict(vec![("name", Value::Str("div.card".into())), ("text", Value::Str("Ok\n[e1]   button".into()))]), codec::dict(vec![("name", Value::Str("span".into())), ("text", Value::Str(String::new()))])]);
        let r = reading(vec![("clickable", named), ("n_clickable", Value::Int(5)), ("handler", Value::Int(3)), ("cursor_only", Value::Int(2)), ("wrapped", Value::Int(1))]);
        let s = summary(Some(&r));
        assert!(s.starts_with("5 clickable node(s) carry no role, tabindex or href, so they are not in the accessibility tree and are NOT in the listing above (3 by a click handler; 2 by cursor:pointer alone): div.card \"Ok\\n[e1]   button\", span, and 3 more; a further 1 wrap something addressable"));
        assert!(s.ends_with("and marks the session unverified for having done so"));
        assert!(!s.contains('\n'));
    }

    #[test]
    fn frames_not_crossed_are_stated_and_do_not_make_the_reading_incomplete() {
        let r = reading(vec![("unread_scopes", Value::Int(2))]);
        assert!(!incomplete(Some(&r)));
        assert_eq!(summary(Some(&r)), "2 frame(s) were NOT crossed by this reading, so anything clickable inside one is uncounted");
    }
}
