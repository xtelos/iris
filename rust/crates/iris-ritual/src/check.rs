//! ASSERTIONS (`iris/assertions.py`; P8-37): the ten checks, each polled to a deadline. `check` is the verb that makes a claim: `assert-ok`, `fail:assert` (iris LOOKED and the app is
//! wrong) or `unverified:assert` (iris could not look, or could not tell: a locator that matched several nodes is the second, never the first).
//!
//! Written against [`Drive`] like the verbs of [`crate::act`]: the page is read through its probe and its node reader, the locator and the listing through the browser and page it
//! exposes (`Drive::real`), the clock and the sleep through the driver, so a check polls the way the frozen Python's does and a test can drive it without a real clock. The
//! closed vocabulary is deliberate, and the two distinctions the Python's docstring keeps are kept here: `hidden` is satisfied by an element that is ABSENT and the reason says so,
//! and a blind reading is `unverified`, never a failure.

use iris_cdp::{Browser, Page};
use iris_script::locators as script;
use iris_script::pyrepr;
use iris_verdict::{arms, numeric, text, withhold, Value};

use crate::act::readbacks::on_element;
use crate::act::{truthy, vs, Drive, Raise, R};
use crate::closed::{self, ClosedRoots};
use crate::console;
use crate::locators::{self, describe, Full, Work};
use crate::netwatch;
use crate::observe::{self, RefTable};
use crate::pagejs;
use crate::presence::display_name;
use crate::pydict;
use crate::scripts;
use crate::verify::{dom_of, DomState};

/// The whole vocabulary. Anything not in here is refused rather than guessed.
pub const CHECKS: [&str; 10] = ["visible", "hidden", "text", "count", "attr", "url", "console_clean", "network_ok", "not_blank", "form_valid"];

/// How long to keep re-checking: an assertion that becomes true late passes without anyone writing a sleep.
pub const DEFAULT_DEADLINE: f64 = 5.0;
pub const MAX_DEADLINE: f64 = 60.0;
const POLL_INTERVAL: f64 = 0.1;

/// Every key an assertion result carries, on EVERY path.
pub const RESULT_KEYS: [&str; 11] = ["state", "arm", "check", "reason", "expected", "actual", "locator", "waited", "polls", "sensitive", "near"];

/// Checks whose whole content is the comparison: one with nothing to compare against is a green light with no assertion behind it.
pub const NEEDS_EXPECTED: [&str; 4] = ["text", "count", "attr", "url"];
/// The subset whose comparison is a SUBSTRING test, where `""` is the same non-assertion as no expectation at all.
const NEEDS_NONEMPTY_EXPECTED: [&str; 2] = ["text", "url"];

/// `assertions.result(state, check, reason, **extra)`: every key, on every path.
#[must_use]
pub fn result(state: &str, check: &str, reason: &str, extra: Vec<(&str, Value)>) -> Value {
    let mut out = Value::Dict(RESULT_KEYS.iter().map(|k| ((*k).to_string(), Value::Null)).collect());
    out.insert("state", vs(state));
    out.insert("check", vs(check));
    out.insert("reason", vs(reason));
    out.insert("polls", Value::Int(0));
    out.insert("sensitive", Value::Bool(false));
    out.insert("near", Value::List(vec![]));
    for (k, v) in extra {
        out.insert(k, v);
    }
    arms::stamp(&mut out);
    out
}

/// `assertions.sane_deadline`: a deadline iris can count down, never raising: a non-finite or non-numeric one is 0.
#[must_use]
pub fn sane_deadline(deadline: &Value) -> f64 {
    numeric::capped_seconds(deadline, numeric::Finite::new(MAX_DEADLINE).expect("a finite ceiling")).get()
}

/// One reading: `{ok, reason, actual, blind, retry}` plus the two keys only some readings carry (`sensitive`, `near`).
#[derive(Clone, Debug)]
pub struct Reading {
    pub ok: bool,
    pub blind: bool,
    pub retry: bool,
    pub reason: String,
    pub actual: Value,
    pub sensitive: bool,
    pub near: Vec<Value>,
}

impl Reading {
    fn new(ok: bool, reason: String) -> Reading {
        Reading { ok, blind: false, retry: false, reason, actual: Value::Null, sensitive: false, near: vec![] }
    }

    fn with_actual(mut self, actual: Value) -> Reading {
        self.actual = actual;
        self
    }

    fn blind(reason: String, retry: bool) -> Reading {
        Reading { ok: false, blind: true, retry, reason, actual: Value::Null, sensitive: false, near: vec![] }
    }
}

/// What a check is asked, beside the page.
pub struct Ask<'a> {
    pub name: &'a str,
    /// A locator dict (`locators.locator`), or `None` for a page-level check.
    pub locator: Option<&'a Value>,
    pub expected: Option<&'a Value>,
    pub deadline: &'a Value,
    /// The session's url, which scopes `network_ok`.
    pub target_url: Option<&'a str>,
    /// `netwatch.DEFAULT_POLICY`.
    pub policy: &'a str,
    /// A page read's own timeout (15 s).
    pub timeout: f64,
}

impl<'a> Ask<'a> {
    #[must_use]
    pub fn new(name: &'a str, deadline: &'a Value) -> Ask<'a> {
        Ask { name, locator: None, expected: None, deadline, target_url: None, policy: crate::consts::NETWORK_DEFAULT_POLICY, timeout: 15.0 }
    }
}

fn expected_value(ask: &Ask) -> Value {
    ask.expected.cloned().unwrap_or(Value::Null)
}

fn locator_value(ask: &Ask) -> Value {
    ask.locator.cloned().unwrap_or(Value::Null)
}

/// `assertions.check`: assert one thing, polling until it holds or the deadline passes. The LAST reading is what the reason reports (an assertion is about the state the app settled
/// into). A CHECK BURNS NO REF ON AN UNCHANGED PAGE: the reading goes into a SCRATCH table, and the session's table (`refs`) is only told whether the listing moved
/// (`RefTable::carry_change_from`), whatever way the check ends.
pub fn check(d: &mut dyn Drive, refs: Option<&mut RefTable>, ask: &Ask) -> Value {
    let mut scratch = RefTable::new(5, false);
    let res = check_inner(d, &mut scratch, ask);
    if let Some(refs) = refs {
        refs.carry_change_from(&scratch);
    }
    scrub_typed(d, res)
}

/// `assertions._scrub_typed`: `res` with every credential value this browser typed taken out of what the check READ (`reason`, `actual`, `near`). Never raises.
fn scrub_typed(d: &dyn Drive, res: Value) -> Value {
    let secrets = d.typed_secrets();
    if secrets.is_empty() || !matches!(res, Value::Dict(_)) {
        return res;
    }
    let held: Vec<&str> = secrets.iter().map(String::as_str).collect();
    let mut out = res.clone();
    for key in ["reason", "actual", "near"] {
        if let Some(v) = res.get(key) {
            out.insert(key, withhold::scrub_deep(v, &held, false, withhold::SHORT_PASSWORD, true, &[]));
        }
    }
    out
}

fn check_inner(d: &mut dyn Drive, scratch: &mut RefTable, ask: &Ask) -> Value {
    let name = ask.name;
    let expected = expected_value(ask);
    let loc_v = locator_value(ask);
    if !CHECKS.contains(&name) {
        return result("unverified:assert", name, &format!("iris has no check {}; known: {}", pyrepr::str_repr(name), CHECKS.join(", ")), vec![("expected", expected)]);
    }
    if NEEDS_EXPECTED.contains(&name) && ask.expected.is_none() {
        let hint = if NEEDS_NONEMPTY_EXPECTED.contains(&name) { "" } else { " Pass an empty string if empty is what you mean." };
        return result(
            "unverified:assert",
            name,
            &format!("{name} compares the page against something and no `expected` was given, so there is nothing to assert.{hint}"),
            vec![("expected", expected), ("locator", loc_v)],
        );
    }
    if NEEDS_NONEMPTY_EXPECTED.contains(&name) && matches!(ask.expected, Some(Value::Str(s)) if s.is_empty()) {
        return result(
            "unverified:assert",
            name,
            &format!(
                "{name} asks whether the page CONTAINS the expected text, and every string contains the empty string, so this would pass on every page there will ever be. Give it something to look for."
            ),
            vec![("expected", expected), ("locator", loc_v)],
        );
    }
    if let Some(bad) = ask.locator.and_then(script::problem) {
        // A LOCATOR THIS CHECK CANNOT RESOLVE is refused BEFORE the poll loop and before any page read: asking again for fifteen seconds does not make a mode known.
        return result("unverified:assert", name, &format!("iris will not run this check: {bad}"), vec![("expected", expected), ("locator", loc_v)]);
    }
    let deadline = sane_deadline(ask.deadline);
    let began = d.monotonic();
    let mut polls: i64 = 0;
    let last;
    loop {
        polls += 1;
        let got = evaluate(d, scratch, ask, observe::DEFAULT_SETTLE);
        let reading = match got {
            Ok(r) => r,
            Err(e) if e.is_browser_error() => {
                let waited = round2(d.monotonic() - began);
                return result(
                    "unverified:assert",
                    name,
                    &format!("iris could not read the page to check {name}: {}", e.message()),
                    vec![("expected", expected), ("locator", loc_v), ("waited", Value::Float(waited)), ("polls", Value::Int(polls))],
                );
            }
            Err(e) => {
                // an exception that is not a BrowserError unwinds out of the frozen Python's loop (`check` has no handler): the result of a verb that cannot say anything
                return result("unverified:assert", name, &format!("iris could not read the page to check {name}: {}: {}", e.class(), e.message()), vec![("expected", expected), ("locator", loc_v)]);
            }
        };
        // A RETRYABLE blindness does NOT end the wait: a page whose button mounts at 700 ms reads `observed-partial` with zero nodes on the first poll.
        if reading.ok || (reading.blind && !reading.retry) {
            last = reading;
            break;
        }
        if d.monotonic() - began >= deadline {
            last = reading;
            break;
        }
        d.sleep(POLL_INTERVAL);
    }
    let waited = round2(d.monotonic() - began);
    let sealed = last.sensitive;
    let shown_expected = if sealed && !matches!(ask.expected, None | Some(Value::Null)) && !matches!(ask.expected, Some(Value::Str(s)) if s.is_empty()) { vs(withhold::REDACTED) } else { expected };
    if last.blind {
        return result(
            "unverified:assert",
            name,
            &last.reason,
            vec![("expected", shown_expected), ("actual", last.actual), ("locator", loc_v), ("waited", Value::Float(waited)), ("polls", Value::Int(polls)), ("sensitive", Value::Bool(sealed))],
        );
    }
    let state = if last.ok { "assert-ok" } else { "fail:assert" };
    result(
        state,
        name,
        &last.reason,
        vec![
            ("expected", shown_expected),
            ("actual", last.actual),
            ("locator", loc_v),
            ("waited", Value::Float(waited)),
            ("polls", Value::Int(polls)),
            ("sensitive", Value::Bool(sealed)),
            ("near", Value::List(last.near)),
        ],
    )
}

/// Python's `round(x, 2)` of a non-negative duration.
fn round2(x: f64) -> f64 {
    (x.max(0.0) * 100.0).round() / 100.0
}

/// The blindness of a locator resolution: `(reason, retry)`.
type Blind = (String, bool);

/// `assertions._resolve_one`: `(node, blind, near)`. Ambiguity and unreadability are BLIND, not failure. `retry` says the blindness might resolve itself if iris looks again, which
/// decides whether the poll loop keeps waiting: a node missing from a TRUNCATED listing may simply be past the char budget, or may not have mounted yet.
pub fn resolve_one(d: &dyn Drive, refs: &mut RefTable, loc: &Value, settle: f64) -> (Option<Value>, Option<Blind>, Vec<Value>) {
    let Some((b, page)) = d.real() else { return (None, Some(("iris has no browser to read".to_string(), false)), vec![]) };
    let out = locators::resolve(b, page, refs, loc, observe::DEFAULT_BUDGET, settle, true, false, None, None);
    let reason = || out.get("reason").and_then(Value::as_str).unwrap_or("").to_string();
    match out.get("state").and_then(Value::as_str) {
        Some("located") => (out.get("ref").cloned(), None, vec![]),
        Some("fail:locator") => {
            if matches!(out.get("complete"), Some(Value::Bool(false))) {
                // ABSENCE OFF AN INCOMPLETE READING IS NOT ABSENCE. Only the caller that turns absence into a PASS has to care, and that is `hidden`.
                return (None, Some((reason(), true)), vec![]);
            }
            let near = match out.get("near") {
                Some(Value::List(l)) => l.clone(),
                _ => vec![],
            };
            (None, None, near)
        }
        _ => (None, Some((reason(), false)), vec![]),
    }
}

/// `assertions._through_closed_roots`: `(value, closed summary)`: `expression` run with the page's closed shadow roots in scope. `value` is `None` when the page has none, in which
/// case the open read stands.
fn through_closed_roots(b: &Browser, page: &Page, expression: &str, timeout: f64) -> R<(Option<Value>, Value)> {
    let mut roots = closed::discover(b, page);
    if roots.object_ids.is_empty() {
        let summary = roots.summary();
        roots.release(b, page);
        return Ok((None, summary));
    }
    let read = closed::evaluate_with(b, page, expression, Some(&roots), timeout);
    let out = match read {
        Ok(v) => Ok((Some(v), roots.summary())),
        Err(e @ iris_cdp::CdpError::DialogOpen { .. }) => Err(raise_of(e)),
        Err(e) => {
            roots.mark_unreadable(&format!("the read threw: {}", first_line(&e.to_string())));
            Ok((None, roots.summary()))
        }
    };
    roots.release(b, page);
    out
}

fn raise_of(e: iris_cdp::CdpError) -> Raise {
    match e {
        iris_cdp::CdpError::DialogOpen { kind, message } => {
            Raise::Dialog { dialog: pydict! {"type" => vs(&kind), "message" => vs(&message), "url" => Value::Null}, receipt: None }
        }
        iris_cdp::CdpError::Timeout { .. } | iris_cdp::CdpError::NotReady { .. } => Raise::Browser { timeout: true, message: e.to_string() },
        // `BrowserError("%s failed: %s" % (method, error))`: the error object prints as the dict the Python holds
        e @ iris_cdp::CdpError::Remote { .. } => Raise::Browser { timeout: false, message: crate::oneshot::py_message(&e) },
        other => Raise::Browser { timeout: false, message: other.to_string() },
    }
}

/// `cdpdom._first_line(exc)`.
fn first_line(s: &str) -> String {
    s.lines().next().unwrap_or("").chars().take(160).collect()
}

/// `assertions._frames_only`: why this page's own content cannot be said to be empty, or `None` when it can. A read that cannot run is not this: it answers `None` and the check
/// stays what it was.
fn frames_only(d: &dyn Drive, closed: Option<&Value>) -> Option<String> {
    let (b, page) = d.real()?;
    let read_closed = closed.is_some_and(|c| truthy(c.get("read").unwrap_or(&Value::Null)));
    let reading = if read_closed {
        crate::verify::dom_reading(b, page).ok()?
    } else {
        dom_of(&closed::probe_top(b, page, &scripts::dom_content(), 15.0).ok()?)
    };
    if reading.state != DomState::Unread {
        return None;
    }
    if let Some(cut) = reading.truncated.filter(|c| *c != 0) {
        if reading.frames.is_empty() {
            return Some(format!("iris stopped walking the page's DOM after {cut} nodes without finding any text, so it never looked at the rest"));
        }
    }
    let clause = closed::clause(reading.closed.as_ref());
    if !clause.is_empty() && reading.frames.is_empty() {
        return Some(clause);
    }
    Some("shows a frame whose content iris did not read".to_string())
}

fn closed_blind(summary: &Value) -> String {
    closed::clause(Some(summary))
}

/// `actions._on_element(..., closed=closed)`: the function with the page's resolved closed roots handed to it as `irisClosedList`.
fn on_element_closed(d: &mut dyn Drive, backend: i64, function: &str, timeout: f64, roots: &ClosedRoots) -> R<Value> {
    if roots.object_ids.is_empty() {
        return on_element(d, backend, function, timeout, None, false);
    }
    let node = d.resolve_node(backend, timeout, false)?;
    let object_id = node.get("object").and_then(|o| o.get("objectId")).and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string);
    let Some(object_id) = object_id else { return Err(Raise::browser(format!("no live object for backendNodeId {backend}"))) };
    let wrapped = format!("function(){{ var irisClosedList = Array.prototype.slice.call(arguments); var irisFn = ({function}\n); return irisFn.call(this); }}");
    let params = pydict! {
        "objectId" => vs(&object_id),
        "functionDeclaration" => vs(&wrapped),
        "returnByValue" => Value::Bool(true),
        "arguments" => Value::List(roots.object_ids.iter().map(|o| pydict! {"objectId" => vs(o)}).collect())
    };
    let res = d.call("Runtime.callFunctionOn", Some(params), Some(timeout), &[]);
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
        Some(Value::Str(raw)) => iris_state::json::loads_probe(raw.as_bytes()).map_err(|_| Raise::browser("the page returned an unreadable state")),
        _ => Err(Raise::browser("the page returned an unreadable state")),
    }
}

/// One element's read: `_ELEMENT_STATE` unless `js` names another.
fn element_state(d: &mut dyn Drive, node: &Value, timeout: f64, js: Option<&str>) -> R<Value> {
    let backend = node.get("backend_node_id").and_then(|v| if let Value::Int(i) = v { Some(*i) } else { None }).ok_or_else(|| Raise::Other { class: "KeyError", message: "'backend_node_id'".to_string() })?;
    let default = scripts::element_state();
    on_element(d, backend, js.unwrap_or(&default), timeout, None, false)
}

fn probe_str(d: &mut dyn Drive, expression: &str, timeout: f64) -> R<String> {
    match d.probe(expression, timeout, false)? {
        Value::Str(s) => Ok(s),
        Value::Null => Ok(String::new()),
        other => Ok(pyrepr::str_of(&other)),
    }
}

fn probe_json(d: &mut dyn Drive, expression: &str, timeout: f64) -> R<Value> {
    let raw = probe_str(d, expression, timeout)?;
    iris_state::json::loads_probe(raw.as_bytes()).map_err(|_| Raise::browser("the page returned an unreadable state"))
}

fn plen(s: &str) -> usize {
    s.chars().count()
}

fn int_of(v: Option<&Value>) -> i64 {
    match v {
        Some(Value::Int(n)) => *n,
        Some(Value::Float(f)) => *f as i64,
        Some(Value::Bool(b)) => i64::from(*b),
        _ => 0,
    }
}

/// `int(expected)` as Python reads it: a whole number as text (stripped, signed, with single underscores), a number truncated, a bool as 0 or 1. `None` is a `ValueError` or a
/// `TypeError`.
fn want_count(expected: Option<&Value>) -> Option<i64> {
    match expected? {
        Value::Int(n) => Some(*n),
        Value::BigInt(d) => Some(if d.starts_with('-') { i64::MIN } else { i64::MAX }),
        Value::Float(f) if f.is_finite() => Some(f.trunc() as i64),
        Value::Bool(b) => Some(i64::from(*b)),
        Value::Str(s) => crate::act::pacing_int(s),
        _ => None,
    }
}

/// `assertions._evaluate`: one reading. `settle` is the listing's settle watch for a locator read: a `check` keeps the default (2 s), and a caller that polls with a deadline of its
/// own (`wait`, which pays no settle watch per reading) passes 0.
#[allow(clippy::too_many_lines)]
pub fn evaluate(d: &mut dyn Drive, refs: &mut RefTable, ask: &Ask, settle: f64) -> R<Reading> {
    let name = ask.name;
    let timeout = ask.timeout;
    let loc = ask.locator.filter(|l| truthy(l));
    if matches!(name, "visible" | "hidden" | "attr" | "count") && loc.is_none() {
        return Ok(Reading::blind(format!("{name} needs a locator and none was given"), false));
    }
    let expected_str = || ask.expected.map_or_else(|| "None".to_string(), pyrepr::str_of);
    if name == "text" && loc.is_none() {
        // A PAGE-LEVEL text assertion: a locator only reaches ACTIONABLE nodes, so a price, a total or a status line was unassertable without it.
        let mut got = probe_str(d, &scripts::visible_text(), timeout)?;
        let want = expected_str();
        let mut through = String::new();
        let mut closed_summary: Option<Value> = None;
        if !got.contains(&want) {
            // THE OPEN ROOTS MISSED, SO ASK THE CLOSED ONES: a closed root is hidden from the page's script and not from CDP.
            let (more, summary) = match d.real() {
                Some((b, page)) => through_closed_roots(b, page, &scripts::visible_text(), timeout)?,
                None => (None, Value::Null),
            };
            if let Some(more) = more {
                got = match more {
                    Value::Str(s) => s,
                    Value::Null => String::new(),
                    other => pyrepr::str_of(&other),
                };
                let read = int_of(summary.get("read"));
                through = if read != 0 { format!(", including {read} closed shadow root(s)") } else { String::new() };
            }
            let blind = closed_blind(&summary);
            if !got.contains(&want) && !blind.is_empty() {
                return Ok(Reading::blind(
                    format!("the page's visible text ({} chars) does not contain {} and it {blind}, so iris cannot say whether it is on the page", plen(&got), pyrepr::repr_or_big(&vs(text::listing(&want).as_str()))),
                    true,
                ));
            }
            closed_summary = Some(summary);
        }
        let unread = if got.contains(&want) || !got.is_empty() { None } else { frames_only(d, closed_summary.as_ref()) };
        if let Some(unread) = unread {
            return Ok(Reading::blind(
                format!("the page has no visible text of its own and {unread}, so iris cannot say whether {} is on it", pyrepr::repr_or_big(&vs(text::listing(&want).as_str()))),
                true,
            ));
        }
        let has = got.contains(&want);
        return Ok(Reading::new(
            has,
            format!("the page's visible text ({} chars{through}) {} {}", plen(&got), if has { "contains" } else { "does not contain" }, pyrepr::repr_or_big(&vs(&want))),
        )
        .with_actual(Value::Int(plen(&got) as i64)));
    }
    if name == "count" {
        let loc = loc.expect("count needs a locator, refused above");
        let Some(want) = want_count(ask.expected) else {
            // BLIND, not a traceback, and BEFORE the page is read: an expectation iris cannot parse does not become parseable by observing the app.
            return Ok(Reading::blind(format!("count compares against a whole number and {} is not one", pyrepr::repr_or_big(&ask.expected.cloned().unwrap_or(Value::Null))), false));
        };
        if let Some(unreadable) = locators::unreadable_role(loc) {
            return Ok(Reading::blind(unreadable, false));
        }
        let seen = {
            let Some((b, page)) = d.real() else { return Ok(Reading::blind("iris has no browser to read".to_string(), false)) };
            observe::observe(b, page, refs, observe::DEFAULT_BUDGET, 20.0, observe::DEFAULT_SETTLE, None, &crate::settle::RealClock::new())
        };
        if seen.get("state").and_then(Value::as_str) == Some("observe-failed") {
            return Ok(Reading::blind(pyrepr::str_of(seen.get("reason").unwrap_or(&Value::Null)), false));
        }
        // Listed nodes AND the `[ctx]` rows (landmarks, headings, dialogs), which carry no ref and so never reach `nodes`.
        let mut work = Work::default();
        let nodes_len = match seen.get("nodes") {
            Some(Value::List(l)) => l.len(),
            _ => 0,
        };
        let counted = {
            let full = |token: &str| refs.lookup(token).1.map(|r| r.name.clone());
            let full_ref: Full = &full;
            locators::survey_counting(&seen, loc, Some(full_ref), &mut work)
        };
        let (unsure, got) = (counted.und.len(), counted.total as i64);
        if unsure != 0 && got <= want {
            // ROWS A LOOSE MODE COULD NOT COMPARE may be matches, and a count of the ones it could is a lower bound, so only `got > want` is proven (a fail).
            return Ok(Reading::blind(locators::undecided_reason(loc, unsure, "matches the count asked for"), false).with_actual(Value::Int(got)));
        }
        if !locators::listing_complete(&seen) && got <= want {
            // AN INCOMPLETE LISTING CAN ONLY BE SHORT: `got > want` is the one reading no omission can change, and every other answer is unproven in BOTH directions.
            return Ok(Reading::blind(locators::incomplete_because(&seen, &format!("{} matches {got} of", describe(loc)), nodes_len), true).with_actual(Value::Int(got)));
        }
        return Ok(Reading::new(got == want, format!("{} matches {got} node(s), expected {want}", describe(loc))).with_actual(Value::Int(got)));
    }
    if matches!(name, "visible" | "hidden" | "text" | "attr") {
        let loc = loc.expect("a locator, refused above");
        let (node, blind, near) = resolve_one(d, refs, loc, settle);
        if let Some((reason, retry)) = blind {
            return Ok(Reading::blind(reason, retry));
        }
        let Some(node) = node else {
            if name == "hidden" {
                // SATISFIED, and the reason says WHICH way: "not present" and "present and hidden" are different facts about the app.
                return Ok(Reading::new(
                    true,
                    format!("{} is not present on this page at all, which satisfies `hidden`; it is NOT the same as present and hidden", describe(loc)),
                )
                .with_actual(vs("absent")));
            }
            // `near` is a hint on a FAIL only, and the state is unchanged by it: `fail:assert`, nothing retargeted.
            let mut r = Reading::new(false, format!("{} is not on this page{}", describe(loc), locators::near_sentence(&near))).with_actual(vs("absent"));
            r.near = near;
            return Ok(r);
        };
        // WHAT A LOOSE LOCATOR PICKED is named beside the locator the caller wrote; an exact one adds nothing.
        let what = format!("{}{}", describe(loc), locators::matched_note(loc, &node));
        if name == "text" {
            return element_text_reading(d, &node, ask, &what);
        }
        let state = element_state(d, &node, timeout, None)?;
        let visible = state.get("visible").is_some_and(truthy);
        if name == "visible" {
            return Ok(Reading::new(visible, format!("{what} is {}", if visible { "visible" } else { "present but not visible" })).with_actual(state.get("visible").cloned().unwrap_or(Value::Null)));
        }
        if name == "hidden" {
            let hidden = !visible;
            return Ok(Reading::new(hidden, format!("{what} is present and {}", if hidden { "hidden" } else { "visible" })).with_actual(state.get("visible").cloned().unwrap_or(Value::Null)));
        }
        let got = state.get("value").cloned().unwrap_or(Value::Null);
        let want = expected_str_or_empty(ask);
        let got_s = pyrepr::str_of(&got);
        // the comparison reads the value as it is; what is quoted of it is the page's text, without a run of anything typed into a credential field
        let shown = quoted(d, &got_s);
        if matches!(state.get("credential_field"), Some(Value::Bool(true))) {
            // A CREDENTIAL FIELD'S VALUE IS NEVER READ BACK INTO A STRING: the comparison still runs and decides `assert-ok` or `fail:assert`, and what is said is only that they matched or not.
            let ok = got_s == want;
            let mut r = Reading::new(ok, format!("{what} holds a credential, so its value and the expectation are not shown: they {}", if ok { "match" } else { "differ" })).with_actual(vs(withhold::REDACTED));
            r.sensitive = true;
            return Ok(r);
        }
        return Ok(Reading::new(got_s == want, format!("{what} has value {}, expected {}", pyrepr::repr_or_big(&vs(&display_name(&shown))), pyrepr::repr_or_big(&vs(&display_name(&want)))))
            .with_actual(vs(&display_name(&shown))));
    }
    if name == "url" {
        let got = probe_str(d, pagejs::assert_page_url(), timeout)?;
        let want = expected_str_or_empty(ask);
        // the comparison reads the address as it is; what is said of it has its userinfo masked
        let has = got.contains(&want);
        let got = iris_verdict::userinfo::mask_address(&got);
        return Ok(Reading::new(has, format!("url is {}, expected to contain {}", pyrepr::repr_or_big(&vs(text::listing(&got).as_str())), pyrepr::repr_or_big(&vs(text::listing(&want).as_str())))).with_actual(vs(&got)));
    }
    if name == "not_blank" {
        return not_blank(d, timeout);
    }
    if name == "console_clean" {
        let events = d.events_since(0);
        let refs_e: Vec<&iris_cdp::log::EventData> = events.iter().map(AsRef::as_ref).collect();
        let errs = console::render(&console::collect_events(&refs_e, None));
        let dropped = d.dropped_event_count();
        let typed = d.typed_secrets();
        if errs.is_empty() && dropped != 0 {
            // A FULL EVENT BUFFER CANNOT SAY THE CONSOLE IS CLEAN: blindness is not an observed failure. An error that WAS read still fails the check, whatever else was lost.
            return Ok(Reading::blind(format!("{dropped} CDP event(s) were dropped from iris's buffer, so iris cannot say the console is clean"), false));
        }
        let held: Vec<&str> = typed.iter().map(String::as_str).collect();
        let reason = if errs.is_empty() {
            "the console is clean".to_string()
        } else {
            format!("{} console error(s): {}", errs.len(), text::listing(&console::bound(&console::scrub_line(&errs[0], &held))).as_str())
        };
        return Ok(Reading::new(errs.is_empty(), reason).with_actual(Value::Int(errs.len() as i64)));
    }
    if name == "network_ok" {
        let Some(target) = ask.target_url.filter(|u| !u.is_empty()) else {
            return Ok(Reading::blind("network_ok needs the target url to scope itself, and none was given; an unscoped network check fails on every page iris can reach".to_string(), false));
        };
        let events = d.events_since(0);
        let refs_e: Vec<&iris_cdp::log::EventData> = events.iter().map(AsRef::as_ref).collect();
        let dropped = u64::try_from(d.dropped_event_count()).unwrap_or(0);
        let typed = d.typed_secrets();
        let held: Vec<&str> = typed.iter().map(String::as_str).collect();
        let net = netwatch::collect(&refs_e, dropped, target, ask.policy, &[], &[], &held);
        if net.state == "unverified:network" {
            return Ok(Reading::blind(net.reason, false));
        }
        return Ok(Reading::new(net.state == "network-clean", net.reason.clone()).with_actual(Value::Int(net.failures.len() as i64)));
    }
    // form_valid
    let forms = probe_json(d, &pagejs::assert_form_validity(), timeout)?;
    let n_forms = int_of(forms.get("forms"));
    if n_forms == 0 {
        return Ok(Reading::blind("there is no form on this page, so iris cannot say whether one is valid".to_string(), false));
    }
    let bad: Vec<Value> = match forms.get("invalid") {
        Some(Value::List(l)) => l.clone(),
        _ => vec![],
    };
    let unread = int_of(forms.get("unread"));
    if unread != 0 && bad.is_empty() {
        // A VALIDITY IRIS COULD NOT ASK IS NOT "VALID": the browser would not answer for these forms, and the others read valid, which leaves the page unjudged.
        return Ok(Reading::blind(format!("{unread} of {n_forms} form(s) would not say whether they are valid, so iris cannot say the page's forms are"), false));
    }
    let reason = if bad.is_empty() {
        format!("all {n_forms} form(s) report themselves valid")
    } else {
        let named: Vec<String> = bad
            .iter()
            .take(2)
            .map(|f| match f.get("fields") {
                Some(Value::List(l)) => l.iter().map(pyrepr::str_of).collect::<Vec<_>>().join(", "),
                _ => String::new(),
            })
            .collect();
        format!("{} form(s) are invalid: {}", bad.len(), text::listing(&named.join("; ")).as_str())
    };
    Ok(Reading::new(bad.is_empty(), reason).with_actual(Value::Int(bad.len() as i64)))
}

/// An element's text or value as a reading quotes it: the page's text, without the values typed into credential fields on this browser, leading runs of them included.
fn quoted(d: &dyn Drive, text: &str) -> String {
    let typed = d.typed_secrets();
    let held: Vec<&str> = typed.iter().map(String::as_str).collect();
    withhold::scrub_page(text, &held)
}

/// `"" if expected is None else str(expected)`.
fn expected_str_or_empty(ask: &Ask) -> String {
    match ask.expected {
        None | Some(Value::Null) => String::new(),
        Some(v) => pyrepr::str_of(v),
    }
}

/// `check text` with a locator: THE ELEMENT'S PAINTED TEXT, never its `textContent`. A credential's text is never read back into a string.
fn element_text_reading(d: &mut dyn Drive, node: &Value, ask: &Ask, what: &str) -> R<Reading> {
    let timeout = ask.timeout;
    let js = pagejs::assert_element_text();
    let mut read = element_state(d, node, timeout, Some(&js))?;
    let mut got = match read.get("text") {
        Some(Value::Str(s)) => s.clone(),
        _ => String::new(),
    };
    let want = expected_str_or_empty(ask);
    if !got.contains(&want) && !matches!(read.get("credential_field"), Some(Value::Bool(true))) {
        // A CLOSED HOST INSIDE THE ELEMENT is read as its light children by the walk above: the page's closed roots are asked for on a miss, as the page-level read does.
        let backend = match node.get("backend_node_id") {
            Some(Value::Int(i)) => *i,
            _ => 0,
        };
        let mut roots = match d.real() {
            Some((b, page)) => closed::discover(b, page),
            None => ClosedRoots::default(),
        };
        if !roots.object_ids.is_empty() {
            match on_element_closed(d, backend, &js, timeout, &roots) {
                Err(e) if matches!(e, Raise::Dialog { .. }) => {
                    release(d, &mut roots);
                    return Err(e);
                }
                Err(e) if e.is_browser_error() => roots.mark_unreadable(&format!("the read threw: {}", first_line(&e.message()))),
                Err(e) => {
                    release(d, &mut roots);
                    return Err(e);
                }
                Ok(again) => {
                    if let Some(Value::Str(g2)) = again.get("text") {
                        got = g2.clone();
                        read = again;
                    }
                }
            }
        }
        let blind = closed_blind(&roots.summary());
        release(d, &mut roots);
        if !got.contains(&want) && !blind.is_empty() {
            return Ok(Reading::blind(
                format!(
                    "{what} reads {}, which does not contain {}, and the page {blind}, so iris cannot say whether the element holds it",
                    pyrepr::repr_or_big(&vs(&display_name(&quoted(d, &got)))),
                    pyrepr::repr_or_big(&vs(&display_name(&want)))
                ),
                true,
            ));
        }
    }
    if matches!(read.get("credential_field"), Some(Value::Bool(true))) {
        // A CREDENTIAL'S TEXT IS NEVER READ BACK INTO A STRING (the rule `attr` keeps): the comparison still decides, and what is said is only that the text matched or did not.
        let ok = got.contains(&want);
        let mut r = Reading::new(ok, format!("{what} holds a credential, so its text and the expectation are not shown: {}", if ok { "they match" } else { "they differ" })).with_actual(vs(withhold::REDACTED));
        r.sensitive = true;
        return Ok(r);
    }
    let shown = quoted(d, &got);
    Ok(Reading::new(
        got.contains(&want),
        format!("{what} reads {}, expected to contain {}", pyrepr::repr_or_big(&vs(&display_name(&shown))), pyrepr::repr_or_big(&vs(&display_name(&want)))),
    )
    .with_actual(vs(&display_name(&shown))))
}

fn release(d: &dyn Drive, roots: &mut ClosedRoots) {
    if let Some((b, page)) = d.real() {
        roots.release(b, page);
    }
}

/// `not_blank`: does the page hold any rendered text of its own, the closed roots and the frames consulted before it says no.
fn not_blank(d: &mut dyn Drive, timeout: f64) -> R<Reading> {
    let state = probe_json(d, &pagejs::assert_page_state(), timeout)?;
    let mut got = match state.get("text") {
        Some(Value::Str(s)) => plen(s),
        _ => 0,
    };
    let mut through = String::new();
    let mut closed_summary: Option<Value> = None;
    if got == 0 {
        // NOTHING IN THE OPEN ROOTS: the closed ones are asked.
        let (more, summary) = match d.real() {
            Some((b, page)) => through_closed_roots(b, page, &pagejs::assert_page_state(), timeout)?,
            None => (None, Value::Null),
        };
        if let Some(Value::Str(raw)) = more {
            let v = iris_state::json::loads_probe(raw.as_bytes()).map_err(|_| Raise::browser("the page returned an unreadable state"))?;
            got = match v.get("text") {
                Some(Value::Str(s)) => plen(s),
                _ => 0,
            };
            let read = int_of(summary.get("read"));
            through = if read != 0 { format!(", including {read} closed shadow root(s)") } else { String::new() };
        }
        let blind = closed_blind(&summary);
        if got == 0 && !blind.is_empty() {
            return Ok(Reading::blind(format!("the page body holds 0 character(s) of rendered text of its own and it {blind}, so iris cannot say the page is blank"), true).with_actual(Value::Int(0)));
        }
        closed_summary = Some(summary);
    }
    let unread = if got == 0 { frames_only(d, closed_summary.as_ref()) } else { None };
    if let Some(unread) = unread {
        // `retry` for the same reason as the page-level `text` answer.
        return Ok(Reading::blind(format!("the page body holds 0 character(s) of rendered text of its own and {unread}, so iris cannot say the page is blank"), true).with_actual(Value::Int(0)));
    }
    Ok(Reading::new(got > 0, format!("the page body holds {got} character(s) of rendered text{through}")).with_actual(Value::Int(got as i64)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_result_carries_every_key_in_the_pythons_order_and_the_arm_of_its_state() {
        let r = result("no-such-session", "not_blank", "iris has no record of a session 's404'", vec![]);
        let keys: Vec<&str> = match &r {
            Value::Dict(items) => items.iter().map(|(k, _)| k.as_str()).collect(),
            _ => vec![],
        };
        assert_eq!(keys, RESULT_KEYS);
        assert_eq!(r.get("arm"), Some(&vs("no-such-session")));
        assert_eq!(r.get("near"), Some(&Value::List(vec![])));
        assert_eq!(r.get("polls"), Some(&Value::Int(0)));
    }

    #[test]
    fn a_count_expectation_reads_as_pythons_int_does() {
        assert_eq!(want_count(Some(&vs(" 3 "))), Some(3));
        assert_eq!(want_count(Some(&vs("1_0"))), Some(10));
        assert_eq!(want_count(Some(&vs("two"))), None);
        assert_eq!(want_count(Some(&vs("3.5"))), None);
        assert_eq!(want_count(Some(&Value::Float(3.5))), Some(3));
        assert_eq!(want_count(Some(&Value::Bool(true))), Some(1));
        assert_eq!(want_count(None), None);
        assert_eq!(want_count(Some(&Value::Null)), None);
        assert_eq!(want_count(Some(&Value::Float(f64::NAN))), None);
    }

    #[test]
    fn a_deadline_that_is_not_a_finite_number_is_zero_and_a_huge_one_is_capped() {
        assert_eq!(sane_deadline(&Value::Float(f64::NAN)), 0.0);
        assert_eq!(sane_deadline(&Value::Float(f64::INFINITY)), 0.0);
        assert_eq!(sane_deadline(&vs("5")), 0.0);
        assert_eq!(sane_deadline(&Value::Int(1_000_000)), MAX_DEADLINE);
        assert_eq!(sane_deadline(&Value::Float(-3.0)), 0.0);
        assert_eq!(sane_deadline(&Value::Float(2.5)), 2.5);
    }
}
