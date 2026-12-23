//! THE BOUNDED WAIT (`iris/waits.py`; P8-37): `iris wait`, and the `wait` and `navigate` steps a flow holds (a batch holds act and dialog steps only).
//!
//! THE WAIT ANSWERS TWO THINGS AND ONLY TWO. `waited` (the condition held; `elapsed` is the host's monotonic clock to three decimals, `polls` how many readings it took) or
//! `unverified:wait-timeout` (it did not hold within `timeout`, which is NOT a failure: iris does not say the page is wrong, only that the condition never held in time). A timeout is
//! never a pass and never a `fail:*`. A MET WAIT CHANGES NOTHING ELSE: `waited` is a step state like `acted`, it never lifts `unverified:unsettled`.
//!
//! The nine conditions are `visible`, `hidden`, `enabled`, `disabled`, `present`, `absent`, `url`, `url-prefix` and `network-idle`. THE PREDICATES ARE NOT NEW: `visible` and `hidden` are
//! `check`'s own reading ([`crate::check::evaluate`]); `present` and `absent` are the shared presence predicate (a role and name, or a page's painted text, present AND rendered, `absent`
//! claimed only off a listing that held still); `enabled` and `disabled` read `:disabled` and `aria-disabled` in the isolated world, and an `enabled` control with no native `disabled` is
//! also asked for the page's own, which can only refuse. `url` is an exact string and `url-prefix` a prefix of `location.href`: neither is ever a pattern. `network-idle` is no request in
//! flight for `idle_ms` (50 to 5000) AND `readyState` complete, and sees only what starts after the wait began.
//!
//! The poll is bounded three ways: the deadline (`timeout`, default 5, at most 120, per STEP), the rhythm (50 ms backing off to 250 ms, slept in `Drive::pump`) and each poll's page calls
//! (`ready::poll_timeout`). ABSENCE COSTS A SETTLE WATCH, and only absence does ([`settle_for`]).
//!
//! THE `navigate` STEP (`waits.navigate_step`, [`navigate_step`]): a caller-supplied target, so P6-11's scheme policy comes first (`refused:scheme`), then the shapes Chrome would read as another page than the
//! text names (`refused:url`), then the navigation itself through [`Drive::navigate`], then where it ended (`unverified:elsewhere`, `unverified:unread`, or `navigated` with a `moved` note).

use iris_script::presence as script_presence;
use iris_script::pyrepr;
use iris_session::policy;
use iris_verdict::numeric::{self, Cast, Number};
use iris_verdict::{arms, pystr, text, withhold, Value};

use crate::act::gate::page_disabled;
use crate::act::readbacks::on_element;
use crate::act::{truthy, vs, Drive, NavFail, Raise, R};
use crate::check::{self, Ask};
use crate::locators::{self, locator};
use crate::observe::{self, RefTable};
use crate::pagejs;
use crate::presence::{display_name, name_digest};
use crate::pydict;
use crate::ready;

pub const WAITED: &str = "waited";
pub const TIMEOUT_STATE: &str = "unverified:wait-timeout";

const STATES: [&str; 4] = ["visible", "hidden", "enabled", "disabled"];
const PRESENCE: [&str; 2] = ["present", "absent"];
const URLS: [&str; 2] = ["url", "url-prefix"];
const NETWORK: &str = "network-idle";
/// Every `until`, in the order the Python lists them in a refusal.
pub const UNTIL: [&str; 9] = ["visible", "hidden", "enabled", "disabled", "present", "absent", "url", "url-prefix", "network-idle"];

pub const DEFAULT_TIMEOUT: f64 = 5.0;
pub const MAX_TIMEOUT: f64 = 120.0;
pub const IDLE_DEFAULT: i64 = 500;
pub const IDLE_MIN: i64 = 50;
pub const IDLE_MAX: i64 = 5000;
/// The settle watch (seconds) a reading pays when the wait wants to CLAIM an absence.
pub const ABSENCE_SETTLE: f64 = 1.0;
pub const FIRST_POLL: f64 = 0.05;
pub const MAX_POLL: f64 = 0.25;
pub const BACKOFF: f64 = 1.5;
/// The most seconds one DOCUMENT spends in waits and navigations.
pub const MAX_TOTAL_SECONDS: f64 = 600.0;
pub const URL_MAX: usize = 2048;
/// How much of a url a SENTENCE carries (the step keeps the whole of it).
pub const SHOW_URL: usize = 200;
const REASON_LIMIT: usize = 500;

/// The canonical wait spec (`waits.parse`): only the keys that apply are set.
#[derive(Clone, Debug, PartialEq)]
pub struct Spec {
    pub until: String,
    pub locator: Option<Value>,
    pub text: Option<String>,
    pub url: Option<String>,
    pub idle_ms: Option<i64>,
    pub notes: Vec<String>,
    pub timeout: f64,
}

fn printable(s: &str, limit: usize) -> String {
    text::printable(s, Some(limit)).into_string()
}

/// `re.compile(r"\{\{[^}]*\}\}").search(raw)`.
fn has_token(raw: &str) -> bool {
    let b = raw.as_bytes();
    let mut i = 0;
    while i + 1 < b.len() {
        if b[i] == b'{' && b[i + 1] == b'{' {
            if let Some(end) = raw[i + 2..].find('}') {
                if raw[i + 2 + end..].starts_with("}}") {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

/// `re.compile(r"\{\{(?:user|pass)\}\}").search(value)`.
fn has_credential(raw: &str) -> bool {
    raw.contains("{{user}}") || raw.contains("{{pass}}")
}

fn url_text(raw: &Value, what: &str) -> Result<String, String> {
    let Value::Str(s) = raw else { return Err(format!("{what} must be text, got {}", pyrepr::type_name(raw))) };
    if s.trim_matches(pystr::is_space).is_empty() {
        return Err(format!("{what} is empty"));
    }
    if pystr::len(s) > URL_MAX {
        return Err(format!("{what} is {} characters; the limit is {URL_MAX}", pystr::len(s)));
    }
    if text::printable(s, None).as_str() != s {
        return Err(format!("{what} carries a control, line-break or bidi character; write the plain url"));
    }
    if has_token(s) {
        return Err(format!("{what} carries a {{{{...}}}} token, which iris never substitutes into a url (a credential in a url would be logged and sent as a plain request)"));
    }
    Ok(s.clone())
}

fn no_credential(value: Option<&Value>, what: &str) -> Result<(), String> {
    if let Some(Value::Str(s)) = value {
        if has_credential(s) {
            return Err(format!("{what} carries a sign-in placeholder, which iris substitutes only into a `value` or `expected`; a wait for it would wait for the literal braces"));
        }
    }
    Ok(())
}

fn clamp_note(name: &str, raw: &Value, default: Number, low: Number, high: Number, cast: Cast) -> (Number, Option<String>) {
    match numeric::clamped(name, raw, default, low, high, cast, true) {
        Ok(c) => (c.value, c.note),
        Err(_) => (default, None),
    }
}

/// `waits.parse(raw, strict=False)`: the canonical wait spec for `raw`, or the sentence for what is wrong. Pure: no page, no browser. This is the RUNTIME's reading (the CLI's and a
/// flow's): an out-of-range number is clamped and says so, a non-finite one is the default.
///
/// # Errors
/// The sentence a `SpecError` carries.
pub fn parse(raw: &Value) -> Result<Spec, String> {
    if !matches!(raw, Value::Dict(_)) {
        return Err(format!("a wait step must be an object, got {}", pyrepr::type_name(raw)));
    }
    let until = match raw.get("until") {
        Some(Value::Str(u)) if UNTIL.contains(&u.as_str()) => u.clone(),
        other => {
            let shown = match other {
                Some(Value::Str(u)) => pyrepr::str_repr(u),
                Some(v) => pyrepr::type_name(v).to_string(),
                None => "NoneType".to_string(),
            };
            return Err(format!("a wait needs `until`, one of {}; got {shown}", UNTIL.join(", ")));
        }
    };
    let given = |k: &str| raw.get(k).is_some_and(|v| !matches!(v, Value::Null));
    if PRESENCE.contains(&until.as_str()) && given("locator") && given("text") {
        return Err("name a locator OR a text, not both".to_string());
    }
    let mut spec = Spec { until: until.clone(), locator: None, text: None, url: None, idle_ms: None, notes: vec![], timeout: DEFAULT_TIMEOUT };
    let with_locator = STATES.contains(&until.as_str()) || (PRESENCE.contains(&until.as_str()) && given("locator"));
    if with_locator {
        if !given("locator") {
            return Err(format!("`until: {until}` needs a `locator` {{role, name[, nth]}}"));
        }
        let mut loc = raw.get("locator").cloned().unwrap_or(Value::Null);
        if let Value::Dict(items) = &loc {
            loc = Value::Dict(items.iter().filter(|(k, v)| !(k == "nth" && matches!(v, Value::Null))).cloned().collect());
        }
        let parsed = script_presence::parse(&loc, "wait locator", true)?;
        if parsed.get("text").is_some() {
            return Err("a wait locator is {role, name[, nth]}; for page text write `text`".to_string());
        }
        no_credential(parsed.get("name"), "wait locator name")?;
        spec.locator = Some(parsed);
    } else if PRESENCE.contains(&until.as_str()) {
        if !given("text") {
            return Err(format!("`until: {until}` needs a `locator` {{role, name[, nth]}} or a `text`"));
        }
        let parsed = script_presence::parse(&pydict! {"text" => raw.get("text").cloned().unwrap_or(Value::Null)}, "wait text", false)?;
        let t = match parsed.get("text") {
            Some(Value::Str(s)) => s.clone(),
            _ => String::new(),
        };
        no_credential(Some(&vs(&t)), "wait text")?;
        spec.text = Some(t);
    } else if URLS.contains(&until.as_str()) {
        if !given("url") {
            return Err(format!("`until: {until}` needs a `url`"));
        }
        spec.url = Some(url_text(raw.get("url").unwrap_or(&Value::Null), "wait url")?);
    } else {
        let (got, note) = match raw.get("idle_ms") {
            None | Some(Value::Null) => (Number::Int(IDLE_DEFAULT), None),
            Some(v) => clamp_note("idle_ms", v, Number::Int(IDLE_DEFAULT), Number::Int(IDLE_MIN), Number::Int(IDLE_MAX), Cast::Int),
        };
        spec.idle_ms = Some(match got {
            Number::Int(n) => n,
            Number::Float(f) => f as i64,
        });
        spec.notes.extend(note);
    }
    let applies = [
        ("locator", with_locator),
        ("text", PRESENCE.contains(&until.as_str()) && !given("locator")),
        ("url", URLS.contains(&until.as_str())),
        ("idle_ms", until == NETWORK),
    ];
    let mut named: Vec<&str> = ["locator", "text", "url", "idle_ms"].into_iter().filter(|k| given(k)).collect();
    named.sort_unstable();
    for key in named {
        if !applies.iter().any(|(k, a)| *k == key && *a) {
            return Err(format!("`{key}` does not belong to `until: {until}`"));
        }
    }
    let (t, note) = match raw.get("timeout") {
        None | Some(Value::Null) => (Number::Float(DEFAULT_TIMEOUT), None),
        Some(v) => clamp_note("timeout", v, Number::Float(DEFAULT_TIMEOUT), Number::Float(0.0), Number::Float(MAX_TIMEOUT), Cast::Float),
    };
    spec.timeout = match t {
        Number::Float(f) => f,
        Number::Int(n) => n as f64,
    };
    spec.notes.extend(note);
    Ok(spec)
}

/// `presence.describe(spec)`: the spec as a sentence names it, escaped and bounded.
#[must_use]
pub fn describe_target(spec: &Value) -> String {
    if let Some(Value::Str(t)) = spec.get("text") {
        return format!("text \"{}\"", printable(t, iris_session::shipped::MAX_TEXT + 20));
    }
    let role = match spec.get("role") {
        Some(Value::List(l)) => l.iter().map(pyrepr::str_of).collect::<Vec<_>>().join(" or "),
        Some(v) => pyrepr::str_of(v),
        None => "None".to_string(),
    };
    let mut base = format!("{} \"{}\"", printable(&role, 120), printable(&pyrepr::str_of(spec.get("name").unwrap_or(&Value::Null)), iris_session::shipped::MAX_NAME + 20));
    if locators::mode_of(spec) != "exact" {
        base.push_str(&format!(" (name mode {})", locators::mode_of(spec)));
    }
    match spec.get("nth") {
        Some(Value::Int(n)) => format!("{base} (nth={n})"),
        _ => base,
    }
}

/// `waits.describe(spec)`: the condition as a sentence names it.
#[must_use]
pub fn describe(spec: &Spec) -> String {
    let until = spec.until.as_str();
    if STATES.contains(&until) {
        return format!("{} is {until}", describe_target(spec.locator.as_ref().unwrap_or(&Value::Null)));
    }
    if PRESENCE.contains(&until) {
        let target = spec.locator.clone().unwrap_or_else(|| pydict! {"text" => vs(spec.text.as_deref().unwrap_or(""))});
        return format!("{} is {}", describe_target(&target), if until == "present" { "present and rendered" } else { "absent" });
    }
    let url = policy::redact(spec.url.as_deref().unwrap_or(""), SHOW_URL);
    match until {
        "url" => format!("the page url is \"{url}\""),
        "url-prefix" => format!("the page url starts with \"{url}\""),
        _ => format!("the network has been idle for {} ms", spec.idle_ms.unwrap_or(IDLE_DEFAULT)),
    }
}

/// One reading of a condition (`waits._reading`): `met` is true only on positive evidence, every failure to look is `met: false` with its reason.
#[derive(Clone, Debug, PartialEq)]
pub struct Reading {
    pub met: bool,
    pub reason: String,
    pub complete: Option<bool>,
    pub matches: Option<i64>,
}

fn reading(met: bool, reason: &str, complete: Option<bool>) -> Reading {
    Reading { met, reason: printable(reason, REASON_LIMIT), complete, matches: None }
}

/// `waits._settle_for(until_absence, left)`: the settle watch a reading pays, held to what is left of the deadline (a watch shorter than the page's own quiet window cannot call a
/// listing settled, so a reading with no time for it cannot claim an absence and the wait says why and times out).
#[must_use]
pub fn settle_for(until_absence: bool, left: Option<f64>) -> f64 {
    if !until_absence {
        return 0.0;
    }
    match left {
        None => ABSENCE_SETTLE,
        Some(l) if l.is_nan() => 0.0,
        Some(l) => l.min(ABSENCE_SETTLE).max(0.0),
    }
}

fn spec_locator(spec: &Spec) -> Value {
    let l = spec.locator.clone().unwrap_or(Value::Null);
    let nth = match l.get("nth") {
        Some(Value::Int(n)) => Some(*n),
        _ => None,
    };
    locator(l.get("role").unwrap_or(&Value::Null), l.get("name").unwrap_or(&Value::Null), nth, l.get("name_mode"))
}

fn read_visibility(d: &mut dyn Drive, spec: &Spec, timeout: f64, left: Option<f64>) -> R<Reading> {
    let loc = spec_locator(spec);
    let deadline = Value::Null;
    let mut ask = Ask::new(&spec.until, &deadline);
    ask.locator = Some(&loc);
    ask.timeout = timeout;
    let mut refs = RefTable::new(5, false);
    let got = check::evaluate(d, &mut refs, &ask, settle_for(spec.until == "hidden", left))?;
    let ok = got.ok && !got.blind;
    Ok(reading(ok, &got.reason, if ok { None } else { Some(!got.blind) }))
}

fn read_enabled(d: &mut dyn Drive, spec: &Spec, timeout: f64) -> R<Reading> {
    let want_enabled = spec.until == "enabled";
    let loc = spec_locator(spec);
    let what = describe_target(spec.locator.as_ref().unwrap_or(&Value::Null));
    let mut refs = RefTable::new(5, false);
    let (node, blind, _near) = check::resolve_one(d, &mut refs, &loc, 0.0);
    if let Some((reason, _)) = blind {
        return Ok(reading(false, &reason, Some(false)));
    }
    let Some(node) = node else { return Ok(reading(false, &format!("{what} is not on this page"), None)) };
    let backend = match node.get("backend_node_id") {
        Some(Value::Int(i)) => *i,
        _ => return Err(Raise::Other { class: "KeyError", message: "'backend_node_id'".to_string() }),
    };
    let state = on_element(d, backend, &pagejs::waits_enabled(), timeout, None, false)?;
    let disabled = matches!(state.get("disabled"), Some(Value::Bool(true)));
    if !want_enabled {
        return Ok(reading(disabled, &format!("{what} is {}", if disabled { "disabled" } else { "enabled" }), if disabled { None } else { Some(true) }));
    }
    if disabled {
        return Ok(reading(false, &format!("{what} is disabled"), Some(true)));
    }
    if matches!(state.get("native"), Some(Value::Bool(false))) {
        // A custom element may keep its own `disabled` on the PAGE's wrapper, which the isolated world cannot see. The page is asked, and its answer can only REFUSE.
        let page = page_disabled(d, backend, timeout);
        let confirmed = matches!(&page, Ok(p) if matches!(p.get("disabled"), Some(Value::Bool(false))));
        if !confirmed {
            return Ok(reading(false, &format!("{what} has no native `disabled` and iris could not confirm the page's own property says it is enabled"), Some(false)));
        }
    }
    Ok(reading(true, &format!("{what} is enabled"), None))
}

fn context_nodes(d: &dyn Drive, loc: &Value, timeout: f64) -> R<(Vec<Value>, bool)> {
    let Some((b, page)) = d.real() else { return Err(Raise::browser("iris has no browser to read")) };
    let snap = crate::ax::snapshot(b, page, timeout).map_err(|e| Raise::browser(e.to_string()))?;
    let mut nodes = vec![];
    let mut work = locators::Work::default();
    for n in &snap.harvested {
        if n.kind != crate::ax::Kind::Landmark {
            continue;
        }
        let row = pydict! {"role" => n.role.as_deref().map_or(Value::Null, vs), "name" => vs(&display_name(&n.name)), "name_digest" => vs(&name_digest(&n.name))};
        let mut und = vec![];
        if !locators::named(std::slice::from_ref(&row), loc, &mut und, None, Some(&mut work)).is_empty() {
            nodes.push(pydict! {"backend_node_id" => n.backend.map_or(Value::Null, Value::Int)});
        }
    }
    Ok((nodes, snap.frames.is_some() && snap.unread.is_empty()))
}

fn paint_reading(d: &mut dyn Drive, what: &str, nodes: &[Value], total: i64, timeout: f64, nth: Option<i64>, listing_complete: bool) -> Reading {
    let cap = crate::consts::READY_MAX_RENDER_CHECKS as usize;
    let asked = &nodes[..nodes.len().min(cap)];
    let stop = d.monotonic() + timeout.max(0.0);
    let mut unread = 0;
    let rd = |met, reason: &str, complete| Reading { met, reason: printable(reason, crate::consts::READY_REASON_LIMIT as usize), complete, matches: Some(total) };
    for node in asked {
        if !matches!(node.get("backend_node_id"), Some(Value::Int(_))) || d.monotonic() > stop {
            unread += 1;
            continue;
        }
        let js = crate::scripts::element_state();
        let backend = match node.get("backend_node_id") {
            Some(Value::Int(i)) => *i,
            _ => 0,
        };
        match on_element(d, backend, &js, timeout, None, false) {
            Ok(state) => {
                if state.get("visible").is_some_and(truthy) {
                    let many = if total < 2 || nth.is_some() { String::new() } else { format!(" ({total} match it)") };
                    return rd(true, &format!("{what} is present and rendered{many}"), None);
                }
            }
            Err(e) if e.is_browser_error() => unread += 1,
            Err(_) => unread += 1,
        }
    }
    if unread > 0 {
        return rd(false, &format!("{what} is on the page and iris could not read whether {unread} of the {} match(es) it asked about paint", asked.len()), Some(false));
    }
    if nth.is_some() {
        return rd(false, &format!("{what} is present but not rendered (the match at that position, of {total})"), Some(listing_complete));
    }
    if (asked.len() as i64) < total {
        return rd(
            false,
            &format!("{what} is present but none of the first {} of {total} match(es) were visible, and iris did not ask about the other {}, so it cannot say none paints", asked.len(), total - asked.len() as i64),
            Some(false),
        );
    }
    rd(false, &format!("{what} is present but not rendered ({total} match(es), none visible)"), Some(listing_complete))
}

fn nodes_of(out: &Value, seen: Option<&Value>, loc: &Value, full: Option<locators::Full>) -> Vec<Value> {
    if out.get("state").and_then(Value::as_str) == Some("located") {
        return vec![out.get("ref").cloned().unwrap_or(Value::Null)];
    }
    let Some(seen) = seen else { return vec![] };
    let rows = |v: Option<&Value>| match v {
        Some(Value::List(l)) => l.clone(),
        _ => vec![],
    };
    let mut und = vec![];
    let mut found = locators::matches(&rows(seen.get("nodes")), loc, full, &mut und, None);
    if let Some(tail @ Value::Dict(_)) = seen.get("tail") {
        found.extend(locators::matches(&rows(tail.get("rows")), loc, full, &mut und, None));
    }
    found
}

/// `presence._read_role`.
#[allow(clippy::too_many_lines)]
fn read_role(d: &mut dyn Drive, spec: &Value, timeout: f64, settle: f64) -> R<Reading> {
    let nth = match spec.get("nth") {
        Some(Value::Int(n)) => Some(*n),
        _ => None,
    };
    let loc = locator(spec.get("role").unwrap_or(&Value::Null), spec.get("name").unwrap_or(&Value::Null), nth, spec.get("name_mode"));
    let what = describe_target(spec);
    let mut scratch = RefTable::new(5, false);
    let mut keep = Value::Dict(vec![]);
    let out = {
        let Some((b, page)) = d.real() else { return Err(Raise::browser("iris has no browser to read")) };
        locators::resolve(b, page, &mut scratch, &loc, observe::DEFAULT_BUDGET, settle, true, false, Some(&mut keep), Some(timeout))
    };
    let seen = keep.get("seen").cloned();
    let surveyed = keep.get("survey").cloned();
    let state = out.get("state").and_then(Value::as_str).unwrap_or("").to_string();
    let rd = |met, reason: &str, complete, matches| Reading { met, reason: printable(reason, crate::consts::READY_REASON_LIMIT as usize), complete, matches };
    let list_len = |v: Option<&Value>| match v {
        Some(Value::List(l)) => l.len(),
        _ => 0,
    };
    let sv = |k: &str| surveyed.as_ref().and_then(|s| s.get(k)).filter(|v| truthy(v));
    let int = |v: Option<&Value>| match v {
        Some(Value::Int(n)) => *n,
        _ => 0,
    };
    if state == "fail:locator" {
        let complete = out.get("complete").is_some_and(truthy);
        let listed = list_len(seen.as_ref().and_then(|s| s.get("nodes")));
        return Ok(rd(
            false,
            &format!("{what} was not found among the {listed} node(s) iris listed{}", if complete { "" } else { ", and that listing was incomplete, so iris cannot say it is absent" }),
            Some(complete),
            Some(0),
        ));
    }
    let full = |token: &str| scratch.lookup(token).1.map(|r| r.name.clone());
    if state == "unverified:ambiguous" && sv("ctx").is_some() {
        let (ctx_nodes, ctx_complete) = context_nodes(d, &loc, timeout)?;
        let mut nodes = nodes_of(&out, seen.as_ref(), &loc, Some(&full));
        nodes.extend(ctx_nodes);
        let total = match int(out.get("matches")) {
            0 => nodes.len() as i64,
            n => n,
        };
        return Ok(paint_reading(d, &what, &nodes, total, timeout, None, ctx_complete));
    }
    if state == "unverified:locator" && sv("ctx").is_some() && sv("found").is_none() && !(sv("und").is_some() && nth.is_some()) {
        // A heading or landmark: present in the tree, with no node in the listing. Find its node and ask whether it paints, as for a control.
        let (mut nodes, complete) = context_nodes(d, &loc, timeout)?;
        let total;
        if let Some(n) = nth {
            if n as usize >= nodes.len() {
                return Ok(rd(
                    false,
                    &format!(
                        "{what}: the page has {} such heading or landmark(s), fewer than that position{}",
                        nodes.len(),
                        if complete { "" } else { ", and part of the page could not be read, so iris cannot say it is absent" }
                    ),
                    Some(complete),
                    Some(nodes.len() as i64),
                ));
            }
            total = nodes.len() as i64;
            nodes = vec![nodes[n as usize].clone()];
        } else {
            total = nodes.len() as i64;
        }
        if nodes.is_empty() {
            return Ok(rd(false, &format!("{what} is in the accessibility tree but iris could not find its node to ask whether it paints"), Some(false), Some(0)));
        }
        return Ok(paint_reading(d, &what, &nodes, total, timeout, nth, complete));
    }
    if state != "located" && state != "unverified:ambiguous" {
        return Ok(rd(
            false,
            &format!("iris could not decide whether {what} is on the page: {}", pyrepr::str_of(out.get("reason").unwrap_or(&Value::Null))),
            Some(false),
            match out.get("matches") {
                Some(Value::Int(n)) => Some(*n),
                _ => None,
            },
        ));
    }
    let nodes = nodes_of(&out, seen.as_ref(), &loc, Some(&full));
    let total = match int(out.get("matches")) {
        0 => nodes.len() as i64,
        n => n,
    };
    Ok(paint_reading(d, &what, &nodes, total, timeout, nth, true))
}

/// `presence._read_text`.
fn read_text(d: &mut dyn Drive, spec: &Value, timeout: f64) -> R<Reading> {
    let what = describe_target(spec);
    let want = spec.get("text").cloned().unwrap_or(Value::Null);
    let deadline = Value::Null;
    let mut ask = Ask::new("text", &deadline);
    ask.expected = Some(&want);
    ask.timeout = timeout;
    let mut scratch = RefTable::new(5, false);
    let got = check::evaluate(d, &mut scratch, &ask, observe::DEFAULT_SETTLE)?;
    let rd = |met, reason: &str, complete| Reading { met, reason: printable(reason, crate::consts::READY_REASON_LIMIT as usize), complete, matches: None };
    if got.blind {
        return Ok(rd(false, &format!("iris could not decide whether {what} is on the page: {}", got.reason), Some(false)));
    }
    if got.ok {
        return Ok(rd(true, &format!("{what} is in the page's painted text"), None));
    }
    Ok(rd(false, &format!("{what} is not in the page's painted text ({} chars read)", pyrepr::str_of(&got.actual)), Some(true)))
}

fn read_presence(d: &mut dyn Drive, spec: &Spec, timeout: f64, left: Option<f64>) -> R<Reading> {
    let target = spec.locator.clone().unwrap_or_else(|| pydict! {"text" => vs(spec.text.as_deref().unwrap_or(""))});
    let settle = settle_for(spec.until == "absent", left);
    // `presence.read` never raises a page error: an unreadable page is unmet with a reason
    let got = {
        let attempt = if target.get("text").is_some() { read_text(d, &target, timeout) } else { read_role(d, &target, timeout, settle) };
        match attempt {
            Ok(r) => r,
            Err(e) => Reading {
                met: false,
                reason: printable(&format!("iris could not evaluate {}: {}: {}", describe_target(&target), e.class(), text::flat(&e.message(), Some(160), false).as_str()), crate::consts::READY_REASON_LIMIT as usize),
                complete: Some(false),
                matches: None,
            },
        }
    };
    let what = describe_target(&target);
    if spec.until == "present" {
        return Ok(reading(got.met, &got.reason, got.complete));
    }
    if got.met {
        return Ok(reading(false, &format!("{what} is still on the page: {}", got.reason), Some(true)));
    }
    let absent = got.complete == Some(true) && got.matches.unwrap_or(0) == 0;
    if absent {
        return Ok(reading(true, &format!("{what} is not on the page ({})", got.reason), None));
    }
    if got.matches.is_some_and(|m| m != 0) {
        return Ok(reading(false, &format!("{what} is still in the page but not rendered (`hidden` waits for that): {}", got.reason), got.complete));
    }
    Ok(reading(false, &got.reason, Some(false)))
}

/// `ritual.current_url(b, timeout)`: the document's own URL, or `None` if it could not be read. Never raises.
pub(crate) fn current_url(d: &mut dyn Drive, timeout: f64) -> Option<String> {
    match d.probe("JSON.stringify(location.href)", timeout, false) {
        Ok(Value::Str(raw)) => match iris_state::json::loads_probe(raw.as_bytes()) {
            Ok(Value::Str(s)) => Some(s),
            _ => None,
        },
        _ => None,
    }
}

fn read_url(d: &mut dyn Drive, spec: &Spec, timeout: f64) -> Reading {
    let Some(href) = current_url(d, timeout) else { return reading(false, "iris could not read the page's url", Some(false)) };
    let want = spec.url.clone().unwrap_or_default();
    let met = if spec.until == "url" { href == want } else { href.starts_with(&want) };
    let verb = if spec.until == "url" {
        if met { "which is" } else { "not" }
    } else if met {
        "which starts with"
    } else {
        "which does not start with"
    };
    reading(met, &format!("the page url is \"{}\", {verb} \"{}\"", policy::redact(&href, SHOW_URL), policy::redact(&want, SHOW_URL)), Some(true))
}

fn read_idle(d: &mut dyn Drive, spec: &Spec, timeout: f64) -> R<Reading> {
    let ready_state = d.probe(pagejs::waits_read_idle(), timeout, false)?;
    let ready_text = match &ready_state {
        Value::Str(s) => s.clone(),
        other => pyrepr::str_of(other),
    };
    if ready_text != "complete" {
        return Ok(reading(false, &format!("the document is still loading (readyState {})", printable(&ready_text, 20)), Some(true)));
    }
    let busy = d.network_in_flight();
    if busy != 0 {
        return Ok(reading(false, &format!("{busy} request(s) are in flight"), Some(true)));
    }
    let Some(quiet) = d.network_idle_for() else { return Ok(reading(false, "iris could not see the network (the domain is off)", Some(false))) };
    let idle_ms = spec.idle_ms.unwrap_or(IDLE_DEFAULT);
    if quiet * 1000.0 >= idle_ms as f64 {
        return Ok(reading(true, &format!("no request has been in flight for {} ms (asked {idle_ms} ms)", (quiet * 1000.0).round() as i64), None));
    }
    Ok(reading(false, &format!("the network has been quiet for {} of the {idle_ms} ms asked", (quiet * 1000.0).round() as i64), Some(true)))
}

/// `waits.read`: ONE reading of the condition. Never raises a page error. `left` is what remains of the wait's deadline, in seconds: it caps the settle watch an absence pays.
pub fn read(d: &mut dyn Drive, spec: &Spec, timeout: f64, left: Option<f64>) -> Reading {
    let until = spec.until.as_str();
    let got = if matches!(until, "visible" | "hidden") {
        read_visibility(d, spec, timeout, left)
    } else if matches!(until, "enabled" | "disabled") {
        read_enabled(d, spec, timeout)
    } else if PRESENCE.contains(&until) {
        read_presence(d, spec, timeout, left)
    } else if URLS.contains(&until) {
        Ok(read_url(d, spec, timeout))
    } else {
        read_idle(d, spec, timeout)
    };
    match got {
        Ok(r) => r,
        Err(e) => reading(false, &format!("iris could not read the page for `{until}`: {}: {}", e.class(), text::flat(&e.message(), Some(160), false).as_str()), Some(false)),
    }
}

/// The seconds a whole document may spend in waits and navigations (`waits.Budget`). A cap on each step is not a cap on the document.
#[derive(Clone, Debug)]
pub struct Budget {
    pub total: f64,
    pub left: f64,
}

impl Budget {
    #[must_use]
    pub fn new(total: f64) -> Budget {
        Budget { total, left: total }
    }

    /// `(timeout, note)`: `timeout` held to what is left of the budget.
    #[must_use]
    pub fn clip(&self, timeout: f64) -> (f64, Option<String>) {
        if timeout <= self.left {
            return (timeout, None);
        }
        let left = self.left.max(0.0);
        (
            left,
            Some(format!(
                "the document's waits and navigations have used {}s of the {}s budget, so this step was held to {left:.3}s instead of {timeout:.3}s",
                pystr::float_repr(round_n(self.total - left, 3)),
                pystr::float_repr(self.total)
            )),
        )
    }

    pub fn spend(&mut self, seconds: f64) {
        self.left = (self.left - seconds.max(0.0)).max(0.0);
    }
}

impl Default for Budget {
    fn default() -> Budget {
        Budget::new(MAX_TOTAL_SECONDS)
    }
}

fn round_n(x: f64, n: i32) -> f64 {
    let k = 10f64.powi(n);
    (x * k).round() / k
}

/// `waits._scrubbed(b, out)`: `out` with every credential value this browser typed taken out of what it prints.
fn scrubbed(d: &dyn Drive, mut out: Value) -> Value {
    let secrets = d.typed_secrets();
    if secrets.is_empty() {
        return out;
    }
    let held: Vec<&str> = secrets.iter().map(String::as_str).collect();
    for key in ["reason", "asked", "url", "final_url"] {
        if let Some(Value::Str(s)) = out.get(key).cloned() {
            out.insert(key, Value::Str(withhold::scrub(&s, &held, false, withhold::SHORT_PASSWORD)));
        }
    }
    out
}

fn finish(d: &dyn Drive, spec: &Spec, state: &str, began: f64, now: f64, polls: i64, timeout: f64, last: &Reading, notes: &[String]) -> Value {
    let elapsed = round_n((now - began).max(0.0), 3);
    let asked = describe(spec);
    let plural = if polls == 1 { "" } else { "s" };
    let mut reason = if state == WAITED {
        format!("{asked} after {elapsed:.3}s ({polls} poll{plural}): {}. A met wait changes no verdict: it does not lift `unverified:unsettled` or any other arm", last.reason)
    } else {
        format!(
            "{asked} did not hold within {}s (waited {elapsed:.3}s, {polls} poll{plural}); the last reading: {}. This is a timeout, not a failure: iris does not say the page is wrong, only that the condition never held in time",
            pystr::float_repr(timeout),
            last.reason
        )
    };
    if !notes.is_empty() {
        reason.push_str(&format!("; {}", notes.join("; ")));
    }
    let mut out = pydict! {
        "state" => vs(state),
        "verb" => vs("wait"),
        "until" => vs(&spec.until),
        "asked" => vs(&asked),
        "elapsed" => Value::Float(elapsed),
        "polls" => Value::Int(polls),
        "timeout_s" => Value::Float(timeout),
        "reason" => vs(&reason),
        "complete" => last.complete.map_or(Value::Null, Value::Bool)
    };
    out = scrubbed(d, out);
    arms::stamp(&mut out);
    out
}

/// `waits.run`: poll `spec` until it holds or its deadline passes. The LAST reading decides: a condition that held once and does not now is unmet. Always reads at least once. Never raises.
/// `not_after` is an absolute `monotonic()` instant the wait may not outlast (a take's wall-clock bound).
pub fn run(d: &mut dyn Drive, spec: &Spec, budget: Option<&mut Budget>, not_after: Option<f64>) -> Value {
    run_napping(d, spec, budget, not_after, None)
}

/// What a wait does between two polls when its caller sleeps for it (`waits.run(..., sleep=)`): a take holds the film rolling and services its spool (`recorder._hold`).
pub type Nap<'a> = dyn FnMut(&mut dyn Drive, f64) -> R<()> + 'a;

/// [`run`] with the caller's own sleep between polls, `None` being the pipe's own read (`_default_sleep`).
pub fn run_napping(d: &mut dyn Drive, spec: &Spec, budget: Option<&mut Budget>, not_after: Option<f64>, mut nap: Option<&mut Nap<'_>>) -> Value {
    let began = d.monotonic();
    let mut notes = spec.notes.clone();
    let mut timeout = spec.timeout;
    if let Some(b) = budget.as_deref() {
        let (t, note) = b.clip(timeout);
        timeout = t;
        notes.extend(note);
    }
    let mut deadline = began + timeout;
    if let Some(cut) = not_after.filter(|c| *c < deadline) {
        deadline = cut;
        notes.push("the take's wall-clock bound cut the wait short".to_string());
    }
    let mut owned = false;
    if spec.until == NETWORK {
        match d.borrow_network() {
            Ok(b) => owned = b,
            Err(e) => {
                let now = d.monotonic();
                let mut out = pydict! {
                    "state" => vs("unverified:dispatch-failed"),
                    "verb" => vs("wait"),
                    "until" => vs(&spec.until),
                    "asked" => vs(&describe(spec)),
                    "elapsed" => Value::Float(round_n((now - began).max(0.0), 3)),
                    "polls" => Value::Int(0),
                    "timeout_s" => Value::Float(timeout),
                    "complete" => Value::Null,
                    "reason" => vs(&format!("iris could not switch the network domain on to watch for idle ({}), so the wait did not start", text::flat(&e.message(), Some(120), false).as_str()))
                };
                out = scrubbed(d, out);
                arms::stamp(&mut out);
                return out;
            }
        }
    }
    let mut polls = 0;
    let mut step = FIRST_POLL;
    let last = loop {
        polls += 1;
        let left = deadline - d.monotonic();
        let r = read(d, spec, ready::poll_timeout(left), Some(left));
        if r.met {
            break r;
        }
        let left = deadline - d.monotonic();
        if left <= 0.0 {
            break r;
        }
        // the wait sleeps in `pump` (a read of the pipe), never a host-side spin; a pipe that is gone sleeps a short while instead
        let napped = match nap.as_deref_mut() {
            Some(nap) => nap(d, step.min(left)),
            None => d.pump(step.min(left), false, false),
        };
        if napped.is_err() {
            d.sleep(step.min(left).min(0.05));
        }
        step = (step * BACKOFF).min(MAX_POLL);
    };
    if owned {
        d.return_network();
    }
    let now = d.monotonic();
    let out = finish(d, spec, if last.met { WAITED } else { TIMEOUT_STATE }, began, now, polls, timeout, &last, &notes);
    if let Some(b) = budget {
        b.spend(match out.get("elapsed") {
            Some(Value::Float(f)) => *f,
            _ => 0.0,
        });
    }
    out
}

/// `time.sleep(seconds)` as a held session's pause makes it: in short steps, and over at once when the call is cancelled (every `Deadline` runs out then).
pub fn hold_for(seconds: f64) {
    let until = iris_cdp::Deadline::after(std::time::Duration::from_secs_f64(if seconds.is_finite() { seconds.clamp(0.0, 3600.0) } else { 0.0 }));
    while !until.expired() {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

/// `flow.DEFAULT_PAUSE` and `flow.MAX_PAUSE`, in seconds.
pub const DEFAULT_PAUSE: f64 = 1.0;
pub const MAX_PAUSE: f64 = 60.0;

/// `iris pause` once the session is live (`cli.cmd_pause`): clamp `seconds`, hold, and answer `paused`. A pause touches no browser: `sleep` is the host's clock. Returns the seconds held
/// (what the session's `log_step("pause", seconds=..., state="paused")` records) and the step.
pub fn pause(seconds: &Value, sleep: impl FnOnce(f64)) -> (f64, Value) {
    let c = numeric::clamped("seconds", seconds, Number::Float(DEFAULT_PAUSE), Number::Float(0.0), Number::Float(MAX_PAUSE), Cast::Float, true);
    let (held, note) = match c {
        Ok(c) => (
            match c.value {
                Number::Float(f) => f,
                Number::Int(n) => n as f64,
            },
            c.note,
        ),
        Err(_) => (DEFAULT_PAUSE, None),
    };
    sleep(held);
    let tail = note.map_or(String::new(), |n| format!("; {n}"));
    (held, crate::act::steps::step_result("paused", Some("pause"), &format!("held for {held:.3}s{tail}"), vec![]))
}

fn bad(verb: &str, state: &str, reason: &str) -> Value {
    let mut out = pydict! {"state" => vs(state), "verb" => vs(verb), "reason" => vs(&printable(reason, REASON_LIMIT)), "elapsed" => Value::Float(0.0), "polls" => Value::Int(0)};
    arms::stamp(&mut out);
    out
}

/// `waits.run_step(b, step, budget, not_after)`: a wait step as a flow holds it, parsed and then run. A step iris cannot read is `unverified:bad-value` and nothing is polled.
pub fn run_step(d: &mut dyn Drive, step: &Value, budget: Option<&mut Budget>, not_after: Option<f64>) -> Value {
    run_step_napping(d, step, budget, not_after, None)
}

/// [`run_step`] with the caller's own sleep between polls (a take's `_hold`).
pub fn run_step_napping(d: &mut dyn Drive, step: &Value, budget: Option<&mut Budget>, not_after: Option<f64>, nap: Option<&mut Nap<'_>>) -> Value {
    match parse(step) {
        Ok(spec) => run_napping(d, &spec, budget, not_after, nap),
        Err(e) => bad("wait", "unverified:bad-value", &format!("iris cannot run this wait step: {e}")),
    }
}

// ---------------------------------------------------------------------------------------------
// navigate.
// ---------------------------------------------------------------------------------------------

pub const NAVIGATED: &str = "navigated";
/// `waits.MALFORMED_STATE`.
pub const MALFORMED_STATE: &str = "refused:url";
/// `waits.UNREAD_STATE`.
pub const UNREAD_STATE: &str = "unverified:unread";
/// `waits.NAVIGATE_TIMEOUT`: the seconds a `navigate` step waits for the document when it names no `timeout`.
pub const NAVIGATE_TIMEOUT: f64 = 30.0;
/// A page read inside a navigate step gets what is left of the step's timeout, held between these.
pub const URL_READ_FLOOR: f64 = 0.25;
pub const URL_READ_CAP: f64 = 2.0;

/// The canonical navigate spec (`waits.parse_navigate(raw, strict=False)`).
#[derive(Clone, Debug, PartialEq)]
pub struct NavSpec {
    pub url: String,
    pub timeout: f64,
    pub notes: Vec<String>,
}

/// `waits.parse_navigate(raw, strict=False)`: the canonical navigate spec for `raw`, or the sentence for what is wrong. Pure. This is the RUNTIME's reading: an out-of-range timeout is clamped and says so.
///
/// # Errors
/// The sentence a `SpecError` carries.
pub fn parse_navigate(raw: &Value) -> Result<NavSpec, String> {
    if !matches!(raw, Value::Dict(_)) {
        return Err(format!("a navigate step must be an object, got {}", pyrepr::type_name(raw)));
    }
    let url = match raw.get("url") {
        None | Some(Value::Null) => return Err("a navigate step needs a `url`".to_string()),
        Some(v) => url_text(v, "navigate url")?,
    };
    let mut notes = Vec::new();
    let (t, note) = match raw.get("timeout") {
        None | Some(Value::Null) => (Number::Float(NAVIGATE_TIMEOUT), None),
        Some(v) => clamp_note("timeout", v, Number::Float(NAVIGATE_TIMEOUT), Number::Float(0.0), Number::Float(MAX_TIMEOUT), Cast::Float),
    };
    notes.extend(note);
    let timeout = match t {
        Number::Float(f) => f,
        Number::Int(n) => n as f64,
    };
    Ok(NavSpec { url, timeout, notes })
}

/// `waits.resolve_target(url, current)`: the url `url` names. A relative one is resolved against `current` (an http(s) page's url). A url that has a scheme is returned as it was written: the
/// policy judges the string the caller GAVE, never one iris rewrote. A scheme-relative (`//host/x`) or backslash form is not resolved here (Chrome would read it as a host on the page's scheme) and so
/// reaches the policy as it is, which has no scheme and refuses it.
#[must_use]
pub fn resolve_target(url: &str, current: &str) -> String {
    use iris_session::chromeurl::scheme_of;
    if scheme_of(url).is_some() {
        return url.to_string();
    }
    let eff = url.trim_matches(pystr::is_space);
    if eff.starts_with("//") || eff.starts_with('\\') || eff.contains('\\') || !scheme_of(current).is_some_and(|s| policy::WEB.contains(&s.as_str())) {
        return url.to_string();
    }
    // Python's `urljoin` raises `ValueError` for a url with an unclosed IPv6 bracket after a scheme `chromeurl` does not read; the Rust returns the url as written, which the policy then refuses
    crate::pyurl::urljoin(current, eff).unwrap_or_else(|_| url.to_string())
}

/// `waits.malformed_url(url)`: why an absolute http(s) `url` is not one Chrome reads as the caller wrote it, else `None`. `http:evil.example` has no `//`: `Page.navigate` has no base, so Chrome parses it as
/// `http://evil.example/`, and every check iris makes of where the document ended had nothing to compare. A backslash is read as a slash, a space or control character is re-encoded or dropped, and an empty host is
/// repaired: each is a spelling where the page Chrome opens is not the page the string names.
#[must_use]
pub fn malformed_url(url: &str) -> Option<&'static str> {
    use iris_session::chromeurl::scheme_of;
    if !scheme_of(url).is_some_and(|s| policy::WEB.contains(&s.as_str())) {
        return None;
    }
    if url.chars().any(|c| pystr::is_space(c) || u32::from(c) < 0x20 || u32::from(c) == 0x7F) {
        return Some("the url carries a space or control character (write it percent-encoded)");
    }
    if url.contains('\\') {
        return Some("the url carries a backslash, which Chrome reads as a slash");
    }
    let lower = url.to_ascii_lowercase();
    let after_scheme = if let Some(r) = lower.strip_prefix("https://") {
        Some(url.len() - r.len())
    } else {
        lower.strip_prefix("http://").map(|r| url.len() - r.len())
    };
    let Some(at) = after_scheme else { return Some("the url has no `//` after the scheme, so Chrome would read it as another host than the text names") };
    let rest = &url[at..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = if let Some(b) = authority.strip_prefix('[') { b.split(']').next().unwrap_or("") } else { authority.split(':').next().unwrap_or("") };
    if host.is_empty() {
        return Some("the url has no host");
    }
    None
}

/// `waits._read_bound(deadline)`: the timeout of one page read inside a navigate step: what is left, held in [floor, cap].
fn read_bound(d: &mut dyn Drive, deadline: f64) -> f64 {
    URL_READ_FLOOR.max(URL_READ_CAP.min(deadline - d.monotonic()))
}

fn step_dict(state: &str, url: &str, final_url: Option<&str>, moved: Value, elapsed: f64, reason: &str, limit: usize) -> Value {
    pydict! {
        "state" => vs(state), "verb" => vs("navigate"), "url" => vs(url), "final_url" => final_url.map_or(Value::Null, vs), "moved" => moved,
        "elapsed" => Value::Float(elapsed), "polls" => Value::Int(0), "reason" => vs(&printable(reason, limit))
    }
}

/// `waits.navigate_step(b, refs, step, budget, not_after, extra, allow_schemes)`: a navigate step: policy first, then the navigation, then where it ended. Never raises.
///
/// `refused:scheme` and `refused:url` (nothing navigated: a scheme the policy refuses; an http(s) url Chrome would read as another page than the text names), `unverified:no-document` (a download or a 204:
/// Chrome made no document), `unverified:wait-timeout` (the document never finished loading inside the step's own `timeout`), `unverified:elsewhere` (it ended on another origin than the one asked for: a
/// blackholed host's or a refused connection's error page, a document with no host, a redirect away), `unverified:unread` (the page's url could not be read, so where it ended is unknown) or `navigated`.
/// A `{{token}}` in the url is `unverified:bad-value` (the step cannot be read). EVERY page read here is bounded by the step's own timeout ([`read_bound`]), never a probe's default 15 s. `allow_schemes` is
/// the caller's list of schemes beyond the web; `None` reads `IRIS_ALLOW_SCHEMES` as `policy.allowed_for(None)` does.
pub fn navigate_step(d: &mut dyn Drive, refs: Option<&mut RefTable>, step: &Value, budget: Option<&mut Budget>, not_after: Option<f64>, allow_schemes: Option<&[String]>) -> Value {
    let spec = match parse_navigate(step) {
        Ok(s) => s,
        Err(e) => return bad("navigate", "unverified:bad-value", &format!("iris cannot run this navigate step: {e}")),
    };
    let began = d.monotonic();
    let asked = spec.url.clone();
    let mut timeout = spec.timeout;
    let mut notes = spec.notes.clone();
    if let Some(b) = budget.as_deref() {
        let (t, note) = b.clip(timeout);
        timeout = t;
        notes.extend(note);
    }
    if let Some(cut) = not_after {
        timeout = timeout.min((cut - d.monotonic()).max(0.0));
    }
    let deadline = began + timeout;
    let sealed = |d: &dyn Drive, mut out: Value| {
        out = scrubbed(d, out);
        arms::stamp(&mut out);
        out
    };
    // THE PAGE IS ASKED ONLY FOR A RELATIVE URL: an absolute one needs no base, so a refused scheme never touches the browser at all.
    let relative = iris_session::chromeurl::scheme_of(&asked).is_none();
    let current = if relative {
        let bound = read_bound(d, deadline);
        current_url(d, bound)
    } else {
        None
    };
    if relative && current.is_none() {
        let elapsed = round_n(d.monotonic() - began, 3);
        let shown = policy::redact(&asked, SHOW_URL);
        let reason = format!("iris could not read the url of the page it is on, so it cannot resolve the relative url {shown}; nothing was navigated");
        return sealed(d, step_dict(UNREAD_STATE, &shown, None, Value::Null, elapsed, &reason, REASON_LIMIT));
    }
    let target = resolve_target(&asked, current.as_deref().unwrap_or(""));
    let allowed: Vec<String> = match allow_schemes {
        Some(a) => a.to_vec(),
        None => policy::allowed_for(&[], std::env::var(policy::ENV).ok().as_deref()),
    };
    if let Some(refusal) = policy::check_target(&target, &allowed) {
        let reason = format!("{}; nothing was navigated", refusal.reason);
        return sealed(d, step_dict(policy::STATE, &refusal.url, None, Value::Null, 0.0, &reason, REASON_LIMIT));
    }
    if let Some(why) = malformed_url(&target) {
        let reason = format!("{MALFORMED_STATE}: {why}; write an absolute url like http://host/path; nothing was navigated");
        return sealed(d, step_dict(MALFORMED_STATE, &policy::redact(&target, SHOW_URL), None, Value::Null, 0.0, &reason, REASON_LIMIT));
    }
    let shown = policy::redact(&target, SHOW_URL);
    if timeout < 0.25 {
        let reason = format!("no time was left to navigate to {shown} (the document's wait budget or the take's bound), so nothing was navigated");
        return sealed(d, step_dict(TIMEOUT_STATE, &shown, None, Value::Null, 0.0, &reason, REASON_LIMIT));
    }
    let (mut state, mut why, mut final_url, mut moved, mut error_text): (&str, Option<String>, Option<String>, Value, Option<String>) = (NAVIGATED, None, None, Value::Null, None);
    let left = URL_READ_FLOOR.max(deadline - d.monotonic());
    match d.navigate(&target, left) {
        Ok(net) => error_text = net,
        Err(NavFail::NoDocument(reason)) => {
            state = "unverified:no-document";
            why = Some(reason);
        }
        Err(NavFail::LoadTimeout(message)) => {
            state = TIMEOUT_STATE;
            // THE TYPED CREDENTIALS COME OUT BEFORE THE 200-CHARACTER CUT, not only after it (the Python scrubs the finished step only): the message names the first request still in flight,
            // a url the page built from what a login typed, and a cut through the middle of the password leaves a part of it that no later whole-form scrub can match
            let secrets = d.typed_secrets();
            let held: Vec<&str> = secrets.iter().map(String::as_str).collect();
            let message = if held.is_empty() { message } else { withhold::scrub(&message, &held, false, withhold::SHORT_PASSWORD) };
            why = Some(format!("the document never finished loading within {}s: {}", pystr::float_repr(timeout), text::flat(&message, Some(200), false).as_str()));
        }
        Err(NavFail::Browser(message)) => {
            state = "unverified:dispatch-failed";
            why = Some(format!("the browser did not take the navigation: {}", text::flat(&message, Some(200), false).as_str()));
        }
    }
    // A NAVIGATION STARTS A NEW REF GENERATION (RefTable's own promise): the nodes a ref named belong to a document that is gone, or may be, and an old ref must read stale and never act on whatever now sits where it was.
    if let Some(r) = refs {
        r.new_generation();
    }
    if state == NAVIGATED {
        let bound = read_bound(d, deadline);
        final_url = current_url(d, bound);
        match &final_url {
            None => {
                // THE DESTINATION IS UNKNOWN, which is not "arrived": `navigated` is an OK state a flow reads as done, and a step that cannot say where it ended must not be one (invariant 1).
                state = UNREAD_STATE;
                why = Some("iris could not read the url the document ended on, so it cannot say it is the one asked for".to_string());
            }
            Some(fin) => {
                if let Some(e) = crate::moved::ended_elsewhere(&target, fin) {
                    state = "unverified:elsewhere";
                    let net = error_text.as_deref().filter(|n| !n.is_empty()).map_or(String::new(), |n| format!(" (Chrome reported {})", text::flat(n, Some(80), false).as_str()));
                    why = Some(format!(
                        "the document ended on {}, not {shown}: another origin than the one asked for ({}, not {}){net}; a host the session's resolver rules do not resolve ends on an error page, so a third-party host needs `--allow-host` when the session is opened",
                        policy::redact(fin, SHOW_URL),
                        printable(&e.ended, 120),
                        printable(&e.asked, 120)
                    ));
                } else if let Some(m) = crate::moved::moved_between(&target, fin) {
                    let seen = crate::moved::Moved { asked: policy::redact(&m.asked, SHOW_URL), ended: policy::redact(&m.ended, SHOW_URL) };
                    why = Some(crate::moved::moved_note_unjudged(&seen));
                    moved = pydict! {"asked" => vs(&seen.asked), "ended" => vs(&seen.ended)};
                }
            }
        }
    }
    let now = d.monotonic();
    let elapsed = round_n(now - began, 3);
    if let Some(b) = budget {
        b.spend(elapsed);
    }
    let mut reason = if state == NAVIGATED {
        format!("navigated to {} in {elapsed:.3}s", policy::redact(final_url.as_deref().unwrap_or(&target), SHOW_URL))
    } else {
        format!("navigating to {shown}: {}", why.clone().unwrap_or_default())
    };
    if state == NAVIGATED {
        if let Some(w) = &why {
            reason.push_str(&format!("; {w}"));
        }
    }
    if !notes.is_empty() {
        reason.push_str(&format!("; {}", notes.join("; ")));
    }
    let final_shown = final_url.as_deref().map(|f| policy::redact(f, SHOW_URL));
    sealed(d, step_dict(state, &shown, final_shown.as_deref(), moved, elapsed, &reason, REASON_LIMIT + 200))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(items: Vec<(&str, Value)>) -> Value {
        Value::Dict(items.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
    }

    /// A driver that only navigates: its navigation times out with the message it was given, and it holds the credentials a login typed.
    struct Hung {
        now: f64,
        message: String,
        secrets: Vec<String>,
    }

    impl Drive for Hung {
        fn call(&mut self, _m: &str, _p: Option<Value>, _t: Option<f64>, _kw: &[(&str, Value)]) -> R<Value> {
            Ok(Value::Null)
        }
        fn probe(&mut self, _e: &str, _t: f64, _main: bool) -> R<Value> {
            Ok(Value::Null)
        }
        fn resolve_node(&mut self, _b: i64, _t: f64, _main: bool) -> R<Value> {
            Ok(Value::Null)
        }
        fn pump(&mut self, seconds: f64, _stop: bool, _buffer: bool) -> R<()> {
            self.now += seconds;
            Ok(())
        }
        fn binding_calls(&mut self, _n: &str) -> Vec<String> {
            vec![]
        }
        fn held_input(&self) -> Option<Value> {
            None
        }
        fn set_held_input(&mut self, _r: Option<Value>) {}
        fn target_id(&self) -> Option<String> {
            None
        }
        fn pending_dialog(&self) -> Option<Value> {
            None
        }
        fn monotonic(&mut self) -> f64 {
            self.now
        }
        fn time(&mut self) -> f64 {
            self.now
        }
        fn sleep(&mut self, seconds: f64) {
            self.now += seconds;
        }
        fn urandom(&mut self, n: usize) -> Vec<u8> {
            vec![0; n]
        }
        fn typed_secrets(&self) -> Vec<String> {
            self.secrets.clone()
        }
        fn navigate(&mut self, _url: &str, _timeout: f64) -> Result<Option<String>, NavFail> {
            Err(NavFail::LoadTimeout(self.message.clone()))
        }
    }

    const PW: &str = "canary-pw-9Zq!x<&>";

    /// Every spelling a URL or a page can give the password: raw, percent-encoded, JSON-escaped, HTML-escaped.
    fn spellings() -> Vec<String> {
        let pct: String = PW.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect();
        vec![PW.to_string(), pct, PW.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")]
    }

    fn hung_reason(pending: &str, secrets: Vec<String>) -> String {
        let note = format!("; 1 request(s) were still in flight when iris gave up, from 127.0.0.1:9 (first: {pending})");
        let mut d = Hung { now: 0.0, message: format!("page did not reach readyState 'complete' within 30.0s{note}"), secrets };
        let out = navigate_step(&mut d, None, &d_step(), None, None, Some(&[]));
        assert_eq!(out.get("state").and_then(Value::as_str), Some(TIMEOUT_STATE), "{out:?}");
        out.get("reason").and_then(Value::as_str).unwrap().to_string()
    }

    fn d_step() -> Value {
        d(vec![("url", vs("http://127.0.0.1:9/app")), ("timeout", Value::Int(30))])
    }

    #[test]
    fn a_typed_credential_in_the_pending_url_of_a_load_timeout_is_scrubbed_in_every_form_as_the_pythons_scrubbed_does() {
        for (n, form) in spellings().iter().enumerate() {
            let reason = hung_reason(&format!("http://127.0.0.1:9/cb?pw={form}"), vec![PW.to_string()]);
            for f in spellings() {
                assert!(!reason.contains(&f), "form {n}: the password leaked in the load-timeout reason: {reason}");
            }
            assert!(reason.contains("were still in flight"), "the clause is still said: {reason}");
        }
        // a session that typed nothing keeps the url as Chrome gave it
        let plain = hung_reason("http://127.0.0.1:9/cb?pw=hunter2", vec![]);
        assert!(plain.contains("(first: http://127.0.0.1:9/cb?pw=hunter2"), "{plain}");
    }

    #[test]
    fn a_credential_cut_in_half_by_the_reasons_200_character_bound_leaks_no_part_of_itself() {
        let mut worst = String::new();
        for pad in 0..60 {
            let reason = hung_reason(&format!("http://127.0.0.1:9/{}?pw={}", "a".repeat(pad), PW), vec![PW.to_string()]);
            // any run of the password (four characters or more) surviving the cut is a leak
            for start in 0..PW.len() {
                for end in (start + 4)..=PW.len() {
                    if reason.contains(&PW[start..end]) && end - start > worst.len() {
                        worst = PW[start..end].to_string();
                    }
                }
            }
        }
        assert_eq!(worst, "", "a part of the typed password survives in a load-timeout reason");
    }

    #[test]
    fn a_spec_is_read_the_way_the_runtime_reads_it_and_a_number_out_of_range_is_clamped_and_said() {
        let s = parse(&d(vec![("until", vs("network-idle")), ("idle_ms", Value::Int(9)), ("timeout", Value::Int(500))])).unwrap();
        assert_eq!((s.idle_ms, s.timeout), (Some(50), 120.0));
        assert_eq!(s.notes.len(), 2, "{:?}", s.notes);
        let s = parse(&d(vec![("until", vs("url-prefix")), ("url", vs("http://x/a"))])).unwrap();
        assert_eq!((s.timeout, s.notes.len()), (5.0, 0));
        let s = parse(&d(vec![("until", vs("absent")), ("text", vs("Loading"))])).unwrap();
        assert_eq!(s.text.as_deref(), Some("Loading"));
    }

    #[test]
    fn a_step_iris_cannot_read_is_refused_by_what_is_wrong_with_it() {
        let err = |v: Value| parse(&v).unwrap_err();
        assert!(err(vs("x")).starts_with("a wait step must be an object"));
        assert!(err(d(vec![("until", vs("soon"))])).starts_with("a wait needs `until`, one of visible, hidden"));
        assert_eq!(err(d(vec![("until", vs("visible"))])), "`until: visible` needs a `locator` {role, name[, nth]}");
        assert_eq!(err(d(vec![("until", vs("absent")), ("text", vs("x")), ("locator", d(vec![("role", vs("button")), ("name", vs("Go"))]))])), "name a locator OR a text, not both");
        assert!(err(d(vec![("until", vs("url")), ("url", vs("http://x/{{pass}}"))])).contains("{{...}} token"));
        assert!(err(d(vec![("until", vs("url")), ("url", vs(" "))])).ends_with("is empty"));
        assert_eq!(err(d(vec![("until", vs("url")), ("url", vs("http://x/")), ("idle_ms", Value::Int(100))])), "`idle_ms` does not belong to `until: url`");
        assert!(err(d(vec![("until", vs("present")), ("locator", d(vec![("role", vs("button")), ("name", vs("{{pass}}"))]))])).contains("sign-in placeholder"));
    }

    #[test]
    fn the_settle_watch_is_paid_only_by_an_absence_and_held_to_what_is_left() {
        assert_eq!(settle_for(false, Some(5.0)), 0.0);
        assert_eq!(settle_for(true, None), ABSENCE_SETTLE);
        assert_eq!(settle_for(true, Some(0.4)), 0.4);
        assert_eq!(settle_for(true, Some(-1.0)), 0.0);
        assert_eq!(settle_for(true, Some(f64::NAN)), 0.0);
        assert_eq!(settle_for(true, Some(30.0)), ABSENCE_SETTLE);
    }

    #[test]
    fn a_pause_is_clamped_held_and_answered() {
        let mut slept = vec![];
        let (held, res) = pause(&Value::Float(0.25), |s| slept.push(s));
        assert_eq!((held, slept.clone()), (0.25, vec![0.25]));
        assert_eq!(res.get("state").and_then(Value::as_str), Some("paused"));
        assert_eq!(res.get("reason").and_then(Value::as_str), Some("held for 0.250s"));
        let (held, res) = pause(&Value::Float(900.0), |s| slept.push(s));
        assert_eq!(held, 60.0);
        assert!(res.get("reason").and_then(Value::as_str).unwrap().starts_with("held for 60.000s; "), "{res:?}");
        let (held, _) = pause(&Value::Null, |_| {});
        assert_eq!(held, 1.0, "no seconds is the default");
    }

    #[test]
    fn a_budget_clips_a_step_to_what_is_left_and_says_so() {
        let mut b = Budget::new(10.0);
        assert_eq!(b.clip(4.0), (4.0, None));
        b.spend(8.5);
        let (t, note) = b.clip(4.0);
        assert_eq!(t, 1.5);
        assert!(note.unwrap().contains("have used 8.5s of the 10.0s budget"));
    }

    #[test]
    fn a_description_names_the_condition_in_the_callers_words() {
        let s = parse(&d(vec![("until", vs("visible")), ("locator", d(vec![("role", vs("button")), ("name", vs("Save")), ("nth", Value::Int(1))]))])).unwrap();
        assert_eq!(describe(&s), "button \"Save\" (nth=1) is visible");
        let s = parse(&d(vec![("until", vs("url")), ("url", vs("http://u:p@h/x"))])).unwrap();
        assert!(describe(&s).starts_with("the page url is \"http://"), "{}", describe(&s));
        assert!(!describe(&s).contains("u:p@"), "user information is masked");
    }

    #[test]
    fn a_navigate_step_is_read_and_its_url_is_resolved_and_judged_as_the_python_does() {
        let spec = parse_navigate(&d(vec![("url", vs("/orders/42")), ("timeout", Value::Int(500))])).unwrap();
        assert_eq!((spec.url.as_str(), spec.timeout, spec.notes.len()), ("/orders/42", 120.0, 1));
        assert_eq!(parse_navigate(&d(vec![("url", vs("/x"))])).unwrap().timeout, NAVIGATE_TIMEOUT);
        assert_eq!(parse_navigate(&d(vec![])).unwrap_err(), "a navigate step needs a `url`");
        assert!(parse_navigate(&d(vec![("url", vs("http://x/{{pass}}"))])).unwrap_err().contains("{{...}} token"));
        assert!(parse_navigate(&vs("x")).unwrap_err().starts_with("a navigate step must be an object"));
        assert_eq!(resolve_target("/d", "http://h:1/a/b"), "http://h:1/d");
        assert_eq!(resolve_target("//evil/x", "http://h/"), "//evil/x", "a scheme-relative url is judged as written");
        assert_eq!(resolve_target("x", "data:text/html,y"), "x", "no base on a page that is not a web page");
        assert_eq!(resolve_target("file:///etc/hosts", "http://h/"), "file:///etc/hosts");
        assert!(malformed_url("http:evil.example").unwrap().contains("no `//`"));
        assert!(malformed_url("http://h\\x").unwrap().contains("backslash"));
        assert!(malformed_url("http://a b/").unwrap().contains("space"));
        assert_eq!(malformed_url("http:///x"), Some("the url has no host"));
        assert_eq!(malformed_url("http://[::1]:80/x"), None);
        assert_eq!(malformed_url("file:///x"), None, "only a web scheme is judged here");
    }
}
