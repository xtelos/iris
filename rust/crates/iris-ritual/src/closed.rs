//! Closed shadow roots, found through CDP and handed to a probe (`iris/cdpdom.py`, P8-28 as far as the settle digest needs them).
//!
//! `el.shadowRoot` is `null` for a closed root, which page script cannot reach and CDP can: [`discover`] reads the page with `DOM.getDocument`
//! (`pierce`), resolves each closed root to a remote object in iris's own world, and [`evaluate_with`] runs a probe with them as the arguments
//! of a function that declares `irisClosedList`. THE DOM AGENT IS LEFT OFF: `DOM.getDocument` switches it on and an agent that is on reports
//! every later mutation into the capped shared log, so `DOM.disable` is sent on every path out of [`discover`] and a refused disable never
//! replaces the answer it was cleaning up after.
//!
//! A [`Watch`] keeps the roots across the polls of one settle watch and rediscovers only when it could matter: when the top document's element
//! count moved, or when `max(4 x the last discovery's cost, REDISCOVER_FLOOR)` seconds have passed.

use std::time::{Duration, Instant};

use iris_cdp::{codec, Browser, CdpError, Deadline, Page};
use iris_verdict::Value;

use crate::consts;
use crate::scripts;

fn secs(s: f64) -> Deadline {
    Deadline::after(Duration::from_secs_f64(s.max(0.0)))
}

/// `Browser.probe` in the top frame's world with the Python's one budget for the whole call (the world, then the evaluate: never under 50 ms).
///
/// # Errors
/// Whatever the browser answered: a timeout, a refusal, a probe that threw, a world that cannot be had.
pub fn probe_top(b: &Browser, page: &Page, expression: &str, timeout: f64) -> Result<Value, CdpError> {
    let end = Instant::now() + Duration::from_secs_f64(timeout.max(0.0));
    let left = || Deadline::after(end.saturating_duration_since(Instant::now()).max(Duration::from_millis(50)));
    let frame = b.top_frame(&page.session, left())?;
    let world = b.world(&page.session, &frame, left())?;
    b.probe_with(&world, expression, false, left())
}

/// What discovery found: the roots it could read and how many it could not (`cdpdom.ClosedRoots`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ClosedRoots {
    /// The number of closed roots in the top document, or `None` when discovery itself failed (then `blind` is the reason).
    pub found: Option<usize>,
    pub object_ids: Vec<String>,
    pub unread: usize,
    pub blind: Option<String>,
    pub why: Option<String>,
    /// `ClosedRoots.in_frames`: how many closed roots sit inside a FRAME's document (never entered: iris's world in a frame is not handed the closed list). Zero when discovery
    /// failed or the answer named none.
    pub in_frames: usize,
}

impl ClosedRoots {
    /// Every root there is was read: the one test a caller needs before it lets a page be judged.
    #[must_use]
    pub fn readable(&self) -> bool {
        self.blind.is_none() && self.unread == 0
    }

    /// `ClosedRoots.mark_unreadable`: every resolved root is unusable now (the probe threw, the document moved on).
    pub fn mark_unreadable(&mut self, why: &str) {
        self.unread += self.object_ids.len();
        self.object_ids.clear();
        if self.why.is_none() {
            self.why = Some(why.to_string());
        }
    }

    /// `ClosedRoots.summary`: the `closed` mapping a reading carries to `judge`: counts and reasons, no object ids.
    #[must_use]
    pub fn summary(&self) -> Value {
        Value::Dict(vec![
            ("found".into(), self.found.map_or(Value::Null, |n| Value::Int(n as i64))),
            ("read".into(), Value::Int(self.object_ids.len() as i64)),
            ("unread".into(), Value::Int(self.unread as i64)),
            ("blind".into(), self.blind.clone().map_or(Value::Null, Value::Str)),
            ("why".into(), self.why.clone().map_or(Value::Null, Value::Str)),
        ])
    }

    /// Free the remote objects. Never fails: a dead page has already freed them.
    pub fn release(&mut self, b: &Browser, page: &Page) {
        if self.object_ids.is_empty() {
            return;
        }
        let _ = b.call(Some(&page.session), "Runtime.releaseObjectGroup", codec::dict(vec![("objectGroup", Value::Str(consts::CLOSED_ROOTS_GROUP.to_string()))]), secs(consts::RESOLVE_TIMEOUT));
        self.object_ids.clear();
    }
}

/// `cdpdom.clause(summary)`: the sentence for a page whose closed roots could not all be read, or "" when they all were.
#[must_use]
pub fn clause(summary: Option<&Value>) -> String {
    let Some(s) = summary.filter(|s| crate::ax::truthy(Some(s))) else { return String::new() };
    if let Some(blind) = s.get("blind").filter(|b| crate::ax::truthy(Some(b))) {
        return format!("iris could not tell whether the page holds closed shadow roots ({})", iris_script::pyrepr::str_of(blind));
    }
    let n = crate::readings::count(s.get("unread"));
    if n != 0 {
        let why = match s.get("why") {
            Some(w) if crate::ax::truthy(Some(w)) => format!(" ({})", iris_script::pyrepr::str_of(w)),
            _ => String::new(),
        };
        return format!("holds {n} closed shadow root(s) iris could not read{why}");
    }
    String::new()
}

pub(crate) fn first_line(why: &str) -> String {
    why.lines().next().unwrap_or("").chars().take(160).collect()
}

fn blind(why: String) -> ClosedRoots {
    ClosedRoots { found: None, blind: Some(why), ..ClosedRoots::default() }
}

/// `cdpdom._closed_backend_ids`: the backend ids of every closed shadow root under `root`, outside frames, in document order.
fn closed_backend_ids(root: &Value) -> Vec<Option<i64>> {
    let mut found = Vec::new();
    let mut stack: Vec<&Value> = vec![root];
    while let Some(node) = stack.pop() {
        let Value::Dict(_) = node else { continue };
        let mut order: Vec<&Value> = Vec::new();
        if let Some(Value::List(subs)) = node.get("shadowRoots") {
            for sub in subs {
                match sub.get("shadowRootType").and_then(Value::as_str) {
                    Some("closed") => {
                        found.push(match sub.get("backendNodeId") {
                            Some(Value::Int(n)) => Some(*n),
                            _ => None,
                        });
                        order.push(sub);
                    }
                    Some("open") => order.push(sub),
                    _ => {}
                }
            }
        }
        if let Some(Value::List(children)) = node.get("children") {
            order.extend(children.iter());
        }
        stack.extend(order.into_iter().rev());
    }
    found
}

/// `cdpdom._closed_in_frames`: how many closed shadow roots sit inside a FRAME's document under `root` (a `contentDocument`, at any depth). `closed_backend_ids` stops at a frame;
/// this is the other half. Open and closed roots are entered, user-agent roots are not, and the walk is iterative.
fn closed_in_frames(root: &Value) -> usize {
    let mut count = 0;
    let mut stack: Vec<(&Value, bool)> = vec![(root, false)];
    while let Some((node, inside)) = stack.pop() {
        let Value::Dict(_) = node else { continue };
        if let Some(Value::List(subs)) = node.get("shadowRoots") {
            for sub in subs {
                let kind = if matches!(sub, Value::Dict(_)) { sub.get("shadowRootType").and_then(Value::as_str) } else { None };
                if kind == Some("closed") && inside {
                    count += 1;
                }
                if matches!(kind, Some("closed" | "open")) {
                    stack.push((sub, inside));
                }
            }
        }
        if let Some(Value::List(children)) = node.get("children") {
            for child in children {
                stack.push((child, inside));
            }
        }
        if let Some(content @ Value::Dict(_)) = node.get("contentDocument") {
            stack.push((content, true));
        }
    }
    count
}

/// Find and resolve the closed shadow roots of the page's top document. The DOM agent is switched off again before this returns.
pub fn discover(b: &Browser, page: &Page) -> ClosedRoots {
    let out = discover_inner(b, page);
    let _ = b.call(Some(&page.session), "DOM.disable", codec::dict(vec![]), secs(consts::RESOLVE_TIMEOUT));
    out
}

fn discover_inner(b: &Browser, page: &Page) -> ClosedRoots {
    match probe_top(b, page, &scripts::pierce_count(consts::NODE_LIMIT), consts::DISCOVER_TIMEOUT) {
        Ok(Value::Int(n)) if n > consts::NODE_LIMIT => {
            return blind(format!("the page has more than {} elements (counting open shadow roots and frames), more than iris pierces in one read", consts::NODE_LIMIT));
        }
        Ok(_) => {}
        Err(e) => return blind(format!("iris could not count the page's elements before piercing it: {}", first_line(&e.to_string()))),
    }
    let tree = match b.call(Some(&page.session), "DOM.getDocument", codec::dict(vec![("depth", Value::Int(-1)), ("pierce", Value::Bool(true))]), secs(consts::DISCOVER_TIMEOUT)) {
        Ok(t) => t,
        Err(e) => return blind(format!("DOM.getDocument failed: {}", first_line(&e.to_string()))),
    };
    let ids = tree.get("root").map(closed_backend_ids).unwrap_or_default();
    let mut out = ClosedRoots { found: Some(ids.len()), in_frames: tree.get("root").map_or(0, closed_in_frames), ..ClosedRoots::default() };
    let (mut failures, mut why): (i64, Option<String>) = (0, None);
    let world = b.top_frame(&page.session, secs(consts::RESOLVE_TIMEOUT)).and_then(|f| b.world(&page.session, &f, secs(consts::RESOLVE_TIMEOUT)));
    for (i, backend) in ids.iter().enumerate() {
        if i as i64 >= consts::ROOT_LIMIT || failures >= consts::GIVE_UP_AFTER {
            out.unread += ids.len() - i;
            if i as i64 >= consts::ROOT_LIMIT {
                why = why.or_else(|| Some(format!("more than {} closed roots on the page", consts::ROOT_LIMIT)));
            }
            break;
        }
        let resolved = world.as_ref().map_err(Clone::clone).and_then(|w| {
            let mut pairs = vec![("backendNodeId", backend.map_or(Value::Null, Value::Int)), ("objectGroup", Value::Str(consts::CLOSED_ROOTS_GROUP.to_string()))];
            pairs.push(("executionContextId", Value::Int(w.context_id())));
            b.call(Some(&page.session), "DOM.resolveNode", codec::dict(pairs), secs(consts::RESOLVE_TIMEOUT))
        });
        match resolved {
            Err(e) => {
                failures += 1;
                out.unread += 1;
                why = why.or_else(|| Some(format!("DOM.resolveNode failed: {}", first_line(&e.to_string()))));
            }
            Ok(res) => match res.get("object").and_then(|o| o.get("objectId")).and_then(Value::as_str).filter(|s| !s.is_empty()) {
                None => {
                    failures += 1;
                    out.unread += 1;
                    why = why.or_else(|| Some("DOM.resolveNode returned no object".to_string()));
                }
                Some(id) => {
                    failures = 0;
                    out.object_ids.push(id.to_string());
                }
            },
        }
    }
    out.why = why;
    out
}

/// `cdpdom.evaluate_with`: `expression` with the resolved closed roots in scope as `irisClosedList`. With no root to hand in it is a plain probe.
///
/// # Errors
/// As [`probe_top`]; a probe that threw is [`CdpError::Threw`].
pub fn evaluate_with(b: &Browser, page: &Page, expression: &str, closed: Option<&ClosedRoots>, timeout: f64) -> Result<Value, CdpError> {
    let Some(closed) = closed.filter(|c| !c.object_ids.is_empty()) else { return probe_top(b, page, expression, timeout) };
    let params = codec::dict(vec![
        ("objectId", Value::Str(closed.object_ids[0].clone())),
        ("functionDeclaration", Value::Str(scripts::closed_evaluate_declaration(expression))),
        ("arguments", Value::List(closed.object_ids.iter().map(|o| codec::dict(vec![("objectId", Value::Str(o.clone()))])).collect())),
        ("returnByValue", Value::Bool(true)),
    ]);
    let mut res = b.call(Some(&page.session), "Runtime.callFunctionOn", params, secs(timeout))?;
    if let Some(details) = res.get("exceptionDetails") {
        let text = details.get("exception").and_then(|e| e.get("description")).and_then(Value::as_str).or_else(|| details.get("text").and_then(Value::as_str)).unwrap_or("(no text)");
        return Err(CdpError::Threw(iris_verdict::text::printable(text, Some(300)).into_string()));
    }
    Ok(res.remove("result").and_then(|mut r| r.remove("value")).unwrap_or(Value::Null))
}

/// Closed roots kept across the polls of one settle watch (`cdpdom.Watch`).
#[derive(Default)]
pub struct Watch {
    pub closed: Option<ClosedRoots>,
    at: Option<Instant>,
    cost: f64,
    count: Option<i64>,
}

impl Watch {
    fn top_count(b: &Browser, page: &Page) -> Option<i64> {
        match probe_top(b, page, scripts::TOP_ELEMENT_COUNT, consts::RESOLVE_TIMEOUT) {
            Ok(Value::Int(n)) => Some(n),
            _ => None,
        }
    }

    fn current(&mut self, b: &Browser, page: &Page, force: bool) {
        let now = Instant::now();
        let mut stale = self.closed.is_none() || force || self.at.is_none_or(|at| now.duration_since(at).as_secs_f64() >= (4.0 * self.cost).max(consts::REDISCOVER_FLOOR));
        if !stale {
            let count = Self::top_count(b, page);
            stale = count.is_none() || count != self.count;
        }
        if stale {
            self.release(b, page);
            let began = Instant::now();
            self.count = Self::top_count(b, page);
            self.closed = Some(discover(b, page));
            self.cost = began.elapsed().as_secs_f64();
            self.at = Some(Instant::now());
        }
    }

    /// `(value, readable)` for one read through the watch's roots; rediscovers once on a dead handle.
    ///
    /// # Errors
    /// The probe's own error, when there was no root to blame it on or the second read failed too.
    pub fn evaluate(&mut self, b: &Browser, page: &Page, expression: &str, timeout: f64) -> Result<(Value, bool), CdpError> {
        self.current(b, page, false);
        match evaluate_with(b, page, expression, self.closed.as_ref(), timeout) {
            Ok(v) => return Ok((v, self.closed.as_ref().is_some_and(ClosedRoots::readable))),
            Err(e) if self.closed.as_ref().is_none_or(|c| c.object_ids.is_empty()) => return Err(e),
            Err(_) => {}
        }
        self.current(b, page, true);
        let v = evaluate_with(b, page, expression, self.closed.as_ref(), timeout)?;
        Ok((v, self.closed.as_ref().is_some_and(ClosedRoots::readable)))
    }

    pub fn release(&mut self, b: &Browser, page: &Page) {
        if let Some(mut c) = self.closed.take() {
            c.release(b, page);
        }
    }
}
