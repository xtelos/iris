//! [`Drive`] over a real Chrome: the pipe, iris's isolated world, and the session's own state (the held input, the credentials typed into it). One of these is made per call of a
//! verb over a held session's browser and page; the state it borrows is the session's, so a key left down by one step is still on the record for the next.
//!
//! I-7: every probe and every resolved node is in iris's isolated world. The one read that asks the PAGE's world (a `value`, `checked` or `disabled` an element keeps on its own
//! wrapper) is [`main_resolve_node`], listed in `iris_cdp::worlds::MAIN_WORLD_SITES` and pinned by `tests/worlds_sites.rs`.

use std::time::{Duration, Instant};

use iris_cdp::{codec, Browser, CdpError, Cursor, Deadline, Page};
use iris_verdict::Value;

use super::{Drive, Raise, R};

/// What a held session keeps between steps.
#[derive(Clone, Default)]
pub struct ActState {
    /// `Browser.held_input`: a key or button iris pressed and could not release.
    pub held: Option<Value>,
    /// `Browser._iris_typed_secrets`: values typed into credential fields, for the scrub of every later step.
    pub secrets: Vec<String>,
    /// `Browser.download_policy == "allow"`.
    pub downloads_allowed: bool,
    /// `Browser._inflight` and `_quiet_at` (P7-25): the requests in flight, folded from the event log.
    pub net: NetTracker,
}

impl std::fmt::Debug for ActState {
    /// Every field but `secrets`, which says how many values it holds and never what they are (a derived `Debug` printed the credentials).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActState")
            .field("held", &self.held)
            .field("secrets", &format_args!("{} value(s)", self.secrets.len()))
            .field("downloads_allowed", &self.downloads_allowed)
            .field("net", &self.net)
            .finish()
    }
}

impl Drop for ActState {
    /// The browser's memory of what was typed into a credential field is overwritten when the state goes (security audit F5 of P8-39).
    fn drop(&mut self) {
        for s in &mut self.secrets {
            iris_script::credentials::wipe_string(s);
        }
    }
}

impl ActState {
    /// What `Browser.switch_target` resets that this state holds: the network-idle tracker (`network_armed` False, so `netwatch.arm` turns the Network domain on in the NEW session, and
    /// no request in flight from the page that was left). The held input and the typed credentials are the BROWSER's and stay.
    pub fn retire_page(&mut self) {
        self.net = NetTracker::default();
    }

    /// `Browser.note_network_on`: the Network domain was turned on for its OWN evidence (the verify's `netwatch.arm`; a pinned SESSION's leaf check does NOT tell it, as the Python session never runs `netwatch.arm`), so a wait that wants
    /// network idle LEAVES it on (`borrow_network` answers false and `return_network` has nothing to give back). A state that never hears this lets a `wait until network-idle`
    /// send `Network.disable` when it ends, and every request the page makes after it is invisible to the network arm: a `pass` where the frozen Python says `fail:network`.
    pub fn note_network_on(&mut self, b: &Browser) {
        self.net.armed = true;
        b.note_network_on();
        self.net.reset(b, Instant::now());
    }
}

/// The network-idle tracker of `Browser._note_network`: requests seen started and not finished, and when the set last emptied. FOLDED from the ordered event log at each read, from where it
/// last stopped, so an event flood past the log's cap (`missed`) marks the tracker LOST and it answers "cannot see" rather than a count it cannot vouch for.
#[derive(Clone, Debug, Default)]
pub struct NetTracker {
    /// `network_armed`: `netwatch.arm` turned the Network domain on for its own evidence, and a wait leaves it on.
    pub armed: bool,
    /// `_network_borrowed`.
    pub borrowed: bool,
    from: Option<u64>,
    inflight: Vec<String>,
    quiet_at: Option<Instant>,
    lost: bool,
}

/// `_MAX_TRACKED_REQUESTS`.
const MAX_TRACKED_REQUESTS: usize = 5000;

impl NetTracker {
    fn reset(&mut self, b: &Browser, now: Instant) {
        self.from = Some(b.cursor().0);
        self.inflight.clear();
        self.quiet_at = Some(now);
        self.lost = false;
    }

    /// Fold what the log holds since the last read.
    fn fold(&mut self, b: &Browser) {
        let Some(from) = self.from else { return };
        if !(self.armed || self.borrowed) {
            return;
        }
        let read = b.read_since(Cursor(from));
        if read.missed > 0 {
            self.lost = true;
        }
        for e in &read.entries {
            let Some(ev) = e.event() else { continue };
            if !ev.method.starts_with("Network.") {
                continue;
            }
            let rid = match ev.params.get("requestId") {
                Some(Value::Str(r)) if !r.is_empty() => r.clone(),
                _ => continue,
            };
            match ev.method.as_str() {
                "Network.requestWillBeSent" => {
                    if matches!(ev.params.get("type"), Some(Value::Str(t)) if t == "EventSource" || t == "WebSocket") {
                        continue;
                    }
                    if !self.inflight.contains(&rid) {
                        self.inflight.push(rid);
                    }
                    self.quiet_at = None;
                    if self.inflight.len() > MAX_TRACKED_REQUESTS {
                        self.inflight.remove(0);
                    }
                }
                "Network.loadingFinished" | "Network.loadingFailed" => {
                    if let Some(i) = self.inflight.iter().position(|r| *r == rid) {
                        self.inflight.remove(i);
                        if self.inflight.is_empty() {
                            self.quiet_at = Some(e.at);
                        }
                    }
                }
                _ => {}
            }
        }
        self.from = Some(read.next.0);
    }
}

/// A [`Drive`] over `browser` and `page`.
pub struct RealDrive<'a> {
    b: &'a Browser,
    page: &'a Page,
    state: &'a mut ActState,
    origin: Instant,
}

impl<'a> RealDrive<'a> {
    pub fn new(b: &'a Browser, page: &'a Page, state: &'a mut ActState) -> RealDrive<'a> {
        RealDrive { b, page, state, origin: Instant::now() }
    }
}

fn secs(s: f64) -> Deadline {
    Deadline::after(Duration::from_secs_f64(if s.is_finite() { s.clamp(0.0, 3600.0) } else { 0.0 }))
}

fn dialog_value(kind: &str, message: &str) -> Value {
    codec::dict(vec![("type", Value::Str(kind.to_string())), ("message", Value::Str(message.to_string())), ("url", Value::Null)])
}

/// A CDP failure as the Python's exception: `CdpTimeout`, `DialogOpen`, or `BrowserError` with the text the Python builds.
fn raise_of(e: CdpError) -> Raise {
    match e {
        // `CdpTimeout("CDP timeout after 15.0s waiting for id=32")`: the frozen Python names the request by its id and not by its method (P8-44: a step's reason carries it, and a
        // stand-in rehearsal case holds the sentence, the id masked)
        CdpError::Timeout { .. } => Raise::Browser { timeout: true, message: crate::oneshot::py_message(&e) },
        CdpError::NotReady { .. } => Raise::Browser { timeout: true, message: e.to_string() },
        CdpError::DialogOpen { kind, message } => Raise::Dialog { dialog: dialog_value(&kind, &message), receipt: None },
        // `BrowserError("%s failed: %s" % (method, error))`: the error object prints as the dict the Python holds
        e @ CdpError::Remote { .. } => Raise::Browser { timeout: false, message: crate::oneshot::py_message(&e) },
        other => Raise::Browser { timeout: false, message: other.to_string() },
    }
}

/// `DOM.resolveNode` in the PAGE's world: the node's wrapper as the page made it, with whatever accessors and expandos its script put there. Asked only by
/// `readbacks::read_state` (a `value` or `checked` the page keeps on an element with no native one) and `gate::page_disabled`, and what comes back is the page's CLAIM.
fn main_resolve_node(b: &Browser, session: &str, backend_node_id: i64, deadline: Deadline) -> Result<Value, CdpError> {
    b.page_world(Some(session), "DOM.resolveNode", codec::dict(vec![("backendNodeId", Value::Int(backend_node_id))]), deadline)
}

impl Drive for RealDrive<'_> {
    fn call(&mut self, method: &str, params: Option<Value>, timeout: Option<f64>, kw: &[(&str, Value)]) -> R<Value> {
        let session = match kw.iter().find(|(k, _)| *k == "session_id") {
            Some((_, Value::Str(s))) => Some(s.clone()),
            Some(_) => None,
            None => Some(self.page.session.clone()),
        };
        let deadline = secs(timeout.unwrap_or(15.0));
        self.b.call(session.as_deref(), method, params.unwrap_or_else(|| codec::dict(vec![])), deadline).map_err(raise_of)
    }

    fn probe(&mut self, expression: &str, timeout: f64, main: bool) -> R<Value> {
        if main {
            return Err(Raise::browser("a probe in the page's own world is not one the act reads (the node readers are the only door)"));
        }
        let deadline = secs(timeout);
        let frame = self.b.top_frame(&self.page.session, deadline).map_err(raise_of)?;
        let world = self.b.world(&self.page.session, &frame, deadline).map_err(raise_of)?;
        // `worlds.probe(b, expression, timeout=)`: `{expression, contextId, returnByValue}` and NO `awaitPromise`, which the frozen Python's act probes never ask for (P8-44: the stand-in
        // rehearsal cases replay the Python's own questions, and a flag it did not send is an unscripted question). Nothing the act reads is a promise
        self.b.probe_with(&world, expression, false, deadline).map_err(raise_of)
    }

    fn resolve_node(&mut self, backend_node_id: i64, timeout: f64, main: bool) -> R<Value> {
        let deadline = secs(timeout);
        if main {
            return main_resolve_node(self.b, &self.page.session, backend_node_id, deadline).map_err(raise_of);
        }
        let frame = self.b.top_frame(&self.page.session, deadline).map_err(raise_of)?;
        let world = self.b.world(&self.page.session, &frame, deadline).map_err(raise_of)?;
        let params = codec::dict(vec![("backendNodeId", Value::Int(backend_node_id)), ("executionContextId", Value::Int(world.context_id()))]);
        self.b.call(Some(&self.page.session), "DOM.resolveNode", params, deadline).map_err(raise_of)
    }

    fn pump(&mut self, seconds: f64, stop_when: bool, _buffer: bool) -> R<()> {
        // The actor reads the pipe on its own thread, so reading it is waiting: in slices, ending at once on a held dialog when asked to.
        let end = Instant::now() + Duration::from_secs_f64(if seconds.is_finite() { seconds.clamp(0.0, 3600.0) } else { 0.0 });
        loop {
            if stop_when && self.b.pending_dialog().is_some() {
                return Ok(());
            }
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(());
            }
            std::thread::sleep(left.min(Duration::from_millis(5)));
        }
    }

    fn binding_calls(&mut self, name: &str) -> Vec<String> {
        self.b
            .read_since(Cursor(0))
            .entries
            .iter()
            .filter_map(|e| e.event())
            .filter(|ev| ev.method == "Runtime.bindingCalled" && ev.params.get("name").and_then(Value::as_str) == Some(name))
            .filter_map(|ev| ev.params.get("payload").and_then(Value::as_str).map(str::to_string))
            .collect()
    }

    fn held_input(&self) -> Option<Value> {
        self.state.held.clone()
    }
    fn set_held_input(&mut self, record: Option<Value>) {
        self.state.held = record;
    }
    fn target_id(&self) -> Option<String> {
        Some(self.page.target_id.clone())
    }
    fn pending_dialog(&self) -> Option<Value> {
        self.b.pending_dialog().map(|d| dialog_value(&d.kind, &d.message))
    }

    fn monotonic(&mut self) -> f64 {
        self.origin.elapsed().as_secs_f64()
    }
    fn time(&mut self) -> f64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64())
    }
    fn sleep(&mut self, seconds: f64) {
        if seconds.is_finite() && seconds > 0.0 {
            std::thread::sleep(Duration::from_secs_f64(seconds.min(3600.0)));
        }
    }
    fn urandom(&mut self, n: usize) -> Vec<u8> {
        use ring::rand::{SecureRandom, SystemRandom};
        let mut out = vec![0_u8; n];
        SystemRandom::new().fill(&mut out).expect("the system's random source");
        out
    }

    fn typed_secrets(&self) -> Vec<String> {
        self.state.secrets.clone()
    }
    fn set_typed_secrets(&mut self, secrets: Vec<String>) {
        self.b.set_page_secrets(&secrets);
        self.state.secrets = secrets;
    }

    fn events_len(&mut self) -> usize {
        self.b.evidence().0.len()
    }
    fn events_since(&mut self, mark: usize) -> Vec<std::sync::Arc<iris_cdp::log::EventData>> {
        self.b.evidence().0.into_iter().skip(mark).collect()
    }
    fn dropped_event_count(&mut self) -> i64 {
        i64::try_from(self.b.evidence().1).unwrap_or(i64::MAX)
    }
    fn dialog_mark(&self) -> i64 {
        i64::try_from(self.b.dialog_log().1).unwrap_or(0)
    }
    fn dialogs_since(&self, mark: i64) -> Vec<Value> {
        let (log, total) = self.b.dialog_log();
        let fresh = usize::try_from((i64::try_from(total).unwrap_or(0) - mark).max(0)).unwrap_or(0);
        let skip = log.len().saturating_sub(fresh);
        log.into_iter()
            .skip(skip)
            .map(|r| {
                let answer = match r.answered {
                    Some(true) => Value::Str("accepted".to_string()),
                    Some(false) => Value::Str("dismissed".to_string()),
                    None => Value::Str("held".to_string()),
                };
                // the Python's log entry, key for key: `{type, message, url, at, answer, own_navigation}` (`Browser._note_dialog`), `at` being `round(time.time(), 3)`
                codec::dict(vec![
                    ("type", Value::Str(r.kind)),
                    ("message", Value::Str(r.message)),
                    ("url", Value::Str(r.url)),
                    ("at", Value::Float(r.at_ms as f64 / 1000.0)),
                    ("answer", answer),
                    ("own_navigation", Value::Bool(r.own_navigation)),
                ])
            })
            .collect()
    }
    fn scrub_dialog_log(&mut self, scrub: &dyn Fn(&str) -> String) {
        self.b.scrub_dialog_log(scrub);
    }
    fn downloads_allowed(&self) -> bool {
        self.state.downloads_allowed || self.b.downloads(|t| t.on)
    }

    fn dialog_mode(&self) -> Option<&'static str> {
        Some(match self.b.dialog_policy() {
            iris_cdp::DialogPolicy::Dismiss => "dismiss",
            iris_cdp::DialogPolicy::Hold => "hold",
        })
    }
    fn answer_dialog(&mut self, accept: bool, text: Option<&str>, timeout: f64) -> R<()> {
        self.b.answer_dialog_with(accept, text, secs(timeout)).map_err(raise_of)
    }
    fn settle_viewport(&mut self) -> Option<bool> {
        crate::emulation::settle_viewport(self.b, self.page).map(|v| v.restored == Some(true))
    }

    fn navigate(&mut self, url: &str, timeout: f64) -> Result<Option<String>, super::NavFail> {
        use super::NavFail;
        match self.b.navigate(self.page, url, secs(timeout)) {
            Ok(n) => Ok(n.error_text),
            Err(e @ CdpError::NoDocument { .. }) => Err(NavFail::NoDocument(crate::oneshot::navigation_of(url, &e).map_or_else(String::new, |n| n.reason))),
            Err(e @ CdpError::NotReady { .. }) => Err(NavFail::LoadTimeout(crate::oneshot::failure_text(&e, Duration::from_secs_f64(if timeout.is_finite() { timeout.clamp(0.0, 3600.0) } else { 0.0 })))),
            Err(e) => Err(NavFail::Browser(raise_of(e).message())),
        }
    }

    fn borrow_network(&mut self) -> R<bool> {
        if self.state.net.armed || self.state.net.borrowed || self.b.network_borrowed() {
            return Ok(false);
        }
        self.b.call(Some(&self.page.session), "Network.enable", codec::dict(vec![]), secs(15.0)).map_err(raise_of)?;
        self.b.set_network_borrowed(true);
        self.state.net.borrowed = true;
        self.state.net.reset(self.b, Instant::now());
        Ok(true)
    }
    fn return_network(&mut self) {
        if !self.state.net.borrowed {
            return;
        }
        self.state.net.borrowed = false;
        self.b.set_network_borrowed(false);
        let _ = self.b.call(Some(&self.page.session), "Network.disable", codec::dict(vec![]), secs(5.0));
        self.state.net = NetTracker { armed: self.state.net.armed, ..NetTracker::default() };
    }
    fn network_in_flight(&mut self) -> usize {
        self.state.net.fold(self.b);
        self.state.net.inflight.len()
    }
    fn network_idle_for(&mut self) -> Option<f64> {
        self.state.net.fold(self.b);
        let n = &self.state.net;
        if n.lost || !n.inflight.is_empty() {
            return None;
        }
        n.quiet_at.map(|q| Instant::now().saturating_duration_since(q).as_secs_f64())
    }

    fn real(&self) -> Option<(&Browser, &Page)> {
        Some((self.b, self.page))
    }

    /// `_browser.gate_wants(b, kind)`: the browser's own gate observer (a live take's camera) answers; a browser with none says no, and the page is sent nothing extra.
    fn gate_wants(&self, kind: &str) -> bool {
        self.b.gate_wants(kind)
    }

    /// `_browser.note_gate(b, info)`: what a gate or focus found, to the browser's gate observer. Nothing comes back and nothing is sent.
    fn note_gate(&mut self, info: Value) {
        self.b.note_gate(&info);
    }
}

#[cfg(test)]
mod secret_tests {
    use super::*;

    #[test]
    fn the_debug_form_of_the_act_state_never_holds_a_typed_credential() {
        let mut state = ActState::default();
        state.secrets.push("hunter2-canary".to_string());
        let shown = format!("{state:?}");
        assert!(!shown.contains("hunter2"), "{shown}");
        assert!(shown.contains("1 value(s)"), "{shown}");
    }
}
