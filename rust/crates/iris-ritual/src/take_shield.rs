//! The shield of a scripted take for the SCREENPLAY'S OWN typing (I-5: a credential never reaches a pixel). A screenplay may type a literal into a password field, and a page may
//! paint that value anywhere. This is the LIVE take's sticky shield ([`crate::live_shield::Core`], the same rules, not a second set), fed by the two things a live camera is fed:
//! what a verb's gate read, and the documents Chrome commits.
//!
//! What differs from a live take is only what raises it. A live take shields every call that could type, because nobody has read what an agent is about to type into; a screenplay is
//! filmed to SHOW its typing, so only a target iris read as a credential field raises this one (before the first key, so the dots and their number are not filmed either). It stays up
//! until the tab loads a fresh document in a LATER step; a back or forward navigation puts it up again.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Instant;

use iris_cdp::{Browser, GateWatch, NavWatch, Page};
use iris_verdict::Value;

use crate::live_shield::{self as shield, Core, Env, Shared};
use crate::pydict;
use crate::relay::Relay;

struct TakeEnv {
    relay: Relay,
    kind: Box<dyn Fn(&str) -> Option<String> + Send + Sync>,
    page: String,
    began: Instant,
}

impl Env for TakeEnv {
    fn now(&self) -> f64 {
        self.began.elapsed().as_secs_f64()
    }
    fn shield(&self, on: bool, text: Option<&str>) {
        self.relay.shield(on, text);
    }
    fn shield_up(&self) -> bool {
        self.relay.is_shielded()
    }
    fn send(&self, _expression: String) -> bool {
        true // the live timeline's stamps: a scripted take stamps its own
    }
    fn relay_now(&self) -> f64 {
        self.relay.now()
    }
    fn frames(&self) -> i64 {
        self.relay.frames()
    }
    fn nav_kind(&self, loader: &str) -> Option<String> {
        (self.kind)(loader)
    }
    fn entry_of(&self, _session: &str) -> Option<i64> {
        None // a scripted take films one tab and never follows a switch
    }
    fn page_session(&self) -> String {
        self.page.clone()
    }
    fn window(&self) -> Option<(i64, i64)> {
        None
    }
    fn dpr(&self) -> Option<f64> {
        None
    }
    fn cursor(&self, _point: (f64, f64)) {}
    fn ripple_at(&self, _point: (f64, f64)) {}
    fn dialog_held(&self) -> bool {
        false
    }
}

struct Gate(Arc<Shared>);

impl GateWatch for Gate {
    fn note(&self, info: &Value) {
        // the gate's reading and the focus reading alike: either saying "credential field" raises it
        if info.get("secret").is_some_and(crate::act::truthy) {
            let note = pydict! {"stage" => Value::Str("gate".into()), "verb" => info.get("verb").cloned().unwrap_or(Value::Null), "secret" => Value::Bool(true)};
            let _ = self.0.guarded(|c, env| c.note_gate(env, &note));
        }
    }
    fn wants(&self, _kind: &str) -> bool {
        false
    }
}

struct Nav(Arc<Shared>);

impl NavWatch for Nav {
    fn nav(&self, loader_id: &str, session: Option<&str>) {
        let _ = self.0.guarded(|c, env| c.note_nav(env, loader_id, session));
    }
}

/// The shield of one take. [`TakeShield::watch`] before the first step, [`TakeShield::step`] at each step's start; dropping it takes the watchers off (the relay is left as it is: a
/// shield that is up stays up to the take's end).
pub struct TakeShield<'b> {
    shared: Arc<Shared>,
    browser: &'b Browser,
    gate: Arc<dyn GateWatch>,
    nav: Arc<dyn NavWatch>,
    stop: Arc<AtomicBool>,
    timer: std::sync::Mutex<Option<JoinHandle<()>>>,
}

impl<'b> TakeShield<'b> {
    #[must_use]
    pub fn new(browser: &'b Browser, page: &Page, relay: &Relay) -> TakeShield<'b> {
        let session = page.session.clone();
        let env = Arc::new(TakeEnv { relay: relay.clone(), kind: browser.nav_kinds(), page: session.clone(), began: Instant::now() });
        let shared = Arc::new(Shared::new(env, Core::new(false, 0.0, &shield::key_of("", &session))));
        let gate: Arc<dyn GateWatch> = Arc::new(Gate(Arc::clone(&shared)));
        let nav: Arc<dyn NavWatch> = Arc::new(Nav(Arc::clone(&shared)));
        TakeShield { shared, browser, gate, nav, stop: Arc::new(AtomicBool::new(false)), timer: std::sync::Mutex::new(None) }
    }

    /// Start listening: from here the screenplay's gates and Chrome's commits reach the shield, and its margin runs on a timer.
    pub fn watch(&self) {
        self.browser.set_nav_watch(Some(Arc::clone(&self.nav)));
        self.browser.set_gate_watch(Some(Arc::clone(&self.gate)));
        let timer = crate::live_film::spawn_timer(Arc::downgrade(&self.shared), Arc::clone(&self.stop));
        *self.timer.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = timer;
    }

    /// A step starts: what the shield counts as a later call. No screenplay step raises it for being one (the name is one that cannot type).
    pub fn step(&self) {
        let _ = self.shared.guarded(|c, env| {
            let shielded = c.call_begin(env, "iris_observe", &Value::Dict(vec![]));
            c.call_end(env, shielded, None, vec![]);
        });
    }
}

impl Drop for TakeShield<'_> {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.timer.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take() {
            let _ = t.join();
        }
        self.browser.clear_gate_watch(&self.gate);
        self.browser.clear_nav_watch(&self.nav);
    }
}
