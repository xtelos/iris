//! The live take's SHIELD, held per tab, and everything else the camera learns from a call and a page (`iris/live_film.py`: `Camera.call_begin`, `call_end`, `note_gate`, `wants`,
//! `_recheck`, `_stick`, `_maybe_release`, `note_nav`, `_lift_if_navigated`, `followed`, `_follow_marks`, `frame_gate`, `tick`, `next_due`, `_sample_dialog`; P8-46 stage 3).
//!
//! **I-5: a credential never reaches a pixel.** The shield is the one thing that stands between a typed value a page renders in plain text and the film. Every rule here is the frozen
//! rule, and every doubt is the shield UP: an unreadable entry, a record that cannot be kept, a bookkeeping panic, a call whose arguments cannot be read, a field that is not POSITIVELY
//! plain. The relay drops every frame while the shield is up (it is acked and counted, never forwarded), and no rule in this file lowers it except the two the frozen camera has: the margin
//! after a call that typed into a plain field, and a lift by a fresh document.
//!
//! **THE STICK IS HELD PER TARGET.** `marks` maps a TARGET (a tab) to the record of a stick on it. The film is shielded while the target it films holds an outstanding stick. A switch CARRIES an
//! outstanding stick to the tab it moves to, and a switch to a tab that holds one raises the shield before the screencast restarts there; a navigation lifts ONLY the stick of the tab that
//! navigated.
//!
//! **THE LIFT RULE.** A stick is lifted by ONE thing: a FRESH top-frame DOCUMENT of its own tab that Chrome announced (`Page.frameNavigated`, read by the browser and handed to
//! [`Core::note_nav`]) after a LATER call than the one that set it had begun. "Fresh" is Chrome's own word for how the document was reached (`navigationType`): a link, a form post, `location =`
//! and a reload are; a back or forward navigation, a cache restore and a document whose kind Chrome did not say are NOT, and they RE-RAISE the shield for their tab. The answer's `url_changed` is
//! NEVER read.
//!
//! **THREADS.** The frozen camera ran on one thread. This one is called from four: the call's (`call_begin`, `call_end`, `note_gate`), the reader's (`note_nav`, `frame_gate`), the server's timer
//! (`tick`) and the switching call's (`followed`). Everything is one [`Core`] behind one lock in [`Shared`], and the two reads that WAIT on the browser (the navigation-history entry of a tab
//! being left and one being entered) are made with the lock let go, so the reader is never held up by a read that needs the reader.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use iris_verdict::Value;

/// `live_film.SHIELD_TEXT`.
pub const SHIELD_TEXT: &str = "typing hidden";
/// `live_film.SHIELD_MARGIN_S`: the shield stays up this long after a call that could type.
pub const SHIELD_MARGIN_S: f64 = 1.0;
/// `live_film.PRECISE`: the precise shield's own seam, ON (a constant: neither the environment nor an argument moves it).
pub const PRECISE: bool = true;
/// `live_film.NAV_LIFTS`: the documents that lift a stick.
pub const NAV_LIFTS: [&str; 3] = ["differentDocument", "reload", "reloadBypassingCache"];
/// `live_film.FOLLOWS_MAX`, `VP_SPANS_MAX`, `MARKS_MAX`.
pub const FOLLOWS_MAX: usize = 96;
pub const VP_SPANS_MAX: usize = 96;
pub const MARKS_MAX: usize = FOLLOWS_MAX + 2;
/// `live_film.VIEWPORT_TOLERANCE_PX`.
pub const VIEWPORT_TOLERANCE_PX: f64 = 1.0;
/// `live_film.TYPE_RELEASE_MAX`: the longest text a plain `type` may carry and still be released.
pub const TYPE_RELEASE_MAX: usize = 200;
/// `live_take.MAX_CALLS`.
pub const MAX_CALLS: usize = 2000;
/// `live_timeline.STEP_STRIDE`.
pub const STEP_STRIDE: i64 = 1_000_000;
/// `live_film.ENTRY_READ_S`.
pub const ENTRY_READ_S: f64 = 1.0;

/// What the camera needs of the world, behind a trait so the rules are judged with a fake: the relay's shield, the compositor's queue, the clocks, and the two reads of the browser.
pub trait Env: Send + Sync {
    /// Seconds on the take's own monotonic clock (`Camera._clock`).
    fn now(&self) -> f64;
    /// `relay.shield(on, comp, text)`.
    fn shield(&self, on: bool, text: Option<&str>);
    /// `relay.shielded`.
    fn shield_up(&self) -> bool;
    /// Lower the shield for a field about to be typed into: no fresh frame is asked for, the keys paint the page themselves (and a re-read may put the shield straight back).
    fn release(&self) {
        self.shield(false, None);
    }
    /// Queue an expression for the compositor. False when it could not be queued.
    fn send(&self, expression: String) -> bool;
    /// The relay's clock (what a stamp's `sent` is) and its frame count.
    fn relay_now(&self) -> f64;
    fn frames(&self) -> i64;
    /// How Chrome reached the document `loader` (`Browser.nav_kind`).
    fn nav_kind(&self, loader: &str) -> Option<String>;
    /// The navigation-history entry the page on `session` is on (`Browser.nav_entry`). BLOCKS: never called with the core's lock held.
    fn entry_of(&self, session: &str) -> Option<i64>;
    /// The page session the take films now (the tap's `sid`).
    fn page_session(&self) -> String;
    /// `b.window` and `b.dpr`.
    fn window(&self) -> Option<(i64, i64)>;
    fn dpr(&self) -> Option<f64>;
    /// Draw the cursor at a point (the relay does nothing while shielded), and open a click ripple there.
    fn cursor(&self, point: (f64, f64));
    fn ripple_at(&self, point: (f64, f64));
    /// Is a page dialog held now (`b.pending_dialog is not None`)?
    fn dialog_held(&self) -> bool;
}

/// The words of a ledger step the camera keeps: and nothing else (a step's `value` and every other key stay in the ledger and never enter the camera).
#[derive(Clone, Debug, Default)]
pub struct CallStep {
    pub n: i64,
    pub action: String,
    pub state: Option<String>,
    pub reference: Option<String>,
    pub role: Option<String>,
    /// The locator's accessible NAME as the page gave it: swept of every typed credential and escaped only when a row is built ([`crate::live_film`]), never printed raw.
    pub name: Option<String>,
    pub sensitive: bool,
}

/// What the gate measured before a verb dispatched (`note_gate`'s `gate` stage).
#[derive(Clone, Debug)]
pub struct GateNote {
    pub verb: Option<String>,
    pub box_: Option<Vec<f64>>,
    pub secret: bool,
}

/// One call of the take, as the camera stamped it (`Camera._calls`).
#[derive(Clone, Debug, Default)]
pub struct Call {
    pub c: i64,
    pub tool: String,
    /// `{kind: when it was sent}` on the relay's clock, and the relay's frame count then.
    pub sent: Vec<(String, f64)>,
    pub frames: HashMap<String, i64>,
    pub steps: Vec<CallStep>,
    pub gates: Vec<GateNote>,
    pub click: bool,
    /// The batch's `act` stamps of gate `k > 0`: `{k: (sent, frames)}`.
    pub act_steps: HashMap<i64, (f64, i64)>,
    pub eligible: bool,
    pub rippled: HashSet<(i64, i64)>,
    pub shield: bool,
    pub released: bool,
    pub window: Option<(i64, i64)>,
    pub dpr: Option<f64>,
    pub targets: Vec<String>,
    pub recheck_failed: bool,
}

/// The record of a stick on one tab.
#[derive(Clone, Debug, Default)]
struct Mark {
    /// The number of the call that set it; `None` once it lifted (a tombstone, kept because the browser can bring the document back by history).
    seq: Option<i64>,
    /// The lifting documents seen since: `(loader, the call number then, when)`.
    navs: Vec<(String, i64, f64)>,
    inherited: bool,
    lifted: i64,
    /// The navigation-history entry the tab stood on when the film last LEFT it (`None`: unread, or the tab is the one filmed).
    left: Option<i64>,
}

/// One tab switch followed (`Camera.follows`).
#[derive(Clone, Debug)]
pub struct Follow {
    pub n: usize,
    pub target: Option<String>,
    pub at_s: f64,
    pub first_frame_s: Option<f64>,
    t: f64,
}

/// One stretch of a differently-sized viewport (`Camera.vp_spans`).
#[derive(Clone, Debug)]
pub struct Span {
    pub width: f64,
    pub height: f64,
    pub reference: (f64, f64),
    pub window: Option<(i64, i64)>,
    pub dpr: Option<f64>,
    pub frames_dropped: i64,
}

/// Everything the camera keeps that a call, a page event or a timer can change.
pub struct Core {
    pub recording: bool,
    pub show_typing: bool,
    began: f64,
    inflight: i64,
    /// Calls of the take's own session between their begin and their end, and calls on other sessions: the frozen server serviced its timers only BETWEEN calls, so the shield's timers run only when
    /// both are zero (a lowering inside a long call would film a page the frozen camera still held behind the card).
    calls_running: i64,
    other_running: i64,
    lower_at: Option<f64>,
    pub raises: i64,
    pub shielded_calls: i64,
    pub sticky_set: i64,
    seq: i64,
    marks: Vec<(String, Mark)>,
    tgt: String,
    /// The key of the tab the film showed before the switch being followed (set by [`Shared::followed`]).
    prior: Option<String>,
    force_sticky: bool,
    /// A tab switch is being followed: the shield may not be lowered until the stick is carried (I-5: the two reads that wait on the browser must not open a window).
    following: bool,
    pub marks_capped: bool,
    seen: Vec<String>,
    pub documents_seen: i64,
    pub lifted_by_navigation: i64,
    pub history_reraised: i64,
    pub carried: i64,
    pub switch_reraised: i64,
    pub background_reraised: i64,
    pub entry_unread: i64,
    pub dialog_held: bool,
    pub dialogs_marked: i64,
    pub calls: Vec<Call>,
    /// The call in flight (or the last one), when it is past the list bound and so not in `calls`.
    extra: Option<Call>,
    cur: Option<usize>,
    pub calls_dropped: usize,
    pub first_dropped: Option<i64>,
    pub gate_sticks: i64,
    pub released: i64,
    pub value_sticks: i64,
    pub rechecks: i64,
    pub rechecks_failed: i64,
    pub stamps_sent: i64,
    pub stamps_failed: i64,
    pub ref_size: Option<(f64, f64)>,
    pub vp_spans: Vec<Span>,
    pub vp_capped: bool,
    vp_open: Option<usize>,
    pub follows: Vec<Follow>,
    pub follows_capped: bool,
    follow_open: Vec<usize>,
    pub live_marks_failed: i64,
    pub viewport_dropped: i64,
}

fn s_eq(a: Option<&str>, b: &str) -> bool {
    a == Some(b)
}

impl Core {
    #[must_use]
    pub fn new(show_typing: bool, began: f64, target: &str) -> Core {
        Core {
            recording: true,
            show_typing,
            began,
            inflight: 0,
            calls_running: 0,
            other_running: 0,
            lower_at: None,
            raises: 0,
            shielded_calls: 0,
            sticky_set: 0,
            seq: 0,
            marks: Vec::new(),
            tgt: target.to_string(),
            prior: None,
            force_sticky: false,
            following: false,
            marks_capped: false,
            seen: Vec::new(),
            documents_seen: 0,
            lifted_by_navigation: 0,
            history_reraised: 0,
            carried: 0,
            switch_reraised: 0,
            background_reraised: 0,
            entry_unread: 0,
            dialog_held: false,
            dialogs_marked: 0,
            calls: Vec::new(),
            extra: None,
            cur: None,
            calls_dropped: 0,
            first_dropped: None,
            gate_sticks: 0,
            released: 0,
            value_sticks: 0,
            rechecks: 0,
            rechecks_failed: 0,
            stamps_sent: 0,
            stamps_failed: 0,
            ref_size: None,
            vp_spans: Vec::new(),
            vp_capped: false,
            vp_open: None,
            follows: Vec::new(),
            follows_capped: false,
            follow_open: Vec::new(),
            live_marks_failed: 0,
            viewport_dropped: 0,
        }
    }

    fn mark_ix(&self, key: &str) -> Option<usize> {
        self.marks.iter().position(|(k, _)| k == key)
    }

    fn outstanding(&self, key: &str) -> bool {
        self.mark_ix(key).is_some_and(|i| self.marks[i].1.seq.is_some())
    }

    /// True while the tab the film shows holds an outstanding stick (or the camera could not keep a record of one).
    #[must_use]
    pub fn sticky(&self) -> bool {
        self.force_sticky || self.outstanding(&self.tgt)
    }

    /// May the timer lower the shield? Never while a stick is held or a switch is being followed.
    fn holds(&self) -> bool {
        self.sticky() || self.following
    }

    /// How many tabs hold an outstanding stick.
    #[must_use]
    pub fn targets_sticky(&self) -> i64 {
        i64::try_from(self.marks.iter().filter(|(_, m)| m.seq.is_some()).count()).unwrap_or(i64::MAX)
    }

    /// The record of `key`, made if there is none; `None` when the camera holds `MARKS_MAX` records already (a tombstone is replaced first).
    fn mark_for(&mut self, key: &str) -> Option<usize> {
        if let Some(i) = self.mark_ix(key) {
            return Some(i);
        }
        if self.marks.len() >= MARKS_MAX {
            let tgt = self.tgt.clone();
            if let Some(old) = self.marks.iter().position(|(k, m)| m.seq.is_none() && *k != tgt) {
                self.marks.remove(old);
            } else {
                self.marks_capped = true;
                return None;
            }
        }
        self.marks.push((key.to_string(), Mark::default()));
        Some(self.marks.len() - 1)
    }

    fn raise(&mut self, env: &dyn Env) {
        if !env.shield_up() {
            env.shield(true, Some(SHIELD_TEXT));
            self.raises += 1;
        }
    }

    fn lower(env: &dyn Env) {
        if env.shield_up() {
            env.shield(false, None);
        }
    }

    fn cur_mut(&mut self) -> Option<&mut Call> {
        match self.cur {
            Some(i) => self.calls.get_mut(i),
            None => self.extra.as_mut(),
        }
    }

    /// `_stamp(cur, kind, k)`: stamp the call on the compositor's clock, queued behind every frame already pushed. A send that fails is no stamp.
    fn stamp(&mut self, env: &dyn Env, kind: &str, k: i64) {
        let Some(cur) = self.cur_mut() else { return };
        if (k == 0 && cur.sent.iter().any(|(x, _)| x == kind)) || (k != 0 && cur.act_steps.contains_key(&k)) {
            return;
        }
        let number = cur.c + k * STEP_STRIDE;
        if !env.send(format!("__iris.stamp({number},\"{kind}\")")) {
            self.stamps_failed += 1;
            return;
        }
        let (at, frames) = (env.relay_now(), env.frames());
        if let Some(cur) = self.cur_mut() {
            if k == 0 {
                cur.sent.push((kind.to_string(), at));
                cur.frames.insert(kind.to_string(), frames);
            } else {
                cur.act_steps.insert(k, (at, frames));
            }
        }
        self.stamps_sent += 1;
    }

    // -- per call -----------------------------------------------------------------------------

    /// `call_begin(name, args)`: BEFORE a call is dispatched, it is STAMPED on the compositor's clock, and a text-capable one raises the shield. Returns true when this call is one the shield counted.
    pub fn call_begin(&mut self, env: &dyn Env, name: &str, args: &Value) -> bool {
        if !self.recording {
            return false;
        }
        // The frozen loop services its timers BEFORE it reads the next request, so a lowering that fell due while the server slept inside a pause happens before this call raises again.
        self.tick_shield(env);
        self.seq += 1;
        self.calls_running += 1;
        let c = self.seq;
        let cur = Call {
            c,
            tool: name.to_string(),
            click: click_call(name, args),
            eligible: self.show_typing && precise_eligible(name, args),
            targets: vec![self.tgt.clone()],
            ..Call::default()
        };
        if self.calls.len() < MAX_CALLS {
            self.calls.push(cur);
            self.cur = Some(self.calls.len() - 1);
        } else {
            if self.calls_dropped == 0 {
                // its stamps are still sent and banked: the idle list ends where it began
                self.first_dropped = Some(c);
            }
            self.calls_dropped += 1;
            self.extra = Some(cur);
            self.cur = None;
        }
        self.stamp(env, "start", 0);
        if !text_capable(name, args) {
            return false;
        }
        if let Some(cur) = self.cur_mut() {
            cur.shield = true;
        }
        self.inflight += 1;
        self.shielded_calls += 1;
        self.lower_at = None;
        self.raise(env);
        if self.show_typing && typed_secret_shape(name, args) {
            // SEC-MED-2: a secret-shaped value typed into a box the vocabulary calls plain used to be hidden for its keystrokes only and filmed in full a margin later. It makes the shield
            // STICK from before the first key, with the same lift rule as a credential's (a new document in a later call).
            self.value_sticks += 1;
            self.stick(env, &[]);
        }
        true
    }

    /// `call_end(row, result, new_steps)`: AFTER the call. Stamped again (`acted`, `end`), a text-capable one arms the lowering (the margin, unless the shield was RELEASED for a plain field), and a
    /// credential field typed into makes the shield STICK (and forgets every document seen so far, the setting call's own included), raising it again if it had been released. Otherwise a
    /// document that arrived in a LATER call lifts the stick. Also notes whether a dialog is held now, and keeps what the call's ledger steps said (their words, never what was typed).
    pub fn call_end(&mut self, env: &dyn Env, shielded: bool, result: Option<&Value>, new_steps: Vec<CallStep>) {
        if !self.recording {
            return;
        }
        let now = env.now();
        self.calls_running = (self.calls_running - 1).max(0);
        let sensitive = sensitive(result, &new_steps);
        if self.cur_mut().is_some() {
            let gated = {
                let Some(cur) = self.cur_mut() else { return };
                cur.steps.extend(new_steps);
                !cur.gates.is_empty()
            };
            if gated {
                self.stamp(env, "acted", 0);
            }
            self.stamp(env, "end", 0);
            let (window, dpr) = (env.window(), env.dpr());
            if let Some(cur) = self.cur_mut() {
                cur.window = window;
                cur.dpr = dpr;
            }
        }
        if shielded {
            self.inflight = (self.inflight - 1).max(0);
            self.lower_at = Some(now + SHIELD_MARGIN_S);
            if sensitive {
                // A call that typed a credential and SWITCHED TABS inside itself (a flow) may have typed in any tab it visited: every one of them holds the stick
                let targets = self.cur_mut().map(|c| c.targets.clone()).unwrap_or_default();
                self.stick(env, &targets);
                self.raise(env); // a field only recognised after the typing: up again if a release had lowered it
            }
        }
        self.lift_if_navigated(env);
        self.sample_dialog(env);
        // the loop services its timers the moment a call returns: a lowering that fell due inside a long pause is not left for the next tick
        self.tick_shield(env);
    }

    // -- the gate's finding -------------------------------------------------------------------

    /// `note_gate(info)`: what a verb's GATE and FOCUS readings found. `gate` (before anything is dispatched): the call is stamped `act`, the box is kept, and a target the gate calls a credential field
    /// makes the shield STICK and rise NOW, whatever the verb is (a click into the box included); `focus` (a `type`, after the field has the focus and before the first key): a plain field may
    /// RELEASE the shield; `recheck`: a re-read of a released field.
    pub fn note_gate(&mut self, env: &dyn Env, info: &Value) {
        if !self.recording || self.cur_mut().is_none() {
            return;
        }
        match info.get("stage").and_then(Value::as_str) {
            Some("gate") => {
                let box_ = match info.get("box") {
                    Some(Value::List(items)) => items
                        .iter()
                        .map(|v| match v {
                            Value::Int(i) => Some(*i as f64),
                            Value::Float(f) => Some(*f),
                            _ => None,
                        })
                        .collect::<Option<Vec<f64>>>(),
                    _ => None,
                };
                let secret = info.get("secret").is_some_and(crate::act::truthy);
                let verb = info.get("verb").and_then(Value::as_str).map(str::to_string);
                let k = {
                    let Some(cur) = self.cur_mut() else { return };
                    cur.gates.push(GateNote { verb, box_, secret });
                    i64::try_from(cur.gates.len() - 1).unwrap_or(0)
                };
                self.stamp(env, "act", k);
                if secret {
                    self.stick_now(env);
                }
            }
            Some("focus") => self.maybe_release(env, info),
            Some("recheck") => self.recheck(env, info),
            _ => {}
        }
    }

    /// `wants(kind)`: what the verb should READ for the camera, so a session with no take, and a take that did not opt in, send the page NOTHING extra: `plain` before the first key of a call that
    /// may be released, `recheck` after every key of a call that was. False when it cannot tell.
    #[must_use]
    pub fn wants(&self, kind: &str) -> bool {
        if !self.recording || !self.show_typing || !PRECISE || self.sticky() {
            return false;
        }
        let cur = match self.cur {
            Some(i) => self.calls.get(i),
            None => self.extra.as_ref(),
        };
        let Some(cur) = cur else { return false };
        match kind {
            "plain" => cur.eligible && cur.shield && !cur.released && self.inflight == 1,
            "recheck" => cur.released,
            _ => false,
        }
    }

    /// `_recheck`: a mid-typing re-read of a RELEASED field. Anything but `ok` puts the shield back at once and makes it STICK, whatever the page does next.
    fn recheck(&mut self, env: &dyn Env, info: &Value) {
        self.rechecks += 1;
        if info.get("ok") == Some(&Value::Bool(true)) {
            return;
        }
        self.rechecks_failed += 1;
        if let Some(cur) = self.cur_mut() {
            cur.recheck_failed = true;
        }
        self.stick(env, &[]);
    }

    /// `_stick(extra)`: raise the shield NOW and keep it up until a fresh document of the tab arrives in a later call. The tab the film shows holds the stick, and so does every tab in `extra`.
    fn stick(&mut self, env: &dyn Env, extra: &[String]) {
        if !self.sticky() {
            self.sticky_set += 1;
        }
        let mut keys = vec![self.tgt.clone()];
        keys.extend(extra.iter().filter(|k| **k != self.tgt).cloned());
        for key in keys {
            match self.mark_for(&key) {
                None => self.force_sticky = true,
                Some(i) => {
                    let seq = self.seq;
                    let m = &mut self.marks[i].1;
                    m.seq = Some(seq);
                    m.navs = Vec::new();
                    m.inherited = false;
                }
            }
        }
        self.raise(env);
    }

    fn stick_now(&mut self, env: &dyn Env) {
        self.gate_sticks += 1;
        self.stick(env, &[]);
    }

    /// `_maybe_release`: a `type`'s focus reading is in and no key has been sent: lower the shield its call raised, ONLY IF every condition holds and otherwise leave it exactly as it is (every
    /// doubt stays shielded).
    fn maybe_release(&mut self, env: &dyn Env, info: &Value) {
        let Some(cur) = (match self.cur {
            Some(i) => self.calls.get(i),
            None => self.extra.as_ref(),
        }) else {
            return;
        };
        if !self.show_typing || !PRECISE || !cur.eligible || cur.released || !cur.shield {
            return;
        }
        if self.sticky() || self.inflight != 1 || !s_eq(info.get("verb").and_then(Value::as_str), "type") || info.get("secret").is_some_and(crate::act::truthy) {
            return;
        }
        if cur.gates.iter().any(|g| g.secret) {
            return;
        }
        let plain_ok = matches!(info.get("plain"), Some(p @ Value::Dict(_)) if p.get("ok") == Some(&Value::Bool(true)));
        if !plain_ok || !env.shield_up() {
            return;
        }
        self.lower_at = None;
        env.release();
        if let Some(cur) = self.cur_mut() {
            cur.released = true;
        }
        self.released += 1;
    }

    // -- the page -----------------------------------------------------------------------------

    /// `note_nav(loader_id, session_id)`: the browser saw the top frame commit a DOCUMENT (a cross-document navigation, a reload or a history navigation). Counted once per loader id. A FRESH one is
    /// noted for the tab it happened in and lifts that tab's stick only through [`Core::lift_if_navigated`]; a back/forward navigation, a cache restore or one of an unknown kind lifts nothing and
    /// puts the shield of its tab (back) up AT ONCE.
    pub fn note_nav(&mut self, env: &dyn Env, loader: &str, session: Option<&str>) {
        if !self.recording {
            return;
        }
        let sid = env.page_session();
        if let Some(session) = session {
            if !sid.is_empty() && session != sid {
                return;
            }
        }
        let kind = env.nav_kind(loader);
        let fresh = kind.as_deref().is_some_and(|k| NAV_LIFTS.contains(&k));
        let known = self.seen.iter().any(|l| l == loader);
        if known && fresh {
            return;
        }
        if !known {
            self.documents_seen += 1;
        }
        self.seen.retain(|l| l != loader);
        self.seen.push(loader.to_string());
        while self.seen.len() > 256 {
            self.seen.remove(0);
        }
        let Some(i) = self.mark_ix(&self.tgt.clone()) else { return };
        if !fresh {
            // BACK, FORWARD, a cache restore, or a kind Chrome did not say: the document that held the typed value may be what is showing now, so the stick is (again) outstanding from THIS call on, any
            // lift waiting is cancelled, and the shield is up before the next frame
            self.marks[i].1.seq = Some(self.seq);
            self.history_reraised += 1;
            self.lower_at = None;
            self.raise(env);
            return;
        }
        if self.marks[i].1.seq.is_some() {
            let (seq, now) = (self.seq, env.now());
            let m = &mut self.marks[i].1;
            m.navs.push((loader.to_string(), seq, now));
            let extra = m.navs.len().saturating_sub(64);
            m.navs.drain(..extra);
        }
    }

    /// `_arrived_after_the_setting_call`: the time of the latest FRESH document of the tab the film shows, seen after a LATER call had begun than the one that set its stick, or `None`.
    fn arrived_after_the_setting_call(&self) -> Option<f64> {
        let i = self.mark_ix(&self.tgt)?;
        let m = &self.marks[i].1;
        let seq = m.seq?;
        m.navs.iter().filter(|(_, s, _)| *s > seq).map(|(_, _, t)| *t).fold(None, |a: Option<f64>, t| Some(a.map_or(t, |x| x.max(t))))
    }

    /// `_lift_if_navigated`: lift every stick whose own tab loaded a fresh document after the setting call. The shield then comes down `SHIELD_MARGIN_S` after THAT document (the frames of the new page
    /// settle), on the next timer, when the lifted tab is the one the film shows.
    fn lift_if_navigated(&mut self, _env: &dyn Env) {
        let tgt = self.tgt.clone();
        let mut lowered: Option<f64> = None;
        for (key, m) in &mut self.marks {
            let Some(seq) = m.seq else { continue };
            let latest = m.navs.iter().filter(|(_, s, _)| *s > seq).map(|(_, _, t)| *t).fold(None, |a: Option<f64>, t| Some(a.map_or(t, |x| x.max(t))));
            let Some(latest) = latest else { continue };
            m.seq = None;
            m.navs = Vec::new();
            m.inherited = false;
            m.lifted += 1;
            self.lifted_by_navigation += 1;
            if *key == tgt {
                lowered = Some(latest + SHIELD_MARGIN_S);
            }
        }
        if lowered.is_some() {
            self.lower_at = lowered;
        }
    }

    // -- timers -------------------------------------------------------------------------------

    /// `next_due()`: seconds to the next timer (0.0 overdue), or `None` when the camera has no shield timer.
    #[must_use]
    pub fn shield_due(&self, env: &dyn Env) -> Option<f64> {
        if !self.recording {
            return None;
        }
        let now = env.now();
        let mut due: Vec<f64> = Vec::new();
        if self.sticky() && self.inflight == 0 && self.arrived_after_the_setting_call().is_some() {
            due.push(0.0); // a document arrived: `tick` lifts the stick
        }
        if env.shield_up() && !self.holds() && self.inflight == 0 {
            if let Some(at) = self.lower_at {
                due.push(at - now);
            }
        }
        due.into_iter().reduce(f64::min).map(|d| d.max(0.0))
    }

    /// How many follows still wait for the first frame of the page they entered.
    #[must_use]
    pub fn awaiting_first_frame(&self) -> usize {
        self.follow_open.len()
    }

    /// Is a stretch of a differently-sized viewport open now?
    #[must_use]
    pub fn vp_is_open(&self) -> bool {
        self.vp_open.is_some()
    }

    /// A call on another session began (`true`) or ended (`false`): the server is busy, so no timer of the shield runs.
    pub fn other_call(&mut self, begin: bool) {
        self.other_running = if begin { self.other_running + 1 } else { (self.other_running - 1).max(0) };
    }

    /// Is the server between calls (the only moment the frozen camera's timers ran)?
    fn idle(&self) -> bool {
        self.calls_running == 0 && self.other_running == 0
    }

    /// The shield's timers alone: the lift by a fresh document and the lowering after the margin. Only between calls.
    pub fn tick_shield(&mut self, env: &dyn Env) {
        if !self.recording || !self.idle() {
            return;
        }
        let now = env.now();
        if self.inflight == 0 {
            self.lift_if_navigated(env);
        }
        if env.shield_up() && !self.holds() && self.inflight == 0 && self.lower_at.is_some_and(|at| now >= at) {
            self.lower_at = None;
            Self::lower(env);
        }
    }

    /// `tick()`: lower the shield when its margin has passed (and nothing is sticky or in flight), and note a held dialog.
    pub fn tick(&mut self, env: &dyn Env) {
        self.tick_shield(env);
        self.sample_dialog(env);
    }

    /// `_sample_dialog`: mark the film when a dialog iris has SEEN is held or released.
    pub fn sample_dialog(&mut self, env: &dyn Env) {
        let held = env.dialog_held();
        if held != self.dialog_held {
            self.dialog_held = held;
            if held {
                self.dialogs_marked += 1;
            }
            let _ = env.send(format!("__iris.setDialog({})", if held { "true" } else { "false" }));
        }
    }

    // -- the pointer --------------------------------------------------------------------------

    /// `_on_pointer(point)`, the cursor half: draw the cursor at `point` (the relay does nothing while shielded).
    pub fn on_pointer(&mut self, env: &dyn Env, point: (f64, f64)) {
        if self.recording {
            env.cursor(point);
        }
    }

    /// `_on_pointer(point)`, the ripple half: when this call clicks and the pointer has LANDED (not passed through a glide), open a ripple there once.
    pub fn on_landing(&mut self, env: &dyn Env, point: (f64, f64)) {
        if !self.recording {
            return;
        }
        let where_ = (point.0 as i64, point.1 as i64);
        let ripple = match self.cur_mut() {
            Some(cur) if cur.click && !cur.rippled.contains(&where_) => {
                cur.rippled.insert(where_);
                true
            }
            _ => false,
        };
        if ripple {
            env.ripple_at(point);
        }
    }

    // -- the edges ----------------------------------------------------------------------------

    /// `_mark(kind, on, ordinal)`: bank a `tab-switch` or `viewport` stretch on the compositor's clock. A send that fails is counted, never raised.
    fn mark(&mut self, env: &dyn Env, kind: &str, on: bool, ordinal: i64) {
        if !env.send(format!("__iris.liveMark(\"{kind}\",{},{ordinal})", i32::from(on))) {
            self.live_marks_failed += 1;
        }
    }

    /// `frame_gate(msg)`: for each frame of the page the take films, will the camera take it? True relays it (the relay still shields it or pushes it), False DROPS it because the page's viewport is not
    /// the film's size. Also notes the first frame of a followed page, which closes the `tab-switch` stretch. A frame whose size cannot be read is relayed.
    pub fn frame_gate(&mut self, env: &dyn Env, device: Option<(f64, f64)>) -> bool {
        if !self.follow_open.is_empty() {
            let now = env.now();
            for idx in std::mem::take(&mut self.follow_open) {
                let f = &mut self.follows[idx];
                f.first_frame_s = Some(py_round3(now - f.t));
            }
            self.mark(env, "tab-switch", false, 0);
        }
        let Some((w, h)) = device.filter(|(w, h)| valid_size(*w) && valid_size(*h)) else { return true };
        let (rw, rh) = *self.ref_size.get_or_insert((w, h));
        let off = !self.fits(env, w, h);
        if let Some(open) = self.vp_open {
            let span = &self.vp_spans[open];
            if !off || (w - span.width).abs() > VIEWPORT_TOLERANCE_PX || (h - span.height).abs() > VIEWPORT_TOLERANCE_PX {
                self.mark(env, "viewport", false, i64::try_from(open).unwrap_or(0));
                self.vp_open = None;
            }
        }
        if !off {
            return true;
        }
        if self.vp_open.is_none() {
            if self.vp_spans.len() >= VP_SPANS_MAX {
                self.vp_capped = true; // still DROPPED (a stretched frame is never the answer), no longer listed
                return false;
            }
            self.vp_spans.push(Span { width: w, height: h, reference: (rw, rh), window: env.window(), dpr: env.dpr(), frames_dropped: 0 });
            let ix = self.vp_spans.len() - 1;
            self.vp_open = Some(ix);
            self.mark(env, "viewport", true, i64::try_from(ix).unwrap_or(0));
        }
        if let Some(ix) = self.vp_open {
            self.vp_spans[ix].frames_dropped += 1;
        }
        false
    }

    /// `_fits`: true when a frame of `w` x `h` shows the take's viewport: the reference size, within the tolerance, or that size scaled by the browser's CURRENT whole-number pixel ratio.
    fn fits(&self, env: &dyn Env, w: f64, h: f64) -> bool {
        let Some((rw, rh)) = self.ref_size else { return true };
        let tol = VIEWPORT_TOLERANCE_PX;
        if (w - rw).abs() <= tol && (h - rh).abs() <= tol {
            return true;
        }
        match env.dpr() {
            Some(dpr) if dpr > 1.0 && (dpr - dpr.round()).abs() < 0.01 => {
                let k = dpr.round();
                (w - k * rw).abs() <= tol * k && (h - k * rh).abs() <= tol * k
            }
            _ => false,
        }
    }

    /// Notes of a follow that stand while the take is shielded: see [`Shared::followed`].
    fn follow_record(&mut self, env: &dyn Env, target: &str) {
        let idx = self.follows.len();
        if idx >= FOLLOWS_MAX {
            self.follows_capped = true;
            return;
        }
        let at = env.now();
        self.follows.push(Follow { n: idx, target: (!target.is_empty()).then(|| target.to_string()), at_s: py_round3(at - self.began), first_frame_s: None, t: at });
        self.follow_open.push(idx);
        self.mark(env, "tab-switch", true, i64::try_from(idx).unwrap_or(0));
    }
}

fn py_round3(x: f64) -> f64 {
    (x * 1000.0).round() / 1000.0
}

fn valid_size(v: f64) -> bool {
    v.is_finite() && v > 0.0
}

/// `_key(target_id, session)`: the record key of a tab: its target id, or (a switch that named none) its page session, so two nameless tabs never share one.
#[must_use]
pub fn key_of(target_id: &str, session: &str) -> String {
    if target_id.is_empty() {
        format!("session:{session}")
    } else {
        target_id.to_string()
    }
}

/// The shared half of the camera: the core behind its one lock, and the environment it acts through.
pub struct Shared {
    pub env: Arc<dyn Env>,
    core: Mutex<Core>,
}

impl Shared {
    #[must_use]
    pub fn new(env: Arc<dyn Env>, core: Core) -> Shared {
        Shared { env, core: Mutex::new(core) }
    }

    /// The core, locked. A poisoned lock is taken as it is: a panic in one hook must never take the shield's bookkeeping down with it (and the hooks that can panic fail closed, below).
    pub fn lock(&self) -> MutexGuard<'_, Core> {
        self.core.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Run `f` over the core; a panic in it keeps the shield UP (`_force_sticky`) and the take going, because the shield's bookkeeping failing must be able to cost a frame and never leak one.
    pub fn guarded<R>(&self, f: impl FnOnce(&mut Core, &dyn Env) -> R) -> Option<R> {
        let env: &dyn Env = &*self.env;
        let mut core = self.lock();
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&mut core, env))) {
            Ok(r) => Some(r),
            Err(_) => {
                core.force_sticky = true;
                env.shield(true, Some(SHIELD_TEXT));
                None
            }
        }
    }

    /// `followed(old, new, target_id)`: the tap FOLLOWS a tab switch (called at the moment the page changed, BEFORE the screencast restarts on the new page): the stick is kept per TARGET.
    ///
    ///   * an outstanding stick of the tab being left is CARRIED to the tab being entered (the film stays a card across the switch), as that tab's own record, lifted only by that tab's own fresh
    ///     document in a later call;
    ///   * a tab entered with an outstanding stick of its own (the tab a credential was typed into) has the shield RAISED here, before the first frame of it can arrive, and a navigation of the
    ///     OTHER tab cannot have lifted it;
    ///   * a LIFTED tab is read when it is entered: a history entry that moved while it was off screen, or one that could not be read, RE-RAISES its stick.
    ///
    /// The two entry reads wait on the browser, so the lock is let go for each. Never panics into the switch; a doubt keeps the shield up.
    pub fn followed(&self, old_session: &str, new_session: &str, target_id: &str) {
        let env: &dyn Env = &*self.env;
        {
            let mut c = self.lock();
            if !c.recording {
                return;
            }
            c.following = true;
        }
        let key = key_of(target_id, new_session);
        // phase A: is there a record of the tab being left, so its entry must be read?
        let (moved, need_left) = {
            let c = self.lock();
            let moved = c.tgt != key;
            (moved, moved && c.mark_ix(&c.tgt).is_some())
        };
        let left_entry = need_left.then(|| env.entry_of(old_session));
        // phase B: the tab being left remembers where it stood; the film now shows the entered tab (a commit that arrives while the next read waits is that tab's)
        let need_entered = {
            let mut c = self.lock();
            if moved {
                if let Some(e) = left_entry {
                    if e.is_none() {
                        c.entry_unread += 1;
                    }
                    let leaving = c.tgt.clone();
                    if let Some(i) = c.mark_ix(&leaving) {
                        c.marks[i].1.left = e;
                    }
                }
            }
            c.prior = Some(c.tgt.clone());
            c.tgt = key.clone();
            if let Some(cur) = c.cur_mut() {
                if !cur.targets.contains(&key) {
                    cur.targets.push(key.clone());
                }
            }
            moved && c.mark_ix(&key).is_some_and(|i| c.marks[i].1.seq.is_none())
        };
        let entered_entry = need_entered.then(|| env.entry_of(new_session));
        // phase C
        let mut c = self.lock();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| c.follow_rest(env, &key, moved, entered_entry)));
        if result.is_err() {
            // the shield bookkeeping never fails a switch, and a doubt keeps the shield up
            c.force_sticky = true;
            c.raise(env);
        }
        c.following = false;
        c.follow_record(env, target_id);
    }
}

impl Core {
    fn follow_rest(&mut self, env: &dyn Env, key: &str, moved: bool, entered_entry: Option<Option<i64>>) {
        let leaving = self.leaving_of(key);
        let mut reraised = false;
        if let (Some(entry), Some(i)) = (entered_entry, self.mark_ix(key)) {
            if entry.is_none() {
                self.entry_unread += 1;
            }
            let (seq_now, left) = (self.seq, self.marks[i].1.left);
            if self.marks[i].1.seq.is_none() && (entry.is_none() || left.is_none() || entry != left) {
                let m = &mut self.marks[i].1;
                m.seq = Some(seq_now);
                m.navs = Vec::new();
                m.inherited = false;
                self.background_reraised += 1;
                reraised = true;
            }
        }
        if let Some(i) = self.mark_ix(key) {
            self.marks[i].1.left = None;
        }
        let carry = moved && leaving.as_ref().is_some_and(|l| self.outstanding(l)) && !self.outstanding(key);
        if carry {
            let carried_seq = leaving.as_ref().and_then(|l| self.mark_ix(l).and_then(|i| self.marks[i].1.seq));
            match self.mark_for(key) {
                None => self.force_sticky = true, // no room for a record: the film stays shielded, for good
                Some(i) => {
                    // The carried stick keeps the SETTING call's number, so a fresh document of this tab that loads in the quiet after the switch call is "in a later call" than the credential
                    let m = &mut self.marks[i].1;
                    m.seq = carried_seq;
                    m.navs = Vec::new();
                    m.inherited = true;
                    self.carried += 1;
                }
            }
        } else if moved && self.outstanding(key) && !reraised {
            self.switch_reraised += 1;
        }
        if self.sticky() {
            self.lower_at = None;
            self.raise(env);
        }
    }

    /// The key of the tab the film showed before the switch to `key`: kept in `prior` by [`Shared::followed`].
    fn leaving_of(&self, key: &str) -> Option<String> {
        self.prior.as_ref().filter(|p| p.as_str() != key).cloned()
    }
}

// -------------------------------------------------------------------------------------------------
// THE SHIELD'S RULE: which calls can type. A default that fails CLOSED.
// -------------------------------------------------------------------------------------------------

/// The act verbs that cannot put a character in a field (`live_film.NO_TEXT_VERBS`): every other verb, and any verb a later build adds, is shielded.
pub const NO_TEXT_VERBS: [&str; 9] = ["click", "dblclick", "hover", "select", "check", "scroll", "contextmenu", "wheel", "drag"];
/// `live_film.NO_TEXT_TOOLS`: every MCP tool that carries a `session` and cannot type.
pub const NO_TEXT_TOOLS: [&str; 13] =
    ["iris_upload", "iris_tabs", "iris_record_start", "iris_record_stop", "iris_observe", "iris_pause", "iris_wait", "iris_look", "iris_measure", "iris_check", "iris_baseline", "iris_snap", "iris_close"];

/// `live_film.text_capable`: can the call put a character in a page, so that it must be shielded? When it cannot tell (an argument of the wrong shape, an unknown tool) the answer is YES.
#[must_use]
pub fn text_capable(name: &str, args: &Value) -> bool {
    if NO_TEXT_TOOLS.contains(&name) {
        return false;
    }
    if name == "iris_flow" {
        // `save` writes a file only
        return !(matches!(args, Value::Dict(_)) && args.get("action").and_then(Value::as_str) == Some("save"));
    }
    if name == "iris_act" {
        if !matches!(args, Value::Dict(_)) {
            return true;
        }
        if args.get("text").is_some_and(|t| !matches!(t, Value::Null)) {
            return true;
        }
        let verbs: Vec<Option<&str>> = match args.get("steps") {
            Some(Value::List(steps)) if !steps.is_empty() => steps.iter().map(|st| st.get("verb").and_then(Value::as_str)).collect(),
            _ => vec![args.get("verb").and_then(Value::as_str)],
        };
        return verbs.iter().any(|v| v.is_none_or(|v| !NO_TEXT_VERBS.contains(&v)));
    }
    true
}

/// `click_call(name, args)`: true when the call clicks (a `click` or `dblclick` verb, alone or in a batch): the pointer's landing in it opens a ripple.
#[must_use]
pub fn click_call(name: &str, args: &Value) -> bool {
    if name != "iris_act" || !matches!(args, Value::Dict(_)) {
        return false;
    }
    let verbs: Vec<Option<&str>> = match args.get("steps") {
        Some(Value::List(steps)) if !steps.is_empty() => steps.iter().map(|st| st.get("verb").and_then(Value::as_str)).collect(),
        _ => vec![args.get("verb").and_then(Value::as_str)],
    };
    verbs.iter().any(|v| matches!(v, Some("click" | "dblclick")))
}

/// `_sensitive(result, steps)`: true when the call typed into a credential field: a step row (or a batch step) says `sensitive`.
fn sensitive(result: Option<&Value>, steps: &[CallStep]) -> bool {
    if steps.iter().any(|s| s.sensitive) {
        return true;
    }
    let Some(r @ Value::Dict(_)) = result else { return false };
    if r.get("sensitive").is_some_and(crate::act::truthy) {
        return true;
    }
    matches!(r.get("steps"), Some(Value::List(items)) if items.iter().any(|st| matches!(st, Value::Dict(_)) && st.get("sensitive").is_some_and(crate::act::truthy)))
}

/// `precise_eligible(name, args)`: true when a call may have its shield RELEASED once the field is known to be plain: a single `iris_act` `type` of a short literal text that does not look like a
/// secret. A batch, a `press`, a `clear`, a prompt's `text`, a flow and every other tool never are. False when it cannot tell.
#[must_use]
pub fn precise_eligible(name: &str, args: &Value) -> bool {
    if name != "iris_act" || !matches!(args, Value::Dict(_)) || !PRECISE {
        return false;
    }
    if args.get("steps").is_some_and(crate::act::truthy) || args.get("text").is_some_and(|t| !matches!(t, Value::Null)) || args.get("verb").and_then(Value::as_str) != Some("type") {
        return false;
    }
    match args.get("value") {
        Some(Value::Str(v)) => {
            let n = v.chars().count();
            n > 0 && n <= TYPE_RELEASE_MAX && !looks_secret(v)
        }
        _ => false,
    }
}

/// `typed_texts(name, args)`: every text a call would TYPE into a page, from its arguments. A `press` carries a key name and is not typed text. A number is typed as its digits.
#[must_use]
pub fn typed_texts(name: &str, args: &Value) -> Vec<String> {
    let mut out = Vec::new();
    if name != "iris_act" || !matches!(args, Value::Dict(_)) {
        return out;
    }
    let mut items: Vec<&Value> = vec![args];
    if let Some(Value::List(steps)) = args.get("steps") {
        items.extend(steps.iter().filter(|st| matches!(st, Value::Dict(_))));
    }
    for item in items {
        if item.get("verb").and_then(Value::as_str) == Some("type") {
            match item.get("value") {
                None | Some(Value::Null | Value::Bool(_)) => {}
                Some(Value::Str(v)) => out.push(v.clone()),
                Some(Value::Int(i)) => out.push(i.to_string()),
                Some(Value::Float(f)) => out.push(iris_verdict::pystr::float_repr(*f)),
                Some(_) => out.push("{{unreadable}}".to_string()), // a value of a shape iris cannot read is a secret
            }
        }
    }
    match args.get("text") {
        Some(Value::Str(t)) => out.push(t.clone()),
        Some(Value::Int(i)) => out.push(i.to_string()),
        Some(Value::Float(f)) => out.push(iris_verdict::pystr::float_repr(*f)),
        _ => {}
    }
    out
}

/// `typed_secret_shape(name, args)`: true when any text the call would type LOOKS like a secret.
#[must_use]
pub fn typed_secret_shape(name: &str, args: &Value) -> bool {
    typed_texts(name, args).iter().any(|t| looks_secret(t))
}

const KEY_PREFIXES: [&str; 18] = ["sk-", "pk_", "rk_", "ghp_", "gho_", "ghs_", "github_pat_", "xoxa-", "xoxb-", "xoxp-", "xoxr-", "xoxs-", "AKIA", "ASIA", "AIza", "eyJ", "ya29.", "glpat-"];
const KEY_PREFIXES_MORE: [&str; 3] = ["npm_", "Bearer ", "Basic "];
const LABEL_WORDS: [&str; 16] =
    ["password", "passwd", "pwd", "passcode", "passphrase", "secret", "token", "apikey", "api_key", "bearer", "authorization", "credentials", "credential", "otp", "pin", ""];
const WORD_MAX: usize = 18;
const PUNCT: &str = ".,;:!?()[]{}\"'\u{201c}\u{201d}\u{2018}\u{2019}";

fn is_label(token: &str) -> bool {
    !token.is_empty() && LABEL_WORDS.contains(&token)
}

fn trim_punct(token: &str) -> &str {
    token.trim_matches(|c: char| PUNCT.contains(c))
}

/// A letter of a script iris knows how to call a word: ASCII, or a cased letter. A script with no case (CJK, Arabic, Hebrew) is NOT called a word here, which can only keep a shield up: the frozen
/// test is `str.isalpha()`, and this one is deliberately narrower (a combining mark Rust counts as alphabetic must never make a secret read as a word).
fn alpha(c: char) -> bool {
    c.is_ascii_alphabetic() || (c.is_alphabetic() && (c.is_lowercase() || c.is_uppercase()))
}

fn is_word(token: &str) -> bool {
    let core = trim_punct(token);
    if is_label(&core.to_lowercase()) {
        return false;
    }
    let chars: Vec<char> = core.chars().collect();
    if chars.is_empty() || chars.len() > WORD_MAX {
        return false;
    }
    chars.iter().enumerate().all(|(i, c)| alpha(*c) || (matches!(c, '\'' | '-' | '\u{2019}') && i > 0 && i + 1 < chars.len()))
}

/// Is `c` a format character (Unicode category Cf)? A zero-width or bidi control: dropped before the shape tests.
fn format_char(c: char) -> bool {
    matches!(c as u32,
        0x00AD | 0x0600..=0x0605 | 0x061C | 0x06DD | 0x070F | 0x08E2 | 0x180E | 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2064 | 0x2066..=0x206F | 0xFEFF | 0xFFF9..=0xFFFB
        | 0x110BD | 0x110CD | 0x13430..=0x13438 | 0x1BCA0..=0x1BCA3 | 0x1D173..=0x1D17A | 0xE0001 | 0xE0020..=0xE007F)
}

fn digits_run(value: &str) -> bool {
    // `\A[0-9][0-9 \-.]{2,30}\Z`
    let chars: Vec<char> = value.chars().collect();
    if chars.len() < 3 || chars.len() > 31 || !chars[0].is_ascii_digit() {
        return false;
    }
    chars[1..].iter().all(|c| c.is_ascii_digit() || matches!(c, ' ' | '-' | '.'))
}

fn shape(value: &str, whole: bool) -> bool {
    if KEY_PREFIXES.iter().chain(KEY_PREFIXES_MORE.iter()).any(|p| value.starts_with(p)) {
        return true;
    }
    if digits_run(value) && value.chars().filter(char::is_ascii_digit).count() >= 4 {
        return true; // a PIN, a code, a card number, a phone number
    }
    if whole {
        return false;
    }
    let letters = value.chars().any(char::is_alphabetic);
    let digits = value.chars().any(|c| c.is_numeric());
    let upper = value.chars().any(char::is_uppercase);
    let lower = value.chars().any(char::is_lowercase);
    let symbol = value.chars().any(|c| !c.is_alphanumeric() && !matches!(c, '-' | '_' | '.' | '@'));
    if value.chars().count() >= 24 {
        return true;
    }
    if digits && letters && value.chars().count() >= 6 {
        return true;
    }
    upper && lower && symbol
}

/// `looks_secret(value)`: true when typed text LOOKS like a secret, which keeps the shield up even over a field the page calls plain. A second net under the field's classification, erring toward yes:
/// a placeholder, a token, a PIN or card number, a password-shaped word. An empty or non-text value is a secret.
#[must_use]
pub fn looks_secret(value: &str) -> bool {
    if value.is_empty() {
        return true;
    }
    let value: String = value.chars().filter(|c| !format_char(*c)).collect();
    if value.contains("{{") || value.contains("}}") {
        return true;
    }
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return false;
    }
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    let many = tokens.len() > 1;
    if shape(trimmed, many) {
        return true;
    }
    for token in &tokens {
        if many && is_word(token) {
            continue; // an ordinary word of a sentence: nothing to test in it
        }
        let core = if many { trim_punct(token) } else { token };
        if shape(core, false) || is_label(&core.trim_matches(|c| c == '=' || c == ':').to_lowercase()) {
            return true;
        }
        for part in core.split(['=', ':']).skip(1) {
            if !part.is_empty() && (shape(part, false) || is_label(&part.to_lowercase())) {
                return true;
            }
        }
    }
    many && !tokens.iter().all(|t| is_word(t))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};

    /// A fake world: the shield's flag, a log of what was sent to the compositor, a settable clock, and canned entries and kinds.
    #[derive(Default)]
    struct Fake {
        up: AtomicBool,
        clock: Mutex<f64>,
        sent: Mutex<Vec<String>>,
        kinds: Mutex<HashMap<String, String>>,
        entries: Mutex<HashMap<String, Option<i64>>>,
        session: Mutex<String>,
        frames: AtomicI64,
    }

    impl Fake {
        fn at(&self, t: f64) {
            *self.clock.lock().unwrap() = t;
        }
        fn kind(&self, loader: &str, kind: &str) {
            self.kinds.lock().unwrap().insert(loader.into(), kind.into());
        }
        fn entry(&self, session: &str, e: Option<i64>) {
            self.entries.lock().unwrap().insert(session.into(), e);
        }
    }

    impl Env for Fake {
        fn now(&self) -> f64 {
            *self.clock.lock().unwrap()
        }
        fn shield(&self, on: bool, _text: Option<&str>) {
            self.up.store(on, Ordering::SeqCst);
        }
        fn shield_up(&self) -> bool {
            self.up.load(Ordering::SeqCst)
        }
        fn send(&self, expression: String) -> bool {
            self.sent.lock().unwrap().push(expression);
            true
        }
        fn relay_now(&self) -> f64 {
            self.now()
        }
        fn frames(&self) -> i64 {
            self.frames.load(Ordering::SeqCst)
        }
        fn nav_kind(&self, loader: &str) -> Option<String> {
            self.kinds.lock().unwrap().get(loader).cloned()
        }
        fn entry_of(&self, session: &str) -> Option<i64> {
            self.entries.lock().unwrap().get(session).copied().flatten()
        }
        fn page_session(&self) -> String {
            self.session.lock().unwrap().clone()
        }
        fn window(&self) -> Option<(i64, i64)> {
            Some((1280, 800))
        }
        fn dpr(&self) -> Option<f64> {
            Some(1.0)
        }
        fn cursor(&self, _: (f64, f64)) {}
        fn ripple_at(&self, _: (f64, f64)) {}
        fn dialog_held(&self) -> bool {
            false
        }
    }

    fn act(verb: &str, value: Option<&str>) -> Value {
        let mut pairs = vec![("verb".to_string(), Value::Str(verb.into()))];
        if let Some(v) = value {
            pairs.push(("value".to_string(), Value::Str(v.into())));
        }
        Value::dict(pairs)
    }

    fn gate(secret: bool) -> Value {
        Value::dict(vec![("stage".into(), Value::Str("gate".into())), ("verb".into(), Value::Str("type".into())), ("secret".into(), Value::Bool(secret)), ("box".into(), Value::Null)])
    }

    fn world() -> (Arc<Fake>, Shared) {
        let fake = Arc::new(Fake::default());
        *fake.session.lock().unwrap() = "page-a".into();
        let shared = Shared::new(Arc::clone(&fake) as Arc<dyn Env>, Core::new(false, 0.0, "tab-a"));
        (fake, shared)
    }

    /// One whole call as the registry drives it: begin, the gate's note (if any), end.
    fn call(shared: &Shared, fake: &Fake, name: &str, args: &Value, gate_note: Option<Value>, sensitive: bool) {
        let mut c = shared.lock();
        let shielded = c.call_begin(fake, name, args);
        if let Some(g) = gate_note {
            c.note_gate(fake, &g);
        }
        let steps = if sensitive { vec![CallStep { n: 1, action: "type".into(), sensitive: true, ..CallStep::default() }] } else { vec![] };
        c.call_end(fake, shielded, None, steps);
    }

    #[test]
    fn a_text_capable_call_raises_the_shield_before_it_is_dispatched_and_nothing_lowers_it_inside_the_margin() {
        let (fake, shared) = world();
        let mut c = shared.lock();
        assert!(c.call_begin(&*fake, "iris_act", &act("type", Some("hello"))));
        assert!(fake.shield_up(), "up BEFORE the call is dispatched");
        c.tick(&*fake);
        assert!(fake.shield_up(), "a call in flight is never lowered by a timer");
        c.call_end(&*fake, true, None, vec![]);
        fake.at(0.5);
        c.tick(&*fake);
        assert!(fake.shield_up(), "inside the one second margin it stays up");
        fake.at(1.01);
        c.tick(&*fake);
        assert!(!fake.shield_up(), "after the margin, with nothing sticky, it lowers");
    }

    #[test]
    fn a_lowering_that_fell_due_inside_a_pause_happens_when_the_pause_returns_and_the_next_text_call_raises_again() {
        // the frozen loop sleeps inside a pause and services its timers the moment the call returns, BEFORE it reads the next request: two typing calls a pause apart raise twice
        let (fake, shared) = world();
        call(&shared, &fake, "iris_act", &act("type", Some("7")), None, false);
        assert!(fake.shield_up());
        let mut c = shared.lock();
        assert!(!c.call_begin(&*fake, "iris_pause", &Value::dict(vec![])), "a pause is not text-capable");
        fake.at(1.5); // the pause slept past the margin; the server was busy, so no timer ran
        c.call_end(&*fake, false, None, vec![]);
        assert!(!fake.shield_up(), "the call that returned services the timers: the margin has passed and nothing is sticky");
        assert!(c.call_begin(&*fake, "iris_act", &act("type", Some("3"))));
        assert!(fake.shield_up());
        assert_eq!(c.raises, 2, "the second call raised a shield that had really been lowered");
    }

    #[test]
    fn a_credential_field_sticks_the_shield_and_the_margin_does_not_lower_it() {
        let (fake, shared) = world();
        call(&shared, &fake, "iris_act", &act("type", Some("hunter2-secret")), Some(gate(true)), true);
        fake.at(5.0);
        let mut c = shared.lock();
        c.tick(&*fake);
        assert!(c.sticky() && fake.shield_up(), "a stick outlives the margin");
        assert_eq!((c.gate_sticks, c.sticky_set, c.targets_sticky()), (1, 1, 1));
    }

    #[test]
    fn only_a_fresh_document_of_a_later_call_lifts_a_stick() {
        let (fake, shared) = world();
        call(&shared, &fake, "iris_act", &act("type", Some("hunter2-secret")), Some(gate(true)), true);
        // a document arriving during the setting call's own life does not lift
        {
            let mut c = shared.lock();
            fake.kind("L0", "differentDocument");
            c.note_nav(&*fake, "L0", Some("page-a"));
        }
        fake.at(2.0);
        {
            let mut c = shared.lock();
            c.tick(&*fake);
            assert!(c.sticky(), "a document that arrived before a LATER call began lifts nothing");
        }
        // a later call begins, then a fresh document arrives
        {
            let mut c = shared.lock();
            let s = c.call_begin(&*fake, "iris_observe", &Value::Null);
            assert!(!s);
            fake.kind("L1", "differentDocument");
            c.note_nav(&*fake, "L1", Some("page-a"));
            c.call_end(&*fake, false, None, vec![]);
            assert!(!c.sticky(), "a fresh document in a later call lifts the stick");
            assert_eq!(c.lifted_by_navigation, 1);
        }
        assert!(fake.shield_up(), "the shield comes down a margin after the document, not at once");
        fake.at(4.5);
        shared.lock().tick(&*fake);
        assert!(!fake.shield_up());
    }

    #[test]
    fn a_back_or_forward_document_or_one_of_unknown_kind_never_lifts_and_raises_again() {
        for kind in [Some("historyDifferentDocument"), Some("type:BackForwardCacheRestore"), None] {
            let (fake, shared) = world();
            call(&shared, &fake, "iris_act", &act("type", Some("hunter2-secret")), Some(gate(true)), true);
            let mut c = shared.lock();
            c.call_begin(&*fake, "iris_observe", &Value::Null);
            if let Some(k) = kind {
                fake.kind("L9", k);
            }
            c.note_nav(&*fake, "L9", Some("page-a"));
            c.call_end(&*fake, false, None, vec![]);
            assert!(c.sticky(), "{kind:?} must not lift");
            assert_eq!(c.history_reraised, 1, "{kind:?}");
            assert!(fake.shield_up());
        }
    }

    #[test]
    fn another_sessions_document_is_not_this_tabs() {
        let (fake, shared) = world();
        call(&shared, &fake, "iris_act", &act("type", Some("hunter2-secret")), Some(gate(true)), true);
        let mut c = shared.lock();
        c.call_begin(&*fake, "iris_observe", &Value::Null);
        fake.kind("L1", "differentDocument");
        c.note_nav(&*fake, "L1", Some("some-other-page-session"));
        c.call_end(&*fake, false, None, vec![]);
        assert!(c.sticky(), "a commit of a tab the camera is not filming can only add a shield, never lift one");
    }

    #[test]
    fn a_switch_carries_an_outstanding_stick_and_a_tab_that_held_one_is_shielded_when_entered() {
        let (fake, shared) = world();
        call(&shared, &fake, "iris_act", &act("type", Some("hunter2-secret")), Some(gate(true)), true);
        shared.followed("page-a", "page-b", "tab-b");
        {
            let c = shared.lock();
            assert!(c.sticky() && fake.shield_up(), "the film stays a card across the switch");
            assert_eq!(c.carried, 1);
        }
        // and back to a, which still holds its own stick
        shared.followed("page-b", "page-a", "tab-a");
        let c = shared.lock();
        assert!(c.sticky() && fake.shield_up());
        assert_eq!(c.switch_reraised, 1, "the tab a credential was typed into is up before its first frame");
    }

    #[test]
    fn a_switch_alone_never_lifts_and_a_tab_that_never_held_a_stick_is_shown() {
        let (fake, shared) = world();
        shared.followed("page-a", "page-b", "tab-b");
        let c = shared.lock();
        assert!(!c.sticky() && !fake.shield_up(), "nothing outstanding, nothing carried");
        assert_eq!(c.carried, 0);
    }

    #[test]
    fn a_lifted_tab_is_read_when_it_is_entered_and_a_move_it_did_not_see_or_an_unreadable_entry_raises_again() {
        for (back, expect_up) in [(Some(7), false), (Some(8), true), (None, true)] {
            let (fake, shared) = world();
            call(&shared, &fake, "iris_act", &act("type", Some("hunter2-secret")), Some(gate(true)), true);
            // the stick is lifted by a fresh document in a later call
            {
                let mut c = shared.lock();
                c.call_begin(&*fake, "iris_observe", &Value::Null);
                fake.kind("L1", "differentDocument");
                c.note_nav(&*fake, "L1", Some("page-a"));
                c.call_end(&*fake, false, None, vec![]);
                assert!(!c.sticky());
            }
            fake.entry("page-a", Some(7)); // where tab a stood when left
            shared.followed("page-a", "page-b", "tab-b");
            fake.entry("page-b", Some(1));
            fake.entry("page-a", back); // what it reads when entered again
            *fake.session.lock().unwrap() = "page-b".into();
            shared.followed("page-b", "page-a", "tab-a");
            // the entry read of a tab being LEFT is of `old`; the one of a tab being ENTERED is of `new`: here `new` is page-a again
            let c = shared.lock();
            assert_eq!(c.sticky(), expect_up, "entry {back:?}");
        }
    }

    #[test]
    fn a_follow_marks_the_film_tab_switch_until_the_first_frame_of_the_new_page() {
        let (fake, shared) = world();
        shared.followed("page-a", "page-b", "tab-b");
        {
            let c = shared.lock();
            assert_eq!(c.follows.len(), 1);
            assert!(c.follows[0].first_frame_s.is_none());
        }
        assert!(fake.sent.lock().unwrap().iter().any(|s| s.contains("liveMark(\"tab-switch\",1,0)")));
        fake.at(0.25);
        assert!(shared.lock().frame_gate(&*fake, Some((1280.0, 800.0))));
        let c = shared.lock();
        assert_eq!(c.follows[0].first_frame_s, Some(0.25));
        assert!(fake.sent.lock().unwrap().iter().any(|s| s.contains("liveMark(\"tab-switch\",0,0)")));
    }

    #[test]
    fn a_frame_of_another_size_is_dropped_and_named_a_viewport_span_until_the_size_returns() {
        let (fake, shared) = world();
        let mut c = shared.lock();
        assert!(c.frame_gate(&*fake, Some((1280.0, 800.0))), "the first frame sets the reference");
        assert!(!c.frame_gate(&*fake, Some((640.0, 400.0))));
        assert!(!c.frame_gate(&*fake, Some((640.0, 400.0))));
        assert_eq!((c.vp_spans.len(), c.vp_spans[0].frames_dropped), (1, 2));
        assert!(c.frame_gate(&*fake, Some((1280.0, 800.0))), "the film's own size is taken again");
        assert!(c.frame_gate(&*fake, None), "a frame whose size cannot be read is relayed (the shield still applies)");
    }

    #[test]
    fn the_precise_release_needs_the_opt_in_a_plain_field_and_every_other_condition() {
        let focus = |plain: bool| Value::dict(vec![("stage".into(), Value::Str("focus".into())), ("verb".into(), Value::Str("type".into())), ("secret".into(), Value::Bool(false)), ("plain".into(), Value::dict(vec![("ok".into(), Value::Bool(plain))]))]);
        let run = |show_typing: bool, value: &str, plain: bool| {
            let fake = Arc::new(Fake::default());
            let shared = Shared::new(Arc::clone(&fake) as Arc<dyn Env>, Core::new(show_typing, 0.0, "tab-a"));
            let mut c = shared.lock();
            let args = act("type", Some(value));
            c.call_begin(&*fake, "iris_act", &args);
            c.note_gate(&*fake, &focus(plain));
            (fake.shield_up(), c.released)
        };
        assert_eq!(run(true, "hello world", true), (false, 1), "a plain field, a plain word, the opt-in: released");
        assert_eq!(run(false, "hello world", true), (true, 0), "no opt-in: every text-capable call is shielded");
        assert_eq!(run(true, "hello world", false), (true, 0), "a field that is not POSITIVELY plain stays shielded");
        assert_eq!(run(true, "Zebra-Hunter-7741", true), (true, 0), "a secret-shaped value is never released");
    }

    #[test]
    fn a_failed_recheck_puts_the_shield_back_and_sticks() {
        let (fake, shared) = world();
        let mut c = shared.lock();
        c.show_typing = true;
        c.call_begin(&*fake, "iris_act", &act("type", Some("hello")));
        c.note_gate(&*fake, &Value::dict(vec![("stage".into(), Value::Str("focus".into())), ("verb".into(), Value::Str("type".into())), ("secret".into(), Value::Bool(false)), ("plain".into(), Value::dict(vec![("ok".into(), Value::Bool(true))]))]));
        assert!(!fake.shield_up());
        assert!(c.wants("recheck"));
        c.note_gate(&*fake, &Value::dict(vec![("stage".into(), Value::Str("recheck".into())), ("ok".into(), Value::Bool(false))]));
        assert!(fake.shield_up() && c.sticky(), "a re-read that is not ok sticks the shield");
        assert_eq!((c.rechecks, c.rechecks_failed), (1, 1));
    }

    #[test]
    fn a_bookkeeping_panic_keeps_the_shield_up() {
        let (fake, shared) = world();
        let r = shared.guarded(|_c, _e| -> () { panic!("a bug in the shield's own rule") });
        assert!(r.is_none());
        assert!(fake.shield_up(), "fail closed");
        assert!(shared.lock().sticky());
    }

    #[test]
    fn the_shape_tests_are_the_frozen_ones() {
        for secret in ["sk-live-4f9Zq", "AKIA1234567890", "123456", "Hunter2!x", "a1b2c3d4", "password: hunter", "{{pass}}", "export KEY=sk-abc"] {
            assert!(looks_secret(secret), "{secret}");
        }
        for plain in ["hello", "hello world", "Hi O'Brien", "Hello, world.", "user@example.com"] {
            assert!(!looks_secret(plain), "{plain}");
        }
        assert!(looks_secret("O'Brien"), "a lone token with a quote and both cases is a password shape, as the frozen test says");
        assert!(!looks_secret("123"), "three digits are not four");
        assert!(looks_secret("1234") && looks_secret("12 34 56"));
        assert!(!looks_secret("12"), "two digits are not a run");
        assert!(looks_secret(""), "an empty value is a secret");
        assert!(!looks_secret("   "), "only blanks is nothing");
        assert!(looks_secret("a verylongpasswordwithnospacesatall1"));
        assert!(looks_secret("two words 4455"), "a digit in a sentence shields it");
    }
}
