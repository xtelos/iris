//! The live take's PUMP: the frame tap and `Page.startScreencast` over the session's page (`iris/live_take.py`: `FrameTap`, `LiveTake.pump_start`; P8-46 stage 2).
//!
//! **What the frozen tap is and what this is.** The frozen `FrameTap` is the one early consumer of the browser's pipe in a single-threaded server: it counts, acks and drops (or hands to the
//! relay) every `Page.screencastFrame` a reader sees, and it reports `between_calls` (read by the idle read) and `during_calls` (read by a call's own reader) and a deferral queue that holds the
//! events a reader left for the next one. This server reads the pipe on a thread of its own, so [`TapSink`] is the tap: the READER acks first (`iris-cdp`'s rule, always), then hands the frame
//! to this sink on its own thread, which counts it and passes it to the relay. Nothing is queued, deferred or replayed here, so D-17 holds by construction (every key kept, the true values).
//!
//! `between_calls` and `during_calls` are measured: a frame is `during` while a call of the take's OWN session is in flight ([`TapShared::set_in_call`], set by the camera around each call the
//! registry notes) and `between` otherwise. A frame never counts twice.
//!
//! **The pump's `status`** reads as the frozen tap's does: `starting` until the take stops (the frozen tap moves to `running` on the first frame it READS, which a thread-per-reader server has no
//! single moment for), then `stopped` (Chrome answered the stop), `stop-unconfirmed` (it did not), `refused` (the start was refused or its answer never came and no frame arrived), `not-started` or
//! `browser-gone`. It never reads as a state that did not hold.

use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};

use iris_cdp::{codec, Browser, CdpError, Deadline, FrameMeta, FrameSink, SwitchWatch};
use iris_verdict::Value;

use crate::live_registry::Pump;
use crate::measure::py_round;
use crate::relay::Relay;

/// `live_take.SCREENCAST`.
const SCREENCAST_QUALITY: i64 = 80;
/// How long the start of the screencast is given to answer.
const START_WAIT: Duration = Duration::from_secs(5);
/// `live_take.NOT_FILMED`.
pub const NOT_FILMED: [&str; 2] = ["popups", "other tabs"];
/// `live_take.FOLLOW_MAX`: the most tab switches one take follows.
pub const FOLLOW_MAX: usize = 96;
/// `live_take.RETIRED_MAX`: the page sessions a take remembers having followed away from.
const RETIRED_MAX: usize = 64;
/// How long the follow's own reads of Chrome are given.
const FOLLOW_WAIT: Duration = Duration::from_secs(5);

/// What the camera gives the tap (`FrameTap.on_frame` and `on_follow`): its gate on each frame of the page, and its hook on a tab switch. Neither may block on a read that needs the reader.
pub trait TapHooks: Send + Sync {
    /// Will the camera take this frame (its viewport is the film's size)? `device` is Chrome's `deviceWidth` and `deviceHeight`.
    fn frame_gate(&self, device: Option<(f64, f64)>) -> bool;
    /// The tap follows a switch from `old` to `new`: called BEFORE the screencast restarts on the new page.
    fn followed(&self, old: &str, new: &str, target_id: &str);
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Default)]
struct Gap {
    first: Option<Instant>,
    last: Option<Instant>,
    max: f64,
}

/// What the reader thread's sink and the take's own thread both touch: counters and the one hand-off to the relay.
#[derive(Default)]
pub struct TapShared {
    seen: AtomicI64,
    between: AtomicI64,
    during: AtomicI64,
    bytes_dropped: AtomicI64,
    after_stop: AtomicI64,
    in_call: AtomicBool,
    stop_sent: AtomicBool,
    gap: Mutex<Gap>,
    /// Where the frames go: the camera's relay, or nowhere once the take starts to finish (a late frame is then counted and dropped, never relayed).
    forward: Mutex<Option<Arc<dyn FrameSink>>>,
    /// The page session the take films now (`FrameTap.sid`): a tab switch moves it.
    sid: Mutex<String>,
    /// The camera's gate and follow hooks.
    hooks: Mutex<Option<Arc<dyn TapHooks>>>,
    /// The page sessions the take followed away from: a late frame of one is dropped and counted, never relayed.
    retired: Mutex<Vec<String>>,
    stale_dropped: AtomicI64,
    viewport_dropped: AtomicI64,
    gate_errors: AtomicI64,
    after_cap: AtomicI64,
    retire_answered: AtomicI64,
    retire_errors: AtomicI64,
    /// The targets the take followed to, in order.
    follow_targets: Mutex<Vec<String>>,
    /// Why a follow could not be made (the take then ENDS, named).
    follow_failed: Mutex<Option<String>>,
    /// THE CAPS INSIDE A CALL: the cause of the cap a reader met, and the two things it is judged by.
    capped: Mutex<Option<&'static str>>,
    wall_deadline: Mutex<Option<Instant>>,
    spool_hit: AtomicBool,
    /// The target ids of the tabs the browser held when the take started (`popups_not_filmed`).
    tabs_at_start: Mutex<Vec<String>>,
    /// `b.popups.seq` when the take started: the popups opened since are the difference.
    popups_at_start: Mutex<Option<i64>>,
    /// Queues a `Page.stopScreencast` from the reader's thread: the cap a frame meets inside a call stops the screencast then, once (`_cap_now`).
    stopper: Mutex<Option<iris_cdp::StopHandle>>,
    /// Is the screencast one the take may start again for a fresh frame? True from a start Chrome took until the stop. Held across the queueing, so no restart can follow the take's stop.
    restartable: Mutex<bool>,
}

fn screencast_params() -> Value {
    codec::dict(vec![("format", Value::Str("jpeg".into())), ("quality", Value::Int(SCREENCAST_QUALITY)), ("everyNthFrame", Value::Int(1))])
}

impl TapShared {
    /// Start the screencast again, for the camera's fresh frame when its shield comes down ([`Relay::shield`]). A take that has stopped or met a cap asks nothing and will get no frame (true: the
    /// card stays); false only when nothing could be queued.
    pub fn restart_screencast(&self, handle: &iris_cdp::RestartHandle, stopped: Box<dyn FnOnce() + Send>) -> bool {
        let restartable = lock(&self.restartable);
        if !*restartable || lock(&self.capped).is_some() || lock(&self.follow_failed).is_some() {
            return true;
        }
        let sid = lock(&self.sid).clone();
        handle.restart_screencast(&sid, screencast_params(), stopped)
    }

    /// A call of the take's own session begins (`true`) or ends (`false`): the line between `during_calls` and `between_calls`.
    pub fn set_in_call(&self, on: bool) {
        self.in_call.store(on, Ordering::SeqCst);
    }

    /// Frames this tap has seen.
    #[must_use]
    pub fn seen(&self) -> i64 {
        self.seen.load(Ordering::SeqCst)
    }

    /// Late frames of a page the take followed away from that were dropped.
    #[must_use]
    pub fn stale_dropped(&self) -> i64 {
        self.stale_dropped.load(Ordering::SeqCst)
    }

    /// Frames dropped because the page's viewport is not the film's size.
    #[must_use]
    pub fn viewport_dropped(&self) -> i64 {
        self.viewport_dropped.load(Ordering::SeqCst)
    }

    /// `_popups_since(sess, at_start)`: popups the session opened since the take began, or `None` when it cannot be told.
    #[must_use]
    pub fn popups_opened(&self, b: &Browser) -> Option<i64> {
        let at = (*lock(&self.popups_at_start))?;
        Some((b.popups(|t| t.seq) - at).max(0))
    }

    /// `popups_not_filmed`: the popups opened since the start that the session did not switch to (so none of their frames were filmed), or `None`.
    #[must_use]
    pub fn popups_not_filmed(&self, b: &Browser) -> Option<i64> {
        let opened = self.popups_opened(b)?;
        let known = lock(&self.tabs_at_start).clone();
        let mut followed: Vec<String> = lock(&self.follow_targets).iter().filter(|t| !t.is_empty() && !known.contains(t)).cloned().collect();
        followed.sort();
        followed.dedup();
        Some((opened - i64::try_from(followed.len()).unwrap_or(i64::MAX)).max(0))
    }

    /// The page session the take films now.
    #[must_use]
    pub fn page_session(&self) -> String {
        lock(&self.sid).clone()
    }

    /// The page session the take is about to film (set before the camera is built, so its record of the tab and its nav filter know it).
    pub fn set_page_session(&self, session: &str) {
        *lock(&self.sid) = session.to_string();
    }

    /// Install the camera's hooks (`tap.on_frame`, `tap.on_follow`).
    pub fn set_hooks(&self, hooks: Arc<dyn TapHooks>) {
        *lock(&self.hooks) = Some(hooks);
    }

    /// The wall cap's deadline: a frame read after it is a cap met inside a call.
    pub fn set_wall_deadline(&self, at: Instant) {
        *lock(&self.wall_deadline) = Some(at);
    }

    /// The camera met the spool cap (the compositor's byte count, or the part file's): a frame read from now is a cap met inside a call.
    pub fn set_spool_hit(&self) {
        self.spool_hit.store(true, Ordering::SeqCst);
    }

    /// The cap a reader met inside a call, if any (`tap.capped`).
    #[must_use]
    pub fn capped(&self) -> Option<&'static str> {
        *lock(&self.capped)
    }

    /// Why the follow of a tab switch could not be made, if it could not.
    #[must_use]
    pub fn follow_failed(&self) -> Option<String> {
        lock(&self.follow_failed).clone()
    }

    /// `cap_check`: the cap this take has reached, as the tap asks at every frame inside a call. Cheap; never panics.
    fn cap_check(&self) -> Option<&'static str> {
        if lock(&self.wall_deadline).is_some_and(|at| Instant::now() >= at) {
            return Some("wall-cap");
        }
        self.spool_hit.load(Ordering::SeqCst).then_some("spool-cap")
    }
}

/// The browser's observer of a tab switch: the tap FOLLOWS it (`FrameTap.on_switch`).
struct TapSwitch {
    shared: Arc<TapShared>,
}

impl SwitchWatch for TapSwitch {
    /// The page session the take was filming is `old`; `new` is the one the session drives now. The screencast rides ONE page session, so it is restarted on `new` with the same parameters and asked
    /// to stop on `old`. The compositor, the spool and the clock continue: one film. NOTHING IS REFUSED AND NOTHING IS SENT TO THE PAGE UNDER TEST BEYOND THE SCREENCAST. A follow that cannot be made
    /// sets `follow_failed` and the take ENDS with a named cause.
    fn switched(&self, b: &Browser, old: &str, new: &str, target_id: &str) {
        let s = &self.shared;
        if new.is_empty() || new == old || lock(&s.sid).as_str() != old {
            return;
        }
        if lock(&s.follow_failed).is_some() {
            return;
        }
        if lock(&s.follow_targets).len() >= FOLLOW_MAX {
            *lock(&s.follow_failed) = Some(format!("the take already followed {FOLLOW_MAX} tab switches, the most one take follows"));
            return;
        }
        {
            let mut r = lock(&s.retired);
            r.push(old.to_string());
            while r.len() > RETIRED_MAX {
                r.remove(0);
            }
        }
        *lock(&s.sid) = new.to_string();
        lock(&s.follow_targets).push(target_id.to_string());
        // THE CAMERA'S HOOK RUNS BEFORE THE SCREENCAST IS RESTARTED: the shield of the target the take is about to film (a tab holding a sticky credential) must be up before the first frame of that tab
        // can reach a reader. The hook sends only to the compositor, and nothing it does can fail the switch.
        let hooks = lock(&s.hooks).clone();
        if let Some(h) = hooks {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| h.followed(old, new, target_id)));
        }
        match b.call(Some(old), "Page.stopScreencast", codec::dict(vec![]), Deadline::after(FOLLOW_WAIT)) {
            Ok(_) => {
                s.retire_answered.fetch_add(1, Ordering::SeqCst);
            }
            Err(_) => {
                s.retire_errors.fetch_add(1, Ordering::SeqCst);
            }
        }
        let params = screencast_params;
        match b.call(Some(new), "Page.startScreencast", params(), Deadline::after(FOLLOW_WAIT)) {
            Ok(_) => {}
            Err(CdpError::Remote { message, .. }) => {
                *lock(&s.follow_failed) = Some(format!("Chrome refused Page.startScreencast on the new page ({}), so no frame of it will arrive", iris_verdict::text::printable(&message, Some(120)).into_string()));
            }
            Err(_) => {
                // a call that was refused here (a dialog is held) or timed out says nothing about Chrome's answer: ask again without waiting, and the take ends at the next call's check if no frame ever comes
                if b.send_no_wait(Some(new), "Page.startScreencast", params()).is_err() {
                    *lock(&s.follow_failed) = Some("the screencast could not be requested on the new page (the browser's pipe refused the write)".to_string());
                }
            }
        }
    }
}

/// The sink the browser's reader hands every frame to while a take runs.
pub struct TapSink {
    shared: Arc<TapShared>,
}

impl TapSink {
    #[must_use]
    pub fn new(shared: Arc<TapShared>) -> TapSink {
        TapSink { shared }
    }
}

impl FrameSink for TapSink {
    fn frame(&self, at: Instant, data: &str, chrome_stamp: Option<f64>) {
        self.frame_meta(at, data, chrome_stamp, &FrameMeta::default());
    }

    fn frame_meta(&self, at: Instant, data: &str, chrome_stamp: Option<f64>, meta: &FrameMeta<'_>) {
        let s = &self.shared;
        if let Some(session) = meta.session {
            let sid = lock(&s.sid);
            if !sid.is_empty() && sid.as_str() != session {
                drop(sid);
                // A LATE FRAME OF THE PAGE THE TAKE FOLLOWED AWAY FROM: dropped here, counted, never relayed (the reader has acked it already)
                if lock(&s.retired).iter().any(|r| r == session) {
                    s.stale_dropped.fetch_add(1, Ordering::SeqCst);
                }
                return;
            }
        }
        s.seen.fetch_add(1, Ordering::SeqCst);
        if s.in_call.load(Ordering::SeqCst) {
            s.during.fetch_add(1, Ordering::SeqCst);
        } else {
            s.between.fetch_add(1, Ordering::SeqCst);
        }
        if s.stop_sent.load(Ordering::SeqCst) {
            s.after_stop.fetch_add(1, Ordering::SeqCst);
        }
        s.bytes_dropped.fetch_add(i64::try_from(data.len()).unwrap_or(i64::MAX), Ordering::SeqCst);
        {
            let mut g = lock(&s.gap);
            if let Some(last) = g.last {
                let gap = at.saturating_duration_since(last).as_secs_f64();
                if gap > g.max {
                    g.max = gap;
                }
            }
            if g.first.is_none() {
                g.first = Some(at);
            }
            g.last = Some(at);
        }
        // THE CAPS INSIDE A CALL: the first cause a frame meets stops the relaying (a frame is acked by the reader and dropped here from then on), and the take ENDS at the next boundary
        {
            let mut capped = lock(&s.capped);
            if capped.is_none() {
                *capped = s.cap_check();
            }
            if capped.is_some() {
                s.after_cap.fetch_add(1, Ordering::SeqCst);
                // the first frame past the cap asks Chrome to stop the screencast, once (`_cap_now`): the writer thread writes it, so the reader never does
                if !s.stop_sent.swap(true, Ordering::SeqCst) {
                    if let Some(h) = lock(&s.stopper).clone() {
                        h.queue_stop_screencast(&lock(&s.sid));
                    }
                }
                return;
            }
        }
        let forward = lock(&s.forward).clone();
        let Some(f) = forward else { return };
        let hooks = lock(&s.hooks).clone();
        if let Some(h) = hooks {
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| h.frame_gate(meta.device))) {
                Ok(true) => {}
                Ok(false) => {
                    s.viewport_dropped.fetch_add(1, Ordering::SeqCst);
                    return;
                }
                // the camera's gate never fails a reader; an unreadable frame is relayed (the shield still applies)
                Err(_) => {
                    s.gate_errors.fetch_add(1, Ordering::SeqCst);
                }
            }
        }
        f.frame(at, data, chrome_stamp);
    }
}

/// The take's pump over one page session.
pub struct LivePump {
    shared: Arc<TapShared>,
    browser: Weak<Browser>,
    relay: Option<Relay>,
    phase: String,
    reason: Option<String>,
    stop_confirmed: Option<bool>,
    stopped: bool,
    /// The observer installed on the browser for tab switches (cleared at the stop).
    switch: Option<Arc<dyn SwitchWatch>>,
}

impl LivePump {
    /// A pump that has not started (`FrameTap(None, None)`: the phase and reason say why a take has no frames).
    #[must_use]
    pub fn not_started(shared: Arc<TapShared>, reason: &str) -> LivePump {
        LivePump { shared, browser: Weak::new(), relay: None, phase: "not-started".into(), reason: Some(reason.to_string()), stop_confirmed: None, stopped: true, switch: None }
    }

    /// Install the tap and ask Chrome for the screencast on the page's session with the take's own parameters. A start Chrome refuses, or a pipe that cannot be written, leaves a pump whose
    /// report says so; the take is still a take (it LOGS) and nothing here fails the caller.
    #[must_use]
    pub fn start(b: &Arc<Browser>, shared: Arc<TapShared>, page_session: &str, relay: Option<Relay>) -> LivePump {
        let mut pump = LivePump { shared: Arc::clone(&shared), browser: Arc::downgrade(b), relay: relay.clone(), phase: "starting".into(), reason: None, stop_confirmed: None, stopped: false, switch: None };
        *lock(&shared.popups_at_start) = Some(b.popups(|t| t.seq));
        *lock(&shared.forward) = relay.as_ref().map(Relay::sink);
        *lock(&shared.sid) = page_session.to_string();
        *lock(&shared.stopper) = Some(b.stop_handle());
        *lock(&shared.tabs_at_start) = b.popups(|t| {
            let mut out: Vec<String> = t.tabs.iter().map(|(_, target)| target.clone()).filter(|x| !x.is_empty()).collect();
            if let Some(top) = t.top.clone().filter(|x| !x.is_empty()) {
                out.push(top);
            }
            out
        });
        let switch: Arc<dyn SwitchWatch> = Arc::new(TapSwitch { shared: Arc::clone(&shared) });
        b.set_switch_watch(Some(Arc::clone(&switch)));
        pump.switch = Some(switch);
        b.set_frame_sink(Some(Arc::new(TapSink::new(Arc::clone(&shared)))));
        *lock(&shared.restartable) = true;
        match b.call(Some(page_session), "Page.startScreencast", screencast_params(), Deadline::after(START_WAIT)) {
            Ok(_) => {}
            Err(CdpError::Remote { message, .. }) => {
                pump.phase = "refused".into();
                pump.reason = Some(format!("Chrome refused Page.startScreencast ({}), so no frame will arrive", iris_verdict::text::printable(&message, Some(120)).into_string()));
                pump.settle_dead(b);
            }
            Err(_) => {
                pump.phase = "not-started".into();
                pump.reason = Some("the screencast could not be requested (the browser's pipe refused the write)".into());
                pump.settle_dead(b);
            }
        }
        pump
    }

    /// `popups_opened` and `popups_not_filmed` of the report.
    fn popups(&self) -> (Option<i64>, Option<i64>) {
        match self.browser.upgrade() {
            Some(b) => (self.shared.popups_opened(&b), self.shared.popups_not_filmed(&b)),
            None => (None, None),
        }
    }

    fn drop_switch_watch(&mut self, b: &Browser) {
        if let Some(w) = self.switch.take() {
            b.clear_switch_watch(&w);
        }
    }

    fn settle_dead(&mut self, b: &Browser) {
        self.stopped = true;
        *lock(&self.shared.restartable) = false;
        self.drop_switch_watch(b);
        b.set_frame_sink(None);
        *lock(&self.shared.forward) = None;
    }
}

impl Drop for LivePump {
    /// A pump dropped before its stop (a start that lost the race for the server) asks Chrome to stop the screencast, unwaited, and lets go of the frame sink.
    fn drop(&mut self) {
        Pump::stop(self, Duration::ZERO);
        if let Some(b) = self.browser.upgrade() {
            self.drop_switch_watch(&b);
            b.set_frame_sink(None);
        }
    }
}

impl Pump for LivePump {
    fn stop(&mut self, wait: Duration) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        *lock(&self.shared.restartable) = false;
        // the relay keeps its frames; a late frame after this is counted and dropped, never relayed (the frozen drain)
        let browser = self.browser.upgrade();
        let Some(b) = browser else {
            self.phase = "browser-gone".into();
            self.reason = Some("the browser was gone when the screencast was stopped, so its frames are unknown".into());
            return;
        };
        // nothing is left to follow, whether or not the stop is answered
        self.drop_switch_watch(&b);
        if let Some(failed) = self.shared.follow_failed() {
            // a follow that could not be made: the screencast the take asked for is on a page it no longer films, and no stop is sent to a session that may be gone
            self.phase = "refused".into();
            self.reason = Some(failed);
            return;
        }
        self.shared.stop_sent.store(true, Ordering::SeqCst);
        let params = codec::dict(vec![]);
        let held = b.pending_dialog().is_some();
        let answered = if wait.is_zero() || held {
            // a blocked page answers nothing: the stop is sent and not waited for
            let _ = b.send_no_wait(Some(&self.shared.page_session()), "Page.stopScreencast", params);
            false
        } else {
            b.call(Some(&self.shared.page_session()), "Page.stopScreencast", params, Deadline::after(wait)).is_ok()
        };
        self.stop_confirmed = Some(answered).filter(|a| *a);
        if self.phase == "starting" && answered {
            // Chrome answers in order: an answered stop means the start was processed
            self.phase = "stopped".into();
        } else if self.phase == "starting" && self.shared.seen() > 0 {
            self.phase = "stop-unconfirmed".into();
            self.reason = Some("Chrome's answer to Page.stopScreencast was not read in time; late frames are dropped, not kept".into());
        } else if self.phase == "starting" {
            self.phase = "refused".into();
            self.reason = Some("Chrome's answer to Page.stopScreencast was never read and no frame arrived, so the screencast is not known to have started".into());
        }
    }

    fn report(&self, cap_bytes: u64) -> Value {
        let s = &self.shared;
        let seen = s.seen.load(Ordering::SeqCst);
        // with a camera a frame is not "dropped" when it became film: `dropped` is what did NOT (the shield's and the relay's own drops); without one every frame is counted and dropped
        let dropped = self.relay.as_ref().map_or(seen, |r| {
            let rep = r.report();
            rep.dropped_frames + rep.shielded_frames + s.viewport_dropped.load(Ordering::SeqCst)
        });
        let gap_max = lock(&s.gap).max;
        let popups = self.popups();
        let i = Value::Int;
        Value::dict(vec![
            ("status".into(), Value::Str(self.phase.clone())),
            ("reason".into(), self.reason.clone().map_or(Value::Null, Value::Str)),
            ("interrupted_by".into(), Value::Null),
            (
                "frames".into(),
                Value::dict(vec![
                    ("relayed".into(), i(seen)),
                    // the reader acks every frame before it reaches this sink, so a frame seen is a frame acked
                    ("acked".into(), i(seen)),
                    ("dropped".into(), i(dropped)),
                    ("kept".into(), i(0)),
                    ("between_calls".into(), i(s.between.load(Ordering::SeqCst))),
                    ("during_calls".into(), i(s.during.load(Ordering::SeqCst))),
                    ("ack_failed".into(), i(0)),
                    ("bytes_dropped".into(), i(s.bytes_dropped.load(Ordering::SeqCst))),
                    ("gap_max_s".into(), Value::Float(py_round(gap_max, 3))),
                    ("after_stop".into(), i(s.after_stop.load(Ordering::SeqCst))),
                    ("stale_dropped".into(), i(s.stale_dropped.load(Ordering::SeqCst))),
                    ("viewport_dropped".into(), i(s.viewport_dropped.load(Ordering::SeqCst))),
                    ("gate_errors".into(), i(s.gate_errors.load(Ordering::SeqCst))),
                    ("after_cap".into(), i(s.after_cap.load(Ordering::SeqCst))),
                ]),
            ),
            ("capped".into(), s.capped().map_or(Value::Null, |c| Value::Str(c.to_string()))),
            (
                "follow".into(),
                Value::dict(vec![
                    ("switches".into(), i(i64::try_from(lock(&s.follow_targets).len()).unwrap_or(i64::MAX))),
                    ("failed".into(), s.follow_failed().map_or(Value::Null, Value::Str)),
                    ("stale_dropped".into(), i(s.stale_dropped.load(Ordering::SeqCst))),
                    ("retire_answered".into(), i(s.retire_answered.load(Ordering::SeqCst))),
                    ("retire_errors".into(), i(s.retire_errors.load(Ordering::SeqCst))),
                ]),
            ),
            // D-17: this server keeps no deferral queue, so nothing is queued, replayed or capped and the frozen server's freeze is 0.0 seconds, every key kept
            (
                "deferral".into(),
                Value::dict(vec![
                    ("cap_bytes".into(), i(i64::try_from(cap_bytes).unwrap_or(i64::MAX))),
                    ("high_water_bytes".into(), i(0)),
                    ("events_queued".into(), i(0)),
                    ("events_replayed".into(), i(0)),
                    ("events_waiting".into(), i(0)),
                    ("deferral_capped".into(), Value::Bool(false)),
                    ("capped_now".into(), Value::Bool(false)),
                    ("frozen_s".into(), Value::Float(0.0)),
                ]),
            ),
            ("stop_sent".into(), Value::Bool(s.stop_sent.load(Ordering::SeqCst))),
            ("stop_confirmed".into(), self.stop_confirmed.map_or(Value::Null, Value::Bool)),
            ("viewport_overrides".into(), i(0)),
            ("not_filmed".into(), Value::List(NOT_FILMED.iter().map(|x| Value::Str((*x).to_string())).collect())),
            ("popups_opened".into(), popups.0.map_or(Value::Null, i)),
            ("popups_not_filmed".into(), popups.1.map_or(Value::Null, i)),
        ])
    }

    fn frames_between_calls(&self) -> Option<i64> {
        Some(self.shared.between.load(Ordering::SeqCst))
    }

    fn detach_relay(&mut self) {
        *lock(&self.shared.forward) = None;
    }

    fn follow_failed(&self) -> Option<String> {
        self.shared.follow_failed()
    }

    fn capped(&self) -> Option<&'static str> {
        self.shared.capped()
    }
}
