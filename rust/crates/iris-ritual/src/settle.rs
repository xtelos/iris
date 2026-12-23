//! The settle sampler (`iris/ritual_capture.py` `wait_for_capture` and `rewatch_still`, over `iris/observe.py` `_settled_snapshot`), P8-28.
//!
//! **THE WINDOWS ARE THE FROZEN PYTHON'S AND NOTHING HERE IS TUNED** (C-11): every number is read from [`crate::consts`].
//!
//! The sampler is a SAMPLER, not a subscription: it reads on a jittered interval and says the page held still when, as far as it looked, it
//! did. Four things have to be true before it says so (`_settled_snapshot`): the page was quiet at some point; it did not cycle back to an
//! identity it had already shown; the actionable identity held; and ENOUGH reads agreed. On top of that `wait_for_capture` demands that the
//! content digest was the same at both ends of a pass, and that it CHANGED at least once since the watch began: a hold is only evidence if
//! something arrived first, so a page that finished before iris looked, and a page stuck on a spinner, read the same and are
//! `unverified:unsettled` after the WHOLE budget has been paid (never a shortened wait). Zero readable digests is never stillness either:
//! an unreadable digest is "iris could not read what this page was showing", not "held still".
//!
//! The page is reached through [`Reads`] and time through [`Clock`], so the loop is tested without a browser and without a wall clock
//! (`tests/settle_loop.rs`), and the real thing is tested against a real page (`tests/settle_real.rs`).

use std::cell::Cell;
use std::time::{Duration, Instant};

use iris_verdict::pystr;
use iris_verdict::Value;

use crate::ax::{self, Snap};
use crate::consts;

/// Time, so a test drives the loop on a clock of its own.
pub trait Clock {
    /// Seconds on a monotonic clock.
    fn now(&self) -> f64;
    fn sleep(&self, secs: f64);
    /// `random.uniform(low, high)`: the poll's jitter.
    fn uniform(&self, low: f64, high: f64) -> f64;
}

/// The real clock: `time.monotonic`, `time.sleep`, and a small generator for the jitter (aliasing is the point of it, not secrecy).
pub struct RealClock {
    origin: Instant,
    state: Cell<u64>,
}

impl RealClock {
    #[must_use]
    pub fn new() -> RealClock {
        let seed = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0x9e37_79b9, |d| d.as_nanos() as u64) ^ (u64::from(std::process::id()) << 32);
        RealClock { origin: Instant::now(), state: Cell::new(seed | 1) }
    }
}

impl Default for RealClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for RealClock {
    fn now(&self) -> f64 {
        self.origin.elapsed().as_secs_f64()
    }
    fn sleep(&self, secs: f64) {
        if secs > 0.0 {
            std::thread::sleep(Duration::from_secs_f64(secs));
        }
    }
    fn uniform(&self, low: f64, high: f64) -> f64 {
        // xorshift64*: a different phase every run, which is all the jitter has to be
        let mut x = self.state.get();
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state.set(x);
        let unit = (x.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 11) as f64 / (1u64 << 53) as f64;
        low + (high - low) * unit
    }
}

/// What the sampler reads off the page. Every error is the browser's own words (a `BrowserError` in the Python).
pub trait Reads {
    /// `Accessibility.enable` (never switched off, as the Python leaves it: it reports nothing into the log).
    fn ax_enable(&mut self) -> Result<(), String>;
    /// `observe._snapshot`.
    fn ax_snapshot(&mut self) -> Result<Snap, String>;
    /// `ritual_capture.content_digest`: `chars|nodes|els|painted`, or `None` for ANY reading iris could not take (not measured is never clean).
    fn digest(&mut self) -> Option<String>;
    /// `ritual_canvas.canvas_paint`: the painted-pixel count of each canvas, `None` when the read could not run.
    fn canvas_paint(&mut self) -> Option<Vec<i64>>;
    /// Free what the watch holds (the closed roots). Called once, on every path out.
    fn release(&mut self);
}

/// `observe.sane_settle`: a budget iris can count down: non-finite is 0, otherwise clamped to `[0, MAX_SETTLE]`.
#[must_use]
pub fn sane_settle(settle: f64) -> f64 {
    if settle.is_finite() {
        settle.min(consts::MAX_SETTLE).max(0.0)
    } else {
        0.0
    }
}

/// `ritual_capture.settle_budget`: `(budget, refusal)`. A non-finite request is REFUSED and named, never clamped to "do not watch": 0 means
/// "today's timing, settling not measured", and a caller who asked to settle and typed `nan` must not be handed an unwatched capture that
/// says nothing about having been watched.
#[must_use]
pub fn settle_budget(settle: Option<f64>) -> (f64, Option<String>) {
    match settle {
        None => (0.0, None),
        Some(s) if !s.is_finite() => (0.0, Some(format!("the settle budget {} is not a finite number, so iris did not watch the page at all", pystr::float_repr(s)))),
        Some(s) => (sane_settle(s), None),
    }
}

/// `observe._window_for`: how long the page must hold still before iris believes it, for a budget. Scales with the budget, floored at one
/// poll interval and capped at the budget.
#[must_use]
pub fn window_for(settle: f64) -> f64 {
    consts::STABLE_WINDOW.max(settle / 4.0).min(settle).max(consts::SETTLE_INTERVAL)
}

/// The slice of one pass of the settle watch (`ritual_capture.wait_for_capture` and `rewatch_still`): one window wide, floored at
/// [`consts::PASS_BUDGET_INTERVALS`] poll intervals, so a budget buys roughly four probes rather than one long one.
#[must_use]
pub fn pass_budget(budget: f64) -> f64 {
    window_for(budget).max(consts::SETTLE_INTERVAL * consts::PASS_BUDGET_INTERVALS)
}

/// `observe._enough`: unchanged long enough AND across enough looks.
#[must_use]
pub fn enough(elapsed: f64, reads: i64, window: f64) -> bool {
    elapsed >= window && reads >= consts::MIN_STABLE_READS
}

/// `observe._poll_gap`: jittered, never past the deadline.
fn poll_gap(clock: &dyn Clock, remaining: f64) -> f64 {
    let gap = consts::SETTLE_INTERVAL * clock.uniform(consts::POLL_JITTER_LOW, consts::POLL_JITTER_HIGH);
    gap.min(remaining).max(0.0)
}

/// `_settled_snapshot`'s answer.
#[derive(Clone, Debug)]
pub struct Settled {
    pub snap: Snap,
    pub settled: bool,
    pub watched: f64,
    pub stable_for: f64,
}

/// `observe._settled_snapshot`: watch until the page holds still, or the budget runs out. `settled == false` is not an error: it is iris saying
/// it never saw the page hold still.
///
/// # Errors
/// The browser's words, when a read failed.
pub fn settled_snapshot(reads: &mut dyn Reads, clock: &dyn Clock, settle: f64) -> Result<Settled, String> {
    let settle = sane_settle(settle);
    let began = clock.now();
    let mut snap = reads.ax_snapshot()?;
    if settle <= 0.0 {
        // an explicit "do not wait": iris did not watch, so it cannot claim the page held still
        return Ok(Settled { snap, settled: false, watched: clock.now() - began, stable_for: 0.0 });
    }
    let window = window_for(settle);
    let start = clock.now();
    let deadline = start + settle;
    let mut signature = ax::signature(&snap);
    let mut identity = ax::identity(&snap.harvested);
    let (mut stable_since, mut identity_since) = (start, start);
    let (mut stable_reads, mut identity_reads) = (1_i64, 1_i64);
    let mut seen: Vec<Value> = vec![identity.clone()];
    let (mut was_ever_quiet, mut cycled) = (false, false);
    loop {
        let now = clock.now();
        let steady = enough(now - stable_since, stable_reads, window);
        if steady {
            was_ever_quiet = true;
        }
        let identity_held = was_ever_quiet && ax::has_actionable(&snap.harvested) && enough(now - identity_since, identity_reads, window);
        if now >= deadline {
            let settled = !cycled && (steady || identity_held);
            let since = if settled && !steady { identity_since } else { stable_since };
            return Ok(Settled { snap, settled, watched: now - began, stable_for: now - since });
        }
        // AN EMPTY PAGE NEVER RETURNS EARLY, and neither does a page holding an EMPTY FRAME: stability is evidence a page has finished only when
        // there is something to be stable ABOUT
        if steady && !cycled && ax::has_actionable(&snap.harvested) && snap.empty == 0 {
            return Ok(Settled { snap, settled: true, watched: now - began, stable_for: now - stable_since });
        }
        clock.sleep(poll_gap(clock, deadline - now));
        snap = reads.ax_snapshot()?;
        let moment = clock.now();
        let current = ax::signature(&snap);
        if current == signature {
            stable_reads += 1;
        } else {
            signature = current;
            stable_since = moment;
            stable_reads = 1;
        }
        let current_identity = ax::identity(&snap.harvested);
        if current_identity == identity {
            identity_reads += 1;
        } else {
            if seen.contains(&current_identity) {
                // back to a shape it already had: oscillating, not settling
                cycled = true;
            }
            seen.push(current_identity.clone());
            identity = current_identity;
            identity_since = moment;
            identity_reads = 1;
        }
    }
}

/// `ritual_capture._has_content`: is there anything at all in a digest. `None` (unread) is never content.
pub fn has_content(digest: Option<&str>) -> bool {
    let Some(d) = digest.filter(|d| !d.is_empty()) else { return false };
    let parts: Vec<&str> = d.split('|').collect();
    parts.len() == 4 && (parts[0] != "0" || parts[2] != "0" || parts[3] != "0")
}

/// What a watch came to: `settled` is TRI-STATE (`None`: nobody asked, so iris claims nothing; `Some(true)`: watched and held still;
/// `Some(false)`: asked to watch and the page never held still, or iris could not look), `watched` seconds, and the reason when not still.
#[derive(Clone, Debug, PartialEq)]
pub struct Watched {
    pub settled: Option<bool>,
    pub watched: f64,
    pub why: Option<String>,
}

fn blind(settled: bool, watched: f64, why: String) -> Watched {
    Watched { settled: Some(settled), watched, why: Some(why) }
}

/// `ritual_capture.wait_for_capture`: hold until the page is worth photographing.
pub fn wait_for_capture(reads: &mut dyn Reads, clock: &dyn Clock, settle: Option<f64>) -> Watched {
    let (budget, refusal) = settle_budget(settle);
    if let Some(why) = refusal {
        clock.sleep(consts::CONSOLE_SETTLE_SECONDS);
        return blind(false, consts::CONSOLE_SETTLE_SECONDS, why);
    }
    if budget <= 0.0 {
        // the pre-OW-07 path, unchanged: the default for every caller that has not opted in
        clock.sleep(consts::CONSOLE_SETTLE_SECONDS);
        return Watched { settled: None, watched: consts::CONSOLE_SETTLE_SECONDS, why: None };
    }
    let began = clock.now();
    let out = watch_passes(reads, clock, budget, began);
    reads.release();
    match out {
        Passes::Blind(why) => blind(false, clock.now() - began, why),
        Passes::Done { settled, content_held, changed, unreadable, last } => finish(reads, budget, clock.now() - began, settled, content_held, changed, unreadable, last.as_deref()),
    }
}

enum Passes {
    /// `iris could not watch the page settle: ...`
    Blind(String),
    Done { settled: bool, content_held: bool, changed: bool, unreadable: bool, last: Option<String> },
}

fn watch_passes(reads: &mut dyn Reads, clock: &dyn Clock, budget: f64, began: f64) -> Passes {
    let deadline = began + budget;
    // EVERY PASS GETS THE SAME SLICE: a pass handed the whole remaining budget is the only pass there will be on a page with nothing
    // ACTIONABLE (observe never returns early for one), and the content test needs at least two passes to say anything. A slice is one window
    // wide, floored at four poll intervals.
    let pass_budget = pass_budget(budget);
    let (mut content_held, mut unreadable, mut changed) = (false, false, false);
    let mut first: Option<String> = None;
    let mut last: Option<String> = None;
    let mut settled;
    if let Err(e) = reads.ax_enable() {
        return Passes::Blind(format!("iris could not watch the page settle: {e}"));
    }
    loop {
        let before = reads.digest();
        let left = (deadline - clock.now()).max(0.0);
        match settled_snapshot(reads, clock, left.min(pass_budget)) {
            Ok(s) => settled = s.settled,
            Err(e) => return Passes::Blind(format!("iris could not watch the page settle: {e}")),
        }
        let after = reads.digest();
        let (Some(b), Some(a)) = (before.clone(), after.clone()) else {
            // NOT MEASURED, never measured clean
            unreadable = true;
            break;
        };
        if first.is_none() {
            first = Some(b.clone());
        }
        if Some(&a) != first.as_ref() || Some(&b) != first.as_ref() {
            changed = true;
        }
        last = Some(a.clone());
        // `after == before` makes this a WINDOW rather than an instant; `changed` is what stops a spinner satisfying it
        if a == b && changed && has_content(Some(&a)) {
            content_held = true;
            break;
        }
        // ONLY A PASS THAT COULD PROVE STILLNESS IS WORTH STARTING: a truncated pass reports `settled: false` over a settled page
        if deadline - clock.now() < window_for(budget).max(consts::SETTLE_INTERVAL) {
            // THE EXEMPTION, at the deadline and only here: a page with nothing of its own can never satisfy the content test
            content_held = !has_content(Some(&a));
            break;
        }
    }
    Passes::Done { settled, content_held, changed, unreadable, last }
}

#[allow(clippy::too_many_arguments)]
fn finish(reads: &mut dyn Reads, budget: f64, watched: f64, settled: bool, content_held: bool, changed: bool, unreadable: bool, last: Option<&str>) -> Watched {
    if unreadable {
        return blind(false, watched, "iris could not read what this page was showing, so it cannot say whether the page had finished rendering".to_string());
    }
    if settled && content_held {
        return Watched { settled: Some(true), watched, why: None };
    }
    if settled && !changed && has_content(last) {
        // NOTHING EVER ARRIVED: a page that finished before iris started looking and one stuck on a loading state read the same
        let blind_canvases = reads.canvas_paint().map(|c| c.iter().filter(|p| **p == 0).count());
        if let Some(n) = blind_canvases.filter(|n| *n > 0) {
            return blind(
                false,
                watched,
                format!(
                    "nothing iris can read on this page changed during the whole {budget:.1}s settle budget, and {n} canvas(es) read back as unpainted, which iris cannot tell from a canvas it is not allowed to read (a WebGL context needs preserveDrawingBuffer to be inspectable); on a scene app whose DOM does not change, iris has nothing left to watch and a bigger budget will not help"
                ),
            );
        }
        return blind(
            false,
            watched,
            format!("nothing on this page changed during the whole {budget:.1}s settle budget, so iris cannot tell a page that had already finished from one still showing a loading state; capture it with settle 0 if this app does not mount late"),
        );
    }
    if settled {
        return blind(false, watched, format!("the page's visible content was still arriving when the {budget:.1}s settle budget ran out, so this capture is of a page mid-render; raise the budget if this app is slow to mount"));
    }
    blind(false, watched, format!("the page was still changing after iris watched it for {watched:.1}s, so this capture may be of a page that had not finished rendering"))
}

/// `ritual_capture.rewatch_still`: after a ready wait that needed more than one poll, has the page held still SINCE? `(still, watched, why)`.
/// The question is STILLNESS, never arrival; the caller may only LOWER `settled` with it.
pub fn rewatch_still(reads: &mut dyn Reads, clock: &dyn Clock, settle: Option<f64>) -> (bool, f64, Option<String>) {
    let (budget, refusal) = settle_budget(settle);
    if refusal.is_some() || budget <= 0.0 {
        return (false, 0.0, Some(refusal.unwrap_or_else(|| "the settle budget is 0, so iris did not watch the page again".to_string())));
    }
    let began = clock.now();
    let pass_budget = pass_budget(budget);
    let step = (|| -> Result<(Option<String>, bool, Option<String>), String> {
        reads.ax_enable()?;
        let before = reads.digest();
        let settled = settled_snapshot(reads, clock, pass_budget)?.settled;
        let after = reads.digest();
        Ok((before, settled, after))
    })();
    reads.release();
    let (before, settled, after) = match step {
        Ok(t) => t,
        Err(e) => return (false, clock.now() - began, Some(format!("iris could not watch the page after the readiness wait: {e}"))),
    };
    let watched = clock.now() - began;
    let (Some(b), Some(a)) = (before, after) else {
        return (false, watched, Some("iris could not read what the page was showing after the readiness wait, so it cannot say the page had finished rendering".to_string()));
    };
    if settled && a == b {
        return (true, watched, None);
    }
    (false, watched, Some(format!("the page was still changing when the readiness condition was met, and iris watched {watched:.1}s more without seeing it hold still, so this capture may be of a page mid-render")))
}
