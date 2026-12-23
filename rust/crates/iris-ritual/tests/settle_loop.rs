//! P8-28: the settle loop, on a CLOCK OF ITS OWN and a scripted page (no browser, no wall time, so none of this can flake under load).
//!
//! What is proved here is the SHAPE of the sampler: a page that never changes pays the whole budget and is `unverified:unsettled` (never
//! rounded into stillness), zero readable digests is never stillness, a hold is only evidence if something arrived first, an oscillating page
//! never settled, an empty page is exempt only at the deadline, and every path frees what the watch holds. The windows are read from
//! `iris_ritual::consts` (one table); `tests/settle_real.rs` runs the same loop against a real page.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use iris_ritual::ax::{Kind, Node, Snap};
use iris_ritual::consts;
use iris_ritual::settle::{self, Clock, Reads};

/// Virtual time: it moves only when something sleeps or a read takes its cost.
#[derive(Clone)]
struct Fake(Rc<Cell<f64>>);

impl Fake {
    fn new() -> Fake {
        Fake(Rc::new(Cell::new(1000.0)))
    }
    fn t(&self) -> f64 {
        self.0.get() - 1000.0
    }
}

impl Clock for Fake {
    fn now(&self) -> f64 {
        self.0.get()
    }
    fn sleep(&self, secs: f64) {
        self.0.set(self.0.get() + secs.max(0.0));
    }
    fn uniform(&self, low: f64, high: f64) -> f64 {
        // the middle of the range: deterministic, and never the extreme that would hide a bug
        (low + high) / 2.0
    }
}

fn button(backend: i64, label: &str) -> Node {
    Node { kind: Kind::Actionable, role: Some("button".into()), name: label.into(), backend: Some(backend), frame: None, disabled: false, checked: None, value: None, frame_url: None }
}

/// A page whose state is a function of the time since the watch began: `(accessibility snapshot, content digest)`.
struct Page {
    clock: Fake,
    state: Box<dyn Fn(f64) -> (Snap, Option<String>)>,
    enable: Result<(), String>,
    released: Rc<Cell<u32>>,
    snapshots: Rc<Cell<u32>>,
    snapshot_error: RefCell<Option<String>>,
    canvases: Option<Vec<i64>>,
    cost: f64,
    /// Every read, in order: `(is a digest, virtual time at the call)`. A test reads the slice a pass was given off the spacing of its snapshots.
    log: Rc<RefCell<Vec<(bool, f64)>>>,
}

impl Page {
    fn new(clock: &Fake, state: impl Fn(f64) -> (Snap, Option<String>) + 'static) -> Page {
        Page { clock: clock.clone(), state: Box::new(state), enable: Ok(()), released: Rc::default(), snapshots: Rc::default(), snapshot_error: RefCell::new(None), canvases: Some(vec![]), cost: 0.01, log: Rc::default() }
    }
}

impl Reads for Page {
    fn ax_enable(&mut self) -> Result<(), String> {
        self.enable.clone()
    }
    fn ax_snapshot(&mut self) -> Result<Snap, String> {
        self.snapshots.set(self.snapshots.get() + 1);
        self.log.borrow_mut().push((false, self.clock.now()));
        self.clock.sleep(self.cost);
        if let Some(e) = self.snapshot_error.borrow().clone() {
            return Err(e);
        }
        Ok((self.state)(self.clock.t()).0)
    }
    fn digest(&mut self) -> Option<String> {
        self.log.borrow_mut().push((true, self.clock.now()));
        self.clock.sleep(0.002);
        (self.state)(self.clock.t()).1
    }
    fn canvas_paint(&mut self) -> Option<Vec<i64>> {
        self.canvases.clone()
    }
    fn release(&mut self) {
        self.released.set(self.released.get() + 1);
    }
}

fn snap(nodes: Vec<Node>) -> Snap {
    Snap { harvested: nodes, frames: Some(1), unread: vec![], empty: 0 }
}

/// What a finished page with a navbar looks like: one control, some text, no canvas.
fn still_page(_t: f64) -> (Snap, Option<String>) {
    (snap(vec![button(1, "Home")]), Some("12|1|0|0".to_string()))
}

#[test]
fn a_page_that_never_changes_pays_the_whole_budget_and_is_unsettled_never_still() {
    for budget in [1.0, 3.0, 6.0] {
        let clock = Fake::new();
        let mut page = Page::new(&clock, still_page);
        let w = settle::wait_for_capture(&mut page, &clock, Some(budget));
        assert_eq!(w.settled, Some(false), "budget {budget}: nothing arrived, so a hold is no evidence");
        // THE FROZEN PYTHON'S OWN RULE (C-11, unchanged): a pass is only started when a whole stability window is left, so a page that never
        // changes is watched until LESS THAN ONE WINDOW of the budget remains. That is what "pays the whole budget" means at parity (settle 3
        // measured 2.43 s on the Python's own run), and a Rust that stopped earlier or paid more would have moved a window.
        let floor = budget - settle::window_for(budget).max(consts::SETTLE_INTERVAL);
        assert!(clock.t() >= floor, "budget {budget}: it paid {:.3}s of virtual time, less than the budget minus one window ({floor:.3})", clock.t());
        assert!(clock.t() <= budget + 1.0, "budget {budget}: it paid {:.3}s, far more than it was given", clock.t());
        assert!(w.watched >= floor, "budget {budget}: watched {:.3}", w.watched);
        assert_eq!(w.why.as_deref(), Some(&*format!("nothing on this page changed during the whole {budget:.1}s settle budget, so iris cannot tell a page that had already finished from one still showing a loading state; capture it with settle 0 if this app does not mount late")));
        assert_eq!(page.released.get(), 1, "the watch's closed roots are freed once, on this path too");
    }
}

#[test]
fn a_page_that_mounts_late_settles_on_the_mount_and_does_not_pay_the_rest() {
    let clock = Fake::new();
    let mut page = Page::new(&clock, |t| {
        if t < 1.2 {
            (snap(vec![button(1, "Home")]), Some("5|1|0|0".to_string()))
        } else {
            (snap(vec![button(1, "Home"), button(2, "Save")]), Some("60|4|0|0".to_string()))
        }
    });
    let w = settle::wait_for_capture(&mut page, &clock, Some(6.0));
    assert_eq!(w.settled, Some(true));
    assert_eq!(w.why, None);
    assert!(w.watched < 6.0, "it settled before the budget ran out: {}", w.watched);
    assert!(w.watched > 1.2, "and not before the mount: {}", w.watched);
}

#[test]
fn a_page_whose_content_never_stops_arriving_is_unsettled_with_the_budget_spent() {
    let clock = Fake::new();
    let mut page = Page::new(&clock, |t| (snap(vec![button(1, "Home")]), Some(format!("{}|1|0|0", 10 + (t * 20.0) as i64))));
    let w = settle::wait_for_capture(&mut page, &clock, Some(3.0));
    assert_eq!(w.settled, Some(false));
    // the AX tree held still and the visible content never stopped arriving: the reason names which of the two ran out
    assert_eq!(w.why.as_deref(), Some("the page's visible content was still arriving when the 3.0s settle budget ran out, so this capture is of a page mid-render; raise the budget if this app is slow to mount"));
    assert!(clock.t() >= 3.0 - settle::window_for(3.0), "a changing page keeps being watched: {}", clock.t());
}

#[test]
fn an_unreadable_digest_is_never_stillness() {
    let clock = Fake::new();
    let mut page = Page::new(&clock, |_| (snap(vec![button(1, "Home")]), None));
    let w = settle::wait_for_capture(&mut page, &clock, Some(3.0));
    assert_eq!(w.settled, Some(false), "not measured is never measured clean");
    assert_eq!(w.why.as_deref(), Some("iris could not read what this page was showing, so it cannot say whether the page had finished rendering"));
    assert_eq!(page.released.get(), 1);
}

#[test]
fn a_browser_that_stops_answering_while_iris_looks_is_unsettled_and_names_why() {
    let clock = Fake::new();
    let mut page = Page::new(&clock, still_page);
    *page.snapshot_error.borrow_mut() = Some("CDP timeout after 20.0s waiting for id=12".to_string());
    let w = settle::wait_for_capture(&mut page, &clock, Some(3.0));
    assert_eq!(w.settled, Some(false), "a caller DID ask: answering `not measured` would let the capture through as if nobody had");
    assert_eq!(w.why.as_deref(), Some("iris could not watch the page settle: CDP timeout after 20.0s waiting for id=12"));
    assert_eq!(page.released.get(), 1);
    let mut gone = Page::new(&clock, still_page);
    gone.enable = Err("browser closed the pipe: x".into());
    let w = settle::wait_for_capture(&mut gone, &clock, Some(3.0));
    assert_eq!((w.settled, w.why.as_deref()), (Some(false), Some("iris could not watch the page settle: browser closed the pipe: x")));
}

#[test]
fn an_empty_page_is_exempt_only_at_the_deadline_so_it_pays_the_whole_budget_first() {
    let clock = Fake::new();
    let mut page = Page::new(&clock, |_| (snap(vec![]), Some("0|0|0|0".to_string())));
    let w = settle::wait_for_capture(&mut page, &clock, Some(3.0));
    assert_eq!(w.settled, Some(true), "judge's blank arm has the honest word for an empty page");
    assert!(clock.t() >= 3.0 - settle::window_for(3.0), "an empty page never returns early: a client-rendered app is perfectly still before it mounts ({})", clock.t());
}

#[test]
fn a_skeleton_that_holds_still_then_mounts_does_not_end_the_watch_on_the_skeleton() {
    let clock = Fake::new();
    let mut page = Page::new(&clock, |t| if t < 2.0 { (snap(vec![]), Some("0|0|0|0".to_string())) } else { (snap(vec![button(1, "Go")]), Some("40|3|0|0".to_string())) });
    let w = settle::wait_for_capture(&mut page, &clock, Some(6.0));
    assert_eq!(w.settled, Some(true));
    assert!(w.watched > 2.0, "it waited for the mount rather than blessing the skeleton: {}", w.watched);
}

#[test]
fn a_page_that_oscillates_between_two_shapes_never_settled() {
    let clock = Fake::new();
    // the Retry control mounts and unmounts every 0.4 s: a phase LONGER than a window satisfies a window from inside one phase
    let mut page = Page::new(&clock, |t| {
        if (t / 0.4) as i64 % 2 == 0 {
            (snap(vec![button(1, "Home")]), Some("10|1|0|0".to_string()))
        } else {
            (snap(vec![button(1, "Home"), button(2, "Retry")]), Some("20|2|0|0".to_string()))
        }
    });
    let w = settle::wait_for_capture(&mut page, &clock, Some(3.0));
    assert_eq!(w.settled, Some(false));
}

#[test]
fn the_default_is_the_old_sleep_and_a_non_finite_budget_is_refused_and_named() {
    let clock = Fake::new();
    let mut page = Page::new(&clock, still_page);
    let w = settle::wait_for_capture(&mut page, &clock, None);
    assert_eq!((w.settled, w.why.clone(), w.watched), (None, None, consts::CONSOLE_SETTLE_SECONDS));
    assert!((clock.t() - 0.3).abs() < 1e-9, "the old timing: sleep 0.3 s, then capture");
    assert_eq!(page.snapshots.get(), 0, "nobody asked to watch, so nothing was read");
    let w = settle::wait_for_capture(&mut page, &clock, Some(0.0));
    assert_eq!(w.settled, None, "--settle 0 is today's timing, settling not measured");
    for (value, shown) in [(f64::NAN, "nan"), (f64::INFINITY, "inf"), (f64::NEG_INFINITY, "-inf")] {
        let w = settle::wait_for_capture(&mut page, &clock, Some(value));
        assert_eq!(w.settled, Some(false), "{shown}: a caller who asked to settle and typed it is not handed an unwatched capture");
        assert_eq!(w.why, Some(format!("the settle budget {shown} is not a finite number, so iris did not watch the page at all")));
    }
}

#[test]
fn the_windows_follow_the_budget_and_the_clamps_are_the_pythons() {
    assert_eq!(settle::window_for(2.0), 0.5, "the default budget keeps the 0.5 s window");
    assert_eq!(settle::window_for(6.0), 1.5);
    assert_eq!(settle::window_for(0.2), 0.2, "never longer than the budget");
    assert_eq!(settle::window_for(0.000_001), consts::SETTLE_INTERVAL, "never shorter than one poll interval");
    assert_eq!(settle::sane_settle(500.0), consts::MAX_SETTLE);
    assert_eq!(settle::sane_settle(-3.0), 0.0);
    assert_eq!(settle::sane_settle(f64::NAN), 0.0);
    assert!(!settle::enough(10.0, 2, 0.5), "two agreeing reads are not evidence however long they took");
    assert!(!settle::enough(0.4, 9, 0.5));
    assert!(settle::enough(0.5, 3, 0.5));
    assert_eq!(settle::settle_budget(None), (0.0, None));
}

#[test]
fn a_page_that_finished_before_the_watch_and_a_canvas_scene_that_cannot_be_read_are_told_apart() {
    let clock = Fake::new();
    let mut page = Page::new(&clock, still_page);
    page.canvases = Some(vec![0, 0]);
    let w = settle::wait_for_capture(&mut page, &clock, Some(3.0));
    assert_eq!(w.settled, Some(false));
    let why = w.why.unwrap();
    assert!(why.contains("2 canvas(es) read back as unpainted") && why.contains("preserveDrawingBuffer"), "{why}");
    assert!(!why.contains("capture it with settle 0"), "settle 0 photographs the unmounted canvas: the worst advice on a scene app");
}

#[test]
fn the_rewatch_only_ever_lowers_and_a_still_page_stays_still() {
    let clock = Fake::new();
    let mut page = Page::new(&clock, still_page);
    let (still, watched, why) = settle::rewatch_still(&mut page, &clock, Some(3.0));
    assert!(still && why.is_none() && watched > 0.0, "a page that held still stays settled WITHOUT the watch's `something must arrive` rule");
    let mut moving = Page::new(&clock, |t| (snap(vec![button(1, "x")]), Some(format!("{}|1|0|0", (t * 50.0) as i64))));
    let (still, _, why) = settle::rewatch_still(&mut moving, &clock, Some(3.0));
    assert!(!still);
    assert!(why.unwrap().starts_with("the page was still changing when the readiness condition was met"));
    let (still, w, why) = settle::rewatch_still(&mut page, &clock, None);
    assert_eq!((still, w), (false, 0.0));
    assert_eq!(why.as_deref(), Some("the settle budget is 0, so iris did not watch the page again"));
}

#[test]
fn a_page_holding_an_empty_frame_never_returns_early_and_a_page_without_one_does() {
    // `_settled_snapshot`: stability is evidence a page has finished only when there is something to be stable ABOUT, and an empty frame might be a
    // tracker or might be about to navigate, so iris cannot tell and pays the budget rather than guessing. The same page without the frame returns
    // as soon as it has held still for the window.
    let budget = 3.0;
    let clock = Fake::new();
    let mut plain = Page::new(&clock, |_| (snap(vec![button(1, "Home")]), Some("12|1|0|0".to_string())));
    let early = settle::settled_snapshot(&mut plain, &clock, budget).unwrap();
    assert!(early.settled && early.watched < budget, "a still page with a control returns early: {:.2}s", early.watched);
    let clock = Fake::new();
    let mut framed = Page::new(&clock, |_| (Snap { harvested: vec![button(1, "Home")], frames: Some(2), unread: vec![], empty: 1 }, Some("12|1|0|0".to_string())));
    let paid = settle::settled_snapshot(&mut framed, &clock, budget).unwrap();
    assert!(paid.watched >= budget, "an empty frame makes the watch pay its whole slice: {:.2}s", paid.watched);
}

/// The slice ONE pass was given, read off the page: a page holding an empty frame never returns early (`_settled_snapshot` pays its whole
/// slice), so the first read of a pass and its last are exactly one slice plus the cost of the first read apart (the loop sleeps to the
/// deadline, and the last read is taken AT it). `snapshots` is the virtual time of each snapshot call of that one pass.
fn slice_of(snapshots: &[f64], cost: f64) -> f64 {
    assert!(snapshots.len() >= 2, "a pass that pays its slice reads more than once: {snapshots:?}");
    snapshots[snapshots.len() - 1] - snapshots[0] - cost
}

fn framed_page(clock: &Fake) -> Page {
    Page::new(clock, |_| (Snap { harvested: vec![button(1, "Home")], frames: Some(2), unread: vec![], empty: 1 }, Some("12|1|0|0".to_string())))
}

#[test]
fn every_pass_of_the_watch_is_given_the_pass_budget_not_a_bare_window() {
    // `settle::pass_budget` is pinned by the contract; this pins the two CALLERS. A call site that computed `window_for(budget)` inline would
    // hand each pass 0.5 s where the Python hands it 0.6 s at these three budgets (the four-interval floor), and no other test would move.
    for budget in [1.0, 1.5, 2.0] {
        let want = settle::pass_budget(budget);
        assert!(want > settle::window_for(budget), "budget {budget}: the case is only a case while the floor binds ({want} vs {})", settle::window_for(budget));

        // `wait_for_capture`: the FIRST pass, between the first digest and the second
        let clock = Fake::new();
        let mut page = framed_page(&clock);
        let cost = page.cost;
        let log = page.log.clone();
        settle::wait_for_capture(&mut page, &clock, Some(budget));
        let log = log.borrow();
        let digests: Vec<usize> = log.iter().enumerate().filter(|(_, e)| e.0).map(|(i, _)| i).collect();
        assert!(digests.len() >= 2, "budget {budget}: a watch reads the digest on both sides of a pass");
        let first_pass: Vec<f64> = log[digests[0] + 1..digests[1]].iter().map(|e| e.1).collect();
        let got = slice_of(&first_pass, cost);
        assert!((got - want).abs() < 1e-6, "wait_for_capture at budget {budget}: the pass was given {got:.6} s, pass_budget says {want:.6} s");

        // `rewatch_still`: its one pass is every snapshot it took
        let clock = Fake::new();
        let mut page = framed_page(&clock);
        let log = page.log.clone();
        settle::rewatch_still(&mut page, &clock, Some(budget));
        let all: Vec<f64> = log.borrow().iter().filter(|e| !e.0).map(|e| e.1).collect();
        let got = slice_of(&all, cost);
        assert!((got - want).abs() < 1e-6, "rewatch_still at budget {budget}: the pass was given {got:.6} s, pass_budget says {want:.6} s");
    }
}
