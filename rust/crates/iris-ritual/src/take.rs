//! The take loop (`iris/recorder.py` `_Budget`, `_pump`, `_hold`, `_replay`, `_verdict_of`, `rehearsal_rows`, `_dialogs_by_step`; P8-44 stage 3): a screenplay replayed against a live page, with a
//! hand, and the rehearsal that is the same replay with NO camera.
//!
//! **The constraint this module keeps:** the replay produces the ledger the relay-free run produces (`flow::run`). The states and the reasons come from the same `act`, `check`,
//! `wait` and `navigate` calls a flow makes, and the only difference is that a pointer and a pace are passed. Nothing a camera does can reach a step row (the take's own rule, which stage 4
//! keeps by drawing only on the compositor's page).
//!
//! **What a rehearsal is** (P7-36): `film = false`, so no compositor, no screencast, no relay and no file, only the ledger. It DISPATCHES (a click lands, a value is typed), it ends at the
//! first step that is not resolved, and it is never a pass: the state is `rehearsed`, `filmed` is false, and the verdict is KEPT, because the constraint-1 control compares a take's
//! verdict with a rehearsal's. The exit status is 0 only when every step resolved ([`resolved`]).

use iris_script::pyrepr;
use iris_verdict::numeric::{self, Cast, Number};
use iris_verdict::Value;

use crate::act::acts::{act, ActArgs, NoHooks};
use crate::act::dialogs::answer_dialog;
use crate::act::pacing::DEFAULT_SPEED;
use crate::act::pointer::{Pointer, PointerModel};
use crate::act::steps::{ledger_verdict, popup_keys};
use crate::act::{truthy, vs, Drive, R};
use crate::check::{check, Ask};
use crate::direction;
use crate::flow;
use crate::observe::{self, RefTable};
use crate::pydict;
use crate::recorder::{self, Plan};
use crate::take_login::{login_refused, open_target, sign_in, signed_in, Profiled};
use crate::wait::{self, Budget as WaitBudget};

/// `recorder.SLICE`: the length of one read of the pipe while the film rolls and nothing is dispatched.
pub const SLICE: f64 = 0.05;
/// `recorder.TAIL_SECONDS`: the film keeps rolling this long after the last step.
pub const TAIL_SECONDS: f64 = 1.0;
/// `recorder.MAX_DIRECTION_SECONDS`: the most time direction (and the sign-in) can be given back.
pub const MAX_DIRECTION_SECONDS: f64 = 120.0;
/// The state of a step a rehearsal never ran because an earlier one was not resolved (P7-36).
pub const NOT_ATTEMPTED: &str = "not-attempted";
/// The seconds a take holds the page after `Page.navigate` before it asks whether a document was made (`_hold(b, 2.0, ...)`).
pub const MOUNT_SECONDS: f64 = 2.0;

/// The take's wall-clock bound, and the extension DIRECTION earns back (`recorder._Budget`). Direction must not spend the steps' budget (a film that changed the ledger through the
/// clock is the one thing this phase forbids), so its time is charged and given back, capped so a take still cannot run away. The sign-in is charged through the same pool.
#[derive(Clone, Debug)]
pub struct Budget {
    base: f64,
    cap: f64,
    spent: std::cell::Cell<f64>,
}

impl Budget {
    #[must_use]
    pub fn new(at: f64) -> Budget {
        Budget { base: at, cap: MAX_DIRECTION_SECONDS, spent: std::cell::Cell::new(0.0) }
    }

    /// `_Budget.at`: the instant the steps must end by, `base` plus what direction gave back (at most the cap).
    #[must_use]
    pub fn at(&self) -> f64 {
        self.base + self.spent.get().min(self.cap)
    }

    /// `_Budget.limit`: the latest `at` can ever reach.
    #[must_use]
    pub fn limit(&self) -> f64 {
        self.base + self.cap
    }

    /// `_Budget.charge`: give back time direction took. A non-finite or non-positive amount is nothing.
    pub fn charge(&self, seconds: f64) {
        if seconds.is_finite() && seconds > 0.0 {
            self.spent.set(self.spent.get() + seconds);
        }
    }
}

/// What a take that FILMS adds to the replay (P8-44 stage 4): the stamps the compositor banks at a step's boundaries and moments, the click ripple, the acted element's rect, and the
/// caption band direction clears. The replay calls it where the Python's `_replay` calls `stamps`, `relay` and `direct`; a rehearsal passes none, which is the take with no camera. Nothing
/// a camera does can reach a step row: it sends at the COMPOSITOR's session, and the one read it makes of the page (`read_target`) is the isolated world's, charged to direction's pool.
pub trait Camera {
    /// `stamps.close()`: the open step, if any, ends.
    fn close(&mut self);
    /// `stamps.begin(n)`: a step starts (the one before it ends first).
    fn begin(&mut self, n: i64);
    /// `stamps.event(kind)`: a moment inside the open step.
    fn event(&mut self, kind: &str);
    /// `relay.ripple()`: the next relayed frame carries a click.
    fn ripple(&mut self);
    /// `stamps.read_target(b, budget, n, ref)`: the acted element's rect, right after the act; `r` is the located ref's row or `None` when the step resolved none.
    fn read_target(&mut self, d: &mut dyn Drive, budget: &Budget, n: i64, r: Option<&Value>);
    /// `direct is not None and direct.on`: does this take draw direction? A take run with `--no-direction` has stamps and no direction; a rehearsal has neither.
    fn direction_on(&self) -> bool {
        false
    }
    /// `direct.caption(text)`: a step's caption goes up (a text) or the band is cleared (`None`). With direction off nothing is drawn, counted or stamped.
    fn caption(&mut self, _text: Option<&str>) {}
    /// `direct.card(text)`: a header card goes up (a text) or comes down (`None`). With direction off nothing is drawn or counted.
    fn card(&mut self, _text: Option<&str>) {}
    /// `direct.mark()`: the relay's frame count at the moment a `changed` zoom's step begins, which `changedRect` is compared against.
    fn mark_baseline(&mut self) {}
    /// `direct.zoom_on_change(n, factor, seconds, budget)`: pump for a frame newer than now, read the compositor's changed region and zoom on it. `Ok(false)` is a refusal with its row.
    ///
    /// # Errors
    /// A browser that is gone.
    fn zoom_on_change(&mut self, _d: &mut dyn Drive, _budget: &Budget, _n: i64, _factor: f64, _seconds: f64) -> R<bool> {
        Ok(false)
    }
    /// `_zoom_node` then `direct.zoom_on_locator`: the control `on` names, resolved against what the take already observed (never a fresh `observe`), read AFTER the step and zoomed on. `node` is the
    /// step's own node, reused when the locator names it.
    #[allow(clippy::too_many_arguments)]
    fn zoom_on_locator(&mut self, _d: &mut dyn Drive, _refs: &RefTable, _n: i64, _on: &Value, _step: &Value, _node: Option<i64>, _factor: f64, _seconds: f64) -> bool {
        false
    }
    /// `direct.reset(seconds)`: ease back out (pushed, never waited on).
    fn zoom_reset(&mut self, _seconds: f64) {}
    /// `_zoom_crop_of(direct, n)`: the crop step `n`'s zoom took, or `None`.
    fn zoom_crop_of(&self, _n: i64) -> Option<Value> {
        None
    }
    /// `watch()` of the replay: install step `n`'s `mark` observer before its work (a step with no `mark` does nothing).
    fn watch(&mut self, _d: &mut dyn Drive, _budget: &Budget, _n: i64, _step: &Value, _refs: &RefTable) {}
    /// `after(crop)` of the replay: the `rect_of` regions of step `n`, read once after its dwell while the film is zoomed to `crop` (or whole).
    #[allow(clippy::too_many_arguments)]
    fn after_step(&mut self, _d: &mut dyn Drive, _budget: &Budget, _n: i64, _step: &Value, _refs: &RefTable, _crop: Option<&Value>) {}
    /// `relay.spool.service(deadline)`: a `--chunked` take appends the chunks the compositor has made to its part file (P8-44 stage 4b). Called between two slices of a hold, at every step boundary and
    /// from a wait's naps, with nothing else waiting on the pipe. A camera with no spool does nothing.
    fn service(&mut self, _d: &mut dyn Drive, _deadline: f64) {}
}

/// What `_direct_after` is told about a step: its index and document, its zoom ask and the node its act resolved.
struct Directed<'s> {
    index: i64,
    step: &'s Value,
    zoom: Option<&'s direction::ZoomAsk>,
    node: Option<i64>,
}

/// `recorder._direct_after(direct, index, want_zoom, node, row, b, budget, refs, step, after)`: zoom, hold the dwell under the shot, then ease back out.
///
/// THE PULL-BACK IS NOT WAITED ON, deliberately. THE DWELL IS HELD WHETHER OR NOT ANYTHING WAS ZOOMED, so the pacing a screenplay asks for does not depend on whether a zoom happened to land.
/// EVERYTHING DIRECTION SPENDS IS CHARGED BACK TO THE BUDGET; the dwell is not (a dwell is the screenplay's own pacing). THE CAPTION IS CLEARED AFTER THE DWELL, NOT BEFORE IT. A take with no
/// camera (a rehearsal) holds the dwell and nothing else; a take with `--no-direction` holds it, reads what it was asked to read (`after`) and draws nothing.
#[allow(clippy::too_many_arguments)]
fn direct_after(d: &mut dyn Drive, cam: &mut Option<&mut dyn Camera>, refs: &RefTable, budget: &Budget, dwell: f64, at: &Directed<'_>) -> R<()> {
    let on = cam.as_deref_mut().is_some_and(|c| c.direction_on());
    let Some(ask) = at.zoom.filter(|_| on) else {
        hold_cam(d, dwell, budget.at(), cam)?;
        if let Some(c) = cam.as_deref_mut() {
            c.after_step(d, budget, at.index, at.step, refs, None);
            // THE CAPTION IS CLEARED AFTER THE DWELL, NOT BEFORE IT
            c.caption(None);
        }
        return Ok(());
    };
    let began = d.monotonic();
    let moved = {
        let c = cam.as_deref_mut().expect("direction is on, so there is a camera");
        let r = match &ask.on {
            direction::ZoomOn::Changed => c.zoom_on_change(d, budget, at.index, ask.factor, ask.seconds),
            direction::ZoomOn::Locator(on) => Ok(c.zoom_on_locator(d, refs, at.index, on, at.step, at.node, ask.factor, ask.seconds)),
        };
        // `with budget.charging():` gives the time back whether the zoom raised or not
        budget.charge(d.monotonic() - began);
        r?
    };
    hold_cam(d, dwell, budget.at(), cam)?;
    if let Some(c) = cam.as_deref_mut() {
        // The region read is taken WHILE the film is zoomed: its fractions are of the viewport, so the crop goes beside them
        let crop = if moved { c.zoom_crop_of(at.index) } else { None };
        c.after_step(d, budget, at.index, at.step, refs, crop.as_ref());
        if moved {
            c.zoom_reset(ask.seconds);
        }
        c.caption(None);
    }
    Ok(())
}

/// `_pump(b, seconds, deadline)`: read the pipe for `seconds`, bounded by the take's own deadline.
///
/// # Errors
/// A pipe that is gone.
pub fn pump(d: &mut dyn Drive, seconds: f64, deadline: f64) -> R<()> {
    let left = deadline - d.monotonic();
    if left <= 0.0 {
        return Ok(());
    }
    d.pump(seconds.min(left), false, true)
}

/// `_hold(b, seconds, deadline)`: film for `seconds` without dispatching anything (a rehearsal has no film, and holds the same time).
///
/// # Errors
/// A pipe that is gone.
pub fn hold(d: &mut dyn Drive, seconds: f64, deadline: f64) -> R<()> {
    let end = (d.monotonic() + seconds.max(0.0)).min(deadline);
    while d.monotonic() < end {
        let left = end - d.monotonic();
        pump(d, SLICE.min(left), deadline)?;
    }
    Ok(())
}

/// A shorter borrow of a camera held in an `Option` (`Option::as_deref_mut` would keep the borrow as long as the trait object's own lifetime, which is the whole take).
pub fn reborrow<'a>(cam: &'a mut Option<&mut dyn Camera>) -> Option<&'a mut dyn Camera> {
    match cam {
        Some(c) => Some(&mut **c),
        None => None,
    }
}

/// `_hold(b, seconds, deadline, relay)`: [`hold`] for a take that has a camera, which carries a `--chunked` take's spool (P6-19): between two slices, with nothing else waiting on the pipe, the chunks
/// the compositor has made are appended to the part file. A hold is the one place a take is idle by construction, so this is where the film reaches the disk as it is made. A ZERO-SECOND HOLD IS A
/// BOUNDARY, NOT NOTHING: the default dwell is 0, so a screenplay of steps with no pause held for no time at all after any of them and the loop never ran (P6-19 review, F3).
///
/// # Errors
/// A pipe that is gone.
pub fn hold_cam(d: &mut dyn Drive, seconds: f64, deadline: f64, cam: &mut Option<&mut dyn Camera>) -> R<()> {
    let Some(c) = cam.as_deref_mut() else { return hold(d, seconds, deadline) };
    let end = (d.monotonic() + seconds.max(0.0)).min(deadline);
    let mut serviced = false;
    while d.monotonic() < end {
        let left = end - d.monotonic();
        pump(d, SLICE.min(left), deadline)?;
        c.service(d, deadline);
        serviced = true;
    }
    if !serviced && d.monotonic() < deadline {
        c.service(d, deadline);
    }
    Ok(())
}

fn str_key<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

fn num_key(v: &Value, key: &str) -> f64 {
    match v.get(key) {
        Some(Value::Float(f)) => *f,
        Some(Value::Int(n)) => *n as f64,
        _ => 0.0,
    }
}

fn clamped_pause(want: &Value) -> (f64, Option<String>) {
    match numeric::clamped("pause", want, Number::Float(flow::DEFAULT_PAUSE), Number::Float(0.0), Number::Float(flow::MAX_PAUSE), Cast::Float, true) {
        Ok(c) => (
            match c.value {
                Number::Float(f) => f,
                Number::Int(n) => n as f64,
            },
            c.note,
        ),
        Err(_) => (flow::DEFAULT_PAUSE, None),
    }
}

/// `recorder._replay` for a take with no camera, no direction and no stamps: the filming replay, which mirrors `flow::run` step for step, with a hand.
///
/// `marks` receives the browser's dialog count before every step that is reached and once after the last (a rehearsal's per-step attribution). `refs` is the take's own table and dies with its
/// browser, so no `near` token is ever given: every table numbers from e1, and an act in the caller's session would click another node.
///
/// # Errors
/// What a door raises that nothing under it catches (the Python lets it out of `_replay` too, and `record()` words it as a browser that went away).
#[allow(clippy::too_many_lines)]
pub fn replay(d: &mut dyn Drive, refs: &mut RefTable, plan: &Plan, pointer: &mut Pointer, budget: &Budget, mut marks: Option<&mut Vec<i64>>, mut cam: Option<&mut dyn Camera>) -> R<Vec<Value>> {
    let mut steps_out: Vec<Value> = Vec::new();
    // What this take's waits and navigations may spend in all (P7-25), as `flow::run` holds it.
    let mut held_budget = WaitBudget::default();
    let doc_steps: Vec<Value> = match plan.doc.get("steps") {
        Some(Value::List(l)) => l.clone(),
        _ => vec![],
    };
    let mut hooks = NoHooks;
    for (i, step) in doc_steps.iter().enumerate() {
        let index = i + 1;
        if let Some(m) = marks.as_deref_mut() {
            // WHERE THE BROWSER'S DIALOG COUNT STOOD BEFORE THIS STEP: a count, because the log keeps only the newest 50
            m.push(d.dialog_mark());
        }
        if let Some(c) = cam.as_deref_mut() {
            // THE PREVIOUS STEP ENDS HERE (P6-20), first thing: every `continue` and `break` of the body below lands on this line or on the close after the loop, so no exit is missed
            c.close();
        }
        // RE-READ EVERY STEP, because direction gives time back as it spends it
        let deadline = budget.at();
        if let Some(c) = cam.as_deref_mut() {
            // EVERY STEP BOUNDARY SERVICES THE SPOOL (P6-19): nothing is waiting on the pipe here, the call is bounded and throttled, and a take of steps at the default dwell of 0 holds nowhere else. What a
            // step does INSIDE its own dispatch (a slow glide, a long typed value) is not serviced, so a kill mid-step loses that step's film and not more
            c.service(d, deadline);
        }
        if d.monotonic() >= deadline {
            steps_out.push(pydict! {
                "n" => Value::Int(index as i64), "kind" => step.get("kind").cloned().unwrap_or(Value::Null), "state" => vs("unverified:take-deadline"),
                "reason" => vs("the take's wall-clock bound was reached before this step ran")
            });
            break;
        }
        let kind = step.get("kind").cloned().unwrap_or(Value::Null);
        let row = plan.pacing.get(i).cloned().unwrap_or_else(|| Value::Dict(vec![]));
        let is_kind = |k: &str| matches!(&kind, Value::Str(s) if s == k);
        if !matches!(&kind, Value::Str(s) if flow::STEP_KINDS.contains(&s.as_str())) {
            steps_out.push(flow::unknown_step_row(index, &kind));
            if plan.stop_on_fail {
                break;
            }
            continue;
        }
        let want_zoom = direction::zoom_request(step);
        if let Some(c) = cam.as_deref_mut() {
            c.begin(index as i64);
            // `direct.caption(direction.caption_for(step))`: a step with no caption clears the band (when direction is on), one with a caption puts it up and stamps the moment
            c.caption(direction::caption_for(step).as_deref());
            if matches!(want_zoom.as_ref().map(|z| &z.on), Some(direction::ZoomOn::Changed)) {
                c.mark_baseline();
            }
        }
        let directed = |node: Option<i64>| Directed { index: index as i64, step, zoom: want_zoom.as_ref(), node };
        let dwell = num_key(&row, "dwell");
        if is_kind("pause") {
            // A PAUSE IS WHERE A FILMMAKER MOST WANTS A CAPTION, and its own hold doubles as its dwell
            let (seconds, note) = clamped_pause(&step.get("seconds").cloned().unwrap_or(Value::Null));
            if let Some(c) = cam.as_deref_mut() {
                c.watch(d, budget, index as i64, step, &*refs);
            }
            let before = d.monotonic();
            hold_cam(d, seconds, budget.at(), &mut cam)?;
            let held = ((d.monotonic() - before) * 1000.0).round() / 1000.0;
            let cut = held + 0.05 < seconds;
            let reason = format!(
                "held for {held:.3}s{}{}",
                if cut { format!("; asked for {seconds:.3}s, cut short by the take's wall-clock bound") } else { String::new() },
                note.map_or(String::new(), |n| format!("; {n}"))
            );
            steps_out.push(pydict! {
                "n" => Value::Int(index as i64), "kind" => vs("pause"), "seconds" => Value::Float(seconds), "held_seconds" => Value::Float(held), "state" => vs("paused"),
                "reason" => Value::Str(reason)
            });
            // `_direct_after(direct, index, want_zoom, None, {}, ...)`: a pause passes NO pacing row, so its own `dwell` key is never held (the pause's hold is its dwell)
            direct_after(d, &mut cam, &*refs, budget, 0.0, &directed(None))?;
            continue;
        }
        if is_kind("dialog") {
            // The take runs on a `dismiss` browser, which answered any dialog the instant it opened, so there is normally nothing left to answer and this reads `unverified:dialog-not-held`
            if let Some(c) = cam.as_deref_mut() {
                c.watch(d, budget, index as i64, step, &*refs);
            }
            let answer = step.get("answer").cloned().unwrap_or(Value::Null);
            let answer_text = match &answer {
                Value::Str(s) => s.clone(),
                _ => String::new(),
            };
            let out = answer_dialog(d, &mut hooks, &answer_text, step.get("text").and_then(Value::as_str), 5.0);
            steps_out.push(pydict! {
                "n" => Value::Int(index as i64), "kind" => vs("dialog"), "answer" => answer, "state" => out.get("state").cloned().unwrap_or(Value::Null),
                "reason" => out.get("reason").cloned().unwrap_or(Value::Null)
            });
            direct_after(d, &mut cam, &*refs, budget, dwell, &directed(None))?;
            if plan.stop_on_fail && str_key(&out, "state") != "acted" {
                break;
            }
            continue;
        }
        if is_kind("wait") || is_kind("navigate") {
            // THROUGH THE SAME TWO FUNCTIONS AND THE SAME ROW BUILDERS as `flow::run`, so a take and a one-shot replay produce one ledger
            if let Some(c) = cam.as_deref_mut() {
                c.watch(d, budget, index as i64, step, &*refs);
            }
            let (row_out, good, state) = if is_kind("wait") {
                // THE WAIT SLEEPS IN `_hold` (the film keeps rolling and a `--chunked` spool is serviced) and neither outlasts the take's own bound
                let at = budget.at();
                let out = if cam.is_some() {
                    let mut nap = |d: &mut dyn Drive, secs: f64| hold_cam(d, secs, at, &mut cam);
                    wait::run_step_napping(d, step, Some(&mut held_budget), Some(at), Some(&mut nap))
                } else {
                    wait::run_step(d, step, Some(&mut held_budget), Some(at))
                };
                (flow::wait_row(index, &out), wait::WAITED, str_key(&out, "state").to_string())
            } else {
                let out = wait::navigate_step(d, Some(refs), step, Some(&mut held_budget), Some(budget.at()), None);
                (flow::navigate_row(index, &out), wait::NAVIGATED, str_key(&out, "state").to_string())
            };
            steps_out.push(row_out);
            direct_after(d, &mut cam, &*refs, budget, dwell, &directed(None))?;
            if plan.stop_on_fail && state != good {
                break;
            }
            continue;
        }
        if is_kind("check") {
            if let Some(c) = cam.as_deref_mut() {
                c.watch(d, budget, index as i64, step, &*refs);
            }
            let dl = Value::Float(crate::check::DEFAULT_DEADLINE);
            let name = match step.get("check") {
                Some(Value::Str(s)) => s.clone(),
                other => pyrepr::str_of(other.unwrap_or(&Value::Null)),
            };
            let mut ask = Ask::new(&name, &dl);
            ask.locator = step.get("locator").filter(|v| !matches!(v, Value::Null));
            ask.expected = step.get("expected").filter(|v| !matches!(v, Value::Null));
            ask.target_url = Some(plan.target.as_str());
            let out = check(d, Some(refs), &ask);
            let mut row_out = pydict! {
                "n" => Value::Int(index as i64), "kind" => vs("check"), "check" => step.get("check").cloned().unwrap_or(Value::Null), "state" => out.get("state").cloned().unwrap_or(Value::Null),
                "reason" => out.get("reason").cloned().unwrap_or(Value::Null), "locator" => step.get("locator").cloned().unwrap_or(Value::Null)
            };
            if out.get("near").is_some_and(truthy) {
                row_out.insert("near", out.get("near").cloned().unwrap_or(Value::Null));
            }
            steps_out.push(row_out);
            direct_after(d, &mut cam, &*refs, budget, dwell, &directed(None))?;
            if plan.stop_on_fail && str_key(&out, "state") != "assert-ok" {
                break;
            }
            continue;
        }
        // an act: `refs` is the take's own table, so no `near` token is given
        let loc = step.get("locator").filter(|v| truthy(v)).cloned().unwrap_or_else(|| Value::Dict(vec![]));
        let found = match d.real() {
            Some((b, page)) => crate::locators::resolve(b, page, refs, &loc, observe::DEFAULT_BUDGET, observe::DEFAULT_SETTLE, false, false, None, None),
            None => pydict! {"state" => vs("unverified:locator"), "reason" => vs("there is no browser to read the page with"), "locator" => loc.clone()},
        };
        if str_key(&found, "state") != "located" {
            let mut row_out = pydict! {
                "n" => Value::Int(index as i64), "kind" => vs("act"), "verb" => step.get("verb").cloned().unwrap_or(Value::Null), "state" => found.get("state").cloned().unwrap_or(Value::Null),
                "reason" => found.get("reason").cloned().unwrap_or(Value::Null), "locator" => step.get("locator").cloned().unwrap_or(Value::Null)
            };
            if str_key(&found, "state") == "fail:locator" {
                row_out.insert("near", found.get("near").cloned().unwrap_or(Value::Null));
            }
            steps_out.push(row_out);
            if let Some(c) = cam.as_deref_mut() {
                c.read_target(d, budget, index as i64, None);
            }
            direct_after(d, &mut cam, &*refs, budget, dwell, &directed(None))?;
            if plan.stop_on_fail {
                break;
            }
            continue;
        }
        let token = found.get("ref").and_then(|r| r.get("ref")).and_then(Value::as_str).unwrap_or("").to_string();
        let verb_text = match step.get("verb") {
            Some(Value::Str(s)) => s.clone(),
            other => pyrepr::str_of(other.unwrap_or(&Value::Null)),
        };
        let mut args = ActArgs::new(&verb_text);
        args.value = step.get("value").cloned().unwrap_or(Value::Null);
        args.fast = step.get("fast").is_some_and(truthy);
        args.cadence = match step.get("cadence") {
            Some(c) if truthy(c) => c.clone(),
            _ => Value::Float(0.0),
        };
        args.to = step.get("to").filter(|v| !matches!(v, Value::Null)).cloned();
        args.hold = step.get("hold").filter(|v| !matches!(v, Value::Null)).cloned();
        args.humanize = plan.humanize;
        // `row.get("pace") or DEFAULT_SPEED`
        args.speed = match row.get("pace") {
            Some(p) if truthy(p) => num_key(&row, "pace"),
            _ => DEFAULT_SPEED,
        };
        let verb_name = str_key(step, "verb").to_string();
        if let Some(c) = cam.as_deref_mut() {
            if verb_name == "click" || verb_name == "dblclick" {
                c.ripple();
            }
            c.watch(d, budget, index as i64, step, &*refs);
            c.event("act");
        }
        let out = act(d, refs, &token, &args, Some(pointer as &mut dyn PointerModel), &mut hooks)?;
        if out.get("sensitive").is_some_and(truthy) {
            // a field only recognised after the typing (the page changed it under the keys): the take's shield learns of it now
            d.note_gate(pydict! {"stage" => vs("gate"), "verb" => vs(&verb_name), "secret" => Value::Bool(true)});
        }
        let mut record = pydict! {
            "n" => Value::Int(index as i64), "kind" => vs("act"), "verb" => step.get("verb").cloned().unwrap_or(Value::Null), "state" => out.get("state").cloned().unwrap_or(Value::Null),
            "reason" => out.get("reason").cloned().unwrap_or(Value::Null), "locator" => step.get("locator").cloned().unwrap_or(Value::Null)
        };
        // P7-31: what a LOOSE locator matched (name and mode), only when it was loose
        if found.get("matched").is_some_and(truthy) && crate::locators::is_loose(found.get("locator").filter(|v| truthy(v)).unwrap_or(&Value::Dict(vec![]))) {
            record.insert("matched", found.get("matched").cloned().unwrap_or(Value::Null));
        }
        // P7-28: the pages the step opened and the download it caused, only when any
        for (k, v) in popup_keys(&out) {
            record.insert(k, v);
        }
        steps_out.push(record);
        if let Some(c) = cam.as_deref_mut() {
            // RIGHT AFTER THE ACT, before the dwell: a press often removes or rewrites the control, and the ring a renderer draws belongs on the press (P7-34)
            c.event("acted");
            c.read_target(d, budget, index as i64, found.get("ref"));
        }
        let node = found.get("ref").and_then(|r| r.get("backend_node_id")).and_then(|v| if let Value::Int(i) = v { Some(*i) } else { None });
        direct_after(d, &mut cam, &*refs, budget, dwell, &directed(node))?;
        if plan.stop_on_fail && str_key(&out, "state") != "acted" {
            break;
        }
    }
    if let Some(c) = cam.as_deref_mut() {
        c.close();
    }
    if let Some(m) = marks.as_deref_mut() {
        m.push(d.dialog_mark());
    }
    // THE TAKE LOOP MIRRORS `flow::run`'S ROW BUILDERS, so it ends in the same scrub: a failed locator's reason and `near` names, `matched.name` of a loose locator, a navigate's `final_url`
    // and `moved` are the page's words, and a page can build any of them from a credential typed earlier
    flow::scrub_rows(d, &mut steps_out, None);
    Ok(steps_out)
}

/// `recorder._ledger_state(state)`: a take's step state in the ledger's vocabulary (`paused` passes through, so a take of pauses alone reads `unverified`).
fn ledger_state(state: &str) -> &str {
    if state == "acted" || state == "assert-ok" { "acted" } else { state }
}

/// `recorder._verdict_of(steps)`: `(verdict, failed_step)` for a replayed ledger, the take's and the rehearsal's one reading. `failed_step` is the `n` of the step the verdict names, or `None`
/// when the verdict is a clean `acted` or no step is to blame.
#[must_use]
pub fn verdict_of(steps: &[Value]) -> (String, Value) {
    let ledger: Vec<Value> = steps.iter().map(|s| pydict! {"n" => s.get("n").cloned().unwrap_or(Value::Null), "state" => vs(ledger_state(str_key(s, "state")))}).collect();
    let (verdict, worst) = ledger_verdict(&ledger);
    let failed = if verdict == "acted" { Value::Null } else { worst.and_then(|w| w.get("n").cloned()).unwrap_or(Value::Null) };
    (verdict, failed)
}

/// `recorder.resolution_of(state)`: what a rehearsed step's ledger state means for a person reading a rehearsal. An unknown state is `failed`, never `resolved`.
#[must_use]
pub fn resolution_of(state: &str) -> &'static str {
    match state {
        "acted" | "assert-ok" | "paused" | "waited" | "navigated" => "resolved",
        "fail:locator" => "missing",
        "unverified:ambiguous" => "ambiguous",
        _ => "failed",
    }
}

/// `recorder._dialogs_by_step(b, marks)`: `{n: [dialog, ...]}` for a rehearsal: which step raised each dialog the log still holds. `marks[i]` is the browser's running dialog count before
/// step i+1 and `marks[-1]` the count after the last step that ran, so step n owns the ordinals `marks[n-1] < k <= marks[n]`. A dialog raised outside any step belongs to none.
#[must_use]
pub fn dialogs_by_step(d: &dyn Drive, marks: &[i64]) -> Vec<(i64, Value)> {
    let log = d.dialogs_since(0);
    if marks.len() < 2 {
        return vec![];
    }
    let first = d.dialog_mark() - log.len() as i64;
    let mut out = Vec::new();
    for n in 1..marks.len() {
        let mut held: Vec<Value> = Vec::new();
        for k in (marks[n - 1] + 1)..=marks[n] {
            let at = k - 1 - first;
            if at >= 0 && (at as usize) < log.len() {
                held.push(log[at as usize].clone());
            }
        }
        if !held.is_empty() {
            out.push((n as i64, flow::scrub_dialogs(d, &Value::List(held))));
        }
    }
    out
}

/// `recorder.rehearsal_rows(steps, doc, dialogs_by_step)`: a rehearsal's ledger: each step that ran with its `resolution`, then every step it never reached as `not-attempted`.
#[must_use]
pub fn rehearsal_rows(steps: &[Value], doc: &Value, by_step: &[(i64, Value)]) -> Vec<Value> {
    let mut rows: Vec<Value> = steps
        .iter()
        .map(|st| {
            let mut row = st.clone();
            row.insert("resolution", vs(resolution_of(str_key(st, "state"))));
            let n = match st.get("n") {
                Some(Value::Int(n)) => *n,
                _ => -1,
            };
            if let Some((_, held)) = by_step.iter().find(|(k, _)| *k == n) {
                if truthy(held) {
                    row.insert("dialogs", held.clone());
                }
            }
            row
        })
        .collect();
    let declared: Vec<Value> = match doc.get("steps") {
        Some(Value::List(l)) => l.clone(),
        _ => vec![],
    };
    for index in (rows.len() + 1)..=declared.len() {
        let step = &declared[index - 1];
        let kind = if matches!(step, Value::Dict(_)) { step.get("kind").cloned().unwrap_or(Value::Null) } else { Value::Null };
        rows.push(pydict! {
            "n" => Value::Int(index as i64), "kind" => kind, "state" => vs(NOT_ATTEMPTED), "resolution" => vs(NOT_ATTEMPTED),
            "reason" => vs("an earlier step was not resolved, so this one was not run")
        });
    }
    rows
}

/// `recorder._dialog_note(dialogs, during, because)`: the reason clause naming the JavaScript dialogs iris answered, or `""` for none.
#[must_use]
pub fn dialog_note(dialogs: &[Value], during: &str, because: &str) -> String {
    if dialogs.is_empty() {
        return String::new();
    }
    format!("; iris answered {} JavaScript dialog(s) the page raised during the {during} (named in `dialogs`), {because}", dialogs.len())
}

/// `cli.rehearsal_resolved(res)`: did a rehearsal resolve EVERY step (P7-36)? The only case `iris record --rehearse` exits 0 over. A dismissed dialog is not a resolved rehearsal: iris
/// pressing Cancel on a `confirm()` is not what the screenplay asked, so the same `dialog_demotes` that turns a verdict into `unverified:dialog` makes this exit 1.
#[must_use]
pub fn resolved(res: &Value) -> bool {
    let steps = match res.get("steps") {
        Some(Value::List(l)) => l.as_slice(),
        _ => &[],
    };
    let dialogs = match res.get("dialogs") {
        Some(Value::List(l)) => l.as_slice(),
        _ => &[],
    };
    str_key(res, "state") == "rehearsed"
        && str_key(res, "verdict") == "acted"
        && !steps.is_empty()
        && steps.iter().all(|s| str_key(s, "resolution") == "resolved")
        && !dialogs.iter().any(crate::prove::dialog_demotes)
}

/// How a take ended before its ledger: the finished refusal to print (`refused:no-document` and the like), or the answer.
pub enum Ended {
    Result(Value),
}

/// The rehearsal: `_film_take` with `film = false`. The tab is on `about:blank`; this navigates it (when the plan names a page), replays the screenplay with a hand, holds the tail, and
/// answers `rehearsed` with `filmed: false`. The caller owns the browser, the slot and the profile directory, and sets `teardown` after it closes the browser.
///
/// `deadline` is the take's absolute wall-clock bound on `d`'s clock (`began + the clamped deadline`).
///
/// # Errors
/// A browser error: the caller words it `the browser went away during the take: <message>` (`unverified:record`).
#[allow(clippy::too_many_lines)]
pub fn rehearse(d: &mut dyn Drive, plan: &Plan, deadline: f64) -> R<Ended> {
    rehearse_with(d, plan, deadline, &Profiled::default())
}

/// [`rehearse`] for a PROFILED run: the profile's sign-in first (with no relay, so the shield is a no-op, and it still signs in: a rehearsal dispatches exactly as a take does), and every load of a
/// sandbox's origin through the pin's leaf check. A login that does not sign in is `refused:login` and the screenplay is not dispatched.
///
/// # Errors
/// As [`rehearse`].
#[allow(clippy::too_many_lines)]
pub fn rehearse_with(d: &mut dyn Drive, plan: &Plan, deadline: f64, profiled: &Profiled<'_>) -> R<Ended> {
    let mut refs = RefTable::default();
    let mut pointer = Pointer::with_seed(plan.seed);
    let mut dialog_marks: Vec<i64> = Vec::new();
    let budget = Budget::new(deadline);
    let mut login_result = Value::Null;
    if let Some(ask) = &profiled.login {
        let t0 = d.monotonic();
        let signed = sign_in(d, None, ask, profiled.check, &budget);
        budget.charge(d.monotonic() - t0);
        let signed = signed?;
        if !signed_in(&signed) {
            return Ok(Ended::Result(login_refused(plan, signed)));
        }
        login_result = signed;
    }
    if let Some(early) = open_target(d, plan, profiled.check, &login_result, &budget, &mut None)? {
        return Ok(Ended::Result(early));
    }
    let steps = replay(d, &mut refs, plan, &mut pointer, &budget, Some(&mut dialog_marks), None)?;
    hold(d, TAIL_SECONDS, budget.at())?;
    // THE REHEARSAL. No compositor, no screencast, no relay, no file: only the ledger. IT DISPATCHED, AND IT DOES NOT READ LIKE A PASS (P7-36): the state is `rehearsed`, never a pass word;
    // `filmed` is false; the reason says nothing was filmed and the app's state WAS changed. The `verdict` KEY stays: the constraint-1 control asserts a take's verdict equals a rehearsal's
    let (verdict, failed_step) = verdict_of(&steps);
    let dialogs = flow::scrub_dialogs(d, &Value::List(d.dialogs_since(0)));
    let by_step = dialogs_by_step(d, &dialog_marks);
    let rows = rehearsal_rows(&steps, &plan.doc, &by_step);
    let left = rows.iter().filter(|r| str_key(r, "state") == NOT_ATTEMPTED).count();
    let dialog_list: Vec<Value> = match &dialogs {
        Value::List(l) => l.clone(),
        _ => vec![],
    };
    let demotes = dialog_list.iter().any(crate::prove::dialog_demotes);
    let because = format!(
        "so what a later step read is the page after iris's answer{}",
        if demotes { "; iris dismisses an alert, confirm or prompt and never accepts it, so the exit is 1 even where every step resolved" } else { "" }
    );
    let reason = format!(
        "rehearsal, NOT a take: {} step(s) replayed against the live app with no camera, so nothing was filmed and nothing was written, but the app's state WAS changed (a rehearsal dispatches exactly as a take does){}. Ledger: {verdict}.{} This is not a verification of the app{}",
        steps.len(),
        if left > 0 { format!("; {left} later step(s) were not attempted") } else { String::new() },
        if signed_in(&login_result) { " iris signed in first (see `login`)." } else { "" },
        dialog_note(&dialog_list, "rehearsal", &because)
    );
    Ok(Ended::Result(recorder::result(
        "rehearsed",
        &reason,
        vec![
            ("steps", Value::List(rows)),
            ("screenplay", vs(&plan.resolved)),
            ("adjusted", strings(&plan.adjusted)),
            ("verdict", Value::Str(verdict)),
            ("filmed", Value::Bool(false)),
            ("failed_step", failed_step),
            ("dialogs", dialogs),
            ("login", login_result),
        ],
    )))
}

fn strings(items: &[String]) -> Value {
    Value::List(items.iter().map(|x| Value::Str(x.clone())).collect())
}


#[cfg(test)]
mod tests {
    use super::*;

    /// A driver that has only a clock: every pump advances it, so `hold` is measured in virtual seconds.
    struct Clock {
        now: f64,
        pumps: Vec<f64>,
        dialogs: Vec<Value>,
        total: i64,
    }

    impl Drive for Clock {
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
            self.pumps.push(seconds);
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
        fn dialog_mark(&self) -> i64 {
            self.total
        }
        fn dialogs_since(&self, _mark: i64) -> Vec<Value> {
            self.dialogs.clone()
        }
    }

    fn clock() -> Clock {
        Clock { now: 100.0, pumps: vec![], dialogs: vec![], total: 0 }
    }

    fn row(n: i64, state: &str) -> Value {
        pydict! {"n" => Value::Int(n), "kind" => vs("act"), "state" => vs(state)}
    }

    #[test]
    fn a_hold_is_slices_of_the_pipe_and_ends_at_the_deadline() {
        let mut d = clock();
        hold(&mut d, 0.12, 1000.0).unwrap();
        assert_eq!(d.pumps.len(), 3, "0.05 + 0.05 + 0.02: {:?}", d.pumps);
        assert!((d.now - 100.12).abs() < 1e-9);
        let mut d = clock();
        hold(&mut d, 5.0, 100.2).unwrap();
        assert!((d.now - 100.2).abs() < 1e-9, "the take's own bound cuts a hold short: {}", d.now);
        let mut d = clock();
        hold(&mut d, 0.0, 1000.0).unwrap();
        assert!(d.pumps.is_empty(), "a zero hold reads nothing");
    }

    /// `_direct_after(direct, index, want_zoom, None, {}, ...)`: a pause hands the dwell an EMPTY pacing row, so a `dwell` key on a pause step is never held and the pause's own hold is
    /// its dwell. No conformance case pins it (a case compares what the take PRINTS, not how long a step held); this does, in virtual seconds, on the Python's own reading.
    #[test]
    fn a_pause_with_a_dwell_key_holds_its_seconds_and_never_the_dwell_as_the_python_passes_an_empty_pacing_row() {
        let root = std::env::temp_dir().join(format!("iris-take-pause-dwell-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("home/.config")).unwrap();
        let file = root.join("sp.json");
        std::fs::write(&file, r#"{"format": 2, "header": {"record": {"width": 320, "height": 200}}, "steps": [{"kind": "pause", "seconds": 0.2, "dwell": 0.7}]}"#).unwrap();
        let env: std::collections::HashMap<String, String> =
            [("HOME", "home"), ("XDG_CONFIG_HOME", "home/.config"), ("TMPDIR", "tmp")].iter().map(|(k, v)| ((*k).to_string(), root.join(v).to_string_lossy().into_owned())).collect();
        let door = iris_state::outpath::Door::new(&env);
        let ask = recorder::Ask { path: file.to_string_lossy().into_owned(), url: Some("http://localhost:8100/".to_string()), outside_root: true, ..recorder::Ask::default() };
        let roots = iris_script::flow::FlowRoots { config: root.join("home/.config").to_string_lossy().into_owned(), checkout: None };
        let plan = recorder::plan(&ask, &roots, &door).unwrap_or_else(|e| panic!("does not plan: {e:?}"));
        assert_eq!(plan.pacing.first().map(|r| num_key(r, "dwell")), Some(0.7), "the plan DOES read the dwell of the pause step: the control that makes the next assertion bite");
        let mut d = clock();
        let before = d.now;
        let rows = replay(&mut d, &mut RefTable::default(), &plan, &mut Pointer::with_seed(plan.seed), &Budget::new(before + 60.0), None, None).unwrap();
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].get("state").and_then(Value::as_str), Some("paused"));
        assert!((d.now - before - 0.2).abs() < 1e-6, "the pause held 0.2 s and nothing after it: {} s", d.now - before);
    }

    /// `_sign_in`'s first line (P6-18, V-06): a take whose wall-clock bound has already passed does not start a sign-in, and says so. The screenplay is then not dispatched and the answer is
    /// `refused:login`, with no step and no navigation: a driver that has no browser proves it, because any attempt to navigate would have to fail differently.
    #[test]
    fn a_login_the_budget_cannot_afford_is_refused_before_anything_is_dispatched() {
        let root = std::env::temp_dir().join(format!("iris-take-login-budget-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("home/.config")).unwrap();
        let file = root.join("sp.json");
        std::fs::write(&file, r#"{"format": 2, "header": {"record": {"width": 320, "height": 200}}, "steps": [{"kind": "pause", "seconds": 0.2}]}"#).unwrap();
        let env: std::collections::HashMap<String, String> =
            [("HOME", "home"), ("XDG_CONFIG_HOME", "home/.config"), ("TMPDIR", "tmp")].iter().map(|(k, v)| ((*k).to_string(), root.join(v).to_string_lossy().into_owned())).collect();
        let door = iris_state::outpath::Door::new(&env);
        let ask = recorder::Ask { path: file.to_string_lossy().into_owned(), url: Some("http://localhost:8100/".to_string()), rehearse: true, ..recorder::Ask::default() };
        let roots = iris_script::flow::FlowRoots { config: root.join("home/.config/iris/flows").to_string_lossy().into_owned(), checkout: None };
        let plan = recorder::plan(&ask, &roots, &door).unwrap_or_else(|e| panic!("does not plan: {e:?}"));
        let login = crate::signin::Login { flow: "x.json".to_string(), cred: "k".to_string() };
        let profiled = Profiled {
            login: Some(crate::take_login::TakeLogin { login: &login, url: Some("http://localhost:8100/login"), settle: 0.0, ctx: crate::signin::Ctx { platform: iris_state::dirs::Platform::Linux, env: &env, roots: &roots } }),
            check: None,
        };
        let mut d = clock();
        // a bound that ended long before "now", by more than the direction cap can give back
        let long_ago = d.now - 10_000.0;
        let res = match rehearse_with(&mut d, &plan, long_ago, &profiled) {
            Ok(Ended::Result(r)) => r,
            Err(e) => panic!("raised: {e:?}"),
        };
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(res.get("state").and_then(Value::as_str), Some("refused:login"), "{res:?}");
        assert_eq!(res.get("steps"), Some(&Value::List(vec![])));
        let reason = res.get("reason").and_then(Value::as_str).unwrap_or_default();
        assert!(reason.contains("the take's wall-clock bound was reached before iris could sign in, so it never signed in"), "{reason}");
        assert!(d.pumps.is_empty(), "nothing was pumped: no navigation, no replay");
    }

    #[test]
    fn the_budget_gives_back_direction_time_up_to_its_cap_and_never_a_bad_number() {
        let b = Budget::new(10.0);
        assert_eq!(b.at(), 10.0);
        b.charge(3.0);
        b.charge(f64::NAN);
        b.charge(-1.0);
        b.charge(f64::INFINITY);
        assert_eq!(b.at(), 13.0);
        b.charge(1000.0);
        assert_eq!(b.at(), b.limit());
    }

    #[test]
    fn the_verdict_is_the_ledgers_and_a_clean_one_names_no_step() {
        assert_eq!(verdict_of(&[row(1, "acted"), row(2, "assert-ok")]), ("acted".to_string(), Value::Null));
        let (v, failed) = verdict_of(&[row(1, "acted"), row(2, "fail:locator"), row(3, "acted")]);
        assert_eq!((v.as_str(), failed), ("fail:locator", Value::Int(2)));
        let (v, _) = verdict_of(&[row(1, "paused")]);
        assert_eq!(v, "unverified", "a ledger of pauses asked nothing of the page");
        assert_eq!(verdict_of(&[]).0, "unverified");
    }

    #[test]
    fn a_resolution_is_resolved_only_for_a_step_that_did_what_it_was_asked() {
        for ok in ["acted", "assert-ok", "paused", "waited", "navigated"] {
            assert_eq!(resolution_of(ok), "resolved", "{ok}");
        }
        assert_eq!(resolution_of("fail:locator"), "missing");
        assert_eq!(resolution_of("unverified:ambiguous"), "ambiguous");
        for bad in ["unverified:take-deadline", "refused:scheme", "something-new", ""] {
            assert_eq!(resolution_of(bad), "failed", "{bad}");
        }
    }

    #[test]
    fn a_rehearsal_lists_the_steps_it_never_reached_and_attributes_a_dialog_to_its_step() {
        let doc = pydict! {"steps" => Value::List(vec![
            pydict! {"kind" => vs("act")}, pydict! {"kind" => vs("check")}, Value::Int(7)
        ])};
        let ran = vec![row(1, "acted")];
        let dialog = pydict! {"type" => vs("alert")};
        let rows = rehearsal_rows(&ran, &doc, &[(1, Value::List(vec![dialog.clone()]))]);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].get("resolution"), Some(&vs("resolved")));
        assert_eq!(rows[0].get("dialogs"), Some(&Value::List(vec![dialog])));
        assert_eq!(rows[1].get("state"), Some(&vs(NOT_ATTEMPTED)));
        assert_eq!(rows[1].get("kind"), Some(&vs("check")));
        assert_eq!(rows[2].get("kind"), Some(&Value::Null), "a step that is not an object has no kind");
        assert!(rows[2].get("dialogs").is_none());
    }

    #[test]
    fn a_dialog_belongs_to_the_step_whose_count_it_falls_in_and_one_outside_any_step_to_none() {
        let mut d = clock();
        d.total = 3;
        d.dialogs = vec![pydict! {"message" => vs("sign-in")}, pydict! {"message" => vs("step one")}, pydict! {"message" => vs("step two")}];
        // before step 1 the count stood at 1 (the sign-in raised one), step 1 raised one, step 2 raised one
        let by = dialogs_by_step(&d, &[1, 2, 3]);
        assert_eq!(by.iter().map(|(n, _)| *n).collect::<Vec<_>>(), vec![1, 2]);
        let first = by[0].1.clone();
        let Value::List(l) = first else { panic!() };
        assert_eq!(l[0].get("message"), Some(&vs("step one")));
        assert!(dialogs_by_step(&d, &[0]).is_empty(), "fewer than two marks name no step");
    }

    #[test]
    fn a_rehearsal_exits_zero_only_over_a_resolved_ledger_with_no_dismissed_dialog() {
        let good = pydict! {"state" => vs("rehearsed"), "verdict" => vs("acted"), "steps" => Value::List(vec![pydict! {"resolution" => vs("resolved")}]), "dialogs" => Value::List(vec![])};
        assert!(resolved(&good));
        let mut one_missing = good.clone();
        one_missing.insert("steps", Value::List(vec![pydict! {"resolution" => vs("resolved")}, pydict! {"resolution" => vs("not-attempted")}]));
        assert!(!resolved(&one_missing));
        let mut empty = good.clone();
        empty.insert("steps", Value::List(vec![]));
        assert!(!resolved(&empty), "an empty ledger is no resolution");
        let mut alert = good.clone();
        alert.insert("dialogs", Value::List(vec![pydict! {"type" => vs("alert"), "own_navigation" => Value::Bool(false)}]));
        assert!(!resolved(&alert));
        let mut own = good.clone();
        own.insert("dialogs", Value::List(vec![pydict! {"type" => vs("beforeunload"), "own_navigation" => Value::Bool(true)}]));
        assert!(resolved(&own), "a beforeunload iris's own navigation raised does not demote");
        let mut not_a_rehearsal = good.clone();
        not_a_rehearsal.insert("state", vs("recorded"));
        assert!(!resolved(&not_a_rehearsal));
        let mut other_verdict = good;
        other_verdict.insert("verdict", vs("unverified"));
        assert!(!resolved(&other_verdict));
    }
}
