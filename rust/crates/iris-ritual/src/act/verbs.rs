//! The verb handlers and the verb-to-handler table behind `perform` (`iris/actions_verbs.py`, P6-21b): one function per verb, [`perform`] dispatching. This is the table the frozen
//! `tests/perform_golden.json` is replayed against (`tests/perform_golden.rs`): every CDP call and its parameters in order, what a handler returns or raises, and what it leaves
//! behind, over every verb with each argument, `land` and page choice that reaches a path, clean and once per (operation, fault kind).
//!
//! Every mouse verb but `hover` LANDS before it presses (`land(point)`: the pointer goes onto the target and the gate is re-taken there), and each arms a receipt after that and
//! before the press, so a press the page handed to something else is `unverified:intercepted` and never `acted`.

use iris_script::pyrepr;
use iris_verdict::{pystr, text, withhold, Value};

use super::gate::{unlanded, with_receipt_detail};
use super::hold::hold_input;
use super::input::{dispatch_key, key_event, key_names, mouse, named_key, parse_key};
use super::pacing::{straight, typing_pace, typing_seconds, wheel_plan, MAX_DURATION, WHEEL_CADENCE};
use super::pointer::PointerModel;
use super::readbacks::{focus, from_page, from_page_of, on_element, read_state, scroll_state, select_option, select_refusal, settled_scroll, text_emptied, text_landed, text_surface};
use super::receipt::{with_receipt, Target};
use super::steps::{hide, note_secret, sens};
use super::vocab::VERBS;
use super::{truthy, vf, vs, vpt, Drive, Pt, Raise, R};
use crate::measure::py_round;
use crate::{pagejs, pydict};

/// What `_perform` takes beside the verb, the ref, the point, the value, `fast` and the timeout.
pub struct Opts<'a> {
    /// `cadence`: the typing cadence the caller sent (any JSON value; clamped by `typing_pace`).
    pub cadence: Value,
    pub drag_to: Option<Pt>,
    pub pointer: Option<&'a mut dyn PointerModel>,
    pub speed: f64,
    /// A humanized drag: its moves are slept out to the path's own times.
    pub paced: bool,
    /// `land(point)`; `None` is a caller with no gate to re-take (the pointer simply moves).
    pub land: Option<&'a mut dyn FnMut(&mut dyn Drive, Pt) -> R<Pt>>,
    /// The target is a credential field (the gate read it), or the caller asked for withholding.
    pub secret: bool,
    /// The holder `_act` reads back when this raises, so a step that died mid-typing still knows its field.
    pub track: Option<&'a mut Value>,
    /// `hold`: the seconds a `press` holds its key or a `click` holds the left button (validated by `hold_refusal` before this runs).
    pub hold: Option<Value>,
    /// The point exactly as the caller held it, number types and all: `hover` echoes the point it was given (`{"point": point}`), and Python prints a JSON int as `225` and a caller's float
    /// as `225.0`. `Pt` is two `f64`, so it cannot say which it was. `None` is a caller that held floats (the perform golden's driver).
    pub point_as_given: Option<Value>,
}

impl Default for Opts<'_> {
    fn default() -> Self {
        Opts { cadence: Value::Float(0.0), drag_to: None, pointer: None, speed: super::pacing::DEFAULT_SPEED, paced: false, land: None, secret: false, track: None, hold: None, point_as_given: None }
    }
}

struct Ctx<'a, 'b> {
    verb: &'a str,
    backend: i64,
    point: Pt,
    value: &'a Value,
    fast: bool,
    timeout: f64,
    o: &'a mut Opts<'b>,
}

fn land(d: &mut dyn Drive, c: &mut Ctx, point: Pt) -> R<Pt> {
    match c.o.land.as_deref_mut() {
        Some(f) => f(d, point),
        None => unlanded(d, c.timeout, point),
    }
}

fn want(pairs: &[(&str, i64)]) -> Vec<(String, i64)> {
    pairs.iter().map(|(k, n)| ((*k).to_string(), *n)).collect()
}

fn elem(c: &Ctx) -> Target {
    Target::Element { backend_node_id: c.backend, timeout: c.timeout }
}

fn hold_secs(hold: &Value) -> f64 {
    match hold {
        Value::Int(n) => *n as f64,
        Value::Float(f) => *f,
        _ => 0.0,
    }
}

fn pt_of(p: Pt) -> Value {
    vpt(p)
}

/// The point a verb was GIVEN, echoed as it came: `Opts::point_as_given` is the gate's own `point` (a pair of numbers read back from the page's JSON, where a whole one is an int,
/// `225`, never `225.0`) and is printed with the types it arrived with; with none, the caller held floats, and so does the echo. Only a verb that echoes the point it was given
/// (`hover`, which calls no `land`) uses it; the others print what `_Landing` returned, which is `float()` of it. Wholeness is never consulted: a whole float stays a float.
fn given_pt(given: Option<&Value>, p: Pt) -> Value {
    match given {
        Some(Value::List(l)) if l.len() == 2 && l.iter().all(|v| matches!(v, Value::Int(_) | Value::Float(_))) => Value::List(l.clone()),
        _ => vpt(p),
    }
}

fn get_or_null(v: &Value, k: &str) -> Value {
    v.get(k).cloned().unwrap_or(Value::Null)
}

fn ne(a: &Value, b: &Value) -> bool {
    !super::py_eq(a, b)
}

fn wheel(d: &mut dyn Drive, c: &mut Ctx) -> R<Value> {
    // DISPATCHING A WHEEL IS NOT SCROLLING, which is why both readings are here
    let (total, ticks, notes) = wheel_plan(c.value).map_err(Raise::ValueError)?;
    let before = scroll_state(d, c.backend, c.timeout)?;
    let per = total / ticks as f64;
    let point = land(d, c, c.point)?;
    let got = with_receipt(d, elem(c), "wheel", Some(want(&[("wheel", 1)])), None, |d, rc| {
        for i in 0..ticks {
            d.call(
                "Input.dispatchMouseEvent",
                Some(pydict! {"type" => vs("mouseWheel"), "x" => vf(point.0), "y" => vf(point.1), "modifiers" => Value::Int(0), "deltaX" => Value::Int(0), "deltaY" => vf(per)}),
                Some(c.timeout),
                &[],
            )?;
            if i + 1 < ticks {
                d.sleep(WHEEL_CADENCE);
            }
        }
        rc.collect(d)
    })?;
    let after = settled_scroll(d, c.backend, c.timeout)?;
    let moved = match (&before, &after) {
        (Some(b @ Value::Dict(_)), Some(a @ Value::Dict(_))) => {
            Value::Bool(ne(&get_or_null(b, "window_y"), &get_or_null(a, "window_y")) || ne(&get_or_null(b, "container_y"), &get_or_null(a, "container_y")))
        }
        _ => Value::Null,
    };
    Ok(with_receipt_detail(
        pydict! {
            "point" => pt_of(point), "delta_y" => vf(total), "ticks" => Value::Int(ticks),
            "scroll_before" => before.unwrap_or(Value::Null), "scroll_after" => after.unwrap_or(Value::Null), "moved" => moved,
            "adjusted" => Value::List(notes.iter().map(|n| vs(n)).collect())
        },
        &got,
    ))
}

fn drag(d: &mut dyn Drive, c: &mut Ctx) -> R<Value> {
    // PRESS, TRAVEL, RELEASE, AND NOTHING ELSE (measured: `Input.setInterceptDrags` BREAKS the native drag)
    let Some(drag_to) = c.o.drag_to else { return Err(Raise::ValueError("drag needs a destination".to_string())) };
    let point0 = c.point;
    if (drag_to.0 - point0.0).hypot(drag_to.1 - point0.1) < 1.0 {
        // A PRESS AND A RELEASE AT THE SAME POINT IS A CLICK, NOT A DRAG
        return Err(Raise::ValueError(format!(
            "drag destination is where the drag would start ({:.0},{:.0}), so there is nothing to drag: a press and a release at one point is a click, and iris will not dispatch one under the name drag. Nothing was dispatched.",
            point0.0, point0.1
        )));
    }
    // THE SOURCE IS LANDED ON AND RECEIPTED, THE DESTINATION IS NOT JUDGED
    let point = land(d, c, point0)?;
    let mut path: Option<super::glide::Path> = None;
    let speed = c.o.speed;
    if let Some(p) = c.o.pointer.as_deref_mut() {
        p.moved_to(point);
        path = p.path_to(drag_to, speed, super::pacing::DEFAULT_TARGET_SIZE)?;
    }
    let steps: Vec<(f64, f64, f64)> = match &path {
        Some(p) if p.points.len() > 1 => p.points.clone(),
        _ => straight(point, drag_to, 12),
    };
    let paced = c.o.paced;
    let timeout = c.timeout;
    let got = {
        let pointer = &mut c.o.pointer;
        with_receipt(d, Target::Element { backend_node_id: c.backend, timeout }, "press", Some(want(&[("pointerdown", 1)])), None, |d, rc| {
            mouse(d, "mousePressed", point, timeout, 1, "left", &[])?;
            let mut released_at = drag_to;
            let travelled: R<()> = (|| {
                let started = d.monotonic();
                for (at, x, y) in &steps {
                    if paced {
                        let remaining = at - (d.monotonic() - started);
                        if remaining > 0.0 {
                            d.sleep(remaining.min(MAX_DURATION));
                        }
                    }
                    d.call(
                        "Input.dispatchMouseEvent",
                        Some(pydict! {"type" => vs("mouseMoved"), "x" => vf(*x), "y" => vf(*y), "modifiers" => Value::Int(0), "button" => vs("left"), "buttons" => Value::Int(1)}),
                        Some(timeout),
                        &[],
                    )?;
                    if let Some(p) = pointer.as_deref_mut() {
                        p.passing((*x, *y));
                    }
                }
                Ok(())
            })();
            if let Err(e) = &travelled {
                if e.is_exception() {
                    // released where the press happened rather than at a destination the drag never reached
                    released_at = point;
                }
            }
            // THE RELEASE IS IN A `finally`, AND THE BUTTON IS THE REASON: a call that raises between the press and the release leaves chrome holding the button DOWN
            match mouse(d, "mouseReleased", released_at, timeout, 1, "left", &[]) {
                Ok(()) => {}
                Err(e) if e.is_browser_error() => {}
                Err(e) => return Err(e),
            }
            travelled?;
            rc.collect(d)
        })?
    };
    if let Some(p) = c.o.pointer.as_deref_mut() {
        p.moved_to(drag_to);
    }
    let mut landed = match d.probe(&pagejs::act_drag_probe(drag_to.0 as i64, drag_to.1 as i64), c.timeout, false) {
        Ok(v) => v,
        Err(e) if e.is_browser_error() => Value::Null,
        Err(e) => return Err(e),
    };
    // THE DROP TARGET'S `tag#id` IS THE PAGE'S TEXT: escaped where it is captured, WHOLE
    if let Value::Str(s) = &landed {
        landed = vs(text::printable(s, None).as_str());
    }
    let released: Vec<Value> = match got.get("events") {
        Some(Value::List(l)) => l.iter().filter(|e| e.get("type").and_then(Value::as_str) == Some("mouseup")).filter_map(|e| e.get("by").cloned()).collect(),
        _ => vec![],
    };
    let detail = pydict! {
        "point" => pt_of(point), "to" => pt_of(drag_to), "landed_on" => landed,
        "released_by" => released.first().cloned().unwrap_or(Value::Null),
        "moves" => Value::Int(steps.len() as i64), "glided" => Value::Bool(path.is_some())
    };
    Ok(with_receipt_detail(detail, &got))
}

fn hover(d: &mut dyn Drive, c: &mut Ctx) -> R<Value> {
    // RECEIPT ONLY, NO RE-GATE: a hover that opens a menu over its own target is the hover working
    let (point, timeout) = (c.point, c.timeout);
    let got = with_receipt(d, elem(c), "hover", Some(want(&[("mousemove", 1)])), None, |d, rc| {
        mouse(d, "mouseMoved", point, timeout, 1, "left", &[])?;
        rc.collect(d)
    })?;
    // `hover` echoes the point it was GIVEN (the gate's, with the number types the page's JSON had), not one `_Landing` re-read
    Ok(with_receipt_detail(pydict! {"point" => given_pt(c.o.point_as_given.as_ref(), point)}, &got))
}

fn check(d: &mut dyn Drive, c: &mut Ctx) -> R<Value> {
    // NOT a plain click: clicking a box that is already checked UNCHECKS it
    let wanted = match c.value {
        Value::Null => true,
        v => !["false", "0", "no"].contains(&pystr::lower(&pyrepr::str_of(v)).as_str()),
    };
    let before = read_state(d, c.backend, c.timeout, true)?;
    if before.get("checked") == Some(&Value::Bool(wanted)) {
        let mut out = pydict! {"checked_before" => get_or_null(&before, "checked"), "checked_after" => get_or_null(&before, "checked"), "clicked" => Value::Bool(false), "already" => Value::Bool(true)};
        for (k, v) in from_page_of(&[&before]) {
            out.insert(k, v);
        }
        return Ok(out);
    }
    let point = land(d, c, c.point)?;
    let timeout = c.timeout;
    let got = with_receipt(d, elem(c), "press", Some(want(&[("pointerdown", 1)])), None, |d, rc| {
        mouse(d, "mousePressed", point, timeout, 1, "left", &[])?;
        mouse(d, "mouseReleased", point, timeout, 1, "left", &[])?;
        rc.collect(d)
    })?;
    let after = read_state(d, c.backend, c.timeout, true)?;
    let mut detail = pydict! {
        "checked_before" => get_or_null(&before, "checked"), "checked_after" => get_or_null(&after, "checked"), "clicked" => Value::Bool(true),
        "took" => Value::Bool(after.get("checked") == Some(&Value::Bool(wanted)))
    };
    for (k, v) in from_page_of(&[&before, &after]) {
        detail.insert(k, v);
    }
    Ok(with_receipt_detail(detail, &got))
}

fn contextmenu(d: &mut dyn Drive, c: &mut Ctx) -> R<Value> {
    // LANDED ON FIRST (T-03), the listener armed before the dispatch and read after: the only honest question is what the PAGE did with the event
    let point = land(d, c, c.point)?;
    let armed = match on_element(d, c.backend, pagejs::act_arm_contextmenu(), c.timeout, None, false) {
        Ok(_) => true,
        // could not arm: dispatch anyway and say the readback is unknown, rather than refusing an action the caller may still want
        Err(e) if e.is_browser_error() => false,
        Err(e) => return Err(e),
    };
    let button = "right";
    let timeout = c.timeout;
    let got = with_receipt(d, elem(c), "contextmenu", Some(want(&[("pointerdown", 1)])), None, |d, rc| {
        mouse(d, "mousePressed", point, timeout, 1, button, &[])?;
        mouse(d, "mouseReleased", point, timeout, 1, button, &[])?;
        rc.collect(d)
    })?;
    // POLL the readback rather than reading once: `defaultPrevented` is only settled after the app's own handlers have run
    let mut seen = Value::Dict(vec![]);
    if armed {
        let deadline = d.monotonic() + 1.0_f64.min(0.2_f64.max(c.timeout / 10.0));
        loop {
            match on_element(d, c.backend, pagejs::act_read_contextmenu(), c.timeout, None, false) {
                Ok(v) => seen = if truthy(&v) { v } else { Value::Dict(vec![]) },
                Err(e) if e.is_browser_error() => {
                    seen = Value::Dict(vec![]);
                    break;
                }
                Err(e) => return Err(e),
            }
            if !matches!(seen.get("prevented"), None | Some(Value::Null)) || d.monotonic() > deadline {
                break;
            }
            d.sleep(0.02);
        }
    }
    let prevented = get_or_null(&seen, "prevented");
    // WHOSE EVENT THE PREVENTION IS, and it is the cover's when the receipt missed
    let menus_hit = match got.get("events") {
        Some(Value::List(l)) => l.iter().filter(|e| e.get("type").and_then(Value::as_str) == Some("contextmenu")).all(|e| e.get("hit").is_some_and(truthy)),
        _ => true,
    };
    let on_target = got.get("on_target") == Some(&Value::Bool(true)) && menus_hit;
    let detail = pydict! {
        "point" => pt_of(point), "button" => vs(button), "armed" => Value::Bool(armed),
        "iris_listener_ran" => if armed { get_or_null(&seen, "fired") } else { Value::Null },
        "default_prevented" => if on_target { prevented.clone() } else { Value::Null },
        "native_menu_suppressed" => if on_target { prevented.clone() } else { Value::Null },
        "prevented_on_receiver" => prevented
    };
    Ok(with_receipt_detail(detail, &got))
}

fn click(d: &mut dyn Drive, c: &mut Ctx) -> R<Value> {
    let point = land(d, c, c.point)?;
    let presses = if c.verb == "dblclick" { 2 } else { 1 };
    let timeout = c.timeout;
    let hold = c.o.hold.clone();
    let verb = c.verb;
    let mut extra: Vec<(String, Value)> = vec![];
    let got = with_receipt(d, elem(c), "press", Some(want(&[("pointerdown", presses)])), None, |d, rc| {
        if let Some(hold) = &hold {
            // THE LONG PRESS: landed on and receipted like any click, then the left button is held, the pipe read for `hold` seconds, the release sent in a `finally`
            let since = d.time();
            let record = pydict! {"kind" => vs("button"), "spec" => vs("left"), "button" => vs("left"), "point" => pt_of(point), "since" => vf(since)};
            let (held_for, _) = hold_input(d, record, &mut |d: &mut dyn Drive| mouse(d, "mousePressed", point, timeout, 1, "left", &[]), hold_secs(hold), timeout, None, None)?;
            extra = vec![("hold".to_string(), hold.clone()), ("held_for".to_string(), vf(py_round(held_for, 3))), ("released".to_string(), Value::Bool(true))];
        } else {
            mouse(d, "mousePressed", point, timeout, 1, "left", &[])?;
            mouse(d, "mouseReleased", point, timeout, 1, "left", &[])?;
        }
        if verb == "dblclick" {
            // TWO pairs, clickCount 1 then 2, which is what a person's mouse sends
            mouse(d, "mousePressed", point, timeout, 2, "left", &[])?;
            mouse(d, "mouseReleased", point, timeout, 2, "left", &[])?;
        }
        rc.collect(d)
    })?;
    let mut detail = pydict! {"point" => pt_of(point), "clicks" => Value::Int(presses)};
    for (k, v) in extra {
        detail.insert(&k, v);
    }
    Ok(with_receipt_detail(detail, &got))
}

fn scroll(d: &mut dyn Drive, c: &mut Ctx) -> R<Value> {
    d.call("DOM.scrollIntoViewIfNeeded", Some(pydict! {"backendNodeId" => Value::Int(c.backend)}), Some(c.timeout), &[])?;
    Ok(pydict! {"scrolled_to" => pt_of(c.point)})
}

fn press(d: &mut dyn Drive, c: &mut Ctx) -> R<Value> {
    let Some((descriptor, mask)) = parse_key(c.value) else {
        // NOT a BrowserError: nothing was dispatched and iris knows it exactly. THE VALUE IS NOT NAMED when the target is a credential field.
        let named = if c.o.secret && sens("press", Some(&pydict! {"secret" => Value::Bool(true)}), Some(c.value)) { withhold::REDACTED.to_string() } else { pyrepr::repr_or_big(c.value) };
        return Err(Raise::UnknownKey(format!("unknown key {named}; nothing was dispatched. Known: {}", key_names().join(", "))));
    };
    focus(d, c.backend, c.timeout, c.verb)?;
    // A SINGLE CHARACTER IS A TYPED CHARACTER, and into a credential field it is a piece of the password
    let typed = c.o.secret && matches!(c.value, Value::Str(s) if s.chars().count() == 1);
    let timeout = c.timeout;
    if let Some(hold) = c.o.hold.clone() {
        // THE LABEL A STUCK KEY IS NAMED BY is redacted exactly when the detail is
        let since = d.time();
        let record = pydict! {
            "kind" => vs("key"), "spec" => if typed { vs(withhold::REDACTED) } else { c.value.clone() },
            "descriptor" => descriptor.clone(), "mask" => Value::Int(mask), "since" => vf(since)
        };
        let down = |d: &mut dyn Drive, repeat: bool| d.call("Input.dispatchKeyEvent", Some(key_event(&descriptor, mask, "keyDown", repeat)), Some(timeout), &[]).map(|_| ());
        let (held_for, repeats) = hold_input(d, record, &mut |d: &mut dyn Drive| down(d, false), hold_secs(&hold), timeout, Some(&mut |d: &mut dyn Drive| down(d, true)), None)?;
        return Ok(hide(
            pydict! {"key" => c.value.clone(), "hold" => hold, "held_for" => vf(py_round(held_for, 3)), "repeats" => Value::Int(repeats), "released" => Value::Bool(true)},
            typed,
        ));
    }
    dispatch_key(d, &descriptor, mask, timeout)?;
    Ok(hide(pydict! {"key" => c.value.clone()}, typed))
}

fn clear(d: &mut dyn Drive, c: &mut Ctx) -> R<Value> {
    focus(d, c.backend, c.timeout, c.verb)?;
    let before = read_state(d, c.backend, c.timeout, false)?;
    let mut secret = note_secret(c.o.secret, c.o.track.as_deref_mut(), &[&before]);
    // Select-all then Delete, as real key events. No `text` on the Control+A: a non-Shift modifier with text attached can reach a keypress-driven surface as a literal "a".
    let select_all = pydict! {"key" => vs("a"), "code" => vs("KeyA"), "windowsVirtualKeyCode" => Value::Int(65)};
    dispatch_key(d, &select_all, 2, c.timeout)?;
    dispatch_key(d, &named_key("Delete").expect("Delete"), 0, c.timeout)?;
    let after = read_state(d, c.backend, c.timeout, false)?;
    secret = note_secret(secret, c.o.track.as_deref_mut(), &[&after]);
    let tag = {
        let t = get_or_null(&before, "tag");
        if truthy(&t) { t } else { get_or_null(&after, "tag") }
    };
    let mut detail = pydict! {
        "value_before" => get_or_null(&before, "value"), "value_after" => get_or_null(&after, "value"),
        "editable_before" => get_or_null(&before, "editable_text"), "editable_after" => get_or_null(&after, "editable_text")
    };
    for (k, v) in from_page(&[&before, &after]) {
        detail.insert(k, v);
    }
    detail.insert("tag", tag);
    // BOTH READINGS: `text_surface` is what iris aimed at, `read_after` is whether it could look at the result at all
    detail.insert("text_surface", text_surface(&before).map_or(Value::Null, Value::Bool));
    detail.insert("read_after", text_surface(&after).map_or(Value::Null, Value::Bool));
    detail.insert("cleared", text_emptied(&after).map_or(Value::Null, Value::Bool));
    Ok(hide(detail, secret))
}

fn select(d: &mut dyn Drive, c: &mut Ctx) -> R<Value> {
    focus(d, c.backend, c.timeout, c.verb)?;
    // MATCHES BY VALUE OR VISIBLE LABEL, and REFUSES a node that is not a real <select>
    let out = select_option(d, c.backend, c.value, c.timeout)?;
    if !out.get("took").is_some_and(truthy) {
        return Err(select_refusal(c.value, &out));
    }
    Ok(out)
}

/// `actions._note_focus`: tell a live take's camera what the FOCUS moment found. The plain question is a reading of its own, taken ONLY when the camera asks for it.
fn note_focus(d: &mut dyn Drive, verb: &str, secret: bool, backend: i64, timeout: f64) -> R<()> {
    let mut ok = false;
    if !secret && d.gate_wants("plain") {
        ok = plain_reading(d, backend, timeout);
    }
    d.note_gate(pydict! {"stage" => vs("focus"), "verb" => vs(verb), "secret" => Value::Bool(secret), "plain" => pydict! {"ok" => Value::Bool(ok)}});
    Ok(())
}

/// `actions.plain_reading`: true only when the field is POSITIVELY plain AND the page holds no closed shadow root (`cdpdom.discover`: a closed root cannot be searched from the page's own script, so any
/// one anywhere shields), no frame's closed root, and nothing iris could not count. Every failure, a dialog included, is false: the shield stays up. The camera that asks (`gate_wants`) is a live
/// take's; with none, nothing here runs. A driver with no real browser behind it cannot discover roots, and that is a doubt.
fn plain_reading(d: &mut dyn Drive, backend: i64, timeout: f64) -> bool {
    let Ok(got) = on_element(d, backend, &pagejs::act_read_plain(), timeout, None, false) else { return false };
    if got.get("ok") != Some(&Value::Bool(true)) {
        return false;
    }
    let Some((b, page)) = d.real() else { return false };
    let mut roots = crate::closed::discover(b, page);
    let plain = roots.blind.is_none() && roots.found.unwrap_or(0) == 0 && roots.unread == 0 && roots.in_frames == 0;
    roots.release(b, page);
    plain
}

/// `actions.recheck_reading`: true when the released field still holds what has been typed so far and is still positively plain. Any failure is false (the shield goes back).
fn recheck_reading(d: &mut dyn Drive, backend: i64, timeout: f64, typed: &str) -> bool {
    let Ok(got) = on_element(d, backend, &pagejs::act_read_recheck(), timeout, None, false) else { return false };
    matches!(got.get("value"), Some(Value::Str(v)) if v.contains(typed)) && got.get("plain") == Some(&Value::Bool(true))
}

fn note_recheck(d: &mut dyn Drive, backend: i64, timeout: f64, typed: &str) -> bool {
    let ok = recheck_reading(d, backend, timeout, typed);
    d.note_gate(pydict! {"stage" => vs("recheck"), "ok" => Value::Bool(ok)});
    ok
}

fn type_(d: &mut dyn Drive, c: &mut Ctx) -> R<Value> {
    focus(d, c.backend, c.timeout, c.verb)?;
    let wanted: String = match c.value {
        Value::Null => String::new(),
        v => pyrepr::str_of(v),
    };
    let before = read_state(d, c.backend, c.timeout, false)?;
    let mut secret = note_secret(c.o.secret, c.o.track.as_deref_mut(), &[&before]);
    note_focus(d, c.verb, secret, c.backend, c.timeout)?;
    let mut recheck = d.gate_wants("recheck");
    let chars: Vec<char> = wanted.chars().collect();
    let tag_of = |before: &Value, after: &Value| {
        let t = get_or_null(before, "tag");
        if truthy(&t) { t } else { get_or_null(after, "tag") }
    };
    if c.fast {
        // THE FAST PATH IS OPT-IN AND RECORDED: `Input.insertText` sets the value and fires ZERO keydown events (measured)
        d.call("Input.insertText", Some(pydict! {"text" => vs(&wanted)}), Some(c.timeout), &[])?;
        let after = read_state(d, c.backend, c.timeout, false)?;
        let mut detail = pydict! {
            "text" => vs(&wanted), "typed_with" => vs("insertText"), "fires_key_events" => Value::Bool(false), "chars_sent" => Value::Int(chars.len() as i64),
            "value_before" => get_or_null(&before, "value"), "value_after" => get_or_null(&after, "value")
        };
        for (k, v) in from_page(&[&before, &after]) {
            detail.insert(k, v);
        }
        detail.insert("tag", tag_of(&before, &after));
        detail.insert("text_surface", text_surface(&before).map_or(Value::Null, Value::Bool));
        detail.insert("read_after", text_surface(&after).map_or(Value::Null, Value::Bool));
        // NO `mid` on the fast path: `Input.insertText` is one call, so `landed` comes back None where the answer is ambiguous
        detail.insert("landed", text_landed(&wanted, &before, &after, None).map_or(Value::Null, Value::Bool));
        detail.insert("took", Value::Bool(ne(&get_or_null(&after, "value"), &get_or_null(&before, "value")) || wanted.is_empty()));
        secret = note_secret(secret, c.o.track.as_deref_mut(), &[&after]);
        return Ok(hide(detail, secret));
    }
    // THE AMBIGUITY READ, and only when the ambiguity is possible
    let mut mid: Option<Value> = None;
    let want_mid = ["value", "editable_text"].iter().any(|k| matches!(before.get(k), Some(Value::Str(s)) if !wanted.is_empty() && s.contains(&wanted)));
    let (mut sent, mut inserted) = (0_i64, 0_i64);
    let pace = typing_pace(&wanted, &c.o.cadence);
    for (i, ch) in chars.iter().enumerate() {
        if i > 0 {
            if let Some(delays) = &pace.delays {
                d.sleep(delays[i]);
            }
        }
        let one: String = ch.to_string();
        let prefix: String = chars[..=i].iter().collect();
        match parse_key(&Value::Str(one.clone())) {
            None => {
                // a character with no key descriptor (a literal "+", an emoji) falls through to insertText, which fires NO key events. Counted.
                d.call("Input.insertText", Some(pydict! {"text" => vs(&one)}), Some(c.timeout), &[])?;
                inserted += 1;
                if recheck {
                    recheck = note_recheck(d, c.backend, c.timeout, &prefix);
                }
                continue;
            }
            Some((descriptor, mask)) => {
                dispatch_key(d, &descriptor, mask, c.timeout)?;
                sent += 1;
                if recheck {
                    // a RELEASED field is re-read after every key: a value that stops matching puts the shield back at once and it sticks
                    recheck = note_recheck(d, c.backend, c.timeout, &prefix);
                }
                if want_mid && mid.is_none() {
                    mid = Some(read_state(d, c.backend, c.timeout, false)?);
                }
            }
        }
    }
    let after = read_state(d, c.backend, c.timeout, false)?;
    let cadence_requested = if iris_verdict::numeric::is_finite_number(&c.o.cadence) { c.o.cadence.clone() } else { Value::Null };
    let mut detail = pydict! {
        "text" => vs(&wanted), "typed_with" => vs("dispatchKeyEvent"),
        // THE APPLIED VALUE, not the requested one
        "cadence" => vf(pace.applied), "cadence_requested" => cadence_requested,
        "adjusted" => Value::List(pace.notes.iter().map(|n| vs(n)).collect()),
        "typing_seconds" => vf(pace.delays.as_deref().map_or(0.0, typing_seconds)),
        "fires_key_events" => Value::Bool(inserted == 0), "chars_sent" => Value::Int(sent), "chars_inserted_without_key_events" => Value::Int(inserted),
        "value_before" => get_or_null(&before, "value"), "value_after" => get_or_null(&after, "value"),
        "value_mid" => mid.as_ref().map_or(Value::Null, |m| get_or_null(m, "value"))
    };
    for (k, v) in from_page(&[&before, &after]) {
        detail.insert(k, v);
    }
    detail.insert("tag", tag_of(&before, &after));
    detail.insert("text_surface", text_surface(&before).map_or(Value::Null, Value::Bool));
    detail.insert("read_after", text_surface(&after).map_or(Value::Null, Value::Bool));
    detail.insert("landed", text_landed(&wanted, &before, &after, mid.as_ref()).map_or(Value::Null, Value::Bool));
    detail.insert("took", Value::Bool(ne(&get_or_null(&after, "value"), &get_or_null(&before, "value")) || wanted.is_empty()));
    secret = note_secret(secret, c.o.track.as_deref_mut(), &[&after]);
    Ok(hide(detail, secret))
}

/// `actions._VERB_HANDLERS`: the verb-to-handler table. `click` and `dblclick` share a handler and no other verbs do.
#[must_use]
pub fn handler_verbs() -> Vec<&'static str> {
    VERBS.to_vec()
}

/// `actions._perform(b, verb, ref, point, value, fast, timeout, ...)`: dispatch the verb. Returns a detail dict for the step log, or raises as the Python does.
///
/// `land(point)` is how a verb that PRESSES gets its pointer onto the target; `secret` says the target is a credential field (a `type`, `clear` or single-character `press` then
/// returns a detail with no value in it, decided BEFORE anything can format it); `hold` is the seconds a `press` holds its key or a `click` holds the left button.
pub fn perform(d: &mut dyn Drive, verb: &Value, ref_: &Value, point: Pt, value: &Value, fast: bool, timeout: f64, mut o: Opts) -> R<Value> {
    // the backend node is read before the verb is looked at: a ref with no node id is a KeyError even for a verb that does not exist
    let Some(Value::Int(backend)) = ref_.get("backend_node_id") else {
        return Err(Raise::Other { class: "KeyError", message: "'backend_node_id'".to_string() });
    };
    let backend = *backend;
    let name = match verb {
        Value::Str(s) if VERBS.contains(&s.as_str()) => s.clone(),
        other => return Err(Raise::browser(format!("verb {} reached _perform with no handler", pyrepr::repr_or_big(other)))),
    };
    let mut c = Ctx { verb: &name, backend, point, value, fast, timeout, o: &mut o };
    match name.as_str() {
        "wheel" => wheel(d, &mut c),
        "drag" => drag(d, &mut c),
        "hover" => hover(d, &mut c),
        "check" => check(d, &mut c),
        "contextmenu" => contextmenu(d, &mut c),
        "click" | "dblclick" => click(d, &mut c),
        "scroll" => scroll(d, &mut c),
        "press" => press(d, &mut c),
        "clear" => clear(d, &mut c),
        "select" => select(d, &mut c),
        _ => type_(d, &mut c),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_whole_float_stays_a_float_and_a_page_json_int_stays_an_int() {
        // a caller that held floats (`Pt` only) echoes floats, whole or not
        assert_eq!(given_pt(None, (0.0, 0.0)), Value::List(vec![Value::Float(0.0), Value::Float(0.0)]));
        assert_eq!(given_pt(None, (225.0, 10.5)), Value::List(vec![Value::Float(225.0), Value::Float(10.5)]));
        // the gate's point as the page's JSON gave it: `225` is an int, `10.5` a float, and the pair keeps each type
        let page = Value::List(vec![Value::Int(225), Value::Float(10.5)]);
        assert_eq!(given_pt(Some(&page), (225.0, 10.5)), page);
        // a whole float the page's reading carried stays a float: wholeness is never consulted
        let whole = Value::List(vec![Value::Float(225.0), Value::Int(0)]);
        assert_eq!(given_pt(Some(&whole), (225.0, 0.0)), whole);
    }

    #[test]
    fn a_given_point_that_is_not_a_pair_of_numbers_falls_back_to_the_floats() {
        for bad in [Value::Null, Value::List(vec![Value::Int(1)]), Value::List(vec![Value::Int(1), vs("x")])] {
            assert_eq!(given_pt(Some(&bad), (1.0, 2.0)), Value::List(vec![Value::Float(1.0), Value::Float(2.0)]));
        }
    }
}
