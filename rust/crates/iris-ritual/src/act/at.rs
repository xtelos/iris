//! The pixel door (`iris/actions_pixel.py`): `act --at x,y`, an act at a point in the picture rather than on a ref, and the weakest rung of the addressing ladder.
//!
//! A point is not an identity: nothing about it survives a scroll or a re-layout, and there is no reading iris can take that would notice, so the verdict is `unverified:pixel`
//! however well the click went (I-8). IT MINTS A REF AND STAMPS IT, exactly as `act_offtree` does and for the same measured reason: putting the taint on the DOOR instead lets an agent
//! holding the token re-enter through `--ref` and buy a clean `acted` for the same click (`gate::check` answers a pixel ref `unverified:pixel` and never measures it). IT SKIPS THE
//! ACTIONABILITY GATE, which is the whole cost: there is no element to gate on, so a reading of what sat under the point is written into the step instead. The reading is taken THREE
//! times: before iris moves, after the `mouseMoved` and BEFORE the press (a difference there refuses with nothing pressed: a page that reveals an overlay on the first `mousemove`
//! would otherwise take the click on the cover), and after the press (a difference there is only said out loud). The press is receipted against the node's PATH.

use iris_verdict::{pystr, Value};

use super::acts::{blind_note, download_note, downloads_since, fingerprint, StepHooks};
use super::dialogs::{dialog_step, press_landed, refused_dialog_open};
use super::effect;
use super::humanize::humanize_to;
use super::hold::{refused_after_release_dialog_for, refused_stuck, release_stuck, with_freed};
use super::input::mouse;
use super::pointer::PointerModel;
use super::readbacks::EFFECT_SETTLE_SECONDS;
use super::receipt::{note, with_receipt, Target};
use super::steps::{dialog_view, scrub_typed, step_result};
use super::vocab::{DIALOG_UNCONFIRMED_STATE, INTERCEPTED_STATE, PIXEL_HOLD_REFUSAL, PIXEL_STATE, PIXEL_VERBS};
use super::{truthy, vf, vs, Drive, Pt, Raise, R};
use crate::act::gate::with_receipt_detail;
use crate::act::pixel::{describe, point};
use crate::observe::RefTable;
use crate::{emulation, pagejs, pydict};

fn odd_dpr(stamp: &Value) -> bool {
    matches!(stamp.get("dpr"), Some(Value::Float(f)) if (f - 1.0).abs() > 0.01) || matches!(stamp.get("dpr"), Some(Value::Int(n)) if *n != 1)
}

/// `actions._pixel_effect_note(pixels)`: what the pixels did, on the sentence a caller quotes. ALL THREE ARMS: silence on `unmeasured` would be the false green this reading exists to
/// close.
fn pixel_effect_note(pixels: &Value) -> String {
    if !matches!(pixels, Value::Dict(_)) {
        return String::new();
    }
    match pixels.get("state").and_then(Value::as_str) {
        Some("moved") => format!("; {} pixel(s) of the viewport changed", iris_script::pyrepr::str_of(pixels.get("changed_pixels").filter(|v| truthy(v)).unwrap_or(&Value::Int(0)))),
        Some("still") => "; the viewport did NOT change, which is a fact about the pixels rather than a failure: a change below the fold would not appear here either".to_string(),
        _ => "; iris could not photograph the change, so it cannot say whether the viewport moved".to_string(),
    }
}

/// `actions._reading_now(b, at, timeout)`: the raw reading of what sits under the point right now, or `None` if iris could not look.
fn reading_now(d: &mut dyn Drive, at: (i64, i64), timeout: f64) -> Option<Value> {
    let expression = at_expression(d, at)?;
    let raw = d.probe(&expression, timeout, false).ok()?;
    let Value::Str(raw) = raw else { return None };
    match iris_state::json::loads_probe(raw.as_bytes()) {
        Ok(r @ Value::Dict(_)) => Some(r),
        _ => None,
    }
}

/// `pixel.at_point_expression(at, b)`: the in-page reading for a point; under a device the bounds are the PICTURE's. `None` is a device whose page scale could not be read: the caller
/// refuses, never reads at the layout viewport.
fn at_expression(d: &dyn Drive, at: (i64, i64)) -> Option<String> {
    let js = pagejs::pixel_at_point(at.0, at.1);
    match d.real() {
        Some((b, page)) => emulation::picture_js(b, page, &js).ok().flatten(),
        None => Some(js),
    }
}

/// `actions._under_now(b, at, timeout)`: what sits under the point right now, or `None`.
fn under_now(d: &mut dyn Drive, at: (i64, i64), timeout: f64) -> Option<String> {
    reading_now(d, at, timeout).map(|r| describe(&r))
}

/// `actions.act_at(b, refs, x, y, verb, deadline, timeout, humanize, pointer, speed, hold)`. Never raises (but a `KeyboardInterrupt`). `hold` is accepted ONLY to be refused by name:
/// a point names nothing, so there is no target to land on, receipt or certify before a button is pressed and left down.
#[allow(clippy::too_many_arguments)]
pub fn act_at(d: &mut dyn Drive, refs: &mut RefTable, x: &Value, y: &Value, verb: &str, timeout: f64, pointer: Option<&mut dyn PointerModel>, hold: Option<&Value>, hooks: &mut dyn StepHooks) -> R<Value> {
    act_at_with(d, refs, x, y, verb, timeout, pointer, hold, hooks, false, super::pacing::DEFAULT_SPEED)
}

/// `act_at` with the hand: `humanize` glides to the point first (P8-44; `_humanize_to` with the default target size, since a coordinate has no box), and only when a pointer was handed in.
/// The glide is NOT followed by a re-gate of its own: what sits at the point is re-read after iris's own `mouseMoved`, and a point that now sits over another node is refused before the press.
#[allow(clippy::too_many_arguments)]
pub fn act_at_with(
    d: &mut dyn Drive,
    refs: &mut RefTable,
    x: &Value,
    y: &Value,
    verb: &str,
    timeout: f64,
    pointer: Option<&mut dyn PointerModel>,
    hold: Option<&Value>,
    hooks: &mut dyn StepHooks,
    humanize: bool,
    speed: f64,
) -> R<Value> {
    if hold.is_some_and(|h| !matches!(h, Value::Null)) {
        return Ok(step_result("unverified:bad-value", Some(verb), PIXEL_HOLD_REFUSAL, vec![]));
    }
    if let Some(held) = d.pending_dialog() {
        return Ok(refused_dialog_open(verb, &held, vec![]));
    }
    let freed = if PIXEL_VERBS.contains(&verb) { release_stuck(d, 5.0)? } else { None };
    if let Some(f) = &freed {
        if !f.released {
            return Ok(refused_stuck(verb, f));
        }
        if f.dialog.is_some() {
            return Ok(refused_after_release_dialog_for(verb, f));
        }
    }
    let dmark = d.dialog_mark();
    let mark = hooks.begin(d);
    let res = match act_at_inner(d, refs, x, y, verb, timeout, pointer, humanize, speed) {
        Ok(r) => r,
        Err(e) => {
            hooks.abort(d);
            return Err(e);
        }
    };
    let res = hooks.finish(d, mark, res);
    let folded = dialog_step(&with_freed(&res, freed.as_ref()), d, dmark);
    Ok(scrub_typed(d, &folded, &[]))
}

#[allow(clippy::too_many_lines)]
#[allow(clippy::too_many_arguments)]
fn act_at_inner(d: &mut dyn Drive, refs: &mut RefTable, x: &Value, y: &Value, verb: &str, timeout: f64, mut pointer: Option<&mut dyn PointerModel>, humanize: bool, speed: f64) -> R<Value> {
    if !PIXEL_VERBS.contains(&verb) {
        return Ok(step_result(
            "unverified:unknown-verb",
            Some(verb),
            &format!("a point can carry {} and nothing else; {} needs an element to act on, so name one with a locator, a ref or --offtree", PIXEL_VERBS.join(", "), pystr::str_repr(verb)),
            vec![],
        ));
    }
    let Some(at) = point(x, y) else {
        return Ok(step_result(
            "unverified:no-target",
            Some(verb),
            &format!("iris could not read ({}, {}) as a point on the screen; both have to be finite numbers", iris_script::pyrepr::repr_or_big(x), iris_script::pyrepr::repr_or_big(y)),
            vec![],
        ));
    };
    let device_refusal = |d: &mut dyn Drive, why: String| -> Value {
        if let Some((b, page)) = d.real() {
            let _ = page;
            emulation::skip(b, "act-at", &why);
        }
        step_result("unverified:device", Some(verb), &why, vec![])
    };
    let scale_known = match d.real() {
        Some((b, page)) => emulation::scale_of(b, page, None).is_some(),
        None => true,
    };
    if !scale_known {
        let why = format!("iris could not read the page scale this device shows the page at, so it will not press ({}, {}) and stamp a scale it does not know. Nothing was pressed.", at.0, at.1);
        return Ok(device_refusal(d, why));
    }
    let Some(expression) = at_expression(d, at) else {
        let why = format!("iris could not read the picture's size under this device, so it cannot say whether ({}, {}) is in it. Nothing was pressed.", at.0, at.1);
        return Ok(device_refusal(d, why));
    };
    let reading = match d.probe(&expression, timeout, false) {
        Ok(Value::Str(raw)) => iris_state::json::loads_probe(raw.as_bytes()).ok(),
        Ok(_) => None,
        Err(e) if e.is_browser_error() => return Ok(step_result("unverified:no-target", Some(verb), &format!("iris could not look at ({}, {}): {}", at.0, at.1, e.message()), vec![])),
        Err(e) => return Err(e),
    };
    let Some(reading) = reading.filter(|r| matches!(r, Value::Dict(_))) else {
        return Ok(step_result("unverified:no-target", Some(verb), &format!("iris could not look at ({}, {})", at.0, at.1), vec![]));
    };
    let (vw, vh) = (reading.get("vw").cloned().unwrap_or(Value::Null), reading.get("vh").cloned().unwrap_or(Value::Null));
    let spot = |_extra: Vec<(&'static str, Value)>| -> Vec<(&'static str, Value)> { vec![("drove_pixel", pydict! {"x" => Value::Int(at.0), "y" => Value::Int(at.1)})] };
    if !reading.get("hit").is_some_and(truthy) {
        let inside = matches!((&vw, &vh), (Value::Int(w), Value::Int(h)) if (0..*w).contains(&at.0) && (0..*h).contains(&at.1));
        if !inside {
            return Ok(step_result(
                "unverified:offscreen",
                Some(verb),
                &format!(
                    "({}, {}) is outside the {}x{} viewport, and iris will not scroll to reach it: scrolling changes which pixel that is. Scroll with a wheel step first, then aim at what you can see.",
                    at.0,
                    at.1,
                    iris_script::pyrepr::str_of(&vw),
                    iris_script::pyrepr::str_of(&vh)
                ),
                spot(vec![]),
            ));
        }
        return Ok(step_result("unverified:no-target", Some(verb), &format!("nothing is under ({}, {}) on this page, so there is nothing to click", at.0, at.1), spot(vec![])));
    }
    let under = describe(&reading);
    let mut stamp = pydict! {
        "x" => Value::Int(at.0), "y" => Value::Int(at.1), "under" => vs(&under),
        "addressable" => Value::Bool(reading.get("addressable").is_some_and(truthy)), "dpr" => Value::Null, "viewport" => Value::List(vec![vw.clone(), vh.clone()])
    };
    let token = refs.add_stamped(None, "pixel", &format!("({}, {})", at.0, at.1), None, Some(stamp.clone())).token.clone();
    let before = fingerprint(d, timeout);
    let shot_before = d.real().and_then(|(b, page)| effect::capture(b, page, timeout));
    let scale = d.real().and_then(|(b, page)| emulation::scale_of(b, page, shot_before.as_deref()));
    stamp.insert("dpr", scale.map_or(Value::Null, vf));
    let mark = d.events_len();
    let want_path = reading.get("path").cloned().unwrap_or(Value::Null);
    let in_frame = reading.get("frame").is_some_and(truthy);
    let skipped = |pairs: Vec<(&str, Value)>| {
        let mut v = pydict! {
            "receipt" => Value::Null, "received_by" => Value::Null,
            "receipt_skipped" => vs("the point is over a frame, and a press inside a frame is delivered to the frame's own window, where iris's top-window listener sees nothing")
        };
        for (k, x) in pairs {
            v.insert(k, x);
        }
        v
    };
    let at_f: Pt = (at.0 as f64, at.1 as f64);
    let at_list = Value::List(vec![Value::Int(at.0), Value::Int(at.1)]);
    let mut refused: Option<Option<Value>> = None;
    // A GLIDE TO A POINT IS THE SAME GLIDE, and inside the same `try`: a renderer that pinned mid-path is `unverified:dispatch-failed`, not a raised act
    let hand = humanize && pointer.is_some();
    let mut glide_seconds: Option<f64> = None;
    let mut glide_notes: Vec<String> = vec![];
    let mut glided: R<()> = Ok(());
    if hand {
        match humanize_to(d, at_f, pointer.as_deref_mut().map(|p| p as &mut dyn PointerModel), speed, timeout, super::pacing::DEFAULT_TARGET_SIZE) {
            Ok((seconds, notes)) => {
                glide_seconds = seconds;
                glide_notes = notes;
            }
            Err(e) => glided = Err(e),
        }
    }
    let dispatched: R<Value> = if let Err(e) = glided { Err(e) } else { (|| {
        if verb == "hover" {
            if in_frame {
                mouse(d, "mouseMoved", at_f, timeout, 1, "left", &[])?;
                return Ok(skipped(vec![("point", at_list.clone())]));
            }
            let got = with_receipt(d, Target::Point { timeout }, "hover", Some(vec![("mousemove".to_string(), 1)]), Some(want_path.clone()), |d, rc| {
                mouse(d, "mouseMoved", at_f, timeout, 1, "left", &[])?;
                rc.collect(d)
            })?;
            return Ok(with_receipt_detail(pydict! {"point" => at_list.clone()}, &got));
        }
        mouse(d, "mouseMoved", at_f, timeout, 1, "left", &[])?;
        let now = reading_now(d, at, timeout);
        let same = now.as_ref().is_some_and(|n| n.get("hit").is_some_and(truthy) && n.get("path") == Some(&want_path));
        if !same {
            refused = Some(now);
            return Ok(Value::Null);
        }
        let button = if verb == "contextmenu" { "right" } else { "left" };
        let presses: i64 = if verb == "dblclick" { 2 } else { 1 };
        let kind = if verb == "contextmenu" { "contextmenu" } else { "press" };
        if in_frame {
            for n in 1..=presses {
                mouse(d, "mousePressed", at_f, timeout, n, button, &[])?;
                mouse(d, "mouseReleased", at_f, timeout, n, button, &[])?;
            }
            return Ok(skipped(vec![("point", at_list.clone())]));
        }
        let got = with_receipt(d, Target::Point { timeout }, kind, Some(vec![("pointerdown".to_string(), presses)]), Some(want_path.clone()), |d, rc| {
            for n in 1..=presses {
                mouse(d, "mousePressed", at_f, timeout, n, button, &[])?;
                mouse(d, "mouseReleased", at_f, timeout, n, button, &[])?;
            }
            rc.collect(d)
        })?;
        Ok(with_receipt_detail(pydict! {"point" => at_list.clone()}, &got))
    })() };
    let detail = match dispatched {
        Ok(v) => v,
        Err(Raise::Dialog { dialog, receipt }) => {
            if let Some(p) = pointer.as_deref_mut() {
                p.moved_to(at_f);
            }
            let (landed, why) = press_landed(verb, receipt.as_ref());
            let detail = pydict! {
                "interrupted" => Value::Bool(true), "press_confirmed" => Value::Bool(landed), "receipt" => receipt.clone().unwrap_or(Value::Null),
                "received_by" => receipt.as_ref().and_then(|r| r.get("received_by")).cloned().unwrap_or(Value::Null)
            };
            let kind = iris_script::pyrepr::str_of(dialog.get("type").unwrap_or(&Value::Null));
            let said = iris_script::pyrepr::repr_or_big(dialog.get("message").unwrap_or(&Value::Null));
            let (state, reason) = if landed {
                (
                    PIXEL_STATE,
                    format!(
                        "{verb} at ({}, {}) reached the page (the receipt saw it land) and the page raised a {kind} dialog ({said}) that is OPEN now: the effect is not measured, because nothing can be read while a dialog blocks the page. Answer it with the `dialog` verb (accept or dismiss). iris drove a COORDINATE, which names nothing, so the session stays unverified:pixel",
                        at.0, at.1
                    ),
                )
            } else {
                (
                    DIALOG_UNCONFIRMED_STATE,
                    format!(
                        "{verb} at ({}, {}) raised a {kind} dialog ({said}) that is OPEN now, and the press is NOT confirmed delivered: {why}. The page may never have received the {verb}. Answer the dialog with the `dialog` verb (accept or dismiss), then look at the page. iris drove a COORDINATE, which names nothing either",
                        at.0, at.1
                    ),
                )
            };
            refs.set_pixel(&token, stamp.clone());
            return Ok(step_result(state, Some(verb), &reason, vec![("ref", vs(&token)), ("target", vs(&under)), ("drove_pixel", stamp), ("detail", detail), ("dialog_open", dialog_view(&dialog))]));
        }
        Err(e) if e.is_browser_error() => {
            refs.set_pixel(&token, stamp.clone());
            return Ok(step_result(
                "unverified:dispatch-failed",
                Some(verb),
                &format!("iris began {verb} at ({}, {}) and the browser stopped answering: {}. Whether the page received it is unknown.", at.0, at.1, e.message()),
                vec![("ref", vs(&token)), ("target", vs(&under)), ("drove_pixel", stamp), ("detail", pydict! {"partial" => Value::Bool(true)})],
            ));
        }
        Err(e) => return Err(e),
    };
    refs.set_pixel(&token, stamp.clone());
    if let Some(covered) = refused {
        if let Some(p) = pointer.as_deref_mut() {
            p.moved_to(at_f);
        }
        let over = match &covered {
            Some(c) if c.get("hit").is_some_and(truthy) => describe(c),
            _ => "nothing iris could read".to_string(),
        };
        return Ok(step_result(
            "unverified:moved-under-cursor",
            Some(verb),
            &format!(
                "{verb} at ({}, {}) was aimed at {under}, and once the pointer was on it that point sat over {over} instead. iris moved the pointer there and dispatched NO press: pressing now would hit whatever appeared over it. Aim again, or name the control with a locator.",
                at.0, at.1
            ),
            vec![("ref", vs(&token)), ("target", vs(&under)), ("drove_pixel", stamp), ("detail", pydict! {"pressed" => Value::Bool(false), "pointer_at" => at_list})],
        ));
    }
    d.sleep(EFFECT_SETTLE_SECONDS);
    if let Some(p) = pointer.as_deref_mut() {
        p.moved_to(at_f);
    }
    let under_after = under_now(d, at, timeout);
    stamp.insert("under_after", under_after.clone().map_or(Value::Null, |u| vs(&u)));
    let shot_after = d.real().and_then(|(b, page)| effect::capture(b, page, timeout));
    let moved = under_after.as_ref().is_some_and(|u| *u != under);
    let after = fingerprint(d, timeout);
    let errs = super::acts::console_errors_since(d, mark);
    let dropped = d.dropped_event_count().max(0);
    let download = downloads_since(d, mark);
    let pixels = match d.real() {
        Some((b, _)) => effect::compare(b, shot_before.as_deref(), shot_after.as_deref(), timeout.max(30.0), stamp.get("dpr").and_then(|v| match v {
            Value::Float(f) => Some(*f),
            Value::Int(n) => Some(*n as f64),
            _ => None,
        })),
        None => effect::result("unmeasured", "iris could not take a photograph without a browser", vec![]),
    };
    let rcpt = detail.get("receipt");
    let missed = matches!(rcpt, Some(r @ Value::Dict(_)) if r.get("on_target") != Some(&Value::Bool(true)));
    let click_word = if verb == "click" || verb == "dblclick" { "click" } else { verb };
    let mut reason = format!(
        "{verb} at ({}, {}){}, which sat over {under}{}{}. iris drove a COORDINATE: a point is not an identity, nothing about it survives a scroll or a re-layout, and iris cannot certify what was {click_word}ed. The dispatch happened and its effect is reported above{}{}",
        at.0,
        at.1,
        if odd_dpr(&stamp) {
            let dpr = iris_script::pyrepr::str_of(stamp.get("dpr").unwrap_or(&Value::Null));
            format!(" in CSS pixels, on a page rendering at devicePixelRatio {dpr} (a screenshot of it is {dpr}x larger in both axes, so a coordinate read off one has to be divided)")
        } else {
            String::new()
        },
        if stamp.get("addressable") == Some(&Value::Bool(true)) { String::new() } else { "; nothing addressable is under that point".to_string() },
        if moved {
            format!(", and AFTERWARDS that point sat over {} instead, so what iris described is not necessarily what received this {verb}", under_after.clone().unwrap_or_default())
        } else {
            String::new()
        },
        if errs.is_empty() { String::new() } else { format!("; {} console error(s) appeared", errs.len()) },
        format!("{}{}{}", pixel_effect_note(&pixels), download_note(&download), blind_note(dropped)),
    );
    if missed {
        reason.push_str(&note(rcpt.expect("a receipt"), verb));
    }
    if verb == "contextmenu" {
        reason.push_str(". NOTE: a contextmenu driven at a point reads back NOTHING. The named-verb path arms a listener on the element and reports whether the page suppressed the native menu; there is no element here to arm one on, so `default_prevented` is absent rather than false and iris cannot tell you whether an app menu opened");
    }
    refs.set_pixel(&token, stamp.clone());
    let first = |f: &Option<Vec<Value>>| f.as_ref().and_then(|v| v.first().cloned()).unwrap_or(Value::Null);
    let rest_differs = match (&before, &after) {
        (Some(b), Some(a)) => b.len() > 1 && a.len() > 1 && !super::py_eq(&Value::List(b[1..].to_vec()), &Value::List(a[1..].to_vec())),
        _ => false,
    };
    let url_changed = matches!((&before, &after), (Some(b), Some(a)) if !b.is_empty() && !a.is_empty() && !super::py_eq(&b[0], &a[0]));
    let fp = |f: &Option<Vec<Value>>| f.as_ref().map_or(Value::Null, |v| Value::List(v.clone()));
    Ok(step_result(
        if missed { INTERCEPTED_STATE } else { PIXEL_STATE },
        Some(verb),
        &reason,
        vec![
            ("ref", vs(&token)),
            ("target", vs(&under)),
            ("drove_pixel", stamp),
            ("effect", pixels),
            ("detail", detail),
            ("url_before", first(&before)),
            ("url_after", first(&after)),
            ("url_changed", Value::Bool(url_changed)),
            ("dom_before", fp(&before)),
            ("dom_after", fp(&after)),
            ("dom_changed", Value::Bool(rest_differs)),
            ("console_errors", Value::List(errs.iter().map(|e| vs(e)).collect())),
            ("dropped_events", Value::Int(dropped)),
            ("download", download),
            ("humanize", Value::Bool(hand)),
            ("glide_seconds", glide_seconds.map_or(Value::Null, vf)),
            ("glide_adjusted", Value::List(glide_notes.iter().map(|n| vs(n)).collect())),
        ],
    ))
}
