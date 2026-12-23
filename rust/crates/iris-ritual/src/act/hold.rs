//! The hold and stuck-input machinery (`iris/actions_hold.py`, P6-27): `hold_refusal`, the key and button holds, the release that ALWAYS happens, and the refusals a stuck
//! input produces. A key or a button down in the browser is the one input iris can leave behind, so the record of it is put on the browser BEFORE the press goes out and the
//! release is sent on every way out of the hold (an error, a timeout, a dialog, a navigation); one that could not be sent leaves the record there, with the reason, for the
//! next input verb to release or to be refused by.

use std::cell::Cell;

use iris_verdict::{numeric, text, Value};

use super::input::{key_event, mouse, parse_key};
use super::steps::step_result;
use super::vocab::{HOLD_VERBS, OTHER_TAB, RELEASE_FAILED_STATE, TARGET_GONE};
use super::{vf, vs, Drive, Pt, Raise, R};
use crate::pydict;

/// `actions.REPEAT_DELAY`: a held key repeats the way the OS repeats one, and the page can tell.
pub const REPEAT_DELAY: f64 = 0.5;
/// `actions.REPEAT_PERIOD`: 30 a second.
pub const REPEAT_PERIOD: f64 = 1.0 / 30.0;

/// `actions.hold_refusal(verb, hold)`: why this verb and hold cannot be held, or `None`. NOTHING is dispatched for a refusal. `hold` `None` is the absence of the option.
#[must_use]
pub fn hold_refusal(verb: &str, hold: Option<&Value>) -> Option<String> {
    let hold = hold?;
    if !HOLD_VERBS.contains(&verb) {
        return Some(format!("hold applies to press (a held key) and click (a long press), not {}; nothing was dispatched", text::printable(verb, Some(40)).as_str()));
    }
    numeric::hold_problem(hold).map(|why| format!("{why}; nothing was dispatched"))
}

/// `actions.stuck_input(b)`: the key or button iris pressed and could not release, or `None`.
#[must_use]
pub fn stuck_input(d: &dyn Drive) -> Option<Value> {
    d.held_input().filter(|v| matches!(v, Value::Dict(_)))
}

fn spec_of(record: &Value) -> String {
    iris_script::pyrepr::str_of(record.get("spec").unwrap_or(&Value::Null))
}

/// `actions._stuck_words(record)`: a sentence fragment naming what is held down. The spec is already redacted for a credential.
#[must_use]
pub fn stuck_words(record: &Value) -> String {
    if record.get("kind").and_then(Value::as_str) == Some("key") {
        format!("the key {} is STILL HELD DOWN in the browser", spec_of(record))
    } else {
        format!("the {} mouse button is STILL HELD DOWN in the browser", spec_of(record))
    }
}

/// `actions._upper(sentence)`: the first letter capitalised and nothing else touched.
#[must_use]
pub fn upper(sentence: &str) -> String {
    let mut chars = sentence.chars();
    match chars.next() {
        Some(c) => c.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}

/// `actions._stuck_detail(record, **extra)`: the `detail` keys that report a stuck input.
#[must_use]
pub fn stuck_detail(record: &Value, extra: Vec<(&str, Value)>) -> Value {
    let key = if record.get("kind").and_then(Value::as_str) == Some("key") { "stuck_key" } else { "stuck_button" };
    let mut out = pydict! {key => record.get("spec").cloned().unwrap_or(Value::Null), "released" => Value::Bool(false)};
    if let Some(Value::Str(why)) = record.get("why").filter(|v| super::truthy(v)) {
        out.insert("release_error", Value::Str(text::printable(why, Some(200)).into_string()));
    }
    for (k, v) in extra {
        out.insert(k, v);
    }
    out
}

fn point_of(record: &Value) -> Pt {
    match record.get("point") {
        Some(Value::List(p)) if p.len() == 2 => {
            let f = |v: &Value| match v {
                Value::Int(n) => *n as f64,
                Value::Float(x) => *x,
                _ => 0.0,
            };
            (f(&p[0]), f(&p[1]))
        }
        _ => (0.0, 0.0),
    }
}

/// `actions._release_once(b, record, timeout, **call_kw)`: send the release that undoes `record`.
pub fn release_once(d: &mut dyn Drive, record: &Value, timeout: f64, kw: &[(&str, Value)]) -> R<()> {
    if record.get("kind").and_then(Value::as_str) == Some("key") {
        let descriptor = record.get("descriptor").cloned().unwrap_or(Value::Null);
        let mask = match record.get("mask") {
            Some(Value::Int(m)) => *m,
            _ => 0,
        };
        d.call("Input.dispatchKeyEvent", Some(key_event(&descriptor, mask, "keyUp", false)), Some(timeout), kw)?;
    } else {
        let button = record.get("button").and_then(Value::as_str).unwrap_or("left").to_string();
        mouse(d, "mouseReleased", point_of(record), timeout, 1, &button, kw)?;
    }
    Ok(())
}

/// `actions._in_another_tab(b, record)`: is `record` down in a tab other than the one the session drives now? False when either side is unknown.
fn in_another_tab(d: &dyn Drive, record: &Value) -> bool {
    let pressed = record.get("target").and_then(Value::as_str).filter(|s| !s.is_empty());
    let here = d.target_id().filter(|s| !s.is_empty());
    matches!((pressed, here), (Some(p), Some(h)) if p != h)
}

/// `actions._release_in_its_own_tab`: release `record` in the tab it was pressed in, through a session of THAT tab's own, attached for the call and detached after. Returns
/// `Some(TARGET_GONE)` when the tab is no longer in Chrome's list (the held input died with it), else `None` once the release was sent.
fn release_in_its_own_tab(d: &mut dyn Drive, record: &Value, timeout: f64) -> R<Option<&'static str>> {
    let target = record.get("target").cloned().unwrap_or(Value::Null);
    let infos = d.call("Target.getTargets", None, Some(timeout), &[("session_id", Value::Null)])?;
    let present = match infos.get("targetInfos") {
        Some(Value::List(l)) => l.iter().any(|t| matches!(t, Value::Dict(_)) && t.get("targetId") == Some(&target)),
        _ => false,
    };
    if !present {
        return Ok(Some(TARGET_GONE));
    }
    let attached = d.call("Target.attachToTarget", Some(pydict! {"targetId" => target, "flatten" => Value::Bool(true)}), Some(timeout), &[("session_id", Value::Null)])?;
    let sid = attached.get("sessionId").cloned().ok_or_else(|| Raise::browser("Target.attachToTarget named no session"))?;
    let released = release_once(d, record, timeout, &[("session_id", sid.clone())]);
    match d.call("Target.detachFromTarget", Some(pydict! {"sessionId" => sid}), Some(2.0), &[("session_id", Value::Null)]) {
        Ok(_) => {}
        Err(e) if e.is_browser_error() => {}
        Err(e) => return Err(e),
    }
    released?;
    Ok(None)
}

/// What `_release_record` returns: why it is not up (`None` when it is), the dialog the release itself opened, and how it was released when not the plain way.
pub struct Released {
    pub why: Option<String>,
    pub opened: Option<Raise>,
    pub how: Option<&'static str>,
}

/// `actions._release_record(b, record, timeout)`: release what `record` holds. ONE RETRY, and none for a dialog that was open BEFORE the release (every page-level call is
/// refused locally while a held dialog is open). A DIALOG THE RELEASE ITSELF RAISES IS A RELEASE THAT WENT OUT: re-sending would re-run the page's handler (a duplicate
/// submit), so `opened` is that dialog and `why` is `None`.
pub fn release_record(d: &mut dyn Drive, record: &Value, timeout: f64) -> R<Released> {
    let mut why: Option<String> = None;
    let other = in_another_tab(d, record);
    for _ in 0..2 {
        let pending = d.pending_dialog();
        let attempt: R<Option<&'static str>> = if other {
            release_in_its_own_tab(d, record, timeout).map(|gone| Some(if gone == Some(TARGET_GONE) { TARGET_GONE } else { OTHER_TAB }))
        } else {
            release_once(d, record, timeout, &[]).map(|()| None)
        };
        match attempt {
            Ok(how) => return Ok(Released { why: None, opened: None, how }),
            Err(Raise::Dialog { dialog, receipt }) => {
                if pending.is_none() {
                    return Ok(Released { why: None, opened: Some(Raise::Dialog { dialog, receipt }), how: if other { Some(OTHER_TAB) } else { None } });
                }
                let kind = iris_script::pyrepr::str_of(dialog.get("type").unwrap_or(&Value::Null));
                return Ok(Released {
                    why: Some(format!("a {kind} dialog is open on the page, and every page call is refused until it is answered, so the release could not be sent")),
                    opened: None,
                    how: None,
                });
            }
            Err(e @ Raise::Browser { .. }) => why = Some(text::printable(&e.message(), Some(200)).into_string()),
            Err(e) => return Err(e),
        }
    }
    if other {
        why = Some(format!(
            "the release to the tab it was pressed in failed (it is never released into the tab the session drives now; `tab switch` back to that tab releases it): {}",
            why.unwrap_or_default()
        ));
    }
    Ok(Released { why, opened: None, how: None })
}

/// What `release_stuck` returns.
#[derive(Clone, Debug, PartialEq)]
pub struct Freed {
    pub released: bool,
    pub record: Value,
    pub why: Option<String>,
    pub how: Option<String>,
    pub dialog: Option<Value>,
}

/// `actions.release_stuck(b, timeout=5.0)`: try to release what an earlier step left down. `None` when nothing is stuck. The record leaves the browser only when the release went
/// out; a failure leaves it, with `why`.
pub fn release_stuck(d: &mut dyn Drive, timeout: f64) -> R<Option<Freed>> {
    let Some(mut record) = stuck_input(d) else { return Ok(None) };
    let rel = release_record(d, &record, timeout)?;
    if rel.why.is_none() {
        d.set_held_input(None);
        let dialog = match rel.opened {
            Some(Raise::Dialog { dialog, .. }) => Some(dialog),
            _ => None,
        };
        return Ok(Some(Freed { released: true, record, why: None, how: rel.how.map(str::to_string), dialog }));
    }
    let why = rel.why.clone();
    record.insert("why", Value::Str(why.clone().unwrap_or_default()));
    d.set_held_input(Some(record.clone()));
    Ok(Some(Freed { released: false, record, why, how: None, dialog: None }))
}

/// `actions._hold_wait(b, seconds, repeat)`: keep what is pressed down for `seconds`, reading the pipe the whole time. Returns the repeats sent. THE WAIT IS THE PIPE'S OWN
/// BOUNDED READ, never a bare sleep (a dialog the page raises mid-hold would go unanswered and the receipt's reports would sit unread); a dialog a HOLD browser keeps ends it at
/// once. `repeat` is the key's auto-repeat, called at the OS rate once [`REPEAT_DELAY`] has passed.
pub fn hold_wait(d: &mut dyn Drive, seconds: f64, mut repeat: Option<&mut dyn FnMut(&mut dyn Drive) -> R<()>>) -> R<i64> {
    let start = d.monotonic();
    let end = start + seconds;
    let mut next_repeat = start + REPEAT_DELAY;
    let mut sent = 0;
    loop {
        let now = d.monotonic();
        if now >= end {
            return Ok(sent);
        }
        let until = if repeat.is_none() { end } else { end.min(next_repeat) };
        d.pump((until - now).max(0.0), true, true)?;
        if let Some(dialog) = d.pending_dialog() {
            return Err(Raise::Dialog { dialog, receipt: None });
        }
        if let Some(rep) = repeat.as_deref_mut() {
            let now = d.monotonic();
            if next_repeat <= now && now < end {
                rep(d)?;
                sent += 1;
                // NOT now + period: a slow call must not drift the rate, but a stall must not owe a burst
                next_repeat = (next_repeat + REPEAT_PERIOD).max(now);
            }
        }
    }
}

/// `actions._hold_input`: press, hold `seconds`, release IN A `finally`. Returns `(held_for, repeats)`. `record` is put on the browser BEFORE `press` goes out, so a press whose reply
/// timed out is a stuck input the session knows about. If the release went out the record is cleared; if it did not it STAYS on `held_input` with the reason: on a hold that
/// otherwise finished `ReleaseFailed` is raised, on an exit that was already an error that error propagates unchanged.
pub fn hold_input(
    d: &mut dyn Drive,
    mut record: Value,
    press: &mut dyn FnMut(&mut dyn Drive) -> R<()>,
    seconds: f64,
    timeout: f64,
    repeat: Option<&mut dyn FnMut(&mut dyn Drive) -> R<()>>,
    release_timeout: Option<&dyn Fn() -> f64>,
) -> R<(f64, i64)> {
    if record.get("target").is_none() {
        record.insert("target", d.target_id().map_or(Value::Null, |t| Value::Str(t)));
    }
    d.set_held_input(Some(record.clone()));
    let began = d.monotonic();
    let body: R<i64> = (|| {
        press(d)?;
        hold_wait(d, seconds, repeat)
    })();
    // the `finally`
    let release_for = release_timeout.map_or(timeout, |f| f());
    let rel = release_record(d, &record, release_for)?;
    let completed = body.is_ok();
    if rel.why.is_none() {
        d.set_held_input(None);
        if let (Some(opened), true) = (rel.opened, completed) {
            return Err(opened);
        }
    } else {
        let why = rel.why.clone().unwrap_or_default();
        record.insert("why", Value::Str(why.clone()));
        if d.held_input().is_some() {
            d.set_held_input(Some(record.clone()));
        }
        if completed {
            return Err(Raise::ReleaseFailed { record, why });
        }
    }
    let repeats = body?;
    Ok((d.monotonic() - began, repeats))
}

/// `actions.tap_key(b, key, timeout, release_timeout=None)`: press and release ONE named key through the hold door (`Tab` for the keyboard walk). It is `hold_input` with a zero
/// hold, so the key is recorded BEFORE it goes down and released in a `finally`; IT NEVER REPLACES A RECORD (an earlier step's key still down is the only trace of it).
pub fn tap_key(d: &mut dyn Drive, key: &str, timeout: f64, release_timeout: Option<f64>) -> R<()> {
    let spec = vs(key);
    let Some((descriptor, mask)) = parse_key(&spec) else {
        return Err(Raise::UnknownKey(format!("unknown key {}; nothing was dispatched", iris_script::pyrepr::str_repr(key))));
    };
    if let Some(stuck) = stuck_input(d) {
        return Err(Raise::browser(format!("{}, left so by an earlier step, so the {key} key was not pressed beside it", stuck_words(&stuck))));
    }
    let since = d.time();
    let record = pydict! {"kind" => vs("key"), "spec" => spec, "descriptor" => descriptor.clone(), "mask" => Value::Int(mask), "since" => vf(since)};
    let failed = Cell::new(false);
    let mut down = |d: &mut dyn Drive| -> R<()> {
        let r = d.call("Input.dispatchKeyEvent", Some(key_event(&descriptor, mask, "keyDown", false)), Some(timeout), &[]);
        if r.is_err() {
            failed.set(true);
        }
        r.map(|_| ())
    };
    let release_for = || if failed.get() { release_timeout.unwrap_or(timeout) } else { timeout };
    match hold_input(d, record, &mut down, 0.0, timeout, None, Some(&release_for)) {
        Ok(_) => Ok(()),
        Err(Raise::ReleaseFailed { why, .. }) => Err(Raise::browser(format!("the {key} key was pressed and could not be released: {why}"))),
        Err(e) => Err(e),
    }
}

/// `actions._refused_stuck(verb, freed)`: a step that dispatched NOTHING because an earlier step's key or button is still down and could not be released now.
#[must_use]
pub fn refused_stuck(verb: &str, freed: &Freed) -> Value {
    step_result(
        RELEASE_FAILED_STATE,
        Some(verb),
        &format!(
            "{}, left so by an earlier step, and iris could not release it now ({}). Nothing was dispatched for this {verb}: acting now would act with it held. It is released as soon as the browser takes a release (the next input verb tries again)",
            upper(&stuck_words(&freed.record)),
            freed.why.clone().unwrap_or_default()
        ),
        vec![("detail", stuck_detail(&freed.record, vec![]))],
    )
}

/// `actions._with_freed(res, freed)`: `res` with a note that this step first released what an earlier one left down, or `res` untouched.
#[must_use]
pub fn with_freed(res: &Value, freed: Option<&Freed>) -> Value {
    let Some(freed) = freed.filter(|f| f.released) else { return res.clone() };
    let record = &freed.record;
    let spec = spec_of(record);
    let mut detail = match res.get("detail") {
        Some(d @ Value::Dict(_)) if super::truthy(d) => d.clone(),
        _ => Value::Dict(vec![]),
    };
    detail.insert("released_stuck", record.get("spec").cloned().unwrap_or(Value::Null));
    if let Some(how) = &freed.how {
        detail.insert("released_stuck_how", Value::Str(how.clone()));
    }
    let said = match freed.how.as_deref() {
        Some(TARGET_GONE) => format!("{spec} was left held down by an earlier step in a tab that has since closed: the held input died with it, so nothing was released or sent (released: {TARGET_GONE})"),
        Some(OTHER_TAB) => format!("first released {spec} in the other tab it was pressed in, which an earlier step left held down (the release went to that tab, not to this one)"),
        _ => format!("first released {spec}, which an earlier step left held down"),
    };
    let reason = format!("{}; {said}", iris_script::pyrepr::str_of(res.get("reason").unwrap_or(&Value::Null)));
    let mut out = res.clone();
    out.insert("detail", detail);
    out.insert("reason", Value::Str(reason));
    out
}

/// `actions._refused_after_release_dialog(verb, freed)`: a step that dispatched nothing because the release of an earlier step's input opened a dialog. The release went out (the page
/// reacted to it, as it would to a person letting go), so nothing is stuck; the dialog the page opened is the thing to answer before any other input verb can run.
#[must_use]
pub fn refused_after_release_dialog_for(verb: &str, freed: &Freed) -> Value {
    let dialog = freed.dialog.clone().unwrap_or(Value::Null);
    with_freed(&super::dialogs::refused_dialog_open(verb, &dialog, vec![]), Some(freed))
}
