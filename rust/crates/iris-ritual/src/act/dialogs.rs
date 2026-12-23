//! The dialog half of a step (`iris/actions_dialogs.py`): the sentence a press that opened one reports, and the fold of the dialogs a step raised into its result. The `dialog`
//! VERB is [`answer_dialog`] (P8-37). A held `confirm` or `prompt` blocks every page-level call, so a verb started while one is open dispatches nothing and answers
//! `refused:dialog-open` naming it (no CDP call: `Browser.call` refuses on its own).

use iris_script::pyrepr;
use iris_verdict::{arms, Value};

use super::acts::StepHooks;
use super::steps::{dialog_view, scrub_typed, step_result};
use super::vocab::{DIALOG_NOT_HELD_STATE, DIALOG_VERB};
use iris_verdict::{text, withhold};
use crate::pydict;
use super::vocab::OFFTREE_STATE;
use super::{truthy, vs, Drive};

/// `actions._press_landed(verb, receipt)`: `(landed, why)`: did the receipt see the verb's defining event reach the target BEFORE a dialog? THE HOLD MODE ONCE ASSUMED "the
/// dialog proves the page received the press", and that is FALSE on the real binary: a confirm raised by `mouseover`, `pointerdown` or `mousedown` stops the dispatch before
/// `mouseReleased` is sent, so no `click` ever fires. Only the receipt (whose reports cross the pipe while the page is blocked) proves a press landed.
#[must_use]
pub fn press_landed(verb: &str, receipt: Option<&Value>) -> (bool, String) {
    let Some(receipt @ Value::Dict(_)) = receipt else {
        return (false, "no page listener had reported anything when the dialog opened (it opened before the press was sent, or this verb has no receipt to read)".to_string());
    };
    match receipt.get("on_target") {
        Some(Value::Bool(false)) => {
            let by = receipt.get("received_by").filter(|v| truthy(v)).map_or("something else".to_string(), |v| pyrepr::str_of(v));
            return (false, format!("the page handed the press to {by}, not to the target"));
        }
        Some(Value::Bool(true)) => {}
        _ => {
            let judged: Vec<String> = match receipt.get("judged") {
                Some(Value::List(l)) => l.iter().map(pyrepr::str_of).collect(),
                _ => vec![],
            };
            let kinds = if judged.is_empty() { "event".to_string() } else { judged.join("/") };
            return (false, format!("iris's listener had seen no {kinds} reach the page when the dialog opened"));
        }
    }
    let events: Vec<&Value> = match receipt.get("events") {
        Some(Value::List(l)) => l.iter().collect(),
        _ => vec![],
    };
    let hits = |kind: &str, must_hit: bool| events.iter().filter(|e| e.get("type").and_then(Value::as_str) == Some(kind) && (e.get("hit").is_some_and(truthy) || !must_hit)).count();
    let (ok, want) = match verb {
        "click" | "check" => (hits("mouseup", true) >= 1, "the release (`mouseup`) on the target"),
        "dblclick" => (hits("mouseup", true) >= 2, "both releases (`mouseup`) on the target"),
        "contextmenu" => (hits("mouseup", true) >= 1 || hits("contextmenu", true) >= 1, "the release or the `contextmenu` event on the target"),
        "drag" => (hits("mouseup", false) >= 1, "the release (`mouseup`)"),
        _ => return (true, String::new()),
    };
    if ok {
        return (true, String::new());
    }
    (false, format!("the press had started (the page saw its `pointerdown` on the target) but iris never saw {want} before the dialog opened, so the {verb} may not have completed"))
}

/// `actions._refused_dialog_open(verb, held, **extra)`: a step that dispatched NOTHING because a dialog is open. `refused:`, never `unverified`: not sticky and not a verdict
/// about the page, the caller has to answer the dialog first.
#[must_use]
pub fn refused_dialog_open(verb: &str, held: &Value, extra: Vec<(&str, Value)>) -> Value {
    let mut pairs = vec![("dialog_open", dialog_view(held))];
    pairs.extend(extra);
    step_result(
        "refused:dialog-open",
        Some(verb),
        &format!(
            "a {} dialog is open on the page ({}), so iris dispatched nothing and made no CDP call: every page-level call blocks until it is answered. Answer it with the `dialog` verb (accept or dismiss)",
            pyrepr::str_of(held.get("type").unwrap_or(&Value::Null)),
            pyrepr::repr_or_big(held.get("message").unwrap_or(&Value::Null))
        ),
        pairs,
    )
}

/// `actions._seen_note(entry)`.
#[must_use]
pub fn seen_note(entry: &Value) -> String {
    let kind = entry.get("type").and_then(Value::as_str).unwrap_or("");
    let said = pyrepr::repr_or_big(entry.get("message").unwrap_or(&Value::Null));
    let answer = entry.get("answer").and_then(Value::as_str);
    if kind == "beforeunload" {
        if answer == Some("dismissed") {
            return format!(
                "; the page raised a beforeunload dialog ({said}) on a navigation and iris dismissed it, which CANCELS that navigation: the page did not leave, so this step did not do what it was asked"
            );
        }
        return format!("; the page raised a beforeunload dialog ({said}) and iris {} it", answer.filter(|a| !a.is_empty()).unwrap_or("answered"));
    }
    let did = match answer {
        Some("dismissed") => "dismissed",
        Some("accepted") => "accepted",
        _ => "answered",
    };
    format!("; the page opened {kind}({said}) during this step and iris {did} it")
}

/// `actions._dialog_step(res, b, dmark)`: fold the dialogs a step raised into its result. The result is returned UNTOUCHED when none. A dialog still OPEN reads `dialog_open` and
/// says the effect is not measured. It never changes a state this function is handed except for one case: a `beforeunload` iris DISMISSED cancels the navigation it guarded, so
/// an `acted` becomes `unverified:dialog`.
#[must_use]
pub fn dialog_step(res: &Value, d: &dyn Drive, dmark: i64) -> Value {
    let opened = d.pending_dialog();
    let seen: Vec<Value> = d.dialogs_since(dmark).into_iter().filter(|x| x.get("answer").and_then(Value::as_str) != Some("held")).collect();
    if opened.is_none() && seen.is_empty() {
        return res.clone();
    }
    let mut note: String = seen.iter().map(seen_note).collect();
    let mut state = res.get("state").and_then(Value::as_str).unwrap_or("").to_string();
    if seen.iter().any(|x| x.get("type").and_then(Value::as_str) == Some("beforeunload") && x.get("answer").and_then(Value::as_str) == Some("dismissed")) && (state == "acted" || state == OFFTREE_STATE) {
        state = "unverified:dialog".to_string();
    }
    if let Some(o) = &opened {
        if !res.get("dialog_open").is_some_and(truthy) {
            note.push_str(&format!(
                "; a {} dialog ({}) is OPEN now, so the effect is not measured (nothing can be read while it blocks the page): answer it with the `dialog` verb",
                pyrepr::str_of(o.get("type").unwrap_or(&Value::Null)),
                pyrepr::repr_or_big(o.get("message").unwrap_or(&Value::Null))
            ));
        }
    }
    let reason = format!("{}{note}", pyrepr::str_of(res.get("reason").unwrap_or(&Value::Null)));
    let mut out = res.clone();
    out.insert("state", vs(&state));
    out.insert("reason", Value::Str(reason));
    out.insert("dialogs", if seen.is_empty() { Value::Null } else { Value::List(seen) });
    out.insert("dialog_open", opened.as_ref().map_or(Value::Null, dialog_view));
    arms::stamp(&mut out);
    out
}

/// `actions_dialogs.ANSWER_SETTLE`: the seconds a short pump lets a dialog the answer itself raised cross the pipe.
pub const ANSWER_SETTLE: f64 = 0.25;

/// `actions.answer_dialog(b, value, text=, timeout=)`: the `dialog` verb, accept or dismiss the dialog a held browser is waiting on. Never raises.
///
/// `value` is `accept` or `dismiss`; `text` answers a PROMPT and is never echoed (it is the caller's string and may be a credential). It is `acted` only when Chrome took the answer.
/// With nothing open it is `unverified:no-dialog` and dispatches nothing (calling `Page.handleJavaScriptDialog` with no dialog showing is a CDP error, measured), and on a
/// one-shot browser, which answers every dialog the instant it opens, that is always the answer.
pub fn answer_dialog(d: &mut dyn Drive, hooks: &mut dyn StepHooks, value: &str, text_in: Option<&str>, timeout: f64) -> Value {
    let verb = DIALOG_VERB;
    if value != "accept" && value != "dismiss" {
        return step_result(
            "unverified:bad-value",
            Some(verb),
            &format!("the dialog verb answers with `accept` or `dismiss` in `value`, got {}; nothing was sent", pyrepr::str_repr(text::printable(value, Some(40)).as_str())),
            vec![],
        );
    }
    let held = d.pending_dialog();
    if held.is_none() && d.dialog_mode() == Some("dismiss") {
        // A BROWSER THAT CAN NEVER HOLD ONE: a verdict path, `--after`, a sign-in, a recorder take answered every dialog (false, never accept) the instant it opened, so a recorded
        // `accept` has nothing to answer and cannot be honoured. Named apart from `no-dialog`, which is a session with nothing open RIGHT NOW.
        return step_result(
            DIALOG_NOT_HELD_STATE,
            Some(verb),
            &format!(
                "this path answers every dialog the instant it opens (it dismisses, and never accepts a confirm), so a recorded `dialog {value}` step has nothing to {value} and was NOT honoured: nothing was sent. A flow that needs to ANSWER a confirm runs in a held session (`iris flow run --session`), not as an `--after` flow, a login flow or a screenplay"
            ),
            vec![],
        );
    }
    let Some(held) = held else {
        return step_result(
            "unverified:no-dialog",
            Some(verb),
            &format!(
                "no dialog is open, so there is nothing to {value} and nothing was sent. A dialog the page raised while iris could still answer it for itself (an alert, or any dialog on a one-shot path) was answered when it opened and is named on the step that raised it"
            ),
            vec![],
        );
    };
    let accept = value == "accept";
    let kind = held.get("type").and_then(Value::as_str).unwrap_or("").to_string();
    let dmark = d.dialog_mark();
    // The answer is an act of its own: a `confirm` that gates a `window.open` opens its popup HERE, not during the click that raised it. `resume` takes up the mark that click left.
    let pmark = hooks.begin_resume(d);
    let taken = d.answer_dialog(accept, if kind == "prompt" { text_in } else { None }, timeout);
    if let Err(exc) = taken {
        hooks.hold(d, pmark);
        let message = held.get("message").cloned().unwrap_or(Value::Null);
        return scrub_typed(
            d,
            &step_result(
                "unverified:dispatch-failed",
                Some(verb),
                &format!("iris tried to {value} the {kind} dialog ({}) and the browser did not take the answer: {}", pyrepr::repr_or_big(&message), exc.message()),
                vec![("dialog_open", dialog_view(&held)), ("detail", pydict! {"partial" => Value::Bool(true)})],
            ),
            &[],
        );
    }
    let mut ignored = String::new();
    if text_in.is_some() && (kind != "prompt" || !accept) {
        ignored = format!(" (the text was ignored: {})", if kind == "prompt" { "a dismissed prompt answers null" } else { "only a prompt takes text" });
    }
    // A DIALOG THE ANSWER ITSELF RAISES (a confirm that chains into another) is read here, not discovered by the next verb refusing: a short pump lets its event cross the pipe.
    let _ = d.pump(ANSWER_SETTLE, false, false);
    // A PER-CALL VIEWPORT THIS DIALOG KEPT FROM BEING CLEARED is cleared NOW, before the next step of a batch or a flow runs.
    if let Some(restored) = d.settle_viewport() {
        ignored.push_str(&format!(
            "; the per-call viewport that dialog kept from being cleared {}",
            if restored { "was cleared before the next step" } else { "could not be cleared yet and is retried by the next call" }
        ));
    }
    let message = held.get("message").cloned().unwrap_or(Value::Null);
    let res = step_result(
        "acted",
        Some(verb),
        &format!("{value}ed the {kind} dialog ({}){ignored}", pyrepr::repr_or_big(&message)),
        vec![("detail", pydict! {"answered" => vs(value), "type" => held.get("type").cloned().unwrap_or(Value::Null), "message" => message})],
    );
    // `scrub_typed`: a dialog the page built from a password typed earlier names it, here as in the reason, the dialog log and `detail.message`.
    let finished = hooks.finish(d, pmark, res);
    let mut out = scrub_typed(d, &dialog_step(&finished, d, dmark), &[]);
    let secrets: Vec<String> = d.typed_secrets().into_iter().filter(|s| !s.is_empty()).collect();
    if !secrets.is_empty() {
        if let Some(Value::Str(m)) = out.get("detail").and_then(|x| x.get("message")).cloned() {
            let held_refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
            let scrubbed = withhold::scrub(&m, &held_refs, false, withhold::SHORT_PASSWORD);
            if let Some(Value::Dict(items)) = out.get("detail").cloned() {
                let mut detail = Value::Dict(items);
                detail.insert("message", Value::Str(scrubbed));
                out.insert("detail", detail);
            }
        }
    }
    out
}
