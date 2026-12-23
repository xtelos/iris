//! The reader's half of tabs (`Browser._track`'s `Target.*` branch, `_note_watchers`, `_watcher_attached`, `_watcher_event`, `_watched_dialog`, `_close_target_nowait`,
//! `_flush_closes`; P8-37): what must happen on the event path, because the thing waiting for it is a PAUSED popup whose opener's script is frozen until iris resumes it.
//!
//! MEASURED (P7-29): Chrome answers a dialog a background tab raises ITSELF (a confirm is false, a prompt null) unless a CDP session with the Page domain on is attached to that
//! tab when it fires, and a popup's load-time script runs before any attach that follows its creation. The only way to be there first is browser-level auto-attach with
//! `waitForDebuggerOnStart` (`Browser::watch_tabs`): Chrome pauses the new tab until iris has enabled the Page domain and resumed it. The watcher is a session of iris's OWN
//! (`Target.attachToTarget`), because the auto session ends with auto-attach and a dialog pending on a detached session is dismissed.
//!
//! Everything here runs under the state lock inside the reader and returns the messages it wants sent (`Outgoing`): the reader never writes inline and never waits.

use std::time::{Duration, Instant};

use iris_verdict::Value;

use crate::actor::{send_all, Outgoing, ReplyError, Shared, State};
use crate::codec;

const PAUSED_CAP: usize = 64;
const DEFERRED_CAP: usize = 256;

fn str_of<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str)
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(0))
}

/// `_track` for a `Target.*` event: the watcher bookkeeping first, then the popup tracker.
pub(crate) fn target_event(st: &mut State, method: &str, params: &Value, out: &mut Vec<Outgoing>) {
    note_watchers(st, method, params, out);
    let mut closes: Vec<String> = Vec::new();
    st.popups.note(method, params, &mut |t| closes.push(t.to_string()));
    for tid in closes {
        close_target_nowait(st, &tid, out);
    }
    if !st.close_deferred.is_empty() {
        flush_closes(st, false, out);
    }
}

/// `_close_target_nowait`: ask Chrome to close a target without waiting. A popup that may still be PAUSED (auto-attach is on, or it is in `paused`) is not closed yet: closing a
/// paused target leaves the opener blocked in `window.open` for the rest of the session. The close waits for the resume and is sent by [`flush_closes`].
pub(crate) fn close_target_nowait(st: &mut State, tid: &str, out: &mut Vec<Outgoing>) {
    if st.tab_watching || st.paused.iter().any(|(t, _)| t == tid) {
        if !st.close_deferred.iter().any(|(t, _, _)| t == tid) {
            st.close_deferred.push((tid.to_string(), Instant::now(), None));
            if st.close_deferred.len() > DEFERRED_CAP {
                st.close_deferred.remove(0);
            }
        }
        return;
    }
    out.push(close_message(tid));
}

fn close_message(tid: &str) -> Outgoing {
    Outgoing::new(None, "Target.closeTarget", codec::dict(vec![("targetId", Value::Str(tid.to_string()))]))
}

/// `_flush_closes`: send the closes held back, once their popup was resumed (and had a moment to run), or after 0.3 s for one that was never paused. `force` sends them all.
pub(crate) fn flush_closes(st: &mut State, force: bool, out: &mut Vec<Outgoing>) {
    let now = Instant::now();
    let mut keep = Vec::with_capacity(st.close_deferred.len());
    for (tid, asked, resumed) in std::mem::take(&mut st.close_deferred) {
        let due = force || {
            let paused = st.paused.iter().any(|(t, _)| *t == tid);
            !paused && (resumed.is_some_and(|r| now >= r + Duration::from_millis(50)) || now >= asked + Duration::from_millis(300))
        };
        if due {
            out.push(close_message(&tid));
        } else {
            keep.push((tid, asked, resumed));
        }
    }
    st.close_deferred = keep;
}

/// `_note_resumed(tid)`.
pub(crate) fn note_resumed(st: &mut State, tid: &str) {
    if let Some(e) = st.close_deferred.iter_mut().find(|(t, _, _)| t == tid) {
        e.2 = Some(Instant::now());
    }
}

/// The reader's look at what waits on the clock: the closes held back. True while any are.
pub(crate) fn tick(shared: &Shared) -> bool {
    let mut st = shared.lock();
    if st.close_deferred.is_empty() {
        return false;
    }
    let mut out = Vec::new();
    flush_closes(&mut st, false, &mut out);
    let left = !st.close_deferred.is_empty();
    drop(st);
    send_all(shared, out);
    left
}

/// `_note_watchers`: a `Target.*` event that creates or ends a watcher session. A popup auto-attach caught is PAUSED, waiting for a debugger, on a session auto-attach made (`auto`).
/// The watcher is a session of iris's own, made FIRST; only when its reply is in ([`watcher_attached`]) is the Page domain enabled on it, the popup resumed and the auto session let go.
fn note_watchers(st: &mut State, method: &str, params: &Value, out: &mut Vec<Outgoing>) {
    match method {
        "Target.attachedToTarget" => {
            let info = params.get("targetInfo").unwrap_or(&Value::Null);
            let (Some(auto), Some(tid)) = (str_of(params, "sessionId"), str_of(info, "targetId")) else { return };
            if !(st.popups.keep && str_of(info, "type") == Some("page")) {
                return;
            }
            let waiting = matches!(params.get("waitingForDebugger"), Some(Value::Bool(true)));
            // Not a paused popup: the page iris drives (it has its session), a target that existed already, or iris's OWN watcher session announcing itself (it arrives here too,
            // and must not be let go). An idle auto session is harmless and ends when auto-attach does.
            if st.popups.top.as_deref() == Some(tid) || !waiting {
                return;
            }
            st.paused.retain(|(t, _)| t != tid);
            st.paused.push((tid.to_string(), auto.to_string()));
            if st.paused.len() > PAUSED_CAP {
                st.paused.remove(0);
            }
            let mut o = Outgoing::new(None, "Target.attachToTarget", codec::dict(vec![("targetId", Value::Str(tid.to_string())), ("flatten", Value::Bool(true))]));
            o.track = Some((auto.to_string(), tid.to_string()));
            out.push(o);
        }
        "Target.detachedFromTarget" => {
            if let Some(sid) = str_of(params, "sessionId") {
                st.tab_watch.remove(sid);
            }
        }
        "Target.targetDestroyed" => {
            let Some(tid) = str_of(params, "targetId") else { return };
            st.paused.retain(|(t, _)| t != tid);
            st.close_deferred.retain(|(t, _, _)| t != tid);
            st.tab_watch.retain(|_, t| t != tid);
            st.popups.dialog_closed(tid);
        }
        _ => {}
    }
}

/// `_watcher_attached`: the reply to the attach a paused popup waited on: enable the Page domain, resume it, let `auto` go.
pub(crate) fn watcher_attached(st: &mut State, waiting: &(String, String), result: &Result<Value, ReplyError>, out: &mut Vec<Outgoing>) {
    let (auto, tid) = waiting;
    let mine = match result {
        Ok(v) => str_of(v, "sessionId").filter(|s| !s.is_empty()),
        Err(_) => None,
    };
    let watcher = mine.unwrap_or(auto).to_string(); // the auto session, if attach failed
    st.tab_watch.insert(watcher.clone(), tid.clone());
    out.push(Outgoing::new(Some(&watcher), "Page.enable", codec::dict(vec![])));
    // The resume goes to BOTH: the auto session works while auto-attach is on, iris's own watcher works after it is off (review round 2 of P7-29: the auto session's resume was lost
    // and froze the opener).
    out.push(Outgoing::new(Some(&watcher), "Runtime.runIfWaitingForDebugger", codec::dict(vec![])));
    if watcher != *auto {
        st.paused.retain(|(t, _)| t != tid);
        note_resumed(st, tid);
        out.push(Outgoing::new(Some(auto), "Runtime.runIfWaitingForDebugger", codec::dict(vec![])));
        out.push(Outgoing::new(None, "Target.detachFromTarget", codec::dict(vec![("sessionId", Value::Str(auto.clone()))])));
    }
}

/// `_watcher_event`: an event of a watcher session is consumed here and is nobody's evidence.
pub(crate) fn watcher_event(st: &mut State, session: &str, method: &str, params: &Value, out: &mut Vec<Outgoing>) {
    let Some(target) = st.tab_watch.get(session).cloned() else { return };
    match method {
        "Page.javascriptDialogOpening" => watched_dialog(st, session, &target, params, out),
        "Page.javascriptDialogClosed" => st.popups.dialog_closed(&target),
        "Page.frameRequestedNavigation" | "Page.frameStartedNavigating" => {
            if str_of(params, "frameId") == Some(target.as_str()) {
                // the tab's own top frame
                let mut closes: Vec<String> = Vec::new();
                st.popups.note_pending_url(&target, str_of(params, "url"), &mut |t| closes.push(t.to_string()));
                for tid in closes {
                    close_target_nowait(st, &tid, out);
                }
            }
        }
        _ => {}
    }
}

/// `_watched_dialog`: a background tab raised a dialog. A confirm or a prompt is HELD: never answered, the page stays blocked on it, and it is recorded so the step that opened the
/// tab, `tabs` and a `tab switch` can say so. An alert only has OK and a beforeunload is what iris's own close of the tab raises (left open it would stall the close), so those two
/// are answered and named. The watcher session is the only one that can answer a held dialog, so `switch_target` promotes it instead of attaching afresh.
fn watched_dialog(st: &mut State, session: &str, target: &str, params: &Value, out: &mut Vec<Outgoing>) {
    let kind = str_of(params, "type").unwrap_or("");
    let answer = if kind == "alert" || kind == "beforeunload" {
        out.push(Outgoing::new(Some(session), "Page.handleJavaScriptDialog", codec::dict(vec![("accept", Value::Bool(kind == "beforeunload"))])));
        if kind == "beforeunload" { "accepted" } else { "dismissed" }
    } else {
        "held"
    };
    st.popups.note_dialog(target, session, params, answer, now_ms());
}
