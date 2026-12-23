//! The caller's half of tabs and downloads on [`Browser`] (`Browser.discover_targets`, `watch_tabs`, `switch_target`, `ensure_tab_watchers`, `drop_tab_watchers`, `prepare_close`,
//! `allow_downloads`; P8-37). The reader's half (what happens on the event path while a popup is paused) is [`crate::watch`].
//!
//! **Tabs are real only inside the process that holds the pipe (T-25).** A tab is a target of THIS browser, and the watcher sessions, the paused popups and the opener set live in the
//! actor's state, which a second process cannot reach. `switch_target` is ATTACH FIRST, THEN LET GO: the new target is attached and its Page and Runtime domains enabled before anything
//! about the old one changes, so a tab that cannot be driven leaves the session exactly where it was.

use std::time::{Duration, Instant};

use iris_verdict::Value;

use crate::actor::{send_all, PendingDialog};
use crate::browser::{Browser, Page};
use crate::codec;
use crate::deadline::Deadline;
use crate::error::CdpError;
use crate::{downloads, popups, watch};

/// How long [`Browser::watch_tabs`] waits for every popup attach in flight to be answered.
const SETTLE_LIMIT: Duration = Duration::from_millis(1500);
/// Sessions `switch_target` let go of, remembered (`_dead_sessions`).
const DEAD_CAP: usize = 64;

impl Browser {
    /// The popup tracker, under the state lock for the length of `f` (never call the browser from inside it).
    pub fn popups<R>(&self, f: impl FnOnce(&mut popups::Tracker) -> R) -> R {
        f(&mut self.shared.lock().popups)
    }

    /// The download tracker, under the state lock for the length of `f`.
    pub fn downloads<R>(&self, f: impl FnOnce(&mut downloads::Tracker) -> R) -> R {
        f(&mut self.shared.lock().downloads)
    }

    /// The tab watchers: `(session, target)` pairs.
    #[must_use]
    pub fn tab_watchers(&self) -> Vec<(String, String)> {
        self.shared.lock().tab_watch.iter().map(|(s, t)| (s.clone(), t.clone())).collect()
    }

    /// Is browser-level auto-attach on (a step is reading the pipe)?
    #[must_use]
    pub fn tab_watching(&self) -> bool {
        self.shared.lock().tab_watching
    }

    /// `b._pending_nav is not None or b._navigating()`: a navigation iris started is still in flight.
    #[must_use]
    pub fn navigating(&self) -> bool {
        self.shared.nav_depth.load(std::sync::atomic::Ordering::SeqCst) > 0
    }

    /// `discover_targets()`: have Chrome report every target it creates, so an act can say which pages it opened (P7-28). `Target.setDiscoverTargets`, and no browser-level
    /// auto-attach here: auto-attach stalls a script-opened popup until `Runtime.runIfWaitingForDebugger` is sent, so iris attaches to a popup at creation only in a `keep_tabs`
    /// session and only while a step is reading the pipe ([`Browser::watch_tabs`]). A Chrome that refuses leaves the tracker off, and a step then reports `opened_pages: null`.
    pub fn discover_targets(&self, top: &str, deadline: Deadline) -> bool {
        self.shared.lock().popups.top = Some(top.to_string());
        let ok = self.call(None, "Target.setDiscoverTargets", codec::dict(vec![("discover", Value::Bool(true))]), deadline).is_ok();
        self.shared.lock().popups.on = ok;
        ok
    }

    /// `popups.enable_tabs(top)`: `keep_tabs` on, `top` the first tab.
    pub fn enable_tabs(&self, top: &str) {
        self.shared.lock().popups.enable_tabs(top);
    }

    fn wait_state(&self, limit: Duration, mut done: impl FnMut(&crate::actor::State) -> bool) {
        let end = Instant::now() + limit;
        let mut st = self.shared.lock();
        while !done(&st) {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            st = self.shared.cv.wait_timeout(st, left.min(Duration::from_millis(20))).unwrap_or_else(std::sync::PoisonError::into_inner).0;
        }
    }

    /// `_settle_paused`: read until every popup attach in flight has been answered (its watcher made, the popup resumed), for at most 1.5 s.
    fn settle_paused(&self) {
        std::thread::sleep(Duration::from_millis(50));
        self.wait_state(SETTLE_LIMIT, |st| st.attach_pending.is_empty());
    }

    /// `watch_tabs(on)`: turn the dialog watch of a `keep_tabs` session on (an act is about to read the pipe) or off (it has). Auto-attach is on ONLY while a step is reading the pipe
    /// (`popups.begin` .. `popups.finish`): a paused tab freezes its opener's script until the resume is sent, and the resume is sent by the reader. Turning it off first gives every
    /// kept tab that is not the page iris drives a session of its own that stays ([`Browser::ensure_tab_watchers`]), so a dialog raised LATER, on a timer, is seen too. Best
    /// effort: a failure leaves the session as it was and says nothing, because the watch is an addition and never a reason to fail a step. Returns whether it is on.
    pub fn watch_tabs(&self, on: bool) -> bool {
        {
            let st = self.shared.lock();
            if !(st.popups.keep && st.popups.on) {
                return false;
            }
        }
        if on {
            if !self.tab_watching() {
                let params = codec::dict(vec![
                    ("autoAttach", Value::Bool(true)),
                    ("waitForDebuggerOnStart", Value::Bool(true)),
                    ("flatten", Value::Bool(true)),
                    ("filter", Value::List(vec![codec::dict(vec![("type", Value::Str("page".into()))])])),
                ]);
                if self.call(None, "Target.setAutoAttach", params, Deadline::after(Duration::from_secs(5))).is_ok() {
                    self.shared.lock().tab_watching = true;
                }
            }
        } else {
            self.ensure_tab_watchers();
            if self.tab_watching() {
                // MEASURED (P7-29 review round 2): Chrome does NOT resume a target whose auto session went away while it was paused, so the opener, blocked in `window.open`, stays
                // frozen for the rest of the session. So every attach in flight is answered (and its popup resumed on iris's OWN watcher session) BEFORE the switch-off, the
                // switch-off is awaited so every event Chrome sent ahead of it has been read, and whatever is still paused after that is resumed or closed.
                self.settle_paused();
                self.shared.lock().tab_watching = false;
                let off = || codec::dict(vec![("autoAttach", Value::Bool(false)), ("waitForDebuggerOnStart", Value::Bool(false)), ("flatten", Value::Bool(true))]);
                if self.call(None, "Target.setAutoAttach", off(), Deadline::after(Duration::from_secs(3))).is_err() {
                    let _ = self.send_no_wait(None, "Target.setAutoAttach", off());
                }
                self.settle_paused();
                self.rescue_paused();
                if !self.shared.lock().close_deferred.is_empty() {
                    std::thread::sleep(Duration::from_millis(100)); // the resumed popups get to run before they are closed
                    self.flush_closes(true);
                }
            }
        }
        self.tab_watching()
    }

    fn flush_closes(&self, force: bool) {
        let mut out = Vec::new();
        watch::flush_closes(&mut self.shared.lock(), force, &mut out);
        send_all(&self.shared, out);
    }

    /// `_resume_target(tid)`: resume the paused popup `tid` on a session of iris's OWN (its watcher). The watcher is a session `Target.attachToTarget` made, which auto-attach's
    /// off-switch leaves alone; the auto session that waited for the debugger is gone by then and a resume sent to it is lost. A target with no watcher is attached to now.
    fn resume_target(&self, tid: &str) -> bool {
        let watcher = {
            let st = self.shared.lock();
            let auto = st.paused.iter().find(|(t, _)| t == tid).map(|(_, a)| a.clone());
            st.tab_watch.iter().find(|(s, t)| t.as_str() == tid && Some(*s) != auto.as_ref()).map(|(s, _)| s.clone())
        };
        let watcher = match watcher {
            Some(w) => w,
            None => {
                let Ok(r) = self.call(None, "Target.attachToTarget", codec::dict(vec![("targetId", Value::Str(tid.into())), ("flatten", Value::Bool(true))]), Deadline::after(Duration::from_secs(2))) else {
                    return false;
                };
                let Some(w) = r.get("sessionId").and_then(Value::as_str).map(str::to_string) else { return false };
                self.shared.lock().tab_watch.insert(w.clone(), tid.to_string());
                let _ = self.send_no_wait(Some(&w), "Page.enable", codec::dict(vec![]));
                w
            }
        };
        if self.send_no_wait(Some(&watcher), "Runtime.runIfWaitingForDebugger", codec::dict(vec![])).is_err() {
            return false;
        }
        let mut st = self.shared.lock();
        st.paused.retain(|(t, _)| t != tid);
        watch::note_resumed(&mut st, tid);
        true
    }

    /// `_rescue_paused`: after auto-attach is off, resume every popup still paused, and CLOSE one that cannot be resumed (a paused target is never left behind).
    fn rescue_paused(&self) {
        let paused: Vec<String> = self.shared.lock().paused.iter().map(|(t, _)| t.clone()).collect();
        for tid in paused {
            if !self.resume_target(&tid) {
                self.shared.lock().paused.retain(|(t, _)| *t != tid);
                let mut out = Vec::new();
                watch::close_target_nowait(&mut self.shared.lock(), &tid, &mut out);
                send_all(&self.shared, out);
            }
        }
    }

    /// `ensure_tab_watchers()`: attach a watcher (Page domain on) to every kept tab iris is not driving that has none. Never fails: a tab it cannot attach to has none.
    pub fn ensure_tab_watchers(&self) {
        let (tabs, top, watched): (Vec<String>, Option<String>, Vec<String>) = {
            let st = self.shared.lock();
            (st.popups.tabs.iter().take(popups::TAB_CAP).map(|(_, t)| t.clone()).collect(), st.popups.top.clone(), st.tab_watch.values().cloned().collect())
        };
        for target in tabs {
            if Some(&target) == top.as_ref() || watched.contains(&target) {
                continue;
            }
            let attached = self.call(None, "Target.attachToTarget", codec::dict(vec![("targetId", Value::Str(target.clone())), ("flatten", Value::Bool(true))]), Deadline::after(Duration::from_secs(2)));
            let Some(sid) = attached.ok().and_then(|r| r.get("sessionId").and_then(Value::as_str).map(str::to_string)) else { return };
            self.shared.lock().tab_watch.insert(sid.clone(), target);
            // No reply wanted: a tab whose response never starts never answers Page.enable.
            let _ = self.send_no_wait(Some(&sid), "Page.enable", codec::dict(vec![]));
        }
    }

    /// `drop_tab_watchers(target_id)`: let go of the watcher sessions on `target_id` (the session is about to drive it itself).
    pub fn drop_tab_watchers(&self, target_id: &str) {
        let gone: Vec<String> = {
            let mut st = self.shared.lock();
            let sids: Vec<String> = st.tab_watch.iter().filter(|(_, t)| t.as_str() == target_id).map(|(s, _)| s.clone()).collect();
            for s in &sids {
                st.tab_watch.remove(s);
            }
            sids
        };
        for sid in gone {
            let _ = self.send_no_wait(None, "Target.detachFromTarget", codec::dict(vec![("sessionId", Value::Str(sid))]));
        }
    }

    /// `prepare_close(target_id)`: make a SYNCHRONOUS close of `target_id` safe: a popup that may still be paused is resumed first, and one resumed a moment ago is given the moment.
    /// The close this replaces (one held back) is dropped, so it is not sent twice.
    pub fn prepare_close(&self, target_id: &str) {
        let held = {
            let mut st = self.shared.lock();
            st.close_deferred.iter().position(|(t, _, _)| t == target_id).map(|i| st.close_deferred.remove(i))
        };
        let mut wait = Duration::ZERO;
        let paused = {
            let st = self.shared.lock();
            st.tab_watching || st.paused.iter().any(|(t, _)| t == target_id)
        };
        if paused {
            self.settle_paused();
            let still = self.shared.lock().paused.iter().any(|(t, _)| t == target_id);
            if still && self.resume_target(target_id) {
                wait = Duration::from_millis(60);
            }
        }
        if let Some((_, _, Some(resumed))) = held {
            wait = wait.max((resumed + Duration::from_millis(50)).saturating_duration_since(Instant::now()));
        }
        if !wait.is_zero() {
            std::thread::sleep(wait);
        }
    }

    /// `popups._close`'s call: `Target.closeTarget`, after [`Browser::prepare_close`]. `true` when Chrome said it closed. A refusal leaves the popup open and honest about it.
    pub fn close_target(&self, target_id: &str) -> bool {
        self.prepare_close(target_id);
        self.call(None, "Target.closeTarget", codec::dict(vec![("targetId", Value::Str(target_id.into()))]), Deadline::after(Duration::from_secs(5))).is_ok_and(|r| matches!(r.get("success"), Some(Value::Bool(true))))
    }

    /// `_window_of(target_id, timeout)`: `(width, height)` of the window `target_id` lives in, from the BROWSER (`Browser.getWindowForTarget`). A tab a page opened with
    /// `window.open(url, '', 'width=400,height=300')` is a 400x300 window, and every reader that maps a picture onto CSS pixels divides by the window: a tab whose geometry iris does
    /// not know is never driven on a guess.
    ///
    /// # Errors
    /// Chrome did not say how big the window is, or gave an unusable size.
    pub fn window_of(&self, target_id: &str, deadline: Deadline) -> Result<(i64, i64), CdpError> {
        let r = self.call(None, "Browser.getWindowForTarget", codec::dict(vec![("targetId", Value::Str(target_id.into()))]), deadline)?;
        let bounds = r.get("bounds");
        let (w, h) = (bounds.and_then(|b| b.get("width")), bounds.and_then(|b| b.get("height")));
        match (w, h) {
            (Some(Value::Int(w)), Some(Value::Int(h))) if (1..=100_000).contains(w) && (1..=100_000).contains(h) => Ok((*w, *h)),
            (Some(Value::Int(w)), Some(Value::Int(h))) => Err(CdpError::Refused(format!("Chrome gave the tab an unusable window size ({w} x {h})"))),
            (Some(_), Some(_)) => Err(CdpError::Refused("Chrome gave the tab an unusable window size".to_string())),
            _ => Err(CdpError::Refused("Chrome did not say how big the tab's window is (KeyError)".to_string())),
        }
    }

    /// `switch_target(target_id)`: make `target_id` (another tab of this browser) the page iris drives, and return it with the size of its window.
    ///
    /// ATTACH FIRST, THEN LET GO: a tab that cannot be driven leaves the session exactly where it was (the error is the caller's `unverified:tab-switch`). Only then is the old CDP
    /// session detached (its in-flight events are dropped, never read as the new page's) and everything bound to the OLD page reset: the isolated worlds, the frame and loader
    /// bookkeeping, the network-borrow flag, the evidence buffer (kept only for the new session: what the tab said while it loaded counts, the former tab's does not) and the popup
    /// tracker's `top`. The former tab stays open. A tab BLOCKED ON A DIALOG iris held is entered through the watcher session that saw it open (a new session sees no dialog and cannot
    /// answer it, measured), which is PROMOTED: the dialog becomes this page's held dialog and the `dialog` verb answers it. A live take's follow of the switch is P8-46's: the seam is
    /// the line where the old session is detached.
    ///
    /// # Errors
    /// The target could not be attached or its window read.
    pub fn switch_target(&self, current: &Page, target_id: &str, deadline: Deadline) -> Result<(Page, (i64, i64)), CdpError> {
        let old = current.session.clone();
        let (held, watcher) = {
            let st = self.shared.lock();
            (st.popups.dialog_of(target_id).cloned(), st.tab_watch.iter().find(|(_, t)| t.as_str() == target_id).map(|(s, _)| s.clone()))
        };
        let promote = match (&held, &watcher) {
            (Some(h), Some(w)) => h.answer == "held" && h.session == *w,
            _ => false,
        };
        let (new, window) = if promote {
            let w = watcher.clone().unwrap_or_default();
            let window = self.window_of(target_id, deadline)?;
            let _ = self.send_no_wait(Some(&w), "Runtime.enable", codec::dict(vec![]));
            (w, window)
        } else {
            // `browser.py`'s `switch_target` names this command, so the frozen server's `cdp-rename` seam case renames it here too (`crate::seam`)
            let attached = self.call(None, &crate::seam::cdp_method("browser", "Target.attachToTarget"), codec::dict(vec![("targetId", Value::Str(target_id.into())), ("flatten", Value::Bool(true))]), deadline)?;
            let sid = attached.get("sessionId").and_then(Value::as_str).map(str::to_string).ok_or_else(|| CdpError::Refused("Chrome did not name the session it attached".into()))?;
            let tried = (|| {
                self.call(Some(&sid), "Page.enable", codec::dict(vec![]), deadline)?;
                self.call(Some(&sid), "Runtime.enable", codec::dict(vec![]), deadline)?;
                self.window_of(target_id, deadline)
            })();
            match tried {
                Ok(window) => (sid, window),
                Err(e) => {
                    let _ = self.call(None, "Target.detachFromTarget", codec::dict(vec![("sessionId", Value::Str(sid))]), Deadline::after(Duration::from_secs(5)));
                    return Err(e);
                }
            }
        };
        {
            let mut st = self.shared.lock();
            if !old.is_empty() && old != new {
                st.dead_sessions.push_back(old.clone());
                if st.dead_sessions.len() > DEAD_CAP {
                    st.dead_sessions.pop_front();
                }
            }
        }
        // A LIVE TAKE FOLLOWS HERE (`_note_switch`, P6-32 S5, P8-46): at the moment the page changed and BEFORE the old session is detached, so the observer may read the old page and raise a shield
        // before the first frame of the page being entered. A camera is never allowed to fail a switch: a panic in it is swallowed.
        if !old.is_empty() && old != new {
            let watch = self.shared.lock().switch_watch.clone();
            if let Some(w) = watch {
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| w.switched(self, &old, &new, target_id)));
            }
        }
        if !old.is_empty() && old != new {
            let _ = self.call(None, "Target.detachFromTarget", codec::dict(vec![("sessionId", Value::Str(old))]), Deadline::after(Duration::from_secs(5)));
        }
        {
            let mut emu = self.emulated();
            if emu.opening_window.is_none() {
                emu.opening_window = emu.window; // the first switch: what every step before it ran in
            }
            emu.window = Some(window);
        }
        {
            let mut st = self.shared.lock();
            st.popups.top = Some(target_id.to_string());
            st.popups.carry = None;
            // `_reset_page_state`: forget everything that described the page iris WAS driving
            st.worlds.clear();
            st.top_frames.clear();
            st.loaders.clear();
            st.frame_loader.clear();
            st.network_borrowed = false;
            st.network_noted = false;
            self.shared.nav_depth.store(0, std::sync::atomic::Ordering::SeqCst);
            if let Some(ev) = st.evidence.as_mut() {
                // THE CONSOLE IS ATTRIBUTED TO A TAB, NOT CLEARED: Chrome REPLAYS a tab's stored console into the session iris attaches the moment `Runtime.enable` runs, so
                // keep exactly the new session's events (the replay, and anything since); everything the former tab's session (or a browser-level event) left is dropped.
                ev.events.retain(|e| e.session.as_deref() == Some(new.as_str()));
                ev.dropped = 0;
            }
            // The session drives this tab itself now (it HOLDS a dialog it raises), so its watcher goes.
            if promote {
                st.tab_watch.remove(&new);
            }
        }
        if !promote {
            self.drop_tab_watchers(target_id);
        }
        self.ensure_tab_watchers();
        let _ = self.call(None, "Target.activateTarget", codec::dict(vec![("targetId", Value::Str(target_id.into()))]), Deadline::after(Duration::from_secs(5)));
        if let (true, Some(h)) = (promote, held) {
            // The tab's dialog is now THIS page's held dialog: the `dialog` verb answers it, and every page call is refused until it is (no round trip: the renderer is blocked on it).
            let mut st = self.shared.lock();
            st.popups.dialog_closed(target_id);
            st.dialog_total += 1;
            let seq = (1_u64 << 62) | st.dialog_total;
            if st.dialog_log.len() >= 50 {
                st.dialog_log.pop_front();
            }
            let message = st.page_text(&h.message);
            st.dialog_log.push_back(crate::actor::DialogRecord { seq, kind: h.kind.clone(), message: message.clone(), url: h.url.clone(), answered: None, own_navigation: false, at_ms: h.at_ms });
            st.pending_dialog = Some(PendingDialog { seq, session: Some(new.clone()), kind: h.kind, message });
        }
        Ok((Page { session: new, target_id: target_id.to_string() }, window))
    }

    /// `_cancel_download_nowait(guid)`: ask Chrome to cancel a download without waiting.
    pub fn cancel_download_nowait(&self, guid: &str) {
        let _ = self.send_no_wait(None, "Browser.cancelDownload", codec::dict(vec![("guid", Value::Str(guid.into()))]));
    }

    /// `allow_downloads(artifact_dir, download_dir, cap_bytes, total_cap, max_files)`: switch this browser from deny to SAVING downloads into `download_dir`, the session's opt-in.
    /// `Browser.setDownloadBehavior{allowAndName}`: Chrome writes each file NAMED BY ITS GUID into `download_dir` (a 0700 directory `iris_state::downloads::ensure_downloads_dir`
    /// made inside the session's artifact directory) and reports its progress, which the tracker caps. `true` when Chrome took it. A Chrome that refuses leaves the policy at `deny`
    /// and the tracker off: the caller closes the session rather than hand back one that claims it saves.
    pub fn allow_downloads(&self, artifact_dir: &str, download_dir: &str, cap_bytes: i64, total_cap: Option<i64>, max_files: Option<usize>, deadline: Deadline) -> bool {
        let params = codec::dict(vec![("behavior", Value::Str("allowAndName".into())), ("downloadPath", Value::Str(download_dir.into())), ("eventsEnabled", Value::Bool(true))]);
        if self.call(None, "Browser.setDownloadBehavior", params, deadline).is_err() {
            return false;
        }
        let mut st = self.shared.lock();
        let t = &mut st.downloads;
        t.dir = Some(download_dir.to_string());
        t.artifact_dir = Some(artifact_dir.to_string());
        t.cap = cap_bytes;
        if let Some(c) = total_cap {
            t.total_cap = c;
        }
        if let Some(n) = max_files {
            t.max_files = n;
        }
        t.on = true;
        true
    }

    /// `deny_downloads()`: refuse every download and report each one (P7-12). With no behaviour set a download is completely silent, no event and no file; `deny` with
    /// `eventsEnabled` raises `Browser.downloadWillBegin` and WRITES NO FILE. `true` when Chrome took it.
    pub fn deny_downloads(&self, deadline: Deadline) -> bool {
        let params = codec::dict(vec![("behavior", Value::Str("deny".into())), ("eventsEnabled", Value::Bool(true))]);
        self.call(None, "Browser.setDownloadBehavior", params, deadline).is_ok()
    }
}
