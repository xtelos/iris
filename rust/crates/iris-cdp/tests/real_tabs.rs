//! P8-37: tabs against the real `chrome-headless-shell` (T-10, T-25): the popup tracker on the event path, the background-tab dialog watcher, and `switch_target`.
//! **Without a browser these tests FAIL and never skip** (`common::chrome`).
//!
//! THE DONE-WHEN: a background tab's dialog is answered by iris, never by Chrome on its own. Chrome answers the dialog a background tab raises ITSELF (a confirm is `false`) unless a
//! session with the Page domain on is attached when it fires; the tab's own script records the answer it got in its title, so what it was told is read back from Chrome's target
//! list, and no test infers it.

mod common;

use std::time::{Duration, Instant};

use common::{serial, within, Reply, Rig, Site};
use iris_cdp::codec::{self, Value};
use iris_cdp::{Browser, DialogPolicy, Page, SwitchWatch};

/// The opener page, and the tab it opens: the tab asks `confirm` as its document loads and writes the answer it was given into its own title.
fn site() -> Site {
    Site::start(|path| match path {
        "/tab" => Reply::html("<!doctype html><title>pending</title><script>var r = confirm('delete everything?'); document.title = 'answered:' + r;</script>"),
        "/quiet" => Reply::html("<!doctype html><title>quiet tab</title><p>hello</p>"),
        _ => Reply::html("<!doctype html><title>opener</title><p>opener</p>"),
    })
}

fn title_of(rig: &Rig, target: &str) -> String {
    let info = rig.browser.call(None, "Target.getTargetInfo", codec::dict(vec![("targetId", Value::Str(target.into()))]), within(5)).expect("target info");
    info.get("targetInfo").and_then(|i| i.get("title")).and_then(Value::as_str).unwrap_or("").to_string()
}

fn until<T>(secs: u64, mut f: impl FnMut() -> Option<T>) -> Option<T> {
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        if let Some(v) = f() {
            return Some(v);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    None
}

/// A keep-tabs rig on the opener page, discovery on, and the page iris drives recorded as the first tab.
fn rig(site: &Site) -> Rig {
    let rig = Rig::with(DialogPolicy::Hold, |_| {});
    rig.go(&site.url("/"));
    assert!(rig.browser.discover_targets(&rig.page.target_id, within(5)), "Chrome took target discovery");
    rig.browser.enable_tabs(&rig.page.target_id);
    rig
}

fn open_tab(rig: &Rig, path: &str) -> String {
    rig.browser.page_world_evaluate(rig.s(), &format!("window.open('{path}', '_blank') ? 1 : 0"), within(15)).expect("window.open returns once the popup is resumed");
    until(10, || rig.browser.popups(|t| t.entries.iter().find(|e| e.url.ends_with(path) || e.url.is_empty()).map(|e| e.target.clone()))).expect("the tracker saw the popup")
}

#[test]
fn done_when_a_background_tab_dialog_is_held_by_iris_and_answered_by_the_dialog_verb_never_by_chrome() {
    let _g = serial();
    let site = site();
    let rig = rig(&site);
    assert!(rig.browser.watch_tabs(true), "auto-attach is on while a step reads the pipe");
    let tab = open_tab(&rig, "/tab");
    // the watcher session saw the dialog open: held, recorded, never answered
    let held = until(10, || rig.browser.popups(|t| t.dialog_of(&tab).filter(|d| d.answer == "held").cloned())).expect("a held dialog is recorded for the tab");
    assert_eq!((held.kind.as_str(), held.message.as_str()), ("confirm", "delete everything?"));
    assert!(!rig.browser.watch_tabs(false), "the watch goes off when the step is over");
    // CHROME DID NOT AUTO-ANSWER: had it, the tab's script would have run on and titled the page `answered:false`
    std::thread::sleep(Duration::from_millis(700));
    assert_eq!(title_of(&rig, &tab), "pending", "the tab is still blocked on the confirm: nobody answered it");
    assert!(rig.browser.pending_dialog().is_none(), "it is not the page's dialog until the session drives the tab");

    // switch_target promotes the watcher session that saw it, and the verb answers it
    let (page, _window) = rig.browser.switch_target(&rig.page, &tab, within(15)).expect("switch to the blocked tab");
    assert_eq!(page.target_id, tab);
    assert_eq!(page.session, held.session, "the watcher session is the only one that can answer: it is promoted, not replaced");
    let pending = rig.browser.pending_dialog().expect("the tab's dialog is now the page's held dialog");
    assert_eq!((pending.kind.as_str(), pending.message.as_str(), pending.session.as_deref()), ("confirm", "delete everything?", Some(page.session.as_str())));
    rig.browser.answer_dialog_with(true, None, within(5)).expect("the dialog verb answers it");
    let title = until(10, || Some(title_of(&rig, &tab)).filter(|t| t.starts_with("answered:"))).expect("the tab's script ran on");
    assert_eq!(title, "answered:true", "the tab was told what IRIS answered (accept), not what Chrome would have said on its own (false)");
    assert!(rig.browser.pending_dialog().is_none());
}

/// The control that gives the test above its meaning: with no watcher attached, Chrome answers the background tab's dialog by itself.
#[test]
fn control_without_the_watch_chrome_answers_the_background_tabs_dialog_itself() {
    let _g = serial();
    let site = site();
    let rig = rig(&site);
    let tab = open_tab(&rig, "/tab");
    let title = until(10, || Some(title_of(&rig, &tab)).filter(|t| t.starts_with("answered:"))).expect("the tab's script ran on by itself");
    assert_eq!(title, "answered:false", "headless Chrome dismissed a confirm nobody was watching for");
    assert!(rig.browser.popups(|t| t.dialog_of(&tab).is_none()), "and iris never saw it: the unwatched case is the residual the docs name");
}

#[test]
fn the_watch_is_off_between_steps_and_a_quiet_popup_is_resumed_and_loads() {
    let _g = serial();
    let site = site();
    let rig = rig(&site);
    assert!(!rig.browser.tab_watching());
    assert!(rig.browser.watch_tabs(true) && rig.browser.tab_watching());
    let tab = open_tab(&rig, "/quiet");
    let title = until(10, || Some(title_of(&rig, &tab)).filter(|t| t == "quiet tab")).expect("a paused popup is resumed, so it loads");
    assert_eq!(title, "quiet tab");
    assert!(!rig.browser.watch_tabs(false) && !rig.browser.tab_watching());
    assert!(rig.browser.popups(|t| t.dialogs.is_empty()), "a tab that asked nothing has no dialog on record");
    // the popup was opened by the page: nested under no one, counted once
    assert_eq!(rig.browser.popups(|t| t.seq), 1);
}

#[test]
fn switching_to_a_quiet_tab_resets_what_described_the_old_page_and_drops_its_events() {
    let _g = serial();
    let site = site();
    let rig = rig(&site);
    rig.browser.evidence_arm();
    assert!(rig.browser.watch_tabs(true));
    let tab = open_tab(&rig, "/quiet");
    assert!(until(10, || Some(title_of(&rig, &tab)).filter(|t| t == "quiet tab")).is_some());
    rig.browser.watch_tabs(false);
    // make the tracker's decision the collector makes: a popup whose url iris would open is a TAB
    assert!(rig.browser.popups(|t| t.keeps(&tab)), "a web url is kept as a tab");
    let (page, window) = rig.browser.switch_target(&rig.page, &tab, within(15)).expect("switch");
    assert_ne!(page.session, rig.page.session);
    assert!(window.0 > 0 && window.1 > 0);
    assert_eq!(rig.browser.emulated().window, Some(window), "the session's window is the tab's own");
    assert_eq!(rig.browser.popups(|t| t.top.clone()).as_deref(), Some(tab.as_str()), "the popup tracker's top is the new page");
    // the tab is a page iris drives now: its world answers
    let title = rig.browser.page_world_evaluate(&page.session, "document.title", within(10)).expect("evaluate in the switched tab");
    assert_eq!(title, Value::Str("quiet tab".into()));
    // the former tab is still open, and is now a background tab with a watcher of its own
    let former = rig.page.target_id.clone();
    assert!(until(5, || rig.browser.tab_watchers().iter().any(|(_, t)| *t == former).then_some(())).is_some(), "the tab just left gets a watcher");
    // events of the detached session are the old tab's: the old session is remembered as dead
    assert!(rig.browser.evidence().0.iter().all(|e| e.session.as_deref() == Some(page.session.as_str())), "the evidence kept is the new session's only");
}

#[test]
fn a_tab_that_cannot_be_attached_leaves_the_session_where_it_was() {
    let _g = serial();
    let site = site();
    let rig = rig(&site);
    let err = rig.browser.switch_target(&rig.page, "no-such-target", within(5)).expect_err("a target Chrome does not have");
    assert!(!err.to_string().is_empty());
    // nothing moved: the page still answers in its own session
    let t = rig.browser.page_world_evaluate(&rig.page.session, "document.title", within(5)).expect("the old page is still driven");
    assert_eq!(t, Value::Str("opener".into()));
    assert_eq!(rig.browser.popups(|t| t.top.clone()).as_deref(), Some(rig.page.target_id.as_str()));
    let _: &Page = &rig.page;
}

// ---- P8-46: `Browser::nav_entry` and the order of a live take's follow (`tests/test_live_s5_review_real.py`, TestTheNavigationEntryIsTheIdentityOfADocumentInHistory and TestTheFollowRunsBeforeTheOldTabIsDetached) ----

/// A typed page, a page a link goes to, and a quiet tab.
fn history_site() -> Site {
    Site::start(|path| match path {
        "/typed" => Reply::html("<!doctype html><title>typed</title><a href=\"/docs\">Go docs</a><script>console.log('typed-loaded')</script>"),
        "/docs" => Reply::html("<!doctype html><title>docs</title><p>docs</p>"),
        _ => Reply::html("<!doctype html><title>opener</title><p>opener</p>"),
    })
}

/// The loader id of the top document, read from Chrome: a history restore and a reload each make a NEW one (the premise of reading the entry).
fn loader_of(rig: &Rig) -> String {
    let tree = rig.browser.call(Some(rig.s()), "Page.getFrameTree", codec::dict(vec![]), within(5)).expect("frame tree");
    tree.get("frameTree").and_then(|t| t.get("frame")).and_then(|f| f.get("loaderId")).and_then(Value::as_str).expect("a loader id").to_string()
}

/// What Chrome answered a navigation history question with, as the caller sees it.
fn entry_of(rig: &Rig) -> i64 {
    rig.browser.nav_entry(rig.s(), Duration::from_secs(5)).expect("the entry of the page on the session")
}

/// N1: the entry is the identity of a document in history. A history restore (`history.back()`) is the SAME entry in a NEW document (a new loader id), and a fresh navigation is a NEW entry.
#[test]
fn nav_entry_a_history_restore_is_the_same_entry_in_a_new_document_and_a_fresh_navigation_is_a_new_entry() {
    let _g = serial();
    let site = history_site();
    let rig = Rig::new();
    rig.go(&site.url("/typed"));
    let (typed_entry, typed_loader) = (entry_of(&rig), loader_of(&rig));
    rig.go(&site.url("/docs"));
    let other = entry_of(&rig);
    assert_ne!(other, typed_entry, "a fresh navigation must be a new entry");
    rig.browser.page_world_evaluate(rig.s(), "history.back()", within(5)).expect("history.back()");
    assert!(until(10, || (rig.browser.page_world_evaluate(rig.s(), "document.title", within(5)).ok() == Some(Value::Str("typed".into()))).then_some(())).is_some(), "the typed page is back");
    assert_eq!(entry_of(&rig), typed_entry, "history back must land on the entry the typed page had");
    assert_ne!(loader_of(&rig), typed_loader, "the premise of reading the ENTRY: a restored document has a new loader id");
}

/// A reload is the same entry in a new document.
#[test]
fn nav_entry_a_reload_keeps_its_entry_in_a_new_document() {
    let _g = serial();
    let site = history_site();
    let rig = Rig::new();
    rig.go(&site.url("/typed"));
    let (entry, loader) = (entry_of(&rig), loader_of(&rig));
    rig.browser.call(Some(rig.s()), "Page.reload", codec::dict(vec![]), within(5)).expect("reload");
    assert!(until(10, || (loader_of(&rig) != loader).then_some(())).is_some(), "the reload made a new document");
    assert_eq!(entry_of(&rig), entry, "a reload keeps its entry");
}

/// A read that cannot be made is `None`, and within the time it was given: a session Chrome does not have, a held dialog (refused at once, nothing sent) and a time that is already spent.
#[test]
fn nav_entry_an_unreadable_session_is_none_within_the_timeout() {
    let _g = serial();
    let site = history_site();
    let rig = Rig::with(DialogPolicy::Hold, |_| {});
    rig.go(&site.url("/typed"));
    let began = Instant::now();
    assert_eq!(rig.browser.nav_entry("not-a-session", Duration::from_secs(1)), None);
    assert!(began.elapsed() < Duration::from_secs(3), "{:?}", began.elapsed());
    // the timeout is the read's own: a browser that never replies is given up on after the time the caller gave, none included. It is asked of a silent STAND-IN and not of the live page,
    // because a spent time does not mean "send nothing": the message is still written and a reply already in hand is still read, so a live browser's answer races the look
    let silent = Browser::open_pipe(std::path::Path::new("/bin/sh"), vec!["-c".into(), "exec sleep 60".into()], DialogPolicy::Dismiss, false).expect("spawn the stand-in");
    // the two bounds exclude each other: no fixed deadline of the read's own is both under `LONG` and at least `LONG`
    const LONG: Duration = Duration::from_secs(4);
    for wait in [Duration::ZERO, LONG] {
        let began = Instant::now();
        assert_eq!(silent.nav_entry("any-session", wait), None, "{wait:?}");
        let took = began.elapsed();
        assert_eq!(took >= LONG, wait == LONG, "the read was given {wait:?} and took {took:?}");
    }
    assert!(rig.browser.nav_entry(rig.s(), Duration::from_secs(5)).is_some(), "the same session answers when it is given time");
    // a held dialog blocks the page: the read is refused at once and nothing is sent
    let err = rig.browser.page_world_evaluate(rig.s(), "confirm('delete everything?')", within(20)).expect_err("held");
    assert_eq!(err.kind(), "cdp-dialog-open");
    let sent = rig.browser.sent().len();
    let began = Instant::now();
    assert_eq!(rig.browser.nav_entry(rig.s(), Duration::from_secs(5)), None, "a dialog-blocked renderer cannot be read");
    assert!(began.elapsed() < Duration::from_secs(2), "refused at once, not after the timeout: {:?}", began.elapsed());
    assert_eq!(rig.browser.sent().len(), sent, "nothing was sent to a page that holds a dialog");
}

/// The read is ONE command to the session, and it disturbs nothing an ordinary reader keeps: the page's own console line (raised just before the read) is still in the evidence after it,
/// in order. (This server keeps no deferral queue to replay, D-17: the frozen test's `defer_state` counters are the Python reader's, and the Rust reader's own log is what a read must not consume.)
#[test]
fn nav_entry_read_sends_one_command_and_leaves_the_pages_own_events_for_the_ordinary_reader() {
    let _g = serial();
    let site = history_site();
    let rig = Rig::new();
    rig.go(&site.url("/typed"));
    rig.browser.evidence_arm();
    rig.browser.page_world_evaluate(rig.s(), "console.log('n1-marker')", within(5)).expect("a console line");
    assert!(until(5, || rig.browser.evidence().0.iter().any(|e| e.method == "Runtime.consoleAPICalled").then_some(())).is_some(), "the page's console line is in the evidence");
    let (before, _) = rig.browser.evidence();
    let from = rig.browser.sent().len();
    assert!(rig.browser.nav_entry(rig.s(), Duration::from_secs(5)).is_some());
    let sent = rig.browser.sent().split_off(from);
    assert_eq!(sent.len(), 1, "the read is one message: {sent:?}");
    assert!(sent[0].contains("\"method\":\"Page.getNavigationHistory\"") && sent[0].contains(&format!("\"sessionId\":\"{}\"", rig.s())), "{sent:?}");
    let (after, dropped) = rig.browser.evidence();
    assert_eq!(dropped, 0);
    assert!(after.len() >= before.len(), "the read did not take the evidence away: {} before, {} after", before.len(), after.len());
    assert!(
        before.iter().zip(after.iter()).all(|(b, a)| b.method == a.method && b.session == a.session),
        "the events the reader kept are the same events in the same order after the read"
    );
}

/// A live take's follow, as the browser's switch hook sees it: it sends `Page.stopScreencast` to the old session and `Page.startScreencast` to the new one (what `iris-ritual`'s `TapSwitch` does).
struct Follow {
    stopped: std::sync::Mutex<Option<bool>>,
    started: std::sync::Mutex<Option<bool>>,
}

impl SwitchWatch for Follow {
    fn switched(&self, b: &Browser, old: &str, new: &str, _target_id: &str) {
        let stop = b.call(Some(old), "Page.stopScreencast", codec::dict(vec![]), within(5)).is_ok();
        *self.stopped.lock().unwrap() = Some(stop);
        let params = codec::dict(vec![("format", Value::Str("jpeg".into())), ("quality", Value::Int(80)), ("everyNthFrame", Value::Int(1))]);
        *self.started.lock().unwrap() = Some(b.call(Some(new), "Page.startScreencast", params, within(5)).is_ok());
    }
}

/// F5 (review LOW-2): the follow stops the old tab and starts the new one BEFORE the old session is detached, so the stop reaches a live session (an old session already detached answers the stop with
/// an ERROR). The order is read from the commands as they were WRITTEN (`sent()`), and Chrome's answer to the stop is read from the hook's own call.
#[test]
fn the_follow_hook_runs_before_the_old_session_is_detached_so_the_stop_and_start_are_written_first() {
    let _g = serial();
    let site = site();
    let rig = rig(&site);
    let tab = {
        assert!(rig.browser.watch_tabs(true));
        let tab = open_tab(&rig, "/quiet");
        assert!(until(10, || Some(title_of(&rig, &tab)).filter(|t| t == "quiet tab")).is_some());
        rig.browser.watch_tabs(false);
        tab
    };
    let follow = std::sync::Arc::new(Follow { stopped: std::sync::Mutex::new(None), started: std::sync::Mutex::new(None) });
    let watch: std::sync::Arc<dyn SwitchWatch> = follow.clone();
    rig.browser.set_switch_watch(Some(watch));
    let from = rig.browser.sent().len();
    let (page, _window) = rig.browser.switch_target(&rig.page, &tab, within(15)).expect("switch");
    assert_ne!(page.session, rig.page.session);
    let (old, new) = (rig.page.session.clone(), page.session.clone());
    let sent = rig.browser.sent().split_off(from);
    let at = |method: &str, session: &str| sent.iter().position(|m| m.contains(&format!("\"method\":\"{method}\"")) && m.contains(&format!("\"sessionId\":\"{session}\"")));
    let stop = at("Page.stopScreencast", &old).unwrap_or_else(|| panic!("the old tab's stop was never written: {sent:?}"));
    let start = at("Page.startScreencast", &new).unwrap_or_else(|| panic!("the new tab's start was never written: {sent:?}"));
    let detach = at("Target.detachFromTarget", &old).unwrap_or_else(|| panic!("the old session was never detached: {sent:?}"));
    assert!(stop < detach, "the old tab's stop was written AFTER its session was detached: {sent:?}");
    assert!(start < detach, "the new tab's screencast was restarted AFTER the old session was detached: {sent:?}");
    assert!(stop < start, "the old tab is stopped before the new one is started: {sent:?}");
    assert_eq!(*follow.stopped.lock().unwrap(), Some(true), "Chrome refused the old tab's stop: its session was already gone when the stop arrived");
    assert_eq!(*follow.started.lock().unwrap(), Some(true), "Chrome refused the new tab's start");
    rig.browser.set_switch_watch(None);
}
