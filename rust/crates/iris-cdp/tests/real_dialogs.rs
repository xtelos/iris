//! T-09 against the real `chrome-headless-shell` (P8-19): an open JavaScript dialog blocks every page-level call, so it is answered
//! from the event path, by the reader, not by whoever is waiting.

mod common;

use std::time::{Duration, Instant};

use common::{serial, within, Reply, Rig, Site};
use iris_cdp::codec::Value;
use iris_cdp::generated::page;
use iris_cdp::{CdpError, DialogPolicy};

/// While an `alert`, `confirm`, `prompt` or `beforeunload` is open `Runtime.evaluate`, `Page.captureScreenshot` and the rest hang to
/// their cap; only `Page.handleJavaScriptDialog` answers. The reader answers it the moment the opening event is parsed, so the
/// evaluate that RAISED the dialog is the call that returns: with nobody in a position to answer, it would wait out its deadline.
#[test]
fn t09_a_dialog_is_answered_from_the_event_path_so_the_blocked_call_returns() {
    let _g = serial();
    let rig = Rig::new();
    rig.go("about:blank");
    let started = Instant::now();
    // `confirm` blocks the renderer until the dialog is answered, and the answer is the reader's
    let got = rig.browser.page_world_evaluate(rig.s(), "confirm('sure?')", within(10)).expect("the evaluate that raised the dialog returns");
    assert_eq!(got, Value::Bool(false), "a dismissed confirm is false");
    assert!(started.elapsed() < Duration::from_secs(3), "answered at once, not after the call's cap: {:?}", started.elapsed());
    // the page-level calls that a held dialog would have blocked work straight away
    let shot_started = Instant::now();
    rig.browser.command(Some(rig.s()), &page::CaptureScreenshot { format: Some("png".into()), quality: None, clip: None, from_surface: None, capture_beyond_viewport: None, optimize_for_speed: None }, within(10)).expect("a screenshot after the dialog");
    assert!(shot_started.elapsed() < Duration::from_secs(3));
    // the dialog is recorded with the PAGE's text, escaped
    let (log, total) = rig.browser.dialog_log();
    assert_eq!(total, 1);
    assert_eq!((log[0].kind.as_str(), log[0].message.as_str(), log[0].answered), ("confirm", "sure?", Some(false)));
    assert!(rig.browser.pending_dialog().is_none());
}

/// An `alert` raised by the page's own script during load: a navigation of such a page used to be `unverified` after 30.3 s.
#[test]
fn t09_an_alert_on_load_does_not_stop_the_navigation() {
    let _g = serial();
    let site = Site::start(|_| Reply::html("<title>t</title><body>x<script>alert('hi \\u0001 there')</script></body>"));
    let rig = Rig::new();
    let started = Instant::now();
    rig.browser.navigate(&rig.page, &site.url("/"), within(15)).expect("navigate a page that alerts on load");
    assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
    let (log, _) = rig.browser.dialog_log();
    assert_eq!(log.len(), 1);
    assert_eq!(log[0].kind, "alert");
    assert!(log[0].message.contains("\\x01"), "the page's text is escaped, never raw: {:?}", log[0].message);
}

/// A `Hold` session never answers a `confirm` (somebody's "delete everything?"): the call that raised it fails `DialogOpen` AT ONCE
/// and does not wait out its deadline, the dialog is pending, and only an explicit answer clears it.
#[test]
fn t09_a_held_dialog_fails_the_blocked_call_at_once_and_waits_for_a_human_answer() {
    let _g = serial();
    let rig = Rig::with(DialogPolicy::Hold, |_| {});
    rig.go("about:blank");
    let started = Instant::now();
    let err = rig.browser.page_world_evaluate(rig.s(), "confirm('delete everything?')", within(20)).expect_err("held");
    assert!(matches!(&err, CdpError::DialogOpen { kind, .. } if kind == "confirm"), "{err}");
    assert!(started.elapsed() < Duration::from_secs(4), "not the call's 20 s deadline: {:?}", started.elapsed());
    let pending = rig.browser.pending_dialog().expect("pending");
    assert_eq!(pending.message, "delete everything?");
    // a page-level call while it is held fails at once, with no round trip
    let sent_before = rig.browser.sent().len();
    let again = rig.browser.page_world_evaluate(rig.s(), "1+1", within(5)).expect_err("held");
    assert_eq!(again.kind(), "cdp-dialog-open");
    assert_eq!(rig.browser.sent().len(), sent_before, "nothing was sent");
    rig.browser.answer_dialog(true, within(5)).expect("the human answers");
    assert!(rig.browser.pending_dialog().is_none());
    assert_eq!(rig.browser.page_world_evaluate(rig.s(), "1+1", within(5)).expect("works again"), Value::Int(2));
}

// ---- T-10 and T-11 (P8-30): the two dialog facts the frames row relies on ---------------------------------------------------------------

/// A page with unsaved work: a text field and a `beforeunload` handler. Chrome raises the dialog only for a page the user has touched
/// (sticky activation), so [`dirty`] makes a real click and a real key.
const EDITOR: &str = "<!doctype html><title>Editor</title><h1>Editor</h1><input id=f type=text aria-label=Notes style=\"width:200px;height:30px\">\
<script>onbeforeunload = function(e){ e.preventDefault(); e.returnValue = ''; };</script>";

fn dirty(rig: &Rig) {
    use iris_cdp::codec;
    let at = rig.browser.page_world_evaluate(rig.s(), "(function(){var r=document.getElementById('f').getBoundingClientRect();return [r.x+r.width/2, r.y+r.height/2].join(',')})()", within(5)).expect("the field's box");
    let Value::Str(at) = at else { panic!("{at:?}") };
    let xy: Vec<f64> = at.split(',').map(|n| n.parse().expect("a number")).collect();
    for kind in ["mousePressed", "mouseReleased"] {
        rig.browser.call(Some(rig.s()), "Input.dispatchMouseEvent", codec::dict(vec![("type", Value::Str(kind.into())), ("x", Value::Float(xy[0])), ("y", Value::Float(xy[1])), ("button", Value::Str("left".into())), ("clickCount", Value::Int(1))]), within(5)).expect("a real click");
    }
    for kind in ["keyDown", "keyUp"] {
        let mut d = vec![("type", Value::Str(kind.into())), ("key", Value::Str("a".into())), ("code", Value::Str("KeyA".into())), ("windowsVirtualKeyCode", Value::Int(65))];
        if kind == "keyDown" {
            d.push(("text", Value::Str("a".into())));
        }
        rig.browser.call(Some(rig.s()), "Input.dispatchKeyEvent", codec::dict(d), within(5)).expect("a real key");
    }
    assert_eq!(rig.browser.page_world_evaluate(rig.s(), "document.getElementById('f').value", within(5)).unwrap(), Value::Str("a".into()), "precondition: a real gesture and a real edit");
}

/// T-11, the handling: a `beforeunload` raised by a navigation iris itself started is ACCEPTED. A dismissed one cancels the navigation, and
/// `Browser::navigate` would then return on the old page as though it had left.
#[test]
fn t11_a_beforeunload_on_irises_own_navigation_is_accepted_so_the_page_really_leaves() {
    let _g = serial();
    let site = Site::start(|_| Reply::html(EDITOR));
    let rig = Rig::new();
    rig.go(&site.url("/"));
    dirty(&rig);
    rig.browser.navigate(&rig.page, "about:blank", within(15)).expect("iris's own navigation is not cancelled by the page's beforeunload");
    assert_eq!(rig.browser.page_world_evaluate(rig.s(), "location.href", within(5)).unwrap(), Value::Str("about:blank".into()), "the tab left the editor");
    let (log, _) = rig.browser.dialog_log();
    let ours: Vec<_> = log.iter().filter(|d| d.kind == "beforeunload").map(|d| (d.answered, d.own_navigation)).collect();
    assert_eq!(ours, vec![(Some(true), true)], "accepted, and recorded as iris's own: {log:?}");
}

/// T-11, the measurement that makes the handling REQUIRED: the same dialog, on a navigation iris did not mark as its own, is dismissed by a HELD browser (the frozen `hold` mode: a session
/// does not choose "leave" for its caller), and Chrome then answers `Page.navigate` with `net::ERR_ABORTED` and NO `loaderId` while the tab never leaves (the edit survives).
#[test]
fn t11_a_dismissed_beforeunload_cancels_the_navigation_with_err_aborted_and_no_loader_id() {
    use iris_cdp::generated::page as pg;
    let _g = serial();
    let site = Site::start(|_| Reply::html(EDITOR));
    let rig = Rig::with(DialogPolicy::Hold, |_| {});
    rig.go(&site.url("/"));
    dirty(&rig);
    // `command`, not `navigate`: `navigate` marks the navigation as iris's own, which is the handling this test is the control for
    let r = rig.browser.command(Some(rig.s()), &pg::Navigate { url: "about:blank".into(), referrer: None, transition_type: None, frame_id: None, referrer_policy: None }, within(15)).expect("Page.navigate answers");
    assert_eq!(r.error_text.as_deref(), Some("net::ERR_ABORTED"), "{r:?}");
    assert!(r.loader_id.is_none(), "a cancelled navigation has no loader: {r:?}");
    assert_eq!(rig.browser.page_world_evaluate(rig.s(), "document.getElementById('f').value", within(5)).unwrap(), Value::Str("a".into()), "the tab never left: the edit survived");
    let (log, _) = rig.browser.dialog_log();
    let theirs: Vec<_> = log.iter().filter(|d| d.kind == "beforeunload").map(|d| (d.answered, d.own_navigation)).collect();
    assert_eq!(theirs, vec![(Some(false), false)], "dismissed, and recorded as NOT iris's own: {log:?}");
}

/// The frozen `Browser._note_dialog` in `dismiss` mode (a one-shot, a take, a rehearsal): `accept = kind == "beforeunload" and (dialog_mode == "dismiss" or own_navigation)`, so a
/// `beforeunload` the PAGE raised is accepted as well, and the navigation that raised it commits (P8-44, found by a conformance case: a rehearsal click that sets `location.href` on a page
/// with a handler left its page in the Python and stayed on it in the port). The same raw navigation under `Hold` is the test above: dismissed, cancelled.
#[test]
fn a_dismiss_browser_accepts_a_beforeunload_the_page_raised_and_the_navigation_commits() {
    use iris_cdp::generated::page as pg;
    let _g = serial();
    let site = Site::start(|_| Reply::html(EDITOR));
    let rig = Rig::with(DialogPolicy::Dismiss, |_| {});
    rig.go(&site.url("/"));
    dirty(&rig);
    // `command`, not `navigate`: this navigation is NOT marked as iris's own, which is the page's navigating itself as far as the reader can tell
    let r = rig.browser.command(Some(rig.s()), &pg::Navigate { url: "about:blank".into(), referrer: None, transition_type: None, frame_id: None, referrer_policy: None }, within(15)).expect("Page.navigate answers");
    assert_eq!(r.error_text, None, "a navigation whose beforeunload was accepted is not cancelled: {r:?}");
    assert!(r.loader_id.is_some(), "and it has a loader: {r:?}");
    let started = Instant::now();
    loop {
        let at = rig.browser.page_world_evaluate(rig.s(), "location.href", within(5));
        if at.as_ref().is_ok_and(|v| *v == Value::Str("about:blank".into())) {
            break;
        }
        assert!(started.elapsed() < Duration::from_secs(10), "the tab never left the editor: {at:?}");
        std::thread::sleep(Duration::from_millis(50));
    }
    let (log, _) = rig.browser.dialog_log();
    let theirs: Vec<_> = log.iter().filter(|d| d.kind == "beforeunload").map(|d| (d.answered, d.own_navigation)).collect();
    assert_eq!(theirs, vec![(Some(true), false)], "accepted, and recorded as NOT iris's own: {log:?}");
}

/// T-10: headless Chrome answers a BACKGROUND tab's dialog by itself unless a Page-enabled session is attached when it fires. The same
/// page raises its confirm 3 s after load in two background tabs. One has a session with `Page` on from the start (`attach_target`):
/// the dialog is seen and, under `Hold`, held. The other has a session that never enabled `Page`: no event, nothing held, and the page's
/// own `confirm` already returned `false` without anyone asking.
#[test]
fn t10_a_background_tabs_dialog_is_seen_only_by_a_page_enabled_session() {
    use iris_cdp::generated::target;
    let _g = serial();
    let site = Site::start(|_| Reply::html("<!doctype html><title>bg</title><script>setTimeout(function(){ window.r = confirm('background?'); document.title = 'answered:' + window.r; }, 3000)</script>"));
    let rig = Rig::with(DialogPolicy::Hold, |_| {});
    rig.go("about:blank");
    let open_background = || -> String {
        let made = rig.browser.command(None, &target::CreateTarget { url: site.url("/"), left: None, top: None, width: None, height: None, window_state: None, browser_context_id: None, enable_begin_frame_control: None, new_window: None, background: Some(true), for_tab: None, hidden: None, focus: None }, within(10)).expect("a background tab");
        made.target_id
    };
    // 1. a session that never enabled Page: attach straight away, then wait the confirm out
    let blind_tab = open_background();
    let _blind = rig.browser.command(None, &target::AttachToTarget { target_id: blind_tab.clone(), flatten: Some(true) }, within(10)).expect("a bare session").session_id;
    // the tab's own title is the page's record of what its `confirm` returned (the browser-level target list says it, no page world is read). It is waited for, and not for a fixed
    // time: the confirm fires 3 s after a load that a busy machine can make slow
    let title = || {
        let listed = rig.browser.command(None, &target::GetTargets { filter: None }, within(10)).expect("the target list");
        listed.target_infos.iter().find(|t| t.target_id == blind_tab).map(|t| t.title.clone())
    };
    let started = Instant::now();
    while !title().is_some_and(|t| t.starts_with("answered:")) && started.elapsed() < Duration::from_secs(30) {
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(title().as_deref(), Some("answered:false"), "Chrome answered the confirm itself, unseen");
    assert!(rig.browser.pending_dialog().is_none(), "a session with no Page domain saw no dialog: {:?}", rig.browser.pending_dialog());
    assert_eq!(rig.browser.dialog_log().1, 0, "and none was logged");
    // 2. a Page-enabled session from the start: the dialog is seen and held
    let seen_tab = open_background();
    let page = rig.browser.attach_target(&seen_tab, within(10)).expect("a Page-enabled session");
    let started = Instant::now();
    let held = loop {
        if let Some(d) = rig.browser.pending_dialog() {
            break d;
        }
        assert!(started.elapsed() < Duration::from_secs(15), "the background tab's confirm was never seen: {:?}", rig.browser.dialog_log());
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!((held.kind.as_str(), held.message.as_str()), ("confirm", "background?"));
    assert_eq!(held.session.as_deref(), Some(page.session.as_str()), "it is that tab's session that holds it");
}
