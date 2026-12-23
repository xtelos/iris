//! P8-46: the live take's FOLLOW of a tab switch, against the real browser, with the REAL `TapSwitch` (`live_pump.rs`) behind `Browser::set_switch_watch` and not a stand-in for it.
//!
//! Two facts. (1) THE ORDER (`tests.test_live_s5_review_real.TestTheFollowRunsBeforeTheOldTabIsDetached`): the follow writes `Page.stopScreencast` to the old page session and
//! `Page.startScreencast` to the new one BEFORE `Browser::switch_target` writes `Target.detachFromTarget` for the old session, so the stop reaches a live session (Chrome answers a stop
//! to a detached session with an error: `follow.retire_errors`). The order is read from the commands as they were written (`Browser::sent`, the browser launched with `trace_sent`).
//! (2) THE HOOK SEES THE SWITCH: `_check_page`'s net in the frozen tap (`now != tap.sid`, `iris/live_film.py`) catches a switch the frozen server's hook missed; in this server the hook is
//! called by `switch_target` itself, the only function that changes the page a session drives (`tabs.rs`), so the take's `sid` moves with it. This test follows one switch and reads
//! the take's session after (`TapShared::page_session`), the report's `follow.switches` and the `follow.failed` it leaves unset; `docs/gotchas/recorder-film.md` says why the net is
//! not ported.
//!
//! **Without a browser these tests FAIL and never skip** (`common::chrome`).

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use iris_cdp::{Browser, Deadline, DialogPolicy, LaunchOptions, Page};
use iris_proc::profile::ProfileDir;
use iris_ritual::live_pump::{LivePump, TapShared};
use iris_ritual::live_registry::Pump;
use iris_verdict::Value;

fn within(secs: u64) -> Deadline {
    Deadline::after(Duration::from_secs(secs))
}

struct Rig {
    // declaration order is drop order: the browser ends before its profile directory is removed
    browser: Arc<Browser>,
    page: Page,
    site: Fixture,
    _profile: ProfileDir,
}

impl Rig {
    fn new() -> Rig {
        let site = Fixture::start(|seen, _| match seen.path.as_str() {
            "/quiet" => Reply::html("<!doctype html><title>quiet tab</title><p>hello</p>"),
            _ => Reply::html("<!doctype html><title>opener</title><p>opener</p>"),
        });
        let profile = ProfileDir::create(&std::env::temp_dir()).expect("profile dir");
        let mut opts = LaunchOptions::new(chrome(), profile.path());
        opts.dialogs = DialogPolicy::Hold;
        opts.trace_sent = true;
        let browser = Browser::launch(&opts).unwrap_or_else(|e| panic!("launch: {e}"));
        let page = browser.attach_page(within(15)).unwrap_or_else(|e| panic!("attach: {e}"));
        browser.navigate(&page, &site.url("/"), within(20)).expect("navigate");
        assert!(browser.discover_targets(&page.target_id, within(5)), "Chrome took target discovery");
        browser.enable_tabs(&page.target_id);
        Rig { browser: Arc::new(browser), page, site, _profile: profile }
    }

    /// The opener opens a quiet tab; its target id, once the title says it loaded.
    fn open_quiet_tab(&self) -> String {
        assert!(self.browser.watch_tabs(true));
        self.browser.page_world_evaluate(&self.page.session, "window.open('/quiet', '_blank') ? 1 : 0", within(15)).expect("window.open returns once the popup is resumed");
        let target = until(10, || self.browser.popups(|t| t.entries.iter().find(|e| e.url.ends_with("/quiet") || e.url.is_empty()).map(|e| e.target.clone()))).expect("the tracker saw the popup");
        assert!(until(10, || self.title_of(&target).filter(|t| t == "quiet tab")).is_some(), "the popup loaded");
        self.browser.watch_tabs(false);
        let _ = &self.site;
        target
    }

    fn title_of(&self, target: &str) -> Option<String> {
        let info = self.browser.call(None, "Target.getTargetInfo", iris_cdp::codec::dict(vec![("targetId", iris_cdp::codec::Value::Str(target.into()))]), within(5)).ok()?;
        info.get("targetInfo").and_then(|i| i.get("title")).and_then(iris_cdp::codec::Value::as_str).map(str::to_string)
    }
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

fn int(v: &Value, key: &str) -> i64 {
    match v.get(key) {
        Some(Value::Int(n)) => *n,
        other => panic!("no int {key} in {v:?}: {other:?}"),
    }
}

/// F5 (review LOW-2), and the claim that the hook sees every switch a session makes: one tab switch, followed by the real `TapSwitch`.
#[test]
fn a_tab_switch_is_followed_with_the_stop_and_the_start_written_before_the_old_session_is_detached() {
    let _g = serial();
    let rig = Rig::new();
    let tab = rig.open_quiet_tab();
    let shared = Arc::new(TapShared::default());
    let mut pump = LivePump::start(&rig.browser, Arc::clone(&shared), &rig.page.session, None);
    let old = rig.page.session.clone();
    assert_eq!(shared.page_session(), old, "the take films the page the session drives");
    let from = rig.browser.sent().len();

    let (page, _window) = rig.browser.switch_target(&rig.page, &tab, within(15)).expect("switch");
    let new = page.session.clone();
    assert_ne!(new, old);

    // THE HOOK SAW THE SWITCH: the take now films the new page's session, with no call of the tap's own to find out
    assert_eq!(shared.page_session(), new, "the take followed the switch to the session the browser now drives");
    assert_eq!(shared.follow_failed(), None);

    // THE ORDER, as written
    let sent = rig.browser.sent().split_off(from);
    let at = |method: &str, session: &str| sent.iter().position(|m| m.contains(&format!("\"method\":\"{method}\"")) && m.contains(&format!("\"sessionId\":\"{session}\"")));
    let stop = at("Page.stopScreencast", &old).unwrap_or_else(|| panic!("the old tab's stop was never written: {sent:?}"));
    let start = at("Page.startScreencast", &new).unwrap_or_else(|| panic!("the new tab's start was never written: {sent:?}"));
    let detach = at("Target.detachFromTarget", &old).unwrap_or_else(|| panic!("the old session was never detached: {sent:?}"));
    assert!(stop < detach, "the old tab's stop was written AFTER its session was detached: {sent:?}");
    assert!(start < detach, "the new tab's screencast was restarted AFTER the old session was detached: {sent:?}");
    assert!(stop < start, "the old tab is stopped before the new one is started: {sent:?}");

    // Chrome's own account of the stop: an old session already detached answers it with an ERROR
    let report = pump.report(0);
    let follow = report.get("follow").expect("the report's follow block");
    assert_eq!(int(follow, "switches"), 1);
    assert_eq!(int(follow, "retire_answered"), 1, "Chrome answered the old tab's stop: {follow:?}");
    assert_eq!(int(follow, "retire_errors"), 0, "Chrome refused the old tab's stop: its session was already gone when the stop arrived: {follow:?}");
    assert_eq!(follow.get("failed"), Some(&Value::Null));

    pump.stop(Duration::from_millis(400));
    let _ = (&mut pump, &rig);
}
