//! P8-37: the tab verbs and the step hooks over the whole ritual layer, in a real `chrome-headless-shell`: THE DONE-WHEN (a background tab's dialog is answered by iris, never by
//! Chrome on its own: held by the watcher, shown on the tab's row, and answered by the `dialog` verb after `switch`), and the refusals a held dialog and a tab that is not the
//! session's make. **Without a browser these tests FAIL and never skip** (`common::chrome`).

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use iris_cdp::codec::dict;
use iris_cdp::{Browser, Deadline, DialogPolicy, LaunchOptions, Page};
use iris_proc::profile::ProfileDir;
use iris_ritual::act::acts::{act, ActArgs};
use iris_ritual::act::dialogs::answer_dialog;
use iris_ritual::act::hooks::RealHooks;
use iris_ritual::act::real::{ActState, RealDrive};
use iris_ritual::live_pump::{LivePump, TapShared};
use iris_ritual::live_registry::Pump;
use iris_ritual::observe::{self, RefTable};
use iris_ritual::settle::RealClock;
use iris_ritual::tabs::{self, TabSession};
use iris_verdict::Value;

fn within(secs: u64) -> Deadline {
    Deadline::after(Duration::from_secs(secs))
}

fn site() -> Fixture {
    Fixture::start(|seen, _| match seen.path.as_str() {
        "/ask" => Reply::html("<!doctype html><title>pending</title><script>var r = confirm('delete everything?'); document.title = 'answered:' + r;</script>"),
        "/quiet" => Reply::html("<!doctype html><title>quiet</title><p>quiet</p>"),
        _ => Reply::html("<!doctype html><title>opener</title><button onclick=\"window.open('/ask')\">Ask</button> <button onclick=\"window.open('/quiet')\">Quiet</button> <button onclick=\"setTimeout(function(){window.got = confirm('on the opener?')},0)\">Raise</button>"),
    })
}

struct Sess {
    state: ActState,
    url: String,
    steps: Vec<(String, String)>,
}

impl TabSession for Sess {
    fn sid(&self) -> String {
        "sT".into()
    }
    fn set_url(&mut self, url: &str) {
        self.url = url.to_string();
    }
    fn retire_page(&mut self) {
        self.state.retire_page();
    }
    fn log_step(&mut self, name: &str, tab: &str) {
        self.steps.push((name.into(), tab.into()));
    }
}

struct Rig {
    browser: Arc<Browser>,
    page: Page,
    sess: Sess,
    refs: RefTable,
    env: std::collections::HashMap<String, String>,
    _site: Fixture,
    _profile: ProfileDir,
}

impl Rig {
    fn new(keep: bool) -> Rig {
        let profile = ProfileDir::create(&std::env::temp_dir()).expect("profile dir");
        let mut opts = LaunchOptions::new(chrome(), profile.path());
        opts.dialogs = DialogPolicy::Hold;
        let browser = Browser::launch(&opts).unwrap_or_else(|e| panic!("launch: {e}"));
        {
            let mut st = browser.emulated();
            st.window = Some((i64::from(opts.window.0), i64::from(opts.window.1)));
            st.dpr = Some(1.0);
        }
        let page = browser.attach_page(within(15)).unwrap_or_else(|e| panic!("attach: {e}"));
        assert!(browser.discover_targets(&page.target_id, within(5)));
        if keep {
            browser.enable_tabs(&page.target_id);
        }
        let site = site();
        browser.navigate(&page, &site.url("/"), within(20)).expect("navigate");
        browser.evidence_arm();
        let mut rig = Rig { browser: Arc::new(browser), page, sess: Sess { state: ActState::default(), url: site.url("/"), steps: vec![] }, refs: RefTable::default(), env: std::collections::HashMap::new(), _site: site, _profile: profile };
        rig.observe();
        rig
    }

    fn observe(&mut self) {
        self.refs = RefTable::default();
        observe::observe(&self.browser, &self.page, &mut self.refs, observe::DEFAULT_BUDGET, observe::TIMEOUT, 0.0, None, &RealClock::new());
    }

    fn click(&mut self, name: &str) -> Value {
        let token = self.refs.observed().iter().find(|r| r.role == "button" && r.name.trim() == name).unwrap_or_else(|| panic!("no button {name:?}")).token.clone();
        let mut hooks = RealHooks::new(&self.env);
        let mut d = RealDrive::new(&self.browser, &self.page, &mut self.sess.state);
        act(&mut d, &self.refs, &token, &ActArgs::new("click"), None, &mut hooks).expect("a step")
    }

    fn dialog(&mut self, value: &str) -> Value {
        let mut hooks = RealHooks::new(&self.env);
        let mut d = RealDrive::new(&self.browser, &self.page, &mut self.sess.state);
        answer_dialog(&mut d, &mut hooks, value, None, 5.0)
    }

    fn title_of(&self, target: &str) -> String {
        let info = self.browser.call(None, "Target.getTargetInfo", dict(vec![("targetId", Value::Str(target.into()))]), within(5)).expect("target info");
        info.get("targetInfo").and_then(|i| i.get("title")).and_then(Value::as_str).unwrap_or("").to_string()
    }

    fn tab_target(&self, tab: &str) -> String {
        self.browser.popups(|t| t.target_of(tab).map(str::to_string)).unwrap_or_else(|| panic!("no tab {tab}"))
    }
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or_else(|| panic!("no {k} in {v:?}"))
}

fn row<'a>(listing: &'a Value, id: &str) -> &'a Value {
    match listing.get("tabs") {
        Some(Value::List(rows)) => rows.iter().find(|r| r.get("id").and_then(Value::as_str) == Some(id)).unwrap_or_else(|| panic!("no row {id} in {listing:?}")),
        other => panic!("{other:?}"),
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

#[test]
fn done_when_a_background_tabs_dialog_is_held_listed_and_answered_by_the_dialog_verb_after_switch_never_by_chrome() {
    let _g = serial();
    let mut rig = Rig::new(true);
    let step = rig.click("Ask");
    let opened = match step.get("opened_pages") {
        Some(Value::List(l)) => l.clone(),
        other => panic!("{other:?}"),
    };
    assert_eq!(opened.len(), 1, "{step:?}");
    assert_eq!(s(&opened[0], "tab"), "t2");
    assert_eq!(s(&opened[0], "state"), "open", "the tab is kept");
    let target = rig.tab_target("t2");
    // THE TAB'S OWN SCRIPT ASKED. Chrome answers a background tab's dialog itself unless a session is attached when it fires; the title is what the page was told.
    let held = until(10, || {
        let l = tabs::listing(&rig.browser, &rig.page, "sT", &[]);
        (row(&l, "t2").get("dialog_type") == Some(&Value::Str("confirm".into()))).then_some(l)
    })
    .expect("the tab's row names the held confirm");
    assert_eq!(s(row(&held, "t2"), "dialog_message"), "delete everything?");
    std::thread::sleep(Duration::from_millis(700));
    assert_eq!(rig.title_of(&target), "pending", "Chrome did NOT answer it: the page is still blocked on the confirm");
    assert!(rig.browser.pending_dialog().is_none(), "it is not the page's dialog until the session drives the tab");
    // switch: the session now drives the tab and says it is BLOCKED, answering nothing
    let sw = tabs::switch(&rig.browser, &mut rig.page, &mut rig.sess, "t2", &[]);
    assert_eq!(s(&sw, "state"), "switched", "{sw:?}");
    assert!(s(&sw, "reason").contains("BLOCKED on a confirm dialog ('delete everything?') that iris answered nothing"), "{}", s(&sw, "reason"));
    assert_eq!(rig.sess.steps, vec![("tab-switch".to_string(), "t2".to_string())]);
    assert!(rig.browser.pending_dialog().is_some(), "the watcher's session was promoted: the held dialog is the page's now");
    // the dialog verb answers it
    let ans = rig.dialog("accept");
    assert_eq!(s(&ans, "state"), "acted", "{ans:?}");
    let told = until(10, || Some(rig.title_of(&target)).filter(|t| t.starts_with("answered:"))).expect("the page ran on after the answer");
    assert_eq!(told, "answered:true", "the page was told what IRIS answered");
}

#[test]
fn a_held_dialog_on_the_current_tab_refuses_a_switch_and_a_close_until_it_is_answered() {
    let _g = serial();
    let mut rig = Rig::new(true);
    rig.click("Quiet");
    let raised = rig.click("Raise");
    assert_eq!(s(&raised, "state"), "acted", "{raised:?}");
    until(5, || rig.browser.pending_dialog()).expect("the opener holds its confirm");
    let sw = tabs::switch(&rig.browser, &mut rig.page, &mut rig.sess, "t2", &[]);
    assert_eq!(s(&sw, "state"), "refused:dialog-open", "{sw:?}");
    assert!(s(&sw, "reason").contains("a confirm dialog is open on the current tab ('on the opener?')"), "{}", s(&sw, "reason"));
    let cl = tabs::close(&rig.browser, &mut rig.page, &mut rig.sess, Some("t2"), &[]);
    assert_eq!(s(&cl, "state"), "refused:dialog-open", "{cl:?}");
    assert_eq!(rig.dialog("dismiss").get("state").and_then(Value::as_str), Some("acted"));
    let sw = tabs::switch(&rig.browser, &mut rig.page, &mut rig.sess, "t2", &[]);
    assert_eq!(s(&sw, "state"), "switched", "answered, the switch goes through: {sw:?}");
    assert_eq!(s(&sw, "reason").contains("STILL LOADING"), false);
}

#[test]
fn a_session_that_keeps_no_tabs_refuses_every_tab_verb_by_name_and_closes_the_popup() {
    let _g = serial();
    let mut rig = Rig::new(false);
    let step = rig.click("Quiet");
    assert!(s(&step, "reason").contains("iris closed them, none was followed"), "{}", s(&step, "reason"));
    for out in [
        tabs::listing(&rig.browser, &rig.page, "sT", &[]),
        tabs::switch(&rig.browser, &mut rig.page, &mut rig.sess, "t2", &[]),
        tabs::close(&rig.browser, &mut rig.page, &mut rig.sess, None, &[]),
    ] {
        assert_eq!(s(&out, "state"), "refused:no-tabs", "{out:?}");
    }
    assert!(rig.sess.steps.is_empty(), "a refusal logs no step");
}

#[test]
fn a_tab_that_closes_itself_leaves_the_list_and_the_session_stays_on_its_page() {
    let _g = serial();
    let mut rig = Rig::new(true);
    rig.click("Quiet");
    let target = rig.tab_target("t2");
    rig.browser.call(None, "Target.closeTarget", dict(vec![("targetId", Value::Str(target))]), within(5)).expect("the page closes it behind iris's back");
    let l = until(10, || {
        let l = tabs::listing(&rig.browser, &rig.page, "sT", &[]);
        (s(&l, "reason") == "1 tab(s)").then_some(l)
    })
    .expect("the list drops a tab Chrome no longer has");
    assert_eq!(s(&l, "active"), "t1");
    let sw = tabs::switch(&rig.browser, &mut rig.page, &mut rig.sess, "t2", &[]);
    assert_eq!(s(&sw, "state"), "refused:no-such-tab", "{sw:?}");
}

/// P8-46 (the follow net of `_check_page`, `now != tap.sid`, is not ported): a live take is told of EVERY change of the page the session drives, because the only code that replaces a session's `Page` is
/// `tabs::switch_inner` (`*page = new_page`, after `Browser::switch_target`, where the browser's switch hook runs), and BOTH tab verbs that move the session end there: `iris tab switch`, and `iris tab close` of
/// the current tab (it leaves for the opener first). A take that films the popup follows to it, then follows back when the popup is closed, and Chrome answers each stop it asks of the session it leaves.
#[test]
fn a_live_take_follows_a_tab_switch_and_the_close_that_leaves_a_tab_because_both_go_through_the_switch_hook() {
    let _g = serial();
    let mut rig = Rig::new(true);
    rig.click("Quiet");
    let opener = rig.page.session.clone();
    let shared = Arc::new(TapShared::default());
    let mut pump = LivePump::start(&rig.browser, Arc::clone(&shared), &opener, None);
    assert_eq!(shared.page_session(), opener);

    let sw = tabs::switch(&rig.browser, &mut rig.page, &mut rig.sess, "t2", &[]);
    assert_eq!(s(&sw, "state"), "switched", "{sw:?}");
    let popup = rig.page.session.clone();
    assert_ne!(popup, opener);
    assert_eq!(shared.page_session(), popup, "the take followed `iris tab switch` to the session the verb left in `page`");

    let cl = tabs::close(&rig.browser, &mut rig.page, &mut rig.sess, None, &[]);
    assert_eq!(s(&cl, "state"), "tab-closed", "{cl:?}");
    assert_ne!(rig.page.session, popup, "closing the current tab moved the session");
    assert_eq!(shared.page_session(), rig.page.session, "the take followed `iris tab close` to the session the verb left in `page`");
    assert_eq!(shared.follow_failed(), None);

    let report = pump.report(0);
    let follow = report.get("follow").expect("the report's follow block");
    assert_eq!(follow.get("switches"), Some(&Value::Int(2)), "{follow:?}");
    assert_eq!(follow.get("retire_answered"), Some(&Value::Int(2)), "Chrome answered the stop of each session the take left: {follow:?}");
    assert_eq!(follow.get("retire_errors"), Some(&Value::Int(0)), "{follow:?}");
    pump.stop(Duration::from_millis(400));
}
