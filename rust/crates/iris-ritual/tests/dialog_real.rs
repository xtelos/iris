//! P8-37: the `dialog` verb (`answer_dialog`) against a real Chrome. **Without a browser these tests FAIL and never skip** (`common::chrome`).

mod common;

use std::time::Duration;

use common::*;
use iris_cdp::{Browser, Deadline, DialogPolicy, LaunchOptions, Page};
use iris_proc::profile::ProfileDir;
use iris_ritual::act::acts::NoHooks;
use iris_ritual::act::dialogs::answer_dialog;
use iris_ritual::act::real::{ActState, RealDrive};
use iris_state::json;
use iris_verdict::Value;

fn within(secs: u64) -> Deadline {
    Deadline::after(Duration::from_secs(secs))
}

struct Rig {
    browser: Browser,
    page: Page,
    state: ActState,
    _profile: ProfileDir,
}

impl Rig {
    fn new(policy: DialogPolicy, body: &str) -> (Rig, Fixture) {
        let profile = ProfileDir::create(&std::env::temp_dir()).expect("profile dir");
        let mut opts = LaunchOptions::new(chrome(), profile.path());
        opts.dialogs = policy;
        let browser = Browser::launch(&opts).unwrap_or_else(|e| panic!("launch: {e}"));
        {
            let mut st = browser.emulated();
            st.window = Some((i64::from(opts.window.0), i64::from(opts.window.1)));
            st.dpr = Some(1.0);
        }
        let page = browser.attach_page(within(15)).unwrap_or_else(|e| panic!("attach: {e}"));
        let html = format!("<!doctype html><meta charset=utf-8><title>t</title>{body}");
        let site = Fixture::start(move |_, _| Reply::html(&html));
        browser.navigate(&page, &site.url("/"), within(20)).expect("navigate");
        browser.evidence_arm();
        (Rig { browser, page, state: ActState::default(), _profile: profile }, site)
    }

    fn answer(&mut self, value: &str, text: Option<&str>) -> Value {
        let mut d = RealDrive::new(&self.browser, &self.page, &mut self.state);
        answer_dialog(&mut d, &mut NoHooks, value, text, 5.0)
    }

    fn run(&self, expr: &str) {
        self.browser.page_world_evaluate(&self.page.session, expr, within(5)).expect("evaluate");
    }

    fn js(&self, expr: &str) -> Value {
        self.browser.page_world_evaluate(&self.page.session, &format!("JSON.stringify({expr})"), within(10)).map_or(Value::Null, |v| match v {
            Value::Str(s) => json::loads_probe(s.as_bytes()).expect("json"),
            other => other,
        })
    }

    /// Raise a dialog from a timer so the evaluate that asked returns, and wait until the browser holds it.
    fn raise(&self, call: &str) {
        self.run(&format!("setTimeout(function(){{ window.got = {call}; }}, 0)"));
        let end = std::time::Instant::now() + Duration::from_secs(5);
        while self.browser.pending_dialog().is_none() && std::time::Instant::now() < end {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(self.browser.pending_dialog().is_some(), "the page raised {call} and the held session kept it");
    }
}

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or_else(|| panic!("{key} is not text in {v:?}"))
}

#[test]
fn a_held_confirm_is_answered_by_the_verb_and_the_page_sees_that_answer() {
    let _g = serial();
    let (mut rig, _site) = Rig::new(DialogPolicy::Hold, "<p>x</p>");
    rig.raise("confirm('Delete everything?')");
    let res = answer_dialog_of(&mut rig, "accept", None);
    assert_eq!(text(&res, "state"), "acted", "{res:?}");
    assert_eq!(text(&res, "verb"), "dialog");
    assert_eq!(text(&res, "reason"), "accepted the confirm dialog ('Delete everything?')");
    let detail = res.get("detail").expect("detail");
    assert_eq!(detail.get("answered"), Some(&Value::Str("accept".into())));
    assert_eq!(rig.js("window.got"), Value::Bool(true), "the page's confirm returned true");
    assert!(rig.browser.pending_dialog().is_none());
    // the second confirm, dismissed
    rig.raise("confirm('Again?')");
    let res = answer_dialog_of(&mut rig, "dismiss", None);
    assert_eq!(text(&res, "state"), "acted", "{res:?}");
    assert_eq!(rig.js("window.got"), Value::Bool(false));
}

fn answer_dialog_of(rig: &mut Rig, value: &str, text: Option<&str>) -> Value {
    rig.answer(value, text)
}

#[test]
fn a_prompt_takes_the_text_and_a_confirm_says_it_ignored_it_and_never_echoes_it() {
    let _g = serial();
    let (mut rig, _site) = Rig::new(DialogPolicy::Hold, "<p>x</p>");
    rig.raise("prompt('Name?', 'dflt')");
    let res = answer_dialog_of(&mut rig, "accept", Some("hunter2-text"));
    assert_eq!(text(&res, "state"), "acted", "{res:?}");
    assert_eq!(rig.js("window.got"), Value::Str("hunter2-text".into()));
    assert!(!format!("{res:?}").contains("hunter2-text"), "the text a caller sent is never echoed: {res:?}");
    rig.raise("prompt('Name?')");
    let res = answer_dialog_of(&mut rig, "dismiss", Some("ignored"));
    assert!(text(&res, "reason").ends_with("(the text was ignored: a dismissed prompt answers null)"), "{res:?}");
    assert_eq!(rig.js("window.got"), Value::Null);
    rig.raise("confirm('ok?')");
    let res = answer_dialog_of(&mut rig, "accept", Some("zzz"));
    assert!(text(&res, "reason").ends_with("(the text was ignored: only a prompt takes text)"), "{res:?}");
}

#[test]
fn a_confirm_that_chains_into_another_leaves_the_second_held_and_the_step_names_it() {
    let _g = serial();
    let (mut rig, _site) = Rig::new(DialogPolicy::Hold, "<p>x</p>");
    rig.raise("(confirm('first?') && confirm('second?'))");
    let res = answer_dialog_of(&mut rig, "accept", None);
    assert_eq!(text(&res, "state"), "acted", "{res:?}");
    let held = rig.browser.pending_dialog().expect("the second dialog is held, not erased by the first answer");
    assert_eq!(held.message, "second?");
    assert!(res.get("dialog_open").is_some_and(|v| !matches!(v, Value::Null)), "the step says a dialog is open now: {res:?}");
    let res = answer_dialog_of(&mut rig, "dismiss", None);
    assert_eq!(text(&res, "state"), "acted", "{res:?}");
    assert_eq!(rig.js("window.got"), Value::Bool(false));
}

#[test]
fn nothing_open_a_bad_value_and_a_path_that_never_holds_are_each_their_own_answer_and_send_nothing() {
    let _g = serial();
    let (mut rig, _site) = Rig::new(DialogPolicy::Hold, "<p>x</p>");
    assert_eq!(text(&answer_dialog_of(&mut rig, "accept", None), "state"), "unverified:no-dialog");
    let bad = answer_dialog_of(&mut rig, "maybe", None);
    assert_eq!(text(&bad, "state"), "unverified:bad-value");
    assert_eq!(text(&bad, "reason"), "the dialog verb answers with `accept` or `dismiss` in `value`, got 'maybe'; nothing was sent");
    let (mut gone, _site2) = Rig::new(DialogPolicy::Dismiss, "<p>x</p>");
    let res = answer_dialog_of(&mut gone, "accept", None);
    assert_eq!(text(&res, "state"), "unverified:dialog-not-held", "{res:?}");
}
