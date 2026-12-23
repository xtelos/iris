//! P8-30, against the real browser: THE SURVEY/CAPTURE RACE, closed (stricter than the frozen Python, which keeps it).
//!
//! The frame survey is taken just before a capture, so a frame that mounts BETWEEN the two is in the picture and not in the survey, and a page can
//! `pass` with a frame no survey judged (measured: one run in twelve under eight busy loops). `verify::capture_with` therefore surveys again AFTER the
//! capture and judges the capture with that survey ([`iris_ritual::frames::Survey::after_capture`]): a frame the first survey did not have, or could not
//! read, is judged by what the second shows, and a frame the capture held is never missed.
//!
//! The window is a few milliseconds wide, so no page can land in it by timing. `capture_with` takes a `between` closure that runs after the contrast
//! harvest and before the screenshot (production passes nothing), and these tests mount the frame THERE: every run lands in the window, on a quiet box
//! and a loaded one alike. Remove the second survey and every test below that mounts a frame fails, every time.
//!
//! **Without a browser these tests FAIL and never skip** (`common::chrome`).

mod common;

use std::time::Duration;

use common::*;
use iris_cdp::{Browser, Deadline, DialogPolicy, LaunchOptions, Page};
use iris_proc::profile::ProfileDir;
use iris_ritual::frames::{self, Status, Survey};
use iris_ritual::verify;
use iris_verdict::Value;

fn within(secs: u64) -> Deadline {
    Deadline::after(Duration::from_secs(secs))
}

struct Rig {
    browser: Browser,
    page: Page,
    _profile: ProfileDir,
    _site: Fixture,
}

const BODY: &str = "<!doctype html><meta charset=utf-8><title>race</title><body style=\"margin:0\"><h1>Dashboard</h1><p>Real content that renders every time.</p>";

impl Rig {
    /// A page on `/` (`body` after a heading) that also answers `/f` with a small same-origin document.
    fn open(body: &'static str) -> Rig {
        let site = Fixture::start(move |seen, _| {
            if seen.path.starts_with("/f") {
                Reply::html("<!doctype html><body style=\"background:#eee\"><p>a same-origin frame with some text in it</p></body>")
            } else {
                Reply::html(&format!("{BODY}{body}</body>"))
            }
        });
        let profile = ProfileDir::create(&std::env::temp_dir()).expect("profile dir");
        let mut opts = LaunchOptions::new(chrome(), profile.path());
        opts.dialogs = DialogPolicy::Dismiss;
        let browser = Browser::launch(&opts).unwrap_or_else(|e| panic!("launch: {e}"));
        let page = browser.attach_page(within(15)).unwrap_or_else(|e| panic!("attach: {e}"));
        browser.navigate(&page, &site.url("/"), within(20)).expect("navigate the race page");
        Rig { browser, page, _profile: profile, _site: site }
    }

    fn run(&self, script: &str) {
        self.browser.page_world_evaluate(&self.page.session, script, within(10)).unwrap_or_else(|e| panic!("the page would not run {script}: {e}"));
    }

    /// The survey as the verdict takes it: one before the capture, `between` run in the window, and the survey the capture leaves behind.
    fn capture(&self, between: &dyn Fn()) -> Survey {
        let mut survey = frames::survey(&self.browser, &self.page);
        assert!(survey.measured, "the first survey must be a survey: {:?}", survey.reason);
        let (png, ..) = verify::capture_with(&self.browser, &self.page, Some(&mut survey), between).unwrap_or_else(|e| panic!("capture: {e}"));
        assert!(png.is_some_and(|p| !p.is_empty()));
        survey
    }
}

/// An 85% frame, as the zero-ink test mounts it; `sandbox` makes it one iris cannot enter.
fn mount(rig: &Rig, sandbox: bool, id: &str) {
    let src = if sandbox { "f.srcdoc=\"<body style='background:#c00;color:#fff'><h1>inside a frame</h1></body>\";f.setAttribute('sandbox','');" } else { "f.src='/f';" };
    rig.run(&format!(
        "(function(){{var f=document.createElement('iframe');f.id='{id}';{src}f.style.cssText='position:fixed;left:0;top:120px;width:100vw;height:calc(100vh - 120px);border:0';document.body.appendChild(f);return 1}})()"
    ));
}

fn reading_of(sv: &Survey) -> Value {
    sv.reading()
}

fn flag(v: &Value, key: &str) -> bool {
    v.get(key) == Some(&Value::Bool(true))
}

fn count(v: &Value, key: &str) -> i64 {
    match v.get(key) {
        Some(Value::Int(n)) => *n,
        other => panic!("{key} is not an int: {other:?}"),
    }
}

#[test]
fn a_sandboxed_frame_that_mounts_between_the_survey_and_the_capture_is_surveyed_and_dominates() {
    let _g = serial();
    let rig = Rig::open("");
    let sv = rig.capture(&|| mount(&rig, true, "late"));
    let r = reading_of(&sv);
    assert_eq!(count(&r, "count"), 1, "the frame the capture held is in the survey it is judged with: {r:?}");
    assert_eq!(count(&r, "unread"), 1, "{r:?}");
    assert!(flag(&r, "dominates"), "an 85% unread frame dominates: {r:?}");
    assert_eq!(sv.frames[0].status, Status::Unread);
}

#[test]
fn a_same_origin_frame_that_mounts_in_the_window_is_unread_because_the_contrast_harvest_never_read_it() {
    // readable by the second survey, but no harvest around the capture saw its text: it is NOT a frame checked clean
    let _g = serial();
    let rig = Rig::open("");
    let sv = rig.capture(&|| mount(&rig, false, "late"));
    assert_eq!(sv.frames.len(), 1, "{:?}", sv.frames);
    let f = &sv.frames[0];
    assert_eq!(f.status, Status::Unread, "{f:?}");
    assert!(f.failed.iter().any(|(c, _)| c == "contrast"), "the read it missed is named: {f:?}");
    assert!(flag(&reading_of(&sv), "dominates"));
}

#[test]
fn a_same_origin_frame_the_survey_already_had_is_read_and_stays_read() {
    // the control: the stricter rule is for a frame that APPEARED, never for one both surveys saw and the harvests read
    let _g = serial();
    let rig = Rig::open("<iframe id=early src=\"/f\" style=\"width:600px;height:300px;border:0\"></iframe>");
    let sv = rig.capture(&|| {});
    assert_eq!(sv.frames.len(), 1, "{:?}", sv.frames);
    let f = &sv.frames[0];
    assert_eq!(f.status, Status::Read, "{f:?}");
    assert!(f.failed.is_empty(), "{f:?}");
    assert!(f.ok.iter().any(|c| c == "contrast"), "the harvests read it: {f:?}");
    assert!(!flag(&reading_of(&sv), "dominates"));
}

#[test]
fn an_unread_frame_that_goes_before_the_second_survey_still_counts_for_the_capture_that_held_it() {
    // the first survey saw an 85% sandboxed frame, the capture may have photographed it, and it is gone when the page is surveyed again: dropping it
    // would be a `pass` over a frame that was in the picture
    let _g = serial();
    let rig = Rig::open("<iframe id=gone sandbox srcdoc=\"&lt;p&gt;inside&lt;/p&gt;\" style=\"position:fixed;left:0;top:120px;width:100vw;height:calc(100vh - 120px);border:0\"></iframe>");
    let sv = rig.capture(&|| rig.run("document.getElementById('gone').remove()"));
    let r = reading_of(&sv);
    assert_eq!(count(&r, "unread"), 1, "{r:?}");
    assert!(flag(&r, "dominates"), "{r:?}");
}

#[test]
fn a_frame_that_grows_between_the_surveys_is_judged_at_the_size_the_second_shows() {
    // the second survey is the later and the nearer to the picture: a small unread frame that became 85% of the page dominates
    let _g = serial();
    let rig = Rig::open("<iframe id=grow sandbox srcdoc=\"&lt;p&gt;inside&lt;/p&gt;\" style=\"position:fixed;left:0;top:0;width:100px;height:50px;border:0\"></iframe>");
    let sv = rig.capture(&|| rig.run("var g=document.getElementById('grow');g.style.width='100vw';g.style.height='100vh';g.getBoundingClientRect()"));
    assert!(flag(&reading_of(&sv), "dominates"), "{:?}", reading_of(&sv));
}
