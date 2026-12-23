//! P8-30 (T-23), against the real browser: `Accessibility.getFullAXTree` WITHOUT a `frameId` returns only the main frame, and a frame that never loaded
//! still answers when it is asked by id. The accessibility read the settle sampler and the readiness wait use harvests every frame by `frameId`, so a
//! control inside a same-origin frame is read, and a frame that did not load is NAMED (`unread`, `empty`) and never silently skipped nor read as clean.
//!
//! **Without a browser these tests FAIL and never skip** (`common::chrome`).

mod common;

use std::time::Duration;

use common::*;
use iris_cdp::{codec, Browser, Deadline, DialogPolicy, LaunchOptions, Page};
use iris_proc::profile::ProfileDir;
use iris_ritual::ax;
use iris_verdict::Value;

fn within(secs: u64) -> Deadline {
    Deadline::after(Duration::from_secs(secs))
}

struct Rig {
    browser: Browser,
    page: Page,
    _profile: ProfileDir,
}

impl Rig {
    fn new() -> Rig {
        let profile = ProfileDir::create(&std::env::temp_dir()).expect("profile dir");
        let mut opts = LaunchOptions::new(chrome(), profile.path());
        opts.dialogs = DialogPolicy::Dismiss;
        let browser = Browser::launch(&opts).unwrap_or_else(|e| panic!("launch: {e}"));
        let page = browser.attach_page(within(15)).unwrap_or_else(|e| panic!("attach: {e}"));
        Rig { browser, page, _profile: profile }
    }
}

/// The names a tree answer holds, in order.
fn names(tree: &Value) -> Vec<String> {
    let Some(Value::List(nodes)) = tree.get("nodes") else { panic!("no node list: {tree:?}") };
    nodes.iter().filter_map(|n| n.get("name").and_then(|v| v.get("value")).and_then(Value::as_str).map(str::to_string)).collect()
}

/// A top page with a button, a same-origin frame holding another button, a frame whose server refuses the connection (it never loads a document) and a
/// frame with no document at all.
const PAGE: &str = "<!doctype html><meta charset=utf-8><title>t</title><body><button>Top</button>\
<iframe src='/inner' style='width:200px;height:80px'></iframe>\
<iframe src='http://127.0.0.1:1/' style='width:200px;height:80px'></iframe>\
<iframe style='width:200px;height:80px'></iframe></body>";

const INNER: &str = "<!doctype html><meta charset=utf-8><title>i</title><body><button>Inner</button></body>";

fn open() -> (Rig, Fixture) {
    let site = Fixture::start(|seen, _| if seen.path.starts_with("/inner") { Reply::html(INNER) } else { Reply::html(PAGE) });
    let rig = Rig::new();
    rig.browser.navigate(&rig.page, &site.url("/"), within(20)).expect("navigate");
    (rig, site)
}

fn frame_ids(rig: &Rig) -> Vec<(String, String)> {
    let tree = rig.browser.call(Some(&rig.page.session), "Page.getFrameTree", codec::dict(vec![]), within(5)).expect("the frame tree");
    fn walk(node: &Value, out: &mut Vec<(String, String)>) {
        let frame = node.get("frame");
        out.push((frame.and_then(|f| f.get("id")).and_then(Value::as_str).unwrap_or("").to_string(), frame.and_then(|f| f.get("url")).and_then(Value::as_str).unwrap_or("").to_string()));
        if let Some(Value::List(kids)) = node.get("childFrames") {
            for k in kids {
                walk(k, out);
            }
        }
    }
    let mut out = Vec::new();
    walk(tree.get("frameTree").expect("a root"), &mut out);
    out
}

/// The browser's own behaviour, the premise of the whole port of the read: the default call sees the main frame ONLY.
#[test]
fn the_default_tree_read_holds_the_main_frame_and_nothing_inside_a_frame() {
    let _g = serial();
    let (rig, _site) = open();
    let tree = rig.browser.call(Some(&rig.page.session), "Accessibility.getFullAXTree", codec::dict(vec![]), within(10)).expect("the default read");
    let seen = names(&tree);
    assert!(seen.iter().any(|n| n == "Top"), "the main frame's button is there: {seen:?}");
    assert!(!seen.iter().any(|n| n == "Inner"), "a button inside a frame is NOT in the default read: {seen:?}");
}

/// The handling: one read harvests every frame by id, so the framed control is read and carries the frame it is in.
#[test]
fn the_read_harvests_every_frame_by_id_so_a_control_inside_a_frame_is_read() {
    let _g = serial();
    let (rig, _site) = open();
    let snap = ax::snapshot(&rig.browser, &rig.page, 10.0).expect("the snapshot");
    let by_name = |n: &str| snap.harvested.iter().filter(|h| h.name == n).collect::<Vec<_>>();
    assert_eq!(by_name("Top").len(), 1, "{snap:?}");
    let inner = by_name("Inner");
    assert_eq!(inner.len(), 1, "the framed button is harvested: {snap:?}");
    assert!(inner[0].frame.is_some(), "and says which frame it is in: {:?}", inner[0]);
    assert!(by_name("Top")[0].frame.is_none(), "the main frame's own control carries no frame");
    assert_eq!(snap.frames, Some(4), "the survey counts the main frame and the three frames: {snap:?}");
}

/// A frame that never loaded answers its read (so it is not an error that skips it): the frame the server refused is named `unread` with the reason, the
/// frame with no document is counted `empty`, and the page is NOT read as one with nothing hidden.
#[test]
fn a_frame_that_never_loaded_still_answers_and_is_named_never_skipped() {
    let _g = serial();
    let (rig, _site) = open();
    let frames = frame_ids(&rig);
    let refused = frames.iter().find(|(_, u)| u.starts_with("chrome-error://")).expect("the refused frame is in the tree with the error document's url");
    let blank = frames.iter().find(|(_, u)| u.starts_with("about:blank")).expect("the frame with no document is in the tree");
    for (id, url) in [refused, blank] {
        let tree = rig.browser.call(Some(&rig.page.session), "Accessibility.getFullAXTree", codec::dict(vec![("frameId", Value::Str(id.clone()))]), within(10)).unwrap_or_else(|e| panic!("a frame that never loaded ({url}) still answers its read: {e}"));
        assert!(matches!(tree.get("nodes"), Some(Value::List(_))), "{url}: {tree:?}");
    }
    let snap = ax::snapshot(&rig.browser, &rig.page, 10.0).expect("the snapshot");
    assert_eq!(snap.unread.len(), 1, "the refused frame is named: {snap:?}");
    assert!(snap.unread[0].starts_with("chrome-error://") && snap.unread[0].contains("did not load"), "{:?}", snap.unread);
    assert_eq!(snap.empty, 1, "the frame with no document is counted: {snap:?}");
}
