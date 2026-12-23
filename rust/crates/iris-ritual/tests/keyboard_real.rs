//! P8-36, against the real browser: the keyboard walk (`iris_ritual::keyboard`, `iris/keyboard.py`) on pages built to move a reading.
//!
//! * **A full cycle counts, and the walk PUTS THE PAGE BACK.** Focus goes back to the element that held it (a field the page autofocused), every scroller goes back, the one element
//!   iris adds (the anchor span) is gone, iris's own state in its isolated world is deleted, and no key is left down.
//! * **A walk that did not finish has NO count, never a zero:** the press cap, a focus trap (a control that swallows Tab), the element walk's own limit (`truncated`, nothing pressed), a
//!   dialog a focus handler opens, and focus entering a frame iris cannot read. `focused` is then a lower bound, `clean` is false, and the page is put back all the same.
//! * **What Tab skips is counted apart** (`tabindex=-1`, `never_focused_by`) and what Tab cannot reach at all is its own list (`pointer_only`).
//! * **A same-origin frame is walked** (its controls count and its document is put back); **an earlier step's key is freed before anything is pressed** and said (`released_stuck`).
//!
//! **Without a browser these tests FAIL and never skip** (`common::chrome`).

mod common;

use std::time::Duration;

use common::*;
use iris_cdp::{Browser, Deadline, DialogPolicy, LaunchOptions, Page};
use iris_proc::profile::ProfileDir;
use iris_ritual::act::input::parse_key;
use iris_ritual::act::real::ActState;
use iris_ritual::keyboard::{self, Options};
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
    fn new() -> Rig {
        let profile = ProfileDir::create(&std::env::temp_dir()).expect("profile dir");
        let mut opts = LaunchOptions::new(chrome(), profile.path());
        opts.dialogs = DialogPolicy::Dismiss;
        let browser = Browser::launch(&opts).unwrap_or_else(|e| panic!("launch: {e}"));
        let page = browser.attach_page(within(15)).unwrap_or_else(|e| panic!("attach: {e}"));
        Rig { browser, page, state: ActState::default(), _profile: profile }
    }

    fn open_html(&mut self, html: String) -> Fixture {
        let site = Fixture::start(move |_, _| Reply::html(&html));
        self.browser.navigate(&self.page, &site.url("/"), within(20)).expect("navigate");
        site
    }

    fn open(&mut self, body: &str) -> Fixture {
        self.open_html(format!("<!doctype html><meta charset=utf-8><title>kbd</title><style>html{{scroll-behavior:auto}}body{{margin:0;font:16px sans-serif}}button,a,input{{font:inherit}}</style>{body}"))
    }

    fn js(&self, expr: &str) -> Value {
        match self.browser.page_world_evaluate(&self.page.session, &format!("JSON.stringify({expr})"), within(10)).expect("evaluate") {
            Value::Str(s) => json::loads_probe(s.as_bytes()).expect("json"),
            other => other,
        }
    }

    fn read(&mut self, opts: &Options) -> Value {
        keyboard::read(&self.browser, &self.page, &mut self.state, opts)
    }
}

fn field<'a>(v: &'a Value, key: &str) -> &'a Value {
    v.get(key).unwrap_or_else(|| panic!("no {key} in {v:?}"))
}

fn int(v: &Value, key: &str) -> i64 {
    match field(v, key) {
        Value::Int(n) => *n,
        other => panic!("{key} is not an int: {other:?}"),
    }
}

fn boolean(v: &Value, key: &str) -> bool {
    match field(v, key) {
        Value::Bool(b) => *b,
        other => panic!("{key} is not a bool: {other:?}"),
    }
}

fn word<'a>(v: &'a Value, key: &str) -> &'a str {
    field(v, key).as_str().unwrap_or_else(|| panic!("{key} is not text in {v:?}"))
}

/// What a walk may not leave behind, read from the page after it: focus where it was, the scroll where it was, no anchor, no iris state in the page's own world.
struct Snapshot {
    active: String,
    scroll: f64,
    first_child_kept: bool,
    anchors: i64,
}

fn snapshot(rig: &Rig) -> Snapshot {
    let v = rig.js("{active: document.activeElement ? (document.activeElement.id || document.activeElement.tagName) : null, scroll: window.scrollY, first_child_kept: document.body.firstChild === window.__first, anchors: document.querySelectorAll('span[tabindex]').length}");
    Snapshot {
        active: word(&v, "active").to_string(),
        scroll: match field(&v, "scroll") {
            Value::Int(n) => *n as f64,
            Value::Float(f) => *f,
            other => panic!("{other:?}"),
        },
        first_child_kept: boolean(&v, "first_child_kept"),
        anchors: int(&v, "anchors"),
    }
}

const TALL: &str = "<input id=f><div style=\"height:2500px\">spacer</div><button id=b1>one</button><button id=b2>two</button><button id=b3>three</button>";

/// The page is put back: the same focus, the same scroll position, the body's first child is the one it had, and no anchor span is left.
fn assert_put_back(rig: &Rig, before: &Snapshot, what: &str) {
    let after = snapshot(rig);
    assert_eq!(after.active, before.active, "{what}: focus is back where it was");
    assert!((after.scroll - before.scroll).abs() < 0.5, "{what}: the scroll is back ({} then {})", before.scroll, after.scroll);
    assert!(after.first_child_kept, "{what}: the body's first child is the one the page had");
    assert_eq!(after.anchors, 0, "{what}: no anchor is left");
    assert!(rig.state.held.is_none(), "{what}: no key is left down");
}

/// A reading that did not finish: `measured` (the page was walked), never a count, never clean, `focused` a lower bound.
fn assert_unfinished(r: &Value, stopped: &str) {
    assert!(boolean(r, "measured"), "the page was walked: {r:?}");
    assert!(!boolean(r, "finished"), "{r:?}");
    assert_eq!(word(r, "stopped"), stopped, "{r:?}");
    assert_eq!(field(r, "never_focused_count"), &Value::Null, "an unfinished walk has NO count, never a zero: {r:?}");
    assert_eq!(field(r, "never_focused_by"), &Value::Null, "{r:?}");
    assert_eq!(field(r, "dropped"), &Value::Null, "{r:?}");
    assert_eq!(field(r, "never_focused"), &Value::List(Vec::new()), "{r:?}");
    assert!(!boolean(r, "clean"), "{r:?}");
    assert!(boolean(r, "restored"), "{r:?}");
}

#[test]
fn a_full_cycle_reads_every_control_and_puts_the_page_back() {
    let _serial = serial();
    let mut rig = Rig::new();
    let _site = rig.open(TALL);
    // the page's own state: a field that holds focus, a scrolled document, and a marker on the body's first child
    rig.js("(window.__first = document.body.firstChild, document.getElementById('f').focus(), window.scrollTo(0, 120), 1)");
    let before = snapshot(&rig);
    assert_eq!(before.active, "f", "the fixture holds focus in the field");
    assert!(before.scroll > 100.0, "and is scrolled: {}", before.scroll);
    let r = rig.read(&Options::default());
    assert!(boolean(&r, "measured") && boolean(&r, "finished"), "{r:?}");
    assert_eq!(word(&r, "stopped"), "cycle");
    assert_eq!(int(&r, "candidates"), 4, "{r:?}");
    assert_eq!(int(&r, "focused"), 4, "{r:?}");
    assert_eq!(field(&r, "never_focused_count"), &Value::Int(0), "{r:?}");
    assert_eq!(field(&r, "dropped"), &Value::Int(0));
    assert!(boolean(&r, "clean") && boolean(&r, "restored"), "{r:?}");
    assert!(int(&r, "presses") >= 5, "four controls and the press that comes round: {r:?}");
    assert_eq!(field(&r, "traps").get("focus_trap"), Some(&Value::Bool(false)));
    assert_eq!(field(&r, "released_stuck"), &Value::Null);
    assert_put_back(&rig, &before, "a full cycle");
    // iris's own state in its isolated world is deleted: a second walk starts clean and reads the same
    let again = rig.read(&Options::default());
    assert_eq!((int(&again, "candidates"), int(&again, "focused")), (4, 4), "{again:?}");
    assert_put_back(&rig, &before, "a second walk");
}

#[test]
fn a_page_with_nothing_focused_and_nothing_scrolled_is_left_so() {
    let _serial = serial();
    let mut rig = Rig::new();
    let _site = rig.open("<button id=a>a</button><button id=b>b</button>");
    rig.js("(window.__first = document.body.firstChild, 1)");
    let before = snapshot(&rig);
    let r = rig.read(&Options::default());
    assert!(boolean(&r, "finished") && boolean(&r, "clean"), "{r:?}");
    assert_put_back(&rig, &before, "an unfocused page");
}

#[test]
fn a_walk_cut_short_by_the_press_cap_has_no_count_and_still_puts_the_page_back() {
    let _serial = serial();
    let mut rig = Rig::new();
    let buttons: String = (0..12).map(|i| format!("<button id=k{i}>k{i}</button>")).collect();
    let _site = rig.open(&format!("<input id=f><div style=\"height:1800px\"></div>{buttons}"));
    rig.js("(window.__first = document.body.firstChild, document.getElementById('f').focus(), window.scrollTo(0, 80), 1)");
    let before = snapshot(&rig);
    let r = rig.read(&Options { max_presses: 3, ..Options::default() });
    assert_unfinished(&r, "cap");
    assert_eq!(int(&r, "presses"), 3, "{r:?}");
    assert_eq!(int(&r, "cap"), 3, "the caller's cap is the lower of the two: {r:?}");
    assert!(int(&r, "focused") <= 3, "a lower bound: {r:?}");
    assert!(word(&r, "reason").contains("so it cannot say which controls Tab skips"), "{r:?}");
    assert_put_back(&rig, &before, "the press cap");
}

#[test]
fn a_control_that_swallows_tab_is_a_trap_with_no_count_and_the_page_is_put_back() {
    let _serial = serial();
    let mut rig = Rig::new();
    let _site = rig.open("<button id=a onkeydown=\"if(event.key==='Tab'){event.preventDefault()}\">a</button><button id=b>b</button><button id=c>c</button>");
    rig.js("(window.__first = document.body.firstChild, 1)");
    let before = snapshot(&rig);
    let r = rig.read(&Options::default());
    assert_unfinished(&r, "trap");
    assert_eq!(field(&r, "traps").get("focus_trap"), Some(&Value::Bool(true)), "{r:?}");
    assert_eq!(int(&r, "focused"), 1, "only the control that swallowed it took focus: {r:?}");
    assert_put_back(&rig, &before, "a focus trap");
}

#[test]
fn an_element_walk_past_its_limit_presses_nothing_and_has_no_count() {
    let _serial = serial();
    let mut rig = Rig::new();
    let _site = rig.open("<button>a</button><button>b</button><button>c</button><button>d</button>");
    rig.js("(window.__first = document.body.firstChild, 1)");
    let before = snapshot(&rig);
    let r = rig.read(&Options { cand_limit: 2, ..Options::default() });
    assert_unfinished(&r, "truncated");
    assert_eq!(int(&r, "presses"), 0, "no key was pressed: {r:?}");
    assert_eq!(field(&r, "focused"), &Value::Null, "nothing was walked: {r:?}");
    assert_eq!(field(&r, "traps"), &Value::Null, "{r:?}");
    assert_eq!(field(&r, "pointer_only").get("at_least"), Some(&Value::Bool(true)), "a partial list is never a clean one: {r:?}");
    assert_put_back(&rig, &before, "a truncated enumeration");
}

#[test]
fn a_dialog_a_focus_handler_opens_ends_the_walk_unfinished() {
    let _serial = serial();
    let mut rig = Rig::new();
    let _site = rig.open("<button id=a>a</button><button id=b onfocus=\"alert('hello')\">b</button><button id=c>c</button>");
    rig.js("(window.__first = document.body.firstChild, 1)");
    let before = snapshot(&rig);
    let r = rig.read(&Options::default());
    assert_unfinished(&r, "dialog");
    assert!(word(&r, "reason").starts_with("a JavaScript dialog opened while Tab was pressed"), "{r:?}");
    assert_put_back(&rig, &before, "a dialog");
}

#[test]
fn what_tab_skips_is_counted_apart_and_what_it_cannot_reach_is_its_own_list() {
    let _serial = serial();
    let mut rig = Rig::new();
    let _site = rig.open("<button id=a>alpha</button><button id=skip tabindex=-1>skipped</button><div role=button onclick=\"1\" style=\"cursor:pointer;width:80px;height:24px\">clicky</div><button id=z>zed</button>");
    let r = rig.read(&Options::default());
    assert!(boolean(&r, "finished"), "{r:?}");
    assert_eq!(field(&r, "never_focused_count"), &Value::Int(1), "{r:?}");
    let by = field(&r, "never_focused_by");
    assert_eq!((int(by, "tab_order"), int(by, "tabindex_negative")), (0, 1), "{r:?}");
    assert!(!boolean(&r, "clean"), "a count of 1 is not clean: {r:?}");
    let Value::List(examples) = field(&r, "never_focused") else { panic!("{r:?}") };
    assert_eq!(examples.len(), 1);
    assert_eq!(word(&examples[0], "why"), "tabindex_negative");
    assert_eq!(word(&examples[0], "name"), "skipped");
    assert_eq!(word(&examples[0], "role"), "button");
    let pointer = field(&r, "pointer_only");
    assert_eq!(int(pointer, "count"), 1, "{r:?}");
    let Value::List(pe) = field(pointer, "examples") else { panic!() };
    assert_eq!((word(&pe[0], "tag"), word(&pe[0], "name")), ("div", "clicky"));
}

#[test]
fn a_same_origin_frame_is_walked_and_its_document_put_back() {
    let _serial = serial();
    let mut rig = Rig::new();
    let page = "<!doctype html><meta charset=utf-8><title>outer</title><button id=o1>outer</button><iframe id=fr src=\"/inner\" width=400 height=200></iframe><button id=o2>after</button>".to_string();
    let inner = "<!doctype html><meta charset=utf-8><title>inner</title><style>body{margin:0}</style><button id=i1>one</button><button id=i2>two</button>".to_string();
    let site = Fixture::start(move |seen, _| if seen.path.starts_with("/inner") { Reply::html(&inner) } else { Reply::html(&page) });
    rig.browser.navigate(&rig.page, &site.url("/"), within(20)).expect("navigate");
    let r = rig.read(&Options::default());
    assert!(boolean(&r, "measured") && boolean(&r, "finished"), "{r:?}");
    assert_eq!(int(&r, "candidates"), 4, "the top document's two controls and the frame's two: {r:?}");
    assert_eq!(int(&r, "focused"), 4, "{r:?}");
    assert_eq!(field(&r, "never_focused_count"), &Value::Int(0), "{r:?}");
    assert_eq!(int(&r, "unread_frames"), 0, "{r:?}");
    assert!(boolean(&r, "clean") && boolean(&r, "restored"), "{r:?}");
    // nothing of iris's is left in either document
    assert_eq!(rig.js("document.querySelectorAll('span[tabindex]').length"), Value::Int(0));
    assert_eq!(rig.js("document.getElementById('fr').contentDocument.querySelectorAll('span[tabindex]').length"), Value::Int(0));
    assert_eq!(rig.js("document.getElementById('fr').contentDocument.activeElement.tagName"), Value::Str("BODY".into()));
}

#[test]
fn focus_entering_a_frame_iris_cannot_read_ends_the_walk_unfinished_and_names_it() {
    let _serial = serial();
    let mut rig = Rig::new();
    let other = Fixture::start(|_, _| Reply::html("<!doctype html><button>inside</button><button>again</button>"));
    let outer = format!("<!doctype html><meta charset=utf-8><title>outer</title><button id=o1>outer</button><iframe src=\"{}\" width=400 height=200></iframe>", other.url("/"));
    let _site = rig.open_html(outer);
    rig.js("(window.__first = document.body.firstChild, 1)");
    let before = snapshot(&rig);
    let r = rig.read(&Options::default());
    assert_unfinished(&r, "frame");
    assert_eq!(int(&r, "unread_frames"), 1, "the cross-origin frame is named, never silently skipped: {r:?}");
    assert!(word(&r, "reason").contains("frame(s) were not entered"), "{r:?}");
    assert_put_back(&rig, &before, "a cross-origin frame");
}

#[test]
fn a_key_an_earlier_step_left_down_is_freed_first_and_said() {
    let _serial = serial();
    let mut rig = Rig::new();
    let _site = rig.open("<button id=a>a</button><button id=b>b</button>");
    let (descriptor, mask) = parse_key(&Value::Str("ArrowDown".into())).expect("ArrowDown is a key");
    rig.state.held = Some(Value::Dict(vec![
        ("kind".to_string(), Value::Str("key".into())),
        ("spec".to_string(), Value::Str("ArrowDown".into())),
        ("descriptor".to_string(), descriptor),
        ("mask".to_string(), Value::Int(mask)),
        ("since".to_string(), Value::Float(1.0)),
    ]));
    let r = rig.read(&Options::default());
    assert!(boolean(&r, "measured") && boolean(&r, "finished"), "{r:?}");
    assert_eq!(field(&r, "released_stuck"), &Value::Str("ArrowDown".into()), "{r:?}");
    assert!(word(&r, "reason").contains("released ArrowDown, which an earlier step left held down, before walking"), "{r:?}");
    assert!(rig.state.held.is_none(), "the record left the browser when the release went out");
}

#[test]
fn a_navigation_that_produced_no_document_has_no_page_to_walk() {
    let _serial = serial();
    let rig = Rig::new();
    // no page: a one-shot run whose navigation produced nothing is the Python's `unread`, said by `walk_the_keyboard`
    let none = Value::Dict(vec![("verdict".to_string(), Value::Str("unverified".into())), ("navigation".to_string(), Value::Dict(vec![("kind".to_string(), Value::Str("cancelled".into()))]))]);
    let mut state = ActState::default();
    let out = keyboard::walk_the_keyboard(&rig.browser, &rig.page, &mut state, none);
    let k = field(&out, "keyboard");
    assert!(!boolean(k, "measured"), "{k:?}");
    assert_eq!(word(k, "reason"), "the navigation produced no document, so there was no page to press Tab in");
    assert_eq!(field(k, "never_focused_count"), &Value::Null);
}

#[test]
fn a_page_that_cannot_be_put_back_is_unmeasured_not_a_reading_with_a_note() {
    let _serial = serial();
    let mut rig = Rig::new();
    // the field removes itself when it loses focus, and the walk blurs it to anchor: there is nothing to give focus back to
    let _site = rig.open("<input id=f onblur=\"this.remove()\"><button id=b>b</button>");
    rig.js("(document.getElementById('f').focus(), 1)");
    let r = rig.read(&Options::default());
    assert!(!boolean(&r, "measured"), "a page iris cannot promise it put back is not one it vouches for: {r:?}");
    assert_eq!(field(&r, "restored"), &Value::Bool(false), "{r:?}");
    assert!(word(&r, "reason").starts_with("the page could not be put back as it was found (focus did not read as it did before the walk)"), "{r:?}");
    for k in ["never_focused_count", "focused", "candidates", "presses", "clean"] {
        assert_eq!(field(&r, k), &Value::Null, "{k}: an unmeasured reading has every count null, never a zero: {r:?}");
    }
}

#[test]
fn focus_dropped_on_the_body_is_not_the_end_of_the_page() {
    let _serial = serial();
    let mut rig = Rig::new();
    // the first control disables itself when it takes focus: focus falls to the body WHILE the document still has it, which is dropped focus and not a wrap
    let _site = rig.open("<button id=a onfocus=\"this.disabled=true\">a</button><button id=b>b</button><button id=c>c</button>");
    let r = rig.read(&Options::default());
    assert!(boolean(&r, "measured") && boolean(&r, "finished"), "{r:?}");
    assert_eq!(word(&r, "stopped"), "cycle");
    assert_eq!(int(&r, "focused"), 2, "the walk went on to the two controls past the one that dropped focus: {r:?}");
    assert_eq!(field(&r, "dropped"), &Value::Int(1), "the control the page disabled mid-walk is counted, never judged: {r:?}");
    assert_eq!(field(&r, "never_focused_count"), &Value::Int(0), "{r:?}");
    assert!(boolean(&r, "at_least"), "so the zero is a lower bound: {r:?}");
    assert!(!boolean(&r, "clean"), "{r:?}");
}

#[test]
fn tab_that_comes_back_to_a_control_that_is_not_the_first_is_a_loop_with_no_count() {
    let _serial = serial();
    let mut rig = Rig::new();
    // a widget that sends focus back to the second control from the third: a loop that excludes the start, never called a trap because the evidence is a revisit
    let _site = rig.open("<button id=a>a</button><button id=b>b</button><button id=c onkeydown=\"if(event.key==='Tab'){event.preventDefault();document.getElementById('b').focus()}\">c</button><button id=d>d</button>");
    rig.js("(window.__first = document.body.firstChild, 1)");
    let before = snapshot(&rig);
    let r = rig.read(&Options::default());
    assert_unfinished(&r, "loop");
    assert_eq!(field(&r, "traps").get("focus_trap"), Some(&Value::Bool(false)), "a revisit is not a swallowed key: {r:?}");
    assert_eq!(int(&r, "focused"), 3, "a, b and c took focus before the loop: {r:?}");
    assert_put_back(&rig, &before, "a loop");
}
