//! P8-35, against the real browser: what `observe`, `resolve` and `measure` do on pages built to move a reading.
//!
//! * **I-7 and T-12, the hostile fixture.** A page that redefines `innerWidth`, `innerHeight`, `devicePixelRatio`, `JSON`, `Array.prototype`, `getBoundingClientRect` and `getComputedStyle`
//!   moves NO reading iris takes in its isolated world: the listing and the measured row are the page's own, equal to those of the same page without the script. A page that defines
//!   `class Element {}`, `class Node {}` and `class Document {}` at top level (the C-10 HIGH: they replace the globals the page-world walk would bind) still has its clickable counted. The ONE
//!   read that needs the page's own world (which elements hold a click handler) answers through `JSON`, so a page that breaks `JSON` makes that reading UNREAD (`null`), never a clean zero.
//! * **T-22, a stale `backendNodeId`.** Re-reading the id of a node that was REPLACED does not raise: it answers a well-formed node with `ignored: true`. `resolve` compares, so a replaced
//!   node is `stale-detached`, a renamed one `stale-mismatch`, a reused one in a row whose text was rewritten `stale-context`, a ref of an earlier listing `stale-generation` and a token iris
//!   never issued `unknown`; only a node that is still itself is `current`.
//! * **T-23, one tree per frame.** `observe` lists a control inside a frame under its own `--- frame:` row, names the frame that never loaded in `frames_unread`, and counts a frame with no
//!   document in `frames_empty` without making the listing partial by itself.
//! * **T-19, a framed node in the main viewport's units.** The full row `measure_node` gives for a node in a zoomed frame carries the frame and its depth, and its rect is where it paints.
//!
//! **Without a browser these tests FAIL and never skip** (`common::chrome`).

mod common;

use std::time::Duration;

use common::*;
use iris_cdp::{codec, Browser, Deadline, DialogPolicy, LaunchOptions, Page};
use iris_proc::profile::ProfileDir;
use iris_ritual::measure::{self, Target};
use iris_ritual::observe::{self, RefTable};
use iris_ritual::refsdiff;
use iris_ritual::settle::RealClock;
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

    fn open(&self, html: &str) -> Fixture {
        let body = html.to_string();
        let site = Fixture::start(move |seen, _| if seen.path.starts_with("/inner") { Reply::html(INNER) } else { Reply::html(&body) });
        self.browser.navigate(&self.page, &site.url("/"), within(20)).expect("navigate");
        site
    }

    /// The tests' door to the page's own world: a fixture changes itself the way an app does.
    fn run(&self, js: &str) {
        self.browser.page_world_evaluate(&self.page.session, js, within(10)).expect("evaluate");
    }

    fn observe(&self, refs: &mut RefTable) -> Value {
        observe::observe(&self.browser, &self.page, refs, observe::DEFAULT_BUDGET, observe::TIMEOUT, 0.0, None, &RealClock::new())
    }
}

const INNER: &str = "<!doctype html><meta charset=utf-8><title>i</title><body><button>Pay now</button></body>";
const HEAD: &str = "<!doctype html><meta charset=utf-8><title>p</title><style>body{margin:0;font:16px sans-serif}</style>";

fn int(v: &Value, key: &str) -> i64 {
    match v.get(key) {
        Some(Value::Int(n)) => *n,
        other => panic!("{key} is not an int: {other:?}"),
    }
}

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or_else(|| panic!("{key} is not text in {v:?}"))
}

fn list<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    match v.get(key) {
        Some(Value::List(l)) => l,
        other => panic!("{key} is not a list: {other:?}"),
    }
}

/// What a reader of the listing sees of a page, with what is each page's own taken out (the port in the url, the node ids Chrome numbers, the clock, and the count of
/// elements the sweep examined, which includes the hostile page's own `<script>`).
fn reading(res: &Value) -> Value {
    let mut out = res.clone();
    for key in ["url", "watched", "stable_for"] {
        out.remove(key);
    }
    if let Some(Value::List(nodes)) = out.get("nodes").cloned() {
        out.insert("nodes", Value::List(nodes.into_iter().map(|mut n| { n.remove("backend_node_id"); n }).collect()));
    }
    if let Some(mut offtree) = out.get("offtree").cloned() {
        offtree.remove("examined");
        out.insert("offtree", offtree);
    }
    let listing = text(&out, "listing").lines().filter(|l| !l.starts_with("url:")).collect::<Vec<_>>().join("\n");
    out.insert("listing", Value::Str(listing));
    out
}

const BODY: &str = "<h1>Dashboard</h1><button id=b style='margin-left:30px'>Real</button><a href='#x'>Link</a><div onclick='x=1' style='width:200px;height:40px;cursor:pointer'>Card</div>";
const WORLD_GLOBALS: &str = "<script>Object.defineProperty(window,'innerWidth',{get:function(){return 5}});Object.defineProperty(window,'innerHeight',{get:function(){return 5}});\
Object.defineProperty(window,'devicePixelRatio',{get:function(){return 9}});Array.prototype.push=function(){return 0};Array.prototype.map=function(){return []};\
Array.prototype.filter=function(){return []};Array.prototype.slice=function(){return []};Element.prototype.getBoundingClientRect=function(){return {x:0,y:0,width:0,height:0,left:0,top:0}};\
window.getComputedStyle=function(){return {}};</script>";
const JSON_BREAK: &str = "<script>JSON.stringify=function(){return '[]'};JSON.parse=function(){return {}};</script>";
const CLASSES: &str = "<script>class Element{};class Node{};class Document{};class HTMLElement{};function Event(){}</script>";

fn measured(rig: &Rig, selector: &str, styles: &[String]) -> Value {
    let mut refs = RefTable::default();
    measure::read(&rig.browser, &rig.page, &mut refs, &[Target::Selector(selector.to_string())], styles, 0.0, measure::DEADLINE)
}

#[test]
fn a_page_that_redefines_the_globals_a_probe_reads_moves_no_reading() {
    let _g = serial();
    let rig = Rig::new();
    let styles = vec!["display".to_string()];
    let _clean = rig.open(&format!("{HEAD}{BODY}"));
    let clean_listing = reading(&rig.observe(&mut RefTable::default()));
    let clean_measure = measured(&rig, "#b", &styles);
    let _hostile = rig.open(&format!("{HEAD}{BODY}{WORLD_GLOBALS}"));
    let hostile_listing = reading(&rig.observe(&mut RefTable::default()));
    let hostile_measure = measured(&rig, "#b", &styles);
    assert_eq!(hostile_listing, clean_listing, "the listing, the counts and the off-tree reading are the page's own");
    assert_eq!(int(&clean_listing, "offtree_clickable"), 1, "the clickable div is counted on both");
    assert_eq!(hostile_measure, clean_measure, "the rect, the viewport, the dpr and the style are the browser's, not the page's word");
    assert_eq!(text(&hostile_measure, "state"), "measured");
    assert_eq!(hostile_measure.get("viewport").and_then(|v| v.get("width")), Some(&Value::Float(1280.0)), "innerWidth is not 5");
    assert_eq!(hostile_measure.get("dpr"), Some(&Value::Float(1.0)), "devicePixelRatio is not 9");
}

#[test]
fn a_page_that_defines_the_classes_the_pieces_bind_still_has_its_clickable_counted() {
    let _g = serial();
    let rig = Rig::new();
    let _site = rig.open(&format!("{HEAD}{BODY}{CLASSES}"));
    let res = rig.observe(&mut RefTable::default());
    assert_eq!(int(&res, "offtree_clickable"), 1, "a script's `class Node {{}}` is not the global the walk reads: {res:?}");
    assert_eq!(text(&res, "state"), "observed-partial", "an off-tree clickable takes the completeness claim away");
}

#[test]
fn a_page_that_breaks_json_makes_the_one_page_world_reading_unread_and_never_clean() {
    let _g = serial();
    let rig = Rig::new();
    let _site = rig.open(&format!("{HEAD}{BODY}{JSON_BREAK}"));
    let res = rig.observe(&mut RefTable::default());
    assert_eq!(res.get("offtree_clickable"), Some(&Value::Null), "unread is null, never 0: {res:?}");
    assert_eq!(text(&res, "state"), "observed-partial");
    assert!(text(&res, "reason").contains("could not read this page's DOM"), "{}", text(&res, "reason"));
    // the isolated-world listing is still the page's own: the url and the title were read in iris's world, where `JSON.stringify` is the browser's
    assert!(text(&res, "url").starts_with("http://127.0.0.1:"), "{res:?}");
    assert_eq!(text(&res, "title"), "p");
    assert_eq!(int(&res, "total"), 2);
}

#[test]
fn a_replaced_a_renamed_and_a_reused_node_are_each_stale_and_only_the_unchanged_one_is_current() {
    let _g = serial();
    let rig = Rig::new();
    let _site = rig.open(&format!("{HEAD}<button id=b>Save</button><button id=c>Keep</button>"));
    let mut refs = RefTable::default();
    let res = rig.observe(&mut refs);
    let rows = list(&res, "nodes");
    let token = |name: &str| rows.iter().find(|r| r.get("name").and_then(Value::as_str) == Some(name)).and_then(|r| r.get("ref")).and_then(Value::as_str).unwrap().to_string();
    let (save, keep) = (token("Save"), token("Keep"));
    let state = |refs: &RefTable, t: &str| text(&observe::resolve(&rig.browser, &rig.page, refs, t, 15.0), "state").to_string();
    assert_eq!(state(&refs, &save), "current");
    // T-22's premise, measured: the id of a node that was REPLACED does not raise, it answers a node with `ignored: true`
    let old = match rows.iter().find(|r| r.get("ref").and_then(Value::as_str) == Some(save.as_str())).and_then(|r| r.get("backend_node_id")) {
        Some(Value::Int(n)) => *n,
        other => panic!("{other:?}"),
    };
    rig.run("document.getElementById('b').outerHTML = '<button id=b>Save</button>'");
    let part = rig.browser.call(Some(&rig.page.session), "Accessibility.getPartialAXTree", codec::dict(vec![("backendNodeId", Value::Int(old)), ("fetchRelatives", Value::Bool(false))]), within(10));
    let part = part.expect("the call for a replaced node's id does not raise");
    let first = list_node(&part);
    assert_eq!(first.get("ignored"), Some(&Value::Bool(true)), "a well-formed node carrying the id asked for: {part:?}");
    let got = observe::resolve(&rig.browser, &rig.page, &refs, &save, 15.0);
    assert_eq!(text(&got, "state"), "stale-detached", "{got:?}");
    assert_eq!(state(&refs, &keep), "current", "the node nobody touched is still itself");
    // renamed in place: the same node, another name
    rig.run("document.getElementById('c').textContent = 'Delete'");
    let got = observe::resolve(&rig.browser, &rig.page, &refs, &keep, 15.0);
    assert_eq!(text(&got, "state"), "stale-mismatch", "{got:?}");
    assert_eq!(got.get("live_name").and_then(Value::as_str), Some("Delete"));
    // a new observation: the old generation is stale, and a token iris never issued is unknown
    let _ = rig.observe(&mut refs);
    assert_eq!(state(&refs, &keep), "stale-generation");
    assert_eq!(state(&refs, "e9999"), "unknown");
}

fn list_node(part: &Value) -> &Value {
    match part.get("nodes") {
        Some(Value::List(l)) => l.first().expect("a node"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_node_kept_by_a_re_render_that_rewrote_its_row_is_stale_context() {
    let _g = serial();
    let rig = Rig::new();
    let rows = "<ul id=l><li><span>Alpha</span> <button>Delete</button></li><li><span>Bravo</span> <button>Delete</button></li><li><span>Charlie</span> <button>Delete</button></li></ul>";
    let _site = rig.open(&format!("{HEAD}{rows}"));
    let mut refs = RefTable::default();
    let res = rig.observe(&mut refs);
    assert_eq!(int(&res, "total"), 3);
    assert!(res.get("unfingerprinted").is_none(), "every ref was fingerprinted: {res:?}");
    let first = text(&list(&res, "nodes")[0], "ref").to_string();
    assert_eq!(text(&observe::resolve(&rig.browser, &rig.page, &refs, &first, 15.0), "state"), "current");
    // the buttons are KEPT and the labels beside them rewritten: role and name are what they were
    rig.run("var s=document.querySelectorAll('#l span');s[0].textContent='Zulu';s[1].textContent='Yankee';s[2].textContent='X-ray'");
    let got = observe::resolve(&rig.browser, &rig.page, &refs, &first, 15.0);
    assert_eq!(text(&got, "state"), "stale-context", "{got:?}");
    assert!(text(&got, "reason").contains("the text around it changed"), "{}", text(&got, "reason"));
}

#[test]
fn observe_lists_a_framed_control_names_the_frame_that_never_loaded_and_counts_the_empty_one() {
    let _g = serial();
    let rig = Rig::new();
    let _site = rig.open(&format!(
        "{HEAD}<h1>Checkout</h1><button>Top</button><iframe src='/inner.html' style='width:300px;height:80px'></iframe><iframe src='http://127.0.0.1:1/' style='width:300px;height:80px'></iframe><iframe style='width:300px;height:80px'></iframe>"
    ));
    let res = rig.observe(&mut RefTable::default());
    assert_eq!(int(&res, "frames"), 4, "the top document and three frames: {res:?}");
    let nodes = list(&res, "nodes");
    let framed: Vec<&Value> = nodes.iter().filter(|n| n.get("name").and_then(Value::as_str) == Some("Pay now")).collect();
    assert_eq!(framed.len(), 1, "the control inside the frame is listed: the default tree read would not have it");
    assert!(matches!(framed[0].get("frame"), Some(Value::Str(f)) if !f.is_empty()), "and it names its frame");
    assert!(text(&res, "listing").contains("--- frame: http://127.0.0.1:"), "{}", text(&res, "listing"));
    let unread = list(&res, "frames_unread");
    assert_eq!(unread.len(), 1);
    assert!(unread[0].as_str().is_some_and(|u| u.starts_with("chrome-error://")), "the frame that never loaded is NAMED: {unread:?}");
    assert_eq!(int(&res, "frames_empty"), 1, "a frame with no document is counted");
    assert_eq!(text(&res, "state"), "observed-partial");
    assert!(text(&res, "reason").contains("1 frame(s) could not be read"), "{}", text(&res, "reason"));
}

#[test]
fn the_full_row_of_a_node_in_a_zoomed_frame_carries_the_frame_and_the_rect_where_it_paints() {
    let _g = serial();
    let rig = Rig::new();
    let inner = "<!doctype html><meta charset=utf-8><style>html{zoom:1.5}body{margin:0}</style><button id=t style='position:absolute;left:10px;top:20px;width:60px;height:30px;padding:0;border:0;background:red'></button>";
    let body = inner.to_string();
    let site = Fixture::start(move |seen, _| if seen.path.starts_with("/inner") { Reply::html(&body) } else { Reply::html(&format!("{HEAD}<iframe src='/inner' style='position:absolute;left:50px;top:60px;width:300px;height:200px;border:0'></iframe>")) });
    rig.browser.navigate(&rig.page, &site.url("/"), within(20)).expect("navigate");
    let top = rig.browser.top_frame(&rig.page.session, within(5)).expect("top frame");
    let doc = rig.browser.call(Some(&rig.page.session), "DOM.getDocument", codec::dict(vec![("depth", Value::Int(-1)), ("pierce", Value::Bool(true))]), within(10)).expect("document");
    fn find(node: &Value, frame: &str, out: &mut Option<(i64, String)>) {
        let is_target = matches!(node.get("attributes"), Some(Value::List(a)) if a.chunks(2).any(|p| p.len() == 2 && p[0].as_str() == Some("id") && p[1].as_str() == Some("t")));
        if is_target {
            if let Some(Value::Int(b)) = node.get("backendNodeId") {
                *out = Some((*b, frame.to_string()));
            }
        }
        if let Some(Value::List(kids)) = node.get("children") {
            kids.iter().for_each(|k| find(k, frame, out));
        }
        if let Some(c) = node.get("contentDocument") {
            find(c, node.get("frameId").and_then(Value::as_str).unwrap_or(frame), out);
        }
    }
    let mut found = None;
    find(doc.get("root").unwrap(), &top, &mut found);
    let (backend, frame) = found.expect("the framed button");
    let ctx = measure::context(&rig.browser, &rig.page).expect("context");
    let node = measure::measure_node(&rig.browser, &rig.page, backend, Some(&frame), &["display".to_string()], &ctx).expect("a framed node measures");
    let row = &node.row;
    let framed = row.get("frame").expect("a frame block");
    assert_eq!(framed.get("depth"), Some(&Value::Int(1)));
    assert_eq!(row.get("visible"), Some(&Value::Bool(true)));
    // 50 + 10 * 1.5 = 65 and 60 + 20 * 1.5 = 90, 60 * 1.5 = 90 wide and 30 * 1.5 = 45 high, in the MAIN viewport's CSS pixels
    let rect = row.get("rect").expect("a rect");
    let n = |k: &str| match rect.get(k) {
        Some(Value::Float(f)) => *f,
        other => panic!("{k}: {other:?}"),
    };
    assert!((n("x") - 65.0).abs() <= 1.0 && (n("y") - 90.0).abs() <= 1.0 && (n("width") - 90.0).abs() <= 1.0 && (n("height") - 45.0).abs() <= 1.0, "{rect:?}");
    assert!(node.fields.rect.is_some() && node.fields.visible);
    assert!(matches!(row.get("scroll").and_then(|s| s.get("frame")), Some(Value::List(_))), "a framed node says where its frame is scrolled");
}

#[test]
fn a_ref_read_after_a_navigation_cannot_be_read_and_is_stale_detached() {
    let _g = serial();
    let rig = Rig::new();
    let _first = rig.open(&format!("{HEAD}<button>Save</button>"));
    let mut refs = RefTable::default();
    let res = rig.observe(&mut refs);
    let token = text(&list(&res, "nodes")[0], "ref").to_string();
    assert_eq!(text(&observe::resolve(&rig.browser, &rig.page, &refs, &token, 15.0), "state"), "current");
    // a navigation the PAGE (or a person) starts is not one iris dispatched, so the generation is unchanged and only the read can tell
    let _second = rig.open(&format!("{HEAD}<button>Save</button>"));
    let got = observe::resolve(&rig.browser, &rig.page, &refs, &token, 15.0);
    assert_eq!(text(&got, "state"), "stale-detached", "{got:?}");
}

/// The sweep for off-tree clickables is only as complete as the hand-off of which elements hold a handler. Each way that list can come up short is `handoff_short`, which makes the
/// reading `truncated` (a zero is then a floor), never a clean count.
#[test]
fn a_hand_off_that_comes_up_short_makes_the_sweep_truncated_and_never_clean() {
    let _g = serial();
    let rig = Rig::new();
    let card = "<div onclick='x=1' style='width:200px;height:40px;cursor:pointer'>Card</div>";
    for (what, page) in [
        ("a control named `onclick` shadows the handler property of its form, so the pass cannot tell what is behind it", format!("{HEAD}<form><input name=onclick></form>{card}")),
        ("the page's `dispatchEvent` is replaced, so what was sent never arrives", format!("{HEAD}{card}<script>EventTarget.prototype.dispatchEvent=function(){{return true}}</script>")),
        ("more elements than the walk's limit (50,000)", format!("{HEAD}{card}{}", "<i></i>".repeat(50_100))),
    ] {
        let _site = rig.open(&page);
        let res = rig.observe(&mut RefTable::default());
        let offtree = res.get("offtree").unwrap_or_else(|| panic!("{what}: no reading: {res:?}"));
        assert_eq!(offtree.get("handoff_short"), Some(&Value::Bool(true)), "{what}: {offtree:?}");
        assert_eq!(offtree.get("truncated"), Some(&Value::Bool(true)), "{what}");
        assert_eq!(text(&res, "state"), "observed-partial", "{what}");
    }
    // and the control: a page with nothing in the way hands over a whole list
    let _site = rig.open(&format!("{HEAD}{card}"));
    let res = rig.observe(&mut RefTable::default());
    assert_eq!(res.get("offtree").and_then(|o| o.get("handoff_short")), Some(&Value::Bool(false)));
}

#[test]
fn the_refs_an_act_added_and_removed_are_read_from_two_listings_and_issued_in_the_sessions_table() {
    let _g = serial();
    let rig = Rig::new();
    let _site = rig.open(&format!("{HEAD}<h1>App</h1><button id=o>Open</button><a href='#x'>Home</a>"));
    // the session's own table, as a caller that listed the page holds it
    let mut session = RefTable::default();
    let listed = rig.observe(&mut session);
    let open_token = text(&list(&listed, "nodes")[0], "ref").to_string();
    let before = refsdiff::read(&rig.browser, &rig.page);
    assert!(before.usable(), "{:?}", before.why);
    // what a click on "Open" does: the opener goes and a dialog's buttons arrive
    rig.run("document.getElementById('o').remove();var d=document.createElement('div');d.innerHTML='<button>Close</button><button>Save</button>';document.body.appendChild(d)");
    let mut after = refsdiff::read(&rig.browser, &rig.page);
    let fingerprint = |table: &mut RefTable, tokens: &[String]| {
        observe::fingerprint_some(&rig.browser, &rig.page, table, tokens, 15.0);
    };
    let diff = refsdiff::compare(&before, &mut after, &mut session, refsdiff::LIST_LIMIT, None, Some(&fingerprint));
    let names = |key: &str| list(&diff, key).iter().map(|r| text(r, "name").to_string()).collect::<Vec<_>>();
    assert_eq!(names("refs_added"), ["Close", "Save"]);
    assert_eq!(names("refs_removed"), ["Open"]);
    assert_eq!(list(&diff, "refs_removed")[0].get("ref").and_then(Value::as_str), Some(open_token.as_str()), "the opener's own token comes back to the caller who held it");
    let issued = text(&list(&diff, "refs_added")[0], "ref").to_string();
    assert_eq!(session.lookup(&issued).0, observe::Lookup::Current, "an added node is a ref the caller can act on at once, in the generation it already holds");
    assert_eq!(session.generation, 1, "no generation was started");
    // and the issued ref re-checks like a listed one: it was fingerprinted
    assert_eq!(text(&observe::resolve(&rig.browser, &rig.page, &session, &issued, 15.0), "state"), "current");
    assert_eq!(diff.get("refs_reason"), Some(&Value::Null));
}
