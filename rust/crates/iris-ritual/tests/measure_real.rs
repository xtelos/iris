//! P8-30 (T-19), against the real browser: `DOM.getContentQuads` and `DOM.getBoxModel` answer in the units of the node's FRAME, divided by that
//! frame's inherited `zoom`, and a rect inside a frame is frame-local. A framed rect under `html{zoom:1.5}` read straight from the quads is 1.5 times wrong;
//! `measure::place` carries it back by the frame's zoom (read in the isolated world) and then CONFIRMS it against the node's own frame-local box.
//!
//! The oracle is not iris: it is `DOM.getNodeForLocation`, which says what is under a pixel. Each case names where the target button PAINTS (the rect
//! the pixels just inside belong to it and the pixels just outside do not belong to it), and `place` must say the same, to the slack the Python holds
//! (`tests/test_measure.py::TestTheRectIsWhereItPaintsUnderZoom`, the same seventeen pages and the same rects).
//!
//! **Without a browser these tests FAIL and never skip** (`common::chrome`).

mod common;

use std::collections::HashMap;
use std::time::Duration;

use common::*;
use iris_cdp::{codec, Browser, Deadline, DialogPolicy, LaunchOptions, Page};
use iris_proc::profile::ProfileDir;
use iris_ritual::measure::{self, Stop};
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

/// `(backendNodeId, frameId)` of the element with `id=t`, found through the whole document with the frames pierced.
fn find_target(rig: &Rig) -> (i64, String) {
    let top = rig.browser.top_frame(&rig.page.session, within(5)).expect("the top frame");
    let doc = rig.browser.call(Some(&rig.page.session), "DOM.getDocument", codec::dict(vec![("depth", Value::Int(-1)), ("pierce", Value::Bool(true))]), within(10)).expect("the document");
    fn walk(node: &Value, frame: &str, out: &mut Option<(i64, String)>) {
        let attrs: Vec<&str> = match node.get("attributes") {
            Some(Value::List(a)) => a.iter().filter_map(Value::as_str).collect(),
            _ => Vec::new(),
        };
        if attrs.chunks(2).any(|p| p.len() == 2 && p[0] == "id" && p[1] == "t") {
            if let Some(Value::Int(b)) = node.get("backendNodeId") {
                *out = Some((*b, frame.to_string()));
            }
        }
        if let Some(Value::List(kids)) = node.get("children") {
            for k in kids {
                walk(k, frame, out);
            }
        }
        if let Some(content) = node.get("contentDocument") {
            let inner = node.get("frameId").and_then(Value::as_str).unwrap_or(frame).to_string();
            walk(content, &inner, out);
        }
    }
    let mut found = None;
    walk(doc.get("root").expect("a root"), &top, &mut found);
    found.expect("the target button is in the document")
}

fn id_at(rig: &Rig, x: i64, y: i64) -> Option<String> {
    let got = rig.browser.call(Some(&rig.page.session), "DOM.getNodeForLocation", codec::dict(vec![("x", Value::Int(x)), ("y", Value::Int(y))]), within(5)).ok()?;
    let Some(Value::Int(backend)) = got.get("backendNodeId") else { return None };
    let node = rig.browser.call(Some(&rig.page.session), "DOM.describeNode", codec::dict(vec![("backendNodeId", Value::Int(*backend))]), within(5)).ok()?;
    let attrs: Vec<String> = match node.get("node").and_then(|n| n.get("attributes")) {
        Some(Value::List(a)) => a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect(),
        _ => Vec::new(),
    };
    attrs.chunks(2).find(|p| p.len() == 2 && p[0] == "id").map(|p| p[1].clone())
}

/// Every point just inside `r` (x, y, w, h) hits the target and every point two pixels outside the middle of an edge misses it.
fn paints_exactly(rig: &Rig, r: [f64; 4], name: &str) {
    let (x0, y0) = (r[0].ceil() as i64 + 1, r[1].ceil() as i64 + 1);
    let (x1, y1) = ((r[0] + r[2]).floor() as i64 - 2, (r[1] + r[3]).floor() as i64 - 2);
    let (cx, cy) = ((x0 + x1) / 2, (y0 + y1) / 2);
    for (x, y) in [(x0, y0), (x1, y0), (x0, y1), (x1, y1), (cx, cy)] {
        assert_eq!(id_at(rig, x, y).as_deref(), Some("t"), "{name}: ({x}, {y}) is inside the reported rect {r:?} and must hit the button");
    }
    let (ox0, oy0) = (r[0].floor() as i64 - 2, r[1].floor() as i64 - 2);
    let (ox1, oy1) = ((r[0] + r[2]).ceil() as i64 + 1, (r[1] + r[3]).ceil() as i64 + 1);
    let (mx, my) = ((r[0] + r[2] / 2.0) as i64, (r[1] + r[3] / 2.0) as i64);
    for (x, y) in [(ox0, my), (ox1, my), (mx, oy0), (mx, oy1)] {
        assert_ne!(id_at(rig, x, y).as_deref(), Some("t"), "{name}: ({x}, {y}) is outside the reported rect {r:?} and must miss the button");
    }
}

/// A top page, one iframe at (100,100) 300 x 200, a 34 x 22 button at (8,8) inside it.
fn zoom_site(html: &str, frame: &str, inner_html: &str, button: Option<&str>, frame_box: Option<&str>) -> HashMap<&'static str, String> {
    let button = button.unwrap_or("position:absolute;left:8px;top:8px;width:34px;height:22px;background:red;border:0;padding:0");
    let frame_box = frame_box.unwrap_or("left:100px;top:100px;width:300px;height:200px;border:0");
    HashMap::from([
        ("/", format!("<!doctype html><meta charset=utf-8><html style='{html}'><body style='margin:0'><iframe src='/in' style='position:absolute;{frame_box};{frame}'></iframe>")),
        ("/in", format!("<!doctype html><meta charset=utf-8><html style='{inner_html}'><body style='margin:0'><button id=t aria-label=Go style='{button}'></button>")),
    ])
}

/// A top page, a 500 x 400 frame at (100,100), and inside it a 300 x 200 frame at (20,30).
fn nested_site(html: &str, mid: &str, inner: &str, mid_html: &str) -> HashMap<&'static str, String> {
    HashMap::from([
        ("/", format!("<!doctype html><meta charset=utf-8><html style='{html}'><body style='margin:0'><iframe src='/mid' style='position:absolute;left:100px;top:100px;width:500px;height:400px;border:0;{mid}'></iframe>")),
        ("/mid", format!("<!doctype html><meta charset=utf-8><html style='{mid_html}'><body style='margin:0'><iframe src='/in' style='position:absolute;left:20px;top:30px;width:300px;height:200px;border:0;{inner}'></iframe>")),
        ("/in", "<!doctype html><meta charset=utf-8><body style='margin:0'><button id=t aria-label=Go style='position:absolute;left:8px;top:8px;width:34px;height:22px;background:red;border:0;padding:0'></button>".to_string()),
    ])
}

fn place_on(rig: &Rig, site: &Fixture) -> Result<measure::Fields, Stop> {
    let _ = site;
    let (backend, frame) = find_target(rig);
    let ctx = measure::context(&rig.browser, &rig.page).expect("the frame tree and the viewport");
    let out = measure::place(&rig.browser, &rig.page, backend, Some(&frame), &ctx);
    let _ = rig.browser.call(Some(&rig.page.session), "DOM.disable", codec::dict(vec![]), within(5));
    out
}

fn serve(routes: HashMap<&'static str, String>) -> Fixture {
    Fixture::start(move |seen, _| match routes.get(seen.path.split('?').next().unwrap_or("/")) {
        Some(body) => Reply::html(body),
        None => Reply { status: 404, headers: vec![], body: Vec::new() },
    })
}

fn open(rig: &Rig, site: &Fixture) {
    rig.browser.navigate(&rig.page, &site.url("/"), within(20)).expect("navigate the zoom page");
}

const TRANSFORM_HALF: &str = "transform:scale(0.5);transform-origin:0 0";
const OWN_ZOOM_BUTTON: &str = "position:absolute;left:8px;top:8px;width:34px;height:22px;background:red;border:0;padding:0;zoom:2";

/// The seventeen pages of the Python's table, each with where the button PAINTS on screen.
fn cases() -> Vec<(&'static str, HashMap<&'static str, String>, [f64; 4])> {
    vec![
        ("no zoom (control)", zoom_site("", "", "", None, None), [108.0, 108.0, 34.0, 22.0]),
        ("html zoom 1.5", zoom_site("zoom:1.5", "", "", None, None), [162.0, 162.0, 51.0, 33.0]),
        ("iframe element zoom 2", zoom_site("", "zoom:2", "", None, None), [216.0, 216.0, 68.0, 44.0]),
        ("html 1.5 and iframe 2", zoom_site("zoom:1.5", "zoom:2", "", None, None), [324.0, 324.0, 102.0, 66.0]),
        ("html zoom 0.5", zoom_site("zoom:0.5", "", "", None, None), [54.0, 54.0, 17.0, 11.0]),
        ("frame transform scale 0.5", zoom_site("", TRANSFORM_HALF, "", None, None), [104.0, 104.0, 17.0, 11.0]),
        ("html 1.5 and frame transform 0.5", zoom_site("zoom:1.5", TRANSFORM_HALF, "", None, None), [156.0, 156.0, 25.5, 16.5]),
        ("the button's own zoom 2 in a frame", zoom_site("", "", "", Some(OWN_ZOOM_BUTTON), None), [116.0, 116.0, 68.0, 44.0]),
        ("html 1.5 and the button's own zoom 2", zoom_site("zoom:1.5", "", "", Some(OWN_ZOOM_BUTTON), None), [174.0, 174.0, 102.0, 66.0]),
        ("the framed document's own html zoom 1.5", zoom_site("", "", "zoom:1.5", None, None), [112.0, 112.0, 51.0, 33.0]),
        ("nested, html 1.5", nested_site("zoom:1.5", "", "", ""), [192.0, 207.0, 51.0, 33.0]),
        ("nested, middle frame zoom 2", nested_site("", "zoom:2", "", ""), [256.0, 276.0, 68.0, 44.0]),
        ("nested, inner frame zoom 2", nested_site("", "", "zoom:2", ""), [156.0, 176.0, 68.0, 44.0]),
        ("nested, middle 2 and inner 1.5", nested_site("", "zoom:2", "zoom:1.5", ""), [284.0, 314.0, 102.0, 66.0]),
        ("nested, the middle document's html zoom 1.5", nested_site("", "", "", "zoom:1.5"), [142.0, 157.0, 51.0, 33.0]),
        ("nested, html 1.5 and middle 2 and inner 1.25", nested_site("zoom:1.5", "zoom:2", "zoom:1.25", ""), [405.0, 442.5, 127.5, 82.5]),
        ("nested, middle transform 0.5 and inner zoom 2", nested_site("", TRANSFORM_HALF, "zoom:2", ""), [128.0, 138.0, 34.0, 22.0]),
    ]
}

#[test]
fn every_zoom_and_transform_combination_reads_where_the_pixels_are() {
    let _g = serial();
    let rig = Rig::new();
    for (name, routes, want) in cases() {
        let site = serve(routes);
        open(&rig, &site);
        let fields = place_on(&rig, &site).unwrap_or_else(|s| panic!("{name}: a frame under zoom is measured, not refused: {s:?}"));
        let rect = fields.rect.unwrap_or_else(|| panic!("{name}: no rect"));
        for (i, (got, exp)) in rect.iter().zip(want.iter()).enumerate() {
            assert!((got - exp).abs() <= 0.75, "{name}: component {i} is {got}, the pixels say {exp}: {rect:?} against {want:?}");
        }
        paints_exactly(&rig, rect, name);
        assert!(fields.visible, "{name}");
        assert_eq!(fields.in_viewport, Some(true), "{name}");
        let _ = rig.browser.call(Some(&rig.page.session), "DOM.disable", codec::dict(vec![]), within(5));
    }
}

/// The two repros that found the defect: html zoom 1.5 read 108 (it paints at 162), an iframe at `zoom:2` read 108 (it paints at 216).
#[test]
fn the_two_reported_repros_are_not_the_quads_as_the_browser_gave_them() {
    let _g = serial();
    let rig = Rig::new();
    let site = serve(zoom_site("zoom:1.5", "", "", None, None));
    open(&rig, &site);
    let (backend, _) = find_target(&rig);
    // the raw fact the correction exists for: Chrome's own answer for the node is in the frame's units (108), not where it paints (162)
    let quads = rig.browser.call(Some(&rig.page.session), "DOM.getContentQuads", codec::dict(vec![("backendNodeId", Value::Int(backend))]), within(5)).expect("quads");
    let Some(Value::List(qs)) = quads.get("quads") else { panic!("{quads:?}") };
    let Some(Value::List(q)) = qs.first() else { panic!("{quads:?}") };
    let x = match q.first() {
        Some(Value::Float(f)) => *f,
        Some(Value::Int(n)) => *n as f64,
        other => panic!("{other:?}"),
    };
    assert!((x - 108.0).abs() < 0.75, "Chrome's quad for a framed node under html zoom 1.5 is the frame-local 108, not the painted 162: {x}");
    let fields = place_on(&rig, &site).expect("measured");
    let rect = fields.rect.unwrap();
    assert!((rect[0] - 162.0).abs() <= 0.75 && (rect[2] - 51.0).abs() <= 0.75, "{rect:?}");
}

/// An element in the TOP frame is never scaled or cross-checked, and html zoom does not move it.
#[test]
fn a_top_frame_element_under_html_zoom_is_unchanged() {
    let _g = serial();
    let rig = Rig::new();
    let site = serve(HashMap::from([("/", "<!doctype html><meta charset=utf-8><html style='zoom:1.5'><body style='margin:0'><div id=t style='position:absolute;left:40px;top:50px;width:30px;height:20px;background:red'></div>".to_string())]));
    open(&rig, &site);
    let top = rig.browser.top_frame(&rig.page.session, within(5)).unwrap();
    let doc = rig.browser.call(Some(&rig.page.session), "DOM.getDocument", codec::dict(vec![("depth", Value::Int(-1))]), within(10)).unwrap();
    let found = rig.browser.call(Some(&rig.page.session), "DOM.querySelector", codec::dict(vec![("nodeId", doc.get("root").and_then(|r| r.get("nodeId")).cloned().unwrap()), ("selector", Value::Str("#t".into()))]), within(5)).unwrap();
    let node = rig.browser.call(Some(&rig.page.session), "DOM.describeNode", codec::dict(vec![("nodeId", found.get("nodeId").cloned().unwrap())]), within(5)).unwrap();
    let Some(Value::Int(backend)) = node.get("node").and_then(|n| n.get("backendNodeId")) else { panic!("{node:?}") };
    let ctx = measure::context(&rig.browser, &rig.page).unwrap();
    let fields = measure::place(&rig.browser, &rig.page, *backend, Some(&top), &ctx).expect("measured");
    assert_eq!(fields.rect, Some([60.0, 75.0, 45.0, 30.0]), "{fields:?}");
    paints_exactly(&rig, [60.0, 75.0, 45.0, 30.0], "top frame under html zoom");
}

/// A frame rotated under zoom has no map to confirm the correction against: `zoom-mismatch`, never a wrong rect. Without the zoom it still measures.
#[test]
fn a_rotated_frame_under_zoom_is_a_zoom_mismatch_and_without_zoom_it_still_measures() {
    let _g = serial();
    let rig = Rig::new();
    let site = serve(zoom_site("zoom:1.5", "transform:rotate(10deg)", "", None, None));
    open(&rig, &site);
    match place_on(&rig, &site) {
        Err(Stop::Reason(why)) => assert!(why.starts_with("zoom-mismatch"), "{why}"),
        other => panic!("a rotated zoomed frame is refused by name, never measured: {other:?}"),
    }
    let site = serve(zoom_site("", "transform:rotate(10deg)", "", None, None));
    open(&rig, &site);
    let fields = place_on(&rig, &site).expect("a rotated frame with no zoom measures");
    assert!(fields.rect.is_some(), "{fields:?}");
}

/// The clip is judged in the same units: html zoom 1.5, the frame 100 tall (150 painted, 150..300 on screen), the button 60 tall at y 90 inside it:
/// 90 painted tall, of which 15 is inside the frame.
#[test]
fn the_clip_is_judged_in_the_same_units_under_zoom() {
    let _g = serial();
    let rig = Rig::new();
    let site = serve(zoom_site(
        "zoom:1.5",
        "",
        "",
        Some("position:absolute;left:8px;top:90px;width:34px;height:60px;background:red;border:0;padding:0"),
        Some("left:100px;top:100px;width:300px;height:100px;border:0"),
    ));
    open(&rig, &site);
    let fields = place_on(&rig, &site).expect("measured");
    let rect = fields.rect.unwrap();
    assert_eq!((rect[1], rect[3]), (285.0, 90.0), "{fields:?}");
    let clip = fields.clip_rect.expect("a clip");
    assert_eq!((clip[1], clip[3]), (285.0, 15.0), "{fields:?}");
    paints_exactly(&rig, clip, "clipped");
}
