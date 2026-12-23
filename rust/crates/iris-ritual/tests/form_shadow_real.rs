//! P8-30 (T-13), against the real browser, on the shoot path: a `<form>` answers its named controls BEFORE its own methods, in every world the isolated one
//! included, so a probe that calls a method THROUGH an element that might be a form reads the control instead. The page needs no script to do it. A page
//! whose forms carry such controls must still be judged as the same page without them: the defect the probes find is found, the reading is not null.
//!
//! The names in `NAMES` are the ones the frozen Python's probes read through before C-10 (`DOM`, `Element` and `HTMLFormElement` members the checks touch).
//! Three it did NOT survive, and the Rust port equalled it there until the C-10 fix of 2026-12-02 (`docs/gotchas/browser-cdp.md#78`): a control named
//! `getBoundingClientRect` left the overflow reading null on a page that pans sideways and the page `pass`ed, one named `getAttribute` left the contrast reading
//! null, and one named `parentElement` made a probe loop until its 15 s call timeout and the page `unverified:not-looked`. The in-page probes now read every
//! member through the isolated world's own prototypes (`jsprelude`, the `own` piece, `irisDom`), and the three are asserted below beside `INSIDE`, the other members
//! `irisDom` reads. (`document` is clobbered by a named form in the page's world and not in the isolated one, measured, so there is no document case.)
//!
//! **Without a browser these tests FAIL and never skip** (`common::chrome`).

mod common;


use common::*;
use iris_ritual::oneshot::{Judge, Outcome};
use iris_verdict::Value;

const NAMES: &[&str] = &[
    "getClientRects", "querySelectorAll", "querySelector", "closest", "contains", "checkVisibility", "children", "tagName", "ownerDocument", "style", "nodeType", "getRootNode",
    "hasAttribute", "dispatchEvent", "scrollIntoView", "attachShadow", "shadowRoot", "elements", "length", "offsetParent", "innerText", "textContent", "getAnimations",
    "namespaceURI", "localName", "id", "className", "classList",
];

/// The three names the frozen Python did not survive until C-10.
const THE_THREE: &[&str] = &["getBoundingClientRect", "getAttribute", "parentElement"];

/// The other members `irisDom` reads, shadowed in one form together.
const INSIDE: &[&str] = &[
    "parentNode", "assignedSlot", "nodeName", "childNodes", "clientWidth", "clientHeight", "clientLeft", "clientTop", "offsetWidth", "offsetHeight", "scrollTop",
    "scrollLeft", "scrollWidth", "scrollHeight", "matches", "scrollTo", "isConnected", "previousElementSibling", "getClientRects", "checkVisibility", "textContent",
];

/// A late-mounting page (a watch needs one change) whose form holds low-contrast text and a bar 3000 px wide, with `controls` in it.
fn page(controls: &str) -> String {
    format!(
        "<!doctype html><meta charset=utf-8><title>f</title><body style='margin:0;background:#fff'><h1>Dashboard</h1><p>Real content that renders every time.</p>\
<form id=f>{controls}<p id=lo style='color:#ccc;background:#fff;font-size:16px'>Low contrast text inside the form that is hard to read</p>\
<div style='width:3000px;height:10px;background:#eee'></div></form>\
<script>setTimeout(function(){{var p=document.createElement('p');p.textContent='mounted';document.body.appendChild(p)}},300)</script></body>"
    )
}

fn shoot(name: &str, html: String) -> Value {
    let me = Private::new(name);
    let site = Fixture::start(move |_, _| Reply::html(&html));
    let mut req = request(&site.url("/"));
    req.settle = Some(2.0);
    req.judge = Some(Judge { contrast: true, a11y: false, ledger: me.root.join("graduation.json"), planted: iris_ritual::assets::planted_dir(), root: iris_ritual::assets::root() });
    match me.shoot(&req).0 {
        Outcome::Result(v) => v,
        Outcome::Reached(r) => panic!("the page was stopped, not judged: {:?}", r.url),
    }
}

fn int(v: &Value, key: &str) -> i64 {
    match v.get(key) {
        Some(Value::Int(n)) => *n,
        other => panic!("{key} is not an int: {other:?} in {v:?}"),
    }
}

#[test]
fn a_form_with_no_shadowing_control_is_the_control_run() {
    let _g = serial();
    let v = shoot("form-control", page(""));
    assert_eq!(str_of(&v, "arm"), "fail:overflow", "{v:?}");
    let c = v.get("contrast").expect("contrast was asked");
    assert_eq!((int(c, "failing_total"), int(c, "not_measured"), int(c, "unmeasured")), (1, 0, 0), "{c:?}");
    assert!(matches!(v.get("overflow"), Some(Value::Dict(_))), "the overflow reading is a reading: {:?}", v.get("overflow"));
}

#[test]
fn a_form_whose_controls_are_named_like_the_members_a_probe_reads_is_judged_as_the_same_page() {
    let _g = serial();
    let controls: String = NAMES.iter().map(|n| format!("<input type=hidden name={n}>")).collect();
    let v = shoot("form-shadowed", page(&controls));
    assert_eq!(str_of(&v, "arm"), "fail:overflow", "the sideways pan is still found: {v:?}");
    assert!(str_of(&v, "reason").contains("3000px"), "{}", str_of(&v, "reason"));
    let c = v.get("contrast").expect("contrast was asked");
    assert_eq!(int(c, "failing_total"), 1, "the low-contrast text inside the form is still found: {c:?}");
    assert_eq!((int(c, "not_measured"), int(c, "unmeasured")), (0, 0), "and nothing was quietly left unmeasured: {c:?}");
    assert!(matches!(v.get("overflow"), Some(Value::Dict(_))), "the overflow reading is a reading, never null: {:?}", v.get("overflow"));
}

/// The control run's verdict, the overflow reading and the contrast counts, asserted of a page whose form or document carries a shadowing name.
fn assert_judged_as_the_control(what: &str, v: &Value) {
    assert_eq!(str_of(v, "arm"), "fail:overflow", "{what}: the sideways pan is still found: {v:?}");
    assert!(str_of(v, "reason").contains("3000px"), "{what}: {}", str_of(v, "reason"));
    let c = v.get("contrast").expect("contrast was asked");
    assert_eq!(int(c, "failing_total"), 1, "{what}: the low-contrast text inside the form is still found: {c:?}");
    assert_eq!((int(c, "not_measured"), int(c, "unmeasured")), (0, 0), "{what}: and nothing was quietly left unmeasured: {c:?}");
    assert!(matches!(v.get("overflow"), Some(Value::Dict(_))), "{what}: the overflow reading is a reading, never null: {:?}", v.get("overflow"));
}

#[test]
fn a_control_named_getboundingclientrect_cannot_turn_the_overflow_into_a_pass() {
    let _g = serial();
    assert_judged_as_the_control("getBoundingClientRect", &shoot("form-gbcr", page("<input type=hidden name=getBoundingClientRect>")));
}

#[test]
fn a_control_named_getattribute_cannot_null_the_contrast_reading() {
    let _g = serial();
    assert_judged_as_the_control("getAttribute", &shoot("form-getattr", page("<input type=hidden name=getAttribute>")));
}

#[test]
fn a_control_named_parentelement_cannot_make_a_probe_spin_to_its_timeout() {
    let _g = serial();
    let started = std::time::Instant::now();
    let v = shoot("form-parentel", page("<input type=hidden name=parentElement>"));
    assert_judged_as_the_control("parentElement", &v);
    assert!(started.elapsed().as_secs() < 14, "the climb ended at once, not at the 15 s call timeout: {:?}", started.elapsed());
    assert_ne!(str_of(&v, "arm"), "unverified:not-looked", "{v:?}");
}

#[test]
fn every_other_member_a_probe_reads_is_judged_as_the_same_page() {
    let _g = serial();
    assert_judged_as_the_control("INSIDE", &shoot("form-inside", page(&THE_THREE.iter().chain(INSIDE).map(|n| format!("<input type=hidden name={n}>")).collect::<String>())));
}

/// An XHTML document whose ROOT is a `<form>` with `control` in it, and a bar 3000 px wide: the root's own `scrollWidth` and `clientWidth` are read through
/// the isolated world's prototypes now, so a control named after either cannot make the reading NaN (JSON null) and the page a `pass` (C-10, 2026-12-03).
fn xhtml_root_form(name: &str, control: &str) -> Value {
    let me = Private::new(name);
    let html = format!(
        "<?xml version='1.0'?><form xmlns='http://www.w3.org/1999/xhtml' style='display:block'><input type='hidden' name='{control}'/><p>Real content that renders every time.</p>\
<div style='width:3000px;height:10px;background:#eee'></div></form>"
    );
    let site = Fixture::start(move |_, _| {
        let mut r = Reply::html(&html);
        r.headers = vec![("Content-Type".into(), "application/xhtml+xml; charset=utf-8".into())];
        r
    });
    let mut req = request(&site.url("/"));
    req.settle = Some(2.0);
    req.judge = Some(Judge { contrast: false, a11y: false, ledger: me.root.join("graduation.json"), planted: iris_ritual::assets::planted_dir(), root: iris_ritual::assets::root() });
    match me.shoot(&req).0 {
        Outcome::Result(v) => v,
        Outcome::Reached(r) => panic!("the page was stopped, not judged: {:?}", r.url),
    }
}

#[test]
fn an_xhtml_page_whose_root_is_a_form_is_read_as_the_same_page_under_a_control_named_scrollwidth() {
    let _g = serial();
    let ctl = xhtml_root_form("xhtml-root-control", "zzz");
    assert!(matches!(ctl.get("overflow"), Some(Value::Dict(_))), "the control run reads the geometry: {ctl:?}");
    assert_ne!(str_of(&ctl, "verdict"), "pass", "the control run finds the sideways pan: {ctl:?}");
    for name in ["scrollWidth", "clientWidth"] {
        let v = xhtml_root_form(&format!("xhtml-root-{name}"), name);
        assert_eq!((str_of(&v, "verdict"), str_of(&v, "arm")), (str_of(&ctl, "verdict"), str_of(&ctl, "arm")), "{name}: {v:?}");
        let (a, b) = (v.get("overflow").expect("overflow"), ctl.get("overflow").expect("overflow"));
        assert!(matches!(a.get("overflow"), Some(Value::Int(_) | Value::Float(_))), "{name}: the reading is a number, never null: {a:?}");
        assert_eq!((a.get("overflow"), a.get("scroll_width"), a.get("client_width")), (b.get("overflow"), b.get("scroll_width"), b.get("client_width")), "{name}");
    }
}
