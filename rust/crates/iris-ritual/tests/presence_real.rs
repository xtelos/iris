//! P8-30, against the real browser: the readiness wait (`--ready-*`). A page that mounts its control late is waited for and photographed after; one that
//! never mounts it is `unverified:not-ready`, never a pass; "present" means PAINTED (a control at `display:none`, a heading at `opacity:0` and a page
//! whose script lies about its own layout are not ready); and a text is asked of the painted text of the page, shadow roots included, a page whose
//! content is all a frame blind rather than absent.
//!
//! **Without a browser these tests FAIL and never skip** (`common::chrome`).

mod common;


use common::*;
use iris_ritual::oneshot::{Judge, Outcome};
use iris_verdict::Value;

/// One judged shoot of `html` with a readiness condition: `(role, name, nth)` or `(text)`.
fn shoot(name: &str, html: &'static str, role: Option<(&str, &str, Option<&str>)>, text: Option<&str>, timeout: f64) -> Value {
    let me = Private::new(name);
    let site = Fixture::start(move |_, _| Reply::html(html));
    let mut req = request(&site.url("/"));
    req.settle = None;
    if let Some((r, n, nth)) = role {
        req.ready.role = Some(r.to_string());
        req.ready.name = Some(n.to_string());
        req.ready.nth = nth.map(str::to_string);
    }
    req.ready.text = text.map(str::to_string);
    req.ready.timeout = Some(timeout);
    req.judge = Some(Judge { contrast: false, a11y: false, ledger: me.root.join("graduation.json"), planted: iris_ritual::assets::planted_dir(), root: iris_ritual::assets::root() });
    match me.shoot(&req).0 {
        Outcome::Result(v) => v,
        Outcome::Reached(r) => panic!("the page was not judged: {r:?}"),
    }
}

macro_rules! page {
    ($head:literal, $body:literal) => {
        concat!("<!doctype html><meta charset=utf-8><title>r</title><style>body{font-family:sans-serif;margin:24px}</style>", $head, "<h1>Dashboard</h1><p>Real content that renders every time.</p>", $body)
    };
}

fn ready(v: &Value) -> &Value {
    v.get("ready").unwrap_or_else(|| panic!("no ready in {v:?}"))
}

fn met(v: &Value) -> bool {
    ready(v).get("met") == Some(&Value::Bool(true))
}

fn reason_of(v: &Value) -> &str {
    ready(v).get("reason").and_then(Value::as_str).unwrap_or("")
}

#[test]
fn a_control_that_mounts_late_is_waited_for_and_the_page_is_judged_after_it() {
    let _g = serial();
    let v = shoot("late", page!("", "<script>setTimeout(function(){var b=document.createElement('button');b.textContent='Go';document.body.appendChild(b)},700)</script>"), Some(("button", "Go", None)), None, 5.0);
    assert!(met(&v), "{v:?}");
    assert!(matches!(ready(&v).get("polls"), Some(Value::Int(n)) if *n > 1), "it took more than one read: {:?}", ready(&v));
    assert_eq!(str_of(&v, "verdict"), "pass", "{v:?}");
}

#[test]
fn a_control_that_never_mounts_is_unverified_not_ready_and_the_sentence_says_what_was_read() {
    let _g = serial();
    let v = shoot("never", page!("", ""), Some(("button", "Go", None)), None, 1.0);
    assert_eq!(str_of(&v, "arm"), "unverified:not-ready", "{v:?}");
    assert_eq!(str_of(&v, "verdict"), "unverified");
    assert!(!met(&v));
    assert!(reason_of(&v).contains("was not found among the 0 node(s) iris listed, and that listing was incomplete, so iris cannot say it is absent"), "{}", reason_of(&v));
    assert!(str_of(&v, "reason").starts_with("the readiness condition button \"Go\" was not met within"), "{}", str_of(&v, "reason"));
    assert!(str_of(&v, "reason").contains("nothing in this capture is a pass"));
}

#[test]
fn a_control_that_is_in_the_tree_and_never_paints_is_not_ready() {
    // `display:none` removes a button from the accessibility tree; `opacity:0` keeps it in the tree and keeps the page from showing it
    let _g = serial();
    let v = shoot("opacity", page!("<style>#g{opacity:0}</style>", "<button id=g>Go</button>"), Some(("button", "Go", None)), None, 0.5);
    assert_eq!(str_of(&v, "arm"), "unverified:not-ready", "{v:?}");
    assert!(reason_of(&v).contains("button \"Go\" is present but not rendered (1 match(es), none visible)"), "{}", reason_of(&v));
    let v = shoot("shown", page!("", "<button id=g>Go</button>"), Some(("button", "Go", None)), None, 0.5);
    assert!(met(&v) && reason_of(&v) == "button \"Go\" is present and rendered", "{v:?}");
}

#[test]
fn a_page_whose_script_lies_about_its_layout_cannot_make_a_hidden_control_ready() {
    // I-7: the read runs in iris's isolated world, so a page that redefines `getBoundingClientRect` and `getComputedStyle` moves nothing
    let _g = serial();
    let hostile = page!(
        "<style>#g{opacity:0}</style><script>Element.prototype.getBoundingClientRect=function(){return {x:0,y:0,left:0,top:0,right:50,bottom:20,width:50,height:20}};window.getComputedStyle=function(){return {display:'block',visibility:'visible',opacity:'1'}}</script>",
        "<button id=g>Go</button>"
    );
    let v = shoot("hostile", hostile, Some(("button", "Go", None)), None, 0.5);
    assert_eq!(str_of(&v, "arm"), "unverified:not-ready", "{v:?}");
}

#[test]
fn a_position_names_one_of_several_and_any_one_painted_match_is_enough_without_one() {
    let _g = serial();
    let two = page!("<style>.x{opacity:0}</style>", "<button class=x>Go</button><button>Go</button>");
    assert!(met(&shoot("any", two, Some(("button", "Go", None)), None, 0.5)), "two matches are present when any one paints");
    let first = shoot("nth0", two, Some(("button", "Go", Some("0"))), None, 0.5);
    assert!(!met(&first), "the first Go is the hidden one: {first:?}");
    assert!(met(&shoot("nth1", two, Some(("button", "Go", Some("1"))), None, 0.5)));
}

#[test]
fn a_heading_has_no_node_in_the_listing_and_is_asked_through_the_tree() {
    let _g = serial();
    let v = shoot("heading", "<!doctype html><meta charset=utf-8><title>r</title><h2>Welcome back</h2><p>Real content that renders every time.</p>", Some(("heading", "Welcome back", None)), None, 0.5);
    assert!(met(&v), "{v:?}");
    let v = shoot("faded", "<!doctype html><meta charset=utf-8><title>r</title><h2 style=opacity:0>Welcome back</h2><p>Real content that renders every time.</p>", Some(("heading", "Welcome back", None)), None, 0.5);
    assert_eq!(str_of(&v, "arm"), "unverified:not-ready", "{v:?}");
    assert!(reason_of(&v).contains("heading \"Welcome back\" is present but not rendered"), "{}", reason_of(&v));
}

#[test]
fn a_text_is_asked_of_the_painted_text_of_the_page() {
    let _g = serial();
    let v = shoot("text", page!("", "<p>Order confirmed</p>"), None, Some("Order confirmed"), 0.5);
    assert!(met(&v) && reason_of(&v) == "text \"Order confirmed\" is in the page's painted text", "{v:?}");
    let v = shoot("hidden", page!("", "<p style=display:none>Order confirmed</p>"), None, Some("Order confirmed"), 0.5);
    assert_eq!(str_of(&v, "arm"), "unverified:not-ready", "{v:?}");
    assert!(reason_of(&v).contains("is not in the page's painted text ("), "{}", reason_of(&v));
}

#[test]
fn a_text_in_an_open_and_in_a_closed_shadow_root_is_found() {
    let _g = serial();
    let open = page!("", "<div id=h></div><script>document.getElementById('h').attachShadow({mode:'open'}).innerHTML='<p>Inside open</p>'</script>");
    assert!(met(&shoot("open-root", open, None, Some("Inside open"), 0.5)));
    let closed = page!("", "<div id=h></div><script>document.getElementById('h').attachShadow({mode:'closed'}).innerHTML='<p>Inside closed</p>'</script>");
    let v = shoot("closed-root", closed, None, Some("Inside closed"), 0.5);
    assert!(met(&v), "a closed root is read through CDP on a miss: {v:?}");
}

#[test]
fn a_page_whose_content_is_all_a_frame_is_blind_never_absent() {
    // "the frame holds it" is a different answer from "the page does not have it": the reason says iris could not read, and it is never a definite miss
    let _g = serial();
    let v = shoot("frame-only", "<!doctype html><meta charset=utf-8><title>r</title><iframe src=\"data:text/html,<p>Inside frame</p>\" style=\"width:600px;height:400px\"></iframe>", None, Some("Inside frame"), 0.5);
    assert_eq!(str_of(&v, "arm"), "unverified:not-ready", "{v:?}");
    assert!(reason_of(&v).contains("iris could not decide whether text \"Inside frame\" is on the page: the page has no visible text of its own and"), "{}", reason_of(&v));
    assert_eq!(ready(&v).get("complete"), Some(&Value::Bool(false)));
}

#[test]
fn an_unmet_condition_never_lifts_and_a_met_one_moves_nothing() {
    // met: the verdict is the page's own (here an unsettled-free pass); unmet over a page that is otherwise fine is still not a pass
    let _g = serial();
    let v = shoot("moves-nothing", page!("", "<button>Go</button>"), Some(("button", "Go", None)), None, 0.5);
    assert_eq!(str_of(&v, "verdict"), "pass", "{v:?}");
    assert_eq!(ready(&v).get("rewatched"), Some(&Value::Bool(false)));
    let v = shoot("unmet", page!("", "<button>Go</button>"), Some(("button", "Stop", None)), None, 0.5);
    assert_ne!(str_of(&v, "verdict"), "pass", "{v:?}");
}

#[test]
fn a_dialog_the_page_raises_outranks_a_condition_it_never_met() {
    // `unverified:dialog` ranks above `unverified:not-ready` (a dialog iris dismissed can be WHY it never became ready)
    let _g = serial();
    let v = shoot("dialog", page!("", "<script>alert('hello')</script>"), None, Some("never appears on this page"), 0.5);
    assert_eq!(str_of(&v, "arm"), "unverified:dialog", "{v:?}");
}
