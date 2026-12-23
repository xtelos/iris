//! P8-29 review round 1, kept by P8-30, against the real browser: what a page CARRIES must not be hidden from the judge by where its owner sits. (The file
//! keeps its name from the row that stopped a native `shoot` at a "premise"; since P8-30 nothing stops: the judge READS every part, and these pages are the
//! guard that it still cannot be made blind to one.)
//!
//! The frozen Python counts frames from `Page.getFrameTree` (`frames.survey`), which lists a frame wherever its owner element sits. A DOM walk
//! cannot enter a CLOSED shadow root, so a full-viewport sandboxed iframe inside one was a `pass` where the Python says `unverified:unread`
//! (a false green). Every test here is a page the native judge must answer exactly as the Python would; none may be a `pass` that never looked.
//!
//! **Without a browser these tests FAIL and never skip** (`common::chrome`).

mod common;


use common::*;
use iris_browser::discover::Mode;
use iris_browser::pin::Target;
use iris_ritual::checks;
use iris_ritual::graduation::Ctx;
use iris_ritual::oneshot::{Judge, Outcome};
use iris_ritual::proof::{self, World};
use iris_ritual::verify::{self, Options};
use iris_state::dirs::Platform;
use iris_verdict::Value;

fn judge(me: &Private) -> Judge {
    Judge { contrast: false, a11y: false, ledger: me.root.join("graduation.json"), planted: iris_ritual::assets::planted_dir(), root: iris_ritual::assets::root() }
}

fn judged(me: &Private, html: &'static str) -> Outcome {
    let site = Fixture::start(move |_, _| Reply::html(html));
    let mut req = request(&site.url("/"));
    req.settle = Some(0.0);
    req.judge = Some(judge(me));
    me.shoot(&req).0
}

/// The sentence of the premise that stopped a judged run: `Reached` with a `premise`, never a result.
#[allow(dead_code)]
fn premise(out: &Outcome) -> &str {
    match out {
        Outcome::Reached(r) => panic!("no premise is left to stop a page: {r:?}"),
        Outcome::Result(v) => panic!("the page was ANSWERED ({} / {:?}) where it carries what only P8-30 reads: a false green", str_of(v, "verdict"), v.get("reason")),
    }
}

/// A page with text of its own and a full-viewport host whose `MODE` shadow root holds `INNER`.
macro_rules! shadow_page {
    ($mode:literal, $inner:literal) => {
        concat!(
            "<!doctype html><meta charset=utf-8><title>shadow</title><body style=\"margin:0\"><h1>Dashboard</h1><p>Real content that renders every time.</p>",
            "<div id=h style=\"position:fixed;inset:0\"></div><script>",
            "var r=document.getElementById('h').attachShadow({mode:'",
            $mode,
            "'});r.innerHTML='",
            $inner,
            "';</script></body>"
        )
    };
}

macro_rules! frame_page {
    ($mode:literal) => {
        shadow_page!($mode, "<iframe sandbox srcdoc=\"&lt;p&gt;inside&lt;/p&gt;\" style=\"width:100vw;height:100vh;border:0\"></iframe>")
    };
}

#[test]
fn a_canvas_in_a_closed_shadow_root_is_answered_as_the_python_answers_it() {
    // The Python's census reads a closed root only when the content predicate went into one (a page with content of its own never does), so a
    // closed-root canvas on a page with text is a `pass` with `canvases: 0`: the residual `docs/gotchas/verify-and-arms.md` names. The native
    // census is the same read, so the answer is the same (P8-30); the golden of `st-vt-closed-roots-*` holds it equal.
    let _g = serial();
    let me = Private::new("closed-canvas");
    match judged(&me, shadow_page!("closed", "<canvas width=300 height=150></canvas>")) {
        Outcome::Result(v) => {
            assert_eq!(str_of(&v, "verdict"), "pass", "{v:?}");
            assert_eq!(v.get("canvases"), Some(&Value::Int(0)));
        }
        Outcome::Reached(r) => panic!("answered, not stopped: {:?}", r.url),
    }
}

#[test]
fn a_closed_shadow_root_that_holds_no_frame_and_no_canvas_is_still_judged_whole() {
    // the premises are not a blanket stop: a closed root with plain content is read and the page passes, as on the Python's side
    let _g = serial();
    let me = Private::new("closed-plain");
    let out = judged(&me, shadow_page!("closed", "<p>just text in a closed root</p>"));
    match out {
        Outcome::Result(v) => assert_eq!(str_of(&v, "verdict"), "pass", "{v:?}"),
        Outcome::Reached(r) => panic!("a plain closed-root page must be answered whole, not stopped: {:?}", r.url),
    }
}

#[test]
fn the_graduation_verify_never_passes_a_page_with_a_frame_in_a_closed_root() {
    // `graduation record` and the planted proof go through `verify_page`, which surveys the same frames
    let _g = serial();
    let me = Private::new("closed-frame-grad");
    let site = Fixture::start(|_, _| Reply::html(frame_page!("closed")));
    let w = World { env: &me.env, chrome_override: Some(chrome().into_os_string()), platform: Platform::Linux, target: Target::current(), discovery: Mode::PythonParity };
    let live = proof::launch(&w, (1280, 800)).expect("a browser");
    let ctx = Ctx::new(&me.env, me.root.join("graduation.json"), iris_ritual::assets::planted_dir(), iris_ritual::assets::root());
    let mut opts = Options::for_check(checks::get("images").unwrap());
    opts.settle = Some(0.0);
    let out = verify::verify_page(&ctx, &iris_ritual::assets::planted_dir(), &live.browser, &live.page, &site.url("/"), &opts);
    println!("{} / {:?} / {}", str_of(&out, "verdict"), out.get("arm"), str_of(&out, "reason"));
    assert_ne!(str_of(&out, "verdict"), "pass", "{out:?}");
    assert_eq!(str_of(&out, "verdict"), "unverified");
    // the frame survey judges it now: a full-viewport sandboxed frame is unread content, whatever root hides its owner
    assert_eq!(out.get("arm"), Some(&Value::Str("unverified:unread".to_string())), "{out:?}");
}

#[test]
fn the_frame_tree_names_a_frame_whatever_root_hides_it_and_none_for_a_page_without_one() {
    // `frames_in_tree` is the Python's own source of "this page carries a frame", read apart from any DOM walk: the closed-root walk finds the
    // same frame now, so only this test pins that the tree itself is asked.
    let _g = serial();
    let me = Private::new("frame-tree");
    let w = World { env: &me.env, chrome_override: Some(chrome().into_os_string()), platform: Platform::Linux, target: Target::current(), discovery: Mode::PythonParity };
    let live = proof::launch(&w, (1280, 800)).expect("a browser");
    let deadline = || iris_cdp::Deadline::after(std::time::Duration::from_secs(30));
    for (html, want) in [(frame_page!("closed"), Some(1)), (frame_page!("open"), Some(1)), (shadow_page!("closed", "<p>text</p>"), Some(0))] {
        let site = Fixture::start(move |_, _| Reply::html(html));
        live.browser.navigate(&live.page, &site.url("/"), deadline()).unwrap();
        assert_eq!(verify::frames_in_tree(&live.browser, &live.page), want, "{html}");
    }
}

// ---------------------------------------------------------------------------------------------------------------- P8-29 review round 2

/// review round 2: a page that paints NOTHING at first (white on white, with a link and a button so the settle watch has an identity), changes
/// its invisible text at 1.2 s and mounts something later. With a settle budget the zero-ink loop of `collect_run` re-photographs until a
/// capture paints, and the capture it swaps in is the one judged. The frame tree and the canvas walk were read ONCE, before the first capture.
macro_rules! late_page {
    ($at:literal, $mount:literal) => {
        concat!(
            "<!doctype html><meta charset=utf-8><title>late</title><body style=\"background:#fff;margin:0\">",
            "<p id=t style=\"color:#fff\">loading, white on white</p>",
            "<a href=\"#x\" style=\"color:#fff;text-decoration:none\">a white link</a>",
            "<button style=\"color:#fff;background:#fff;border:0\">white button</button>",
            "<script>setTimeout(function(){t.textContent='loaded, still white on white';},1200);",
            "setTimeout(function(){",
            $mount,
            "},",
            $at,
            ");</script></body>"
        )
    };
}

/// review's page (`zink-frame4.html`): an 85% sandboxed iframe at 4 s, below the controls so occlusion stays clean, with ink inside it.
const LATE_FRAME: &str = late_page!(
    "4000",
    "var f=document.createElement('iframe');f.setAttribute('sandbox','');f.srcdoc=\"<body style='background:#c00;color:#fff'><h1>inside a frame</h1><p>lots of text here so there is ink</p></body>\";f.style.cssText='position:fixed;left:0;top:120px;width:100vw;height:calc(100vh - 120px);border:0';document.body.appendChild(f);"
);

/// Visible text and a WebGL canvas at 5 s: the Python passes it with `canvases: 1` and the "not bounce-tested" caveat.
const LATE_CANVAS: &str = late_page!(
    "5000",
    "t.style.color='#000';t.textContent='the app has painted';var c=document.createElement('canvas');c.width=300;c.height=150;document.body.appendChild(c);c.getContext('webgl');"
);

fn judged_settling(me: &Private, html: &'static str, settle: f64) -> Outcome {
    let site = Fixture::start(move |_, _| Reply::html(html));
    let mut req = request(&site.url("/"));
    req.settle = Some(settle);
    req.judge = Some(judge(me));
    me.shoot(&req).0
}

#[test]
fn a_canvas_that_mounts_during_the_zero_ink_recapture_is_counted_and_the_pass_says_it_was_not_bounced() {
    // review r2: Rust `pass` with `canvases: 0` and no caveat, where the Python passes with `canvases: 1` and says the canvas was not bounce-tested.
    // The census is read after the re-capture loop (as the Python reads it), so the canvas that mounted in it is counted.
    let _g = serial();
    let me = Private::new("late-canvas");
    match judged_settling(&me, LATE_CANVAS, 8.0) {
        Outcome::Result(v) => {
            assert_eq!(str_of(&v, "verdict"), "pass", "{v:?}");
            assert_eq!(v.get("canvases"), Some(&Value::Int(1)));
            assert!(str_of(&v, "reason").contains("1 canvas(es) on this page were NOT bounce-tested"), "{}", str_of(&v, "reason"));
        }
        Outcome::Reached(r) => panic!("answered, not stopped: {:?}", r.url),
    }
}

#[test]
fn a_page_that_paints_late_with_no_frame_or_canvas_is_still_judged_whole() {
    // the control: the re-check is not a blanket stop on a re-capture; text that turns visible at 4 s is a page like any other
    let _g = serial();
    let me = Private::new("late-plain");
    match judged_settling(&me, late_page!("4000", "t.style.color='#000';t.textContent='the app has painted';"), 8.0) {
        Outcome::Result(v) => {
            println!("late plain: {} / {}", str_of(&v, "verdict"), str_of(&v, "reason"));
            assert_eq!(str_of(&v, "verdict"), "pass", "{v:?}");
        }
        Outcome::Reached(r) => panic!("a late page with nothing P8-30 reads must be answered whole: {:?}", r.url),
    }
}

#[test]
fn the_graduation_verify_rechecks_after_a_recapture_too() {
    // `graduation record` and the planted proof share `collect_run`, so they carry the same loop when their options carry a settle budget
    let _g = serial();
    let me = Private::new("late-frame-grad");
    let site = Fixture::start(|_, _| Reply::html(LATE_FRAME));
    let w = World { env: &me.env, chrome_override: Some(chrome().into_os_string()), platform: Platform::Linux, target: Target::current(), discovery: Mode::PythonParity };
    let live = proof::launch(&w, (1280, 800)).expect("a browser");
    let ctx = Ctx::new(&me.env, me.root.join("graduation.json"), iris_ritual::assets::planted_dir(), iris_ritual::assets::root());
    let mut opts = Options::for_check(checks::get("images").unwrap());
    opts.settle = Some(8.0);
    let out = verify::verify_page(&ctx, &iris_ritual::assets::planted_dir(), &live.browser, &live.page, &site.url("/"), &opts);
    println!("{} / {:?} / {}", str_of(&out, "verdict"), out.get("arm"), str_of(&out, "reason"));
    assert_ne!(str_of(&out, "verdict"), "pass", "{out:?}");
    assert_eq!(out.get("arm"), Some(&Value::Str("unverified:unread".to_string())), "{out:?}");
}
