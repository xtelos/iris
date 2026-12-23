//! P8-30, against the real browser: the frame survey and its dominance rule, and every reading that reads a frame.
//!
//! A `pass` is also a statement about the frames of the page. A frame iris cannot enter (cross-origin, sandboxed, an `<embed>`, one it could not place)
//! is UNREAD, named, and costs the `pass` only when the unread frames TOGETHER cover a quarter of the viewport (the union of their visible rects, an
//! overlap once, compared exactly). A same-origin frame is READ by overflow, occlusion and contrast, each in that frame's own isolated world, and a frame
//! a reading failed on is never a frame that was checked clean. The frozen Python is the oracle (`st-vt-frames-*` hold the whole results equal); this
//! file holds the behaviour with each piece of the handling removed in mind.
//!
//! **Without a browser these tests FAIL and never skip** (`common::chrome`).

mod common;


use common::*;
use iris_ritual::oneshot::{Judge, Outcome};
use iris_verdict::Value;

/// One shoot of `/` on a server that also answers `/f` (a same-origin frame page) with `frame_html`.
fn shoot(name: &str, host: &'static str, frame_html: &'static str, settle: Option<f64>, contrast: bool) -> Value {
    let me = Private::new(name);
    let site = Fixture::start(move |seen, _| if seen.path.starts_with("/f") { Reply::html(frame_html) } else { Reply::html(host) });
    let mut req = request(&site.url("/"));
    req.settle = settle;
    req.judge = Some(Judge { contrast, a11y: false, ledger: me.root.join("graduation.json"), planted: iris_ritual::assets::planted_dir(), root: iris_ritual::assets::root() });
    match me.shoot(&req).0 {
        Outcome::Result(v) => v,
        Outcome::Reached(r) => panic!("the page was stopped, not judged: {:?}", r.url),
    }
}

fn frames(v: &Value) -> &Value {
    v.get("frames").unwrap_or_else(|| panic!("no frames key: {v:?}"))
}

fn n(v: &Value, key: &str) -> i64 {
    match v.get(key) {
        Some(Value::Int(n)) => *n,
        other => panic!("{key} is not an int: {other:?}"),
    }
}

const HEAD: &str = "<!doctype html><meta charset=utf-8><title>f</title><body style=\"margin:0\"><h1>Dashboard</h1><p>Real content that renders every time.</p>";
macro_rules! page {
    () => {
        concat!("<!doctype html><meta charset=utf-8><title>f</title><body style=\"margin:0\"><h1>Dashboard</h1><p>Real content that renders every time.</p>", "</body>")
    };
    ($($body:tt)+) => {
        concat!("<!doctype html><meta charset=utf-8><title>f</title><body style=\"margin:0\"><h1>Dashboard</h1><p>Real content that renders every time.</p>", $($body)+, "</body>")
    };
}

/// A sandboxed `srcdoc` frame: no document iris can enter, so it is UNREAD and `sandboxed`, whatever it holds.
macro_rules! sandboxed {
    ($style:literal) => {
        concat!("<iframe sandbox srcdoc=\"&lt;p&gt;inside&lt;/p&gt;\" style=\"border:0;", $style, "\"></iframe>")
    };
}

#[test]
fn a_page_with_no_frame_has_a_survey_that_found_none() {
    let _g = serial();
    let v = shoot("none", page!(), "", None, false);
    assert_eq!(str_of(&v, "verdict"), "pass", "{v:?}");
    let f = frames(&v);
    assert_eq!((n(f, "count"), n(f, "unread")), (0, 0), "{f:?}");
    assert_eq!(f.get("measured"), Some(&Value::Bool(true)));
    assert_eq!(f.get("dominates"), Some(&Value::Bool(false)));
}

#[test]
fn unread_frames_covering_a_quarter_of_the_viewport_are_unverified_unread_never_a_pass() {
    // the frame is 1280 x 400 of a 1280 x 800 viewport: half, over the quarter. (a page whose content sits where iris cannot read is blind)
    let _g = serial();
    let v = shoot("half", page!(sandboxed!("position:fixed;left:0;top:0;width:100vw;height:50vh")), "", None, false);
    assert_eq!(str_of(&v, "verdict"), "unverified", "{v:?}");
    assert_eq!(str_of(&v, "arm"), "unverified:unread");
    let reason = str_of(&v, "reason");
    assert!(reason.starts_with("the frames iris did not read cover 50% of the viewport (the threshold is 25%): 1 frame(s) iris did not read: (srcdoc) (sandboxed)"), "{reason}");
    let f = frames(&v);
    assert_eq!(f.get("dominates"), Some(&Value::Bool(true)));
    assert_eq!(f.get("union"), Some(&Value::Float(0.5)));
    assert_eq!((n(f, "count"), n(f, "unread"), n(f, "read")), (1, 1, 0));
}

#[test]
fn an_unread_frame_under_a_quarter_passes_and_the_pass_names_it() {
    // 600 x 200 is 11.7 percent: a widget slot never moves a verdict, but a `pass` says which frame it did not read
    let _g = serial();
    let v = shoot("slot", page!(sandboxed!("position:fixed;right:0;bottom:0;width:600px;height:200px")), "", None, false);
    assert_eq!(str_of(&v, "verdict"), "pass", "{v:?}");
    let reason = str_of(&v, "reason");
    assert!(reason.contains("(1 frame(s) iris did not read: (srcdoc) (sandboxed))"), "{reason}");
    let f = frames(&v);
    assert_eq!(f.get("dominates"), Some(&Value::Bool(false)));
    assert_eq!(f.get("union"), Some(&Value::Float(0.1172)));
}

#[test]
fn two_overlapping_frames_are_counted_once_and_two_apart_are_counted_twice() {
    // each 640 x 330 is 20.6 percent: alone under the quarter. On top of each other the union is 20.6 (a pass); side by side 41.2 (unread).
    let _g = serial();
    let one = "position:fixed;left:0;top:0;width:640px;height:330px";
    let _ = one;
    let stacked = shoot("stacked", page!(sandboxed!("position:fixed;left:0;top:0;width:640px;height:330px"), sandboxed!("position:fixed;left:0;top:0;width:640px;height:330px")), "", None, false);
    assert_eq!(str_of(&stacked, "verdict"), "pass", "{stacked:?}");
    assert_eq!(frames(&stacked).get("union"), Some(&Value::Float(0.2062)));
    let apart = shoot("apart", page!(sandboxed!("position:fixed;left:0;top:0;width:640px;height:330px"), sandboxed!("position:fixed;left:640px;top:0;width:640px;height:330px")), "", None, false);
    assert_eq!(str_of(&apart, "arm"), "unverified:unread", "{apart:?}");
    assert_eq!(frames(&apart).get("union"), Some(&Value::Float(0.4125)));
}

#[test]
fn the_quarter_is_decided_exactly_not_by_a_rounded_share() {
    // 640 x 400 is exactly a quarter of 1280 x 800 (a `>=`), and 640 x 399.95 is a hair under it: the share READS 0.25 at four places for both, and only the exact one tells them apart
    let _g = serial();
    let at = shoot("exact", page!(sandboxed!("position:fixed;left:0;top:0;width:640px;height:400px")), "", None, false);
    assert_eq!(str_of(&at, "arm"), "unverified:unread", "{at:?}");
    let under = shoot("under", page!(sandboxed!("position:fixed;left:0;top:0;width:640px;height:399.95px")), "", None, false);
    assert_eq!(str_of(&under, "verdict"), "pass", "{under:?}");
    assert_eq!(frames(&under).get("union"), Some(&Value::Float(0.25)));
}

#[test]
fn a_frame_nobody_displays_is_named_not_shown_and_never_unread_content() {
    let _g = serial();
    let v = shoot("hidden", page!("<iframe sandbox srcdoc=\"x\" style=\"display:none\"></iframe>"), "", None, false);
    assert_eq!(str_of(&v, "verdict"), "pass", "{v:?}");
    let f = frames(&v);
    assert_eq!((n(f, "count"), n(f, "not_shown"), n(f, "unread"), n(f, "shown")), (1, 1, 0, 0), "{f:?}");
    assert!(!str_of(&v, "reason").contains("did not read"), "{}", str_of(&v, "reason"));
}

#[test]
fn a_same_origin_frame_is_read_in_its_own_world_by_overflow_occlusion_and_contrast() {
    let _g = serial();
    let v = shoot("read", page!("<iframe src=\"/f\" style=\"border:0;position:fixed;left:0;top:200px;width:600px;height:300px\"></iframe>"), "<!doctype html><meta charset=utf-8><body><p>inside the frame</p><button>Go</button></body>", None, true);
    assert_eq!(str_of(&v, "verdict"), "pass", "{v:?}");
    let f = frames(&v);
    assert_eq!((n(f, "count"), n(f, "read"), n(f, "unread")), (1, 1, 0), "{f:?}");
    let asked: Vec<&str> = match f.get("checks_asked") {
        Some(Value::List(l)) => l.iter().filter_map(Value::as_str).collect(),
        other => panic!("{other:?}"),
    };
    for check in ["overflow", "occlusion", "contrast"] {
        assert!(asked.contains(&check), "{check} did not read the frame: {asked:?}");
    }
    assert_eq!(v.get("overflow").and_then(|o| o.get("frames_read")), Some(&Value::Int(1)), "the overflow reading says it read one frame");
    assert!(!str_of(&v, "reason").contains("did not read"));
}

#[test]
fn a_frame_that_pans_sideways_is_an_overflow_finding_named_by_its_host() {
    // `unverified:overflow` because nobody asked iris to watch this page settle; the page itself does not overflow, the frame does
    let _g = serial();
    let v = shoot(
        "frame-overflow",
        page!("<iframe src=\"/f\" style=\"border:0;position:fixed;left:0;top:200px;width:600px;height:300px\"></iframe>"),
        "<!doctype html><meta charset=utf-8><body style=\"margin:0\"><div style=\"width:1500px;height:40px;background:#ccc\">wide</div></body>",
        None,
        false,
    );
    assert_eq!(str_of(&v, "arm"), "unverified:overflow", "{v:?}");
    assert!(str_of(&v, "reason").contains("in the frame 127.0.0.1:"), "{}", str_of(&v, "reason"));
    assert!(str_of(&v, "reason").contains("that frame pans sideways"), "{}", str_of(&v, "reason"));
}

#[test]
fn a_widget_slot_that_overflows_its_box_never_moves_a_verdict() {
    // 120 x 60 is under the page-like floor: its own overflow is read (`small`) and is the embedder's sizing, not a page that pans sideways
    let _g = serial();
    let v = shoot(
        "slot-overflow",
        page!("<iframe src=\"/f\" style=\"border:0;position:fixed;left:0;top:200px;width:120px;height:60px\"></iframe>"),
        "<!doctype html><meta charset=utf-8><body style=\"margin:0\"><div style=\"width:1500px;height:40px;background:#ccc\">wide</div></body>",
        None,
        false,
    );
    assert_eq!(str_of(&v, "verdict"), "pass", "{v:?}");
    let entry = match v.get("overflow").and_then(|o| o.get("frames")) {
        Some(Value::List(l)) if l.len() == 1 => &l[0],
        other => panic!("the small frame's reading is kept: {other:?}"),
    };
    assert_eq!(entry.get("small"), Some(&Value::Bool(true)));
}

#[test]
fn a_control_covered_inside_a_frame_is_occluded_and_the_reason_names_the_frame() {
    let _g = serial();
    let v = shoot(
        "frame-occluded",
        page!("<iframe src=\"/f\" style=\"border:0;position:fixed;left:0;top:200px;width:600px;height:300px\"></iframe>"),
        "<!doctype html><meta charset=utf-8><body style=\"margin:0\"><button style=\"position:absolute;left:20px;top:20px;width:120px;height:40px\">Pay</button><div style=\"position:absolute;left:0;top:0;width:300px;height:120px;background:#fee\">cover</div></body>",
        None,
        false,
    );
    assert_eq!(str_of(&v, "arm"), "unverified:occluded", "{v:?}");
    let reason = str_of(&v, "reason");
    assert!(reason.contains("in the frame 127.0.0.1:"), "{reason}");
    assert!(reason.contains("Pay") || reason.contains("button"), "{reason}");
}

#[test]
fn a_control_in_a_frame_that_the_embedding_page_covers_is_named_partly_read_never_a_clean_sweep() {
    // the frame's own hit test can never meet an element of the page that embeds it, so the sweep is made again from the top: a banner over a frame's
    // button reads `partly_read` and the pass SAYS so
    let _g = serial();
    let v = shoot(
        "frame-covered-by-embedder",
        page!("<iframe src=\"/f\" style=\"border:0;position:fixed;left:0;top:200px;width:600px;height:300px\"></iframe><div id=banner style=\"position:fixed;left:0;top:200px;width:600px;height:120px;background:#eee\">cookie banner</div>"),
        "<!doctype html><meta charset=utf-8><body style=\"margin:0\"><button style=\"position:absolute;left:20px;top:20px;width:120px;height:40px\">Accept</button></body>",
        None,
        false,
    );
    assert_eq!(str_of(&v, "verdict"), "pass", "{v:?}");
    let reason = str_of(&v, "reason");
    assert!(reason.contains("control(s) in the frame 127.0.0.1:") && reason.contains("sit under something the embedding page draws"), "{reason}");
    assert!(v.get("occlusion").and_then(|o| o.get("partly_read")).is_some(), "{v:?}");
}

#[test]
fn low_contrast_text_inside_a_same_origin_frame_is_measured_and_named_by_its_frame() {
    let _g = serial();
    let v = shoot(
        "frame-contrast",
        page!("<iframe src=\"/f\" style=\"border:0;position:fixed;left:0;top:200px;width:600px;height:300px\"></iframe>"),
        "<!doctype html><meta charset=utf-8><body style=\"margin:0;background:#fff\"><p style=\"color:#bbb;font-size:20px\">pale grey text inside the frame</p></body>",
        None,
        true,
    );
    // the text inside the frame is measured against the pixels painted behind it, and the finding names the frame
    assert_eq!(str_of(&v, "verdict"), "fail:contrast", "{v:?}");
    assert!(str_of(&v, "reason").contains("in the frame 127.0.0.1:"), "{}", str_of(&v, "reason"));
}

#[test]
fn a_frame_that_mounts_while_the_zero_ink_loop_waits_is_surveyed_and_the_verdict_is_unread() {
    // moved from the P8-29 premises: the page paints nothing for 4 s (white on white), then mounts an 85% sandboxed frame. The loop re-photographs
    // and surveys again, so the frame is in the verdict.
    let _g = serial();
    let v = shoot(
        "late-frame",
        concat!(
            "<!doctype html><meta charset=utf-8><title>late</title><body style=\"background:#fff;margin:0\">",
            "<p id=t style=\"color:#fff\">loading, white on white</p>",
            "<a href=\"#x\" style=\"color:#fff;text-decoration:none\">a white link</a>",
            "<button style=\"color:#fff;background:#fff;border:0\">white button</button>",
            "<script>setTimeout(function(){t.textContent='loaded, still white on white';},1200);",
            "setTimeout(function(){var f=document.createElement('iframe');f.setAttribute('sandbox','');f.srcdoc=\"<body style='background:#c00;color:#fff'><h1>inside a frame</h1><p>lots of text here so there is ink</p></body>\";f.style.cssText='position:fixed;left:0;top:120px;width:100vw;height:calc(100vh - 120px);border:0';document.body.appendChild(f);},4000);</script></body>"
        ),
        "",
        Some(8.0),
        false,
    );
    // THE SAME ANSWER EVERY TIME, whichever instant the frame mounts at. The survey is taken before a capture AND after it (`Survey::after_capture`,
    // stricter than the frozen Python, which keeps the race: a frame that mounted between its survey and its capture was in the picture and not in the
    // survey, and the page could `pass` with it, one run in twelve under load). The frame is in the picture of the capture that painted, so it is in the
    // survey that capture is judged with: unread, 85% of the viewport, dominating. `survey_race_real.rs` mounts the frame in that window on purpose.
    assert_eq!(str_of(&v, "arm"), "unverified:unread", "{v:?}");
    assert_eq!(frames(&v).get("dominates"), Some(&Value::Bool(true)), "{v:?}");
    assert_eq!(n(frames(&v), "unread"), 1, "{v:?}");
}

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

#[test]
fn a_full_viewport_frame_inside_a_closed_or_an_open_shadow_root_is_read_from_the_frame_tree() {
    // the frame tree lists a frame wherever its owner sits; a DOM walk cannot enter a closed root, and a page is never read as frameless for that
    let _g = serial();
    for (name, mode) in [("closed-frame", "closed"), ("open-frame", "open")] {
        let html: &'static str = if mode == "closed" {
            shadow_page!("closed", "<iframe sandbox srcdoc=\"&lt;p&gt;inside&lt;/p&gt;\" style=\"width:100vw;height:100vh;border:0\"></iframe>")
        } else {
            shadow_page!("open", "<iframe sandbox srcdoc=\"&lt;p&gt;inside&lt;/p&gt;\" style=\"width:100vw;height:100vh;border:0\"></iframe>")
        };
        let v = shoot(name, html, "", None, false);
        assert_eq!(str_of(&v, "arm"), "unverified:unread", "{mode}: {v:?}");
        assert_eq!(n(frames(&v), "unread"), 1, "{mode}");
    }
    let _ = HEAD;
}

/// One shoot of `/` on a server whose every path is answered by `route(path)`.
fn shoot_routed(name: &str, route: impl Fn(&str) -> String + Send + Sync + 'static) -> Value {
    let me = Private::new(name);
    let site = Fixture::start(move |seen, _| Reply::html(&route(&seen.path)));
    let mut req = request(&site.url("/"));
    req.judge = Some(Judge { contrast: false, a11y: false, ledger: me.root.join("graduation.json"), planted: iris_ritual::assets::planted_dir(), root: iris_ritual::assets::root() });
    match me.shoot(&req).0 {
        Outcome::Result(v) => v,
        Outcome::Reached(r) => panic!("the page was stopped, not judged: {:?}", r.url),
    }
}

/// THE DEPTH CAP: a frame inside a frame inside a frame is read (depth 3); what is inside the third is NOT looked at, and the survey says it was capped
/// and how many frames it did not examine. Nothing deeper is silently read as clean. (The numbers are the frozen Python's on this page.)
#[test]
fn a_chain_of_frames_is_read_to_depth_three_and_the_rest_is_counted_unexamined() {
    let _g = serial();
    let v = shoot_routed("depth-cap", |path| {
        let k = path.trim_matches('/').strip_prefix('n').and_then(|d| d.parse::<i64>().ok()).unwrap_or(0);
        let inner = if k < 6 { format!("<iframe src='/n{}' style='width:{}px;height:{}px;border:0'></iframe>", k + 1, 1000 - 60 * k, 700 - 50 * k) } else { String::new() };
        format!("<!doctype html><meta charset=utf-8><title>f</title><body style='margin:0'><h1>Dashboard</h1><p>Real content that renders every time.</p><p>level {k}</p>{inner}")
    });
    let f = frames(&v);
    assert_eq!((n(f, "count"), n(f, "read"), n(f, "unread"), n(f, "unexamined")), (3, 3, 0, 3), "{f:?}");
    assert_eq!(f.get("capped"), Some(&Value::Bool(true)), "{f:?}");
}

/// THE FRAME AND READ CAPS: of 34 same-origin frames the survey takes the first 32 (`MAX_FRAMES`, the other two are unexamined), and the first 16 of those
/// are read by every check; the other 16 are UNREAD, named, and together they cover a quarter of the viewport (`dominates`).
#[test]
fn thirty_four_frames_are_surveyed_as_thirty_two_and_read_as_sixteen() {
    let _g = serial();
    let v = shoot_routed("frame-cap", |path| {
        let head = "<!doctype html><meta charset=utf-8><title>f</title><body style='margin:0'><h1>Dashboard</h1><p>Real content that renders every time.</p>";
        if path.starts_with("/leaf") {
            return head.to_string();
        }
        let frames: String = (0..34).map(|i| format!("<iframe src='/leaf{i}' style='width:200px;height:100px;border:0'></iframe>")).collect();
        format!("{head}{frames}")
    });
    let f = frames(&v);
    assert_eq!((n(f, "count"), n(f, "read"), n(f, "unread"), n(f, "unexamined")), (32, 16, 16, 2), "{f:?}");
    assert_eq!(f.get("capped"), Some(&Value::Bool(true)), "{f:?}");
    assert_eq!(f.get("dominates"), Some(&Value::Bool(true)), "{f:?}");
    // the frames are 185 px wide here and `100vw` overshoots by the scrollbar, so the overflow arm speaks first: it outranks `unread` (the frozen Python says the same)
    assert_eq!(str_of(&v, "arm"), "unverified:overflow", "{v:?}");
}
