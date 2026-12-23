//! P8-30, against the real browser: the hover visit (it has no SPEC requirement number of its own). A plain `:hover` rule reveals content that is invisible at rest; iris goes and LOOKS with
//! a real mouse move (`Input.dispatchMouseEvent`), because the media query for hover is false in a browser launched as iris launches it (the launch asks for no hover and no pointer:
//! `iris_cdp::launch::NO_HOVER_BLINK_SETTINGS`) and no CDP emulation changes it. Content iris
//! could not see (a rule inside `@media (hover: hover)`, a reveal the page broke, a target with nothing to aim at) is `unverifiable:hover`, never a `pass`.
//!
//! A browser that reports a hover-capable pointer anyway (Chrome for Testing 161 does, where the pinned 151 does not) makes the scan return before it reads a stylesheet, so the arm
//! must say hover was not examined and never pass: the `defeated` tests below launch the pinned browser through a wrapper that undoes the launch flag, which is the gate's own proof.
//! The tests marked `#[ignore]` run the same pages on a NEWER browser, named by `IRIS_TEST_CHROME_NEWER`, which the gate does not have.
//!
//! **Without a browser these tests FAIL and never skip** (`common::chrome`).

mod common;


use common::*;
use iris_ritual::oneshot::{Judge, Outcome};
use iris_verdict::Value;

fn shoot(name: &str, html: &'static str) -> Value {
    shoot_with(name, html, false)
}

fn shoot_with(name: &str, html: &'static str, bounce: bool) -> Value {
    shoot_on(name, html, bounce, None)
}

/// One shoot of `html`; `chrome` is the browser to launch (`None`: the one `common::chrome` finds).
fn shoot_on(name: &str, html: &'static str, bounce: bool, chrome: Option<std::ffi::OsString>) -> Value {
    let me = Private::new(name);
    let site = Fixture::start(move |_, _| Reply::html(html));
    let mut req = request(&site.url("/"));
    req.settle = None;
    req.bounce = bounce;
    req.judge = Some(Judge { contrast: false, a11y: false, ledger: me.root.join("graduation.json"), planted: iris_ritual::assets::planted_dir(), root: iris_ritual::assets::root() });
    let chrome = chrome.unwrap_or_else(|| common::chrome().into_os_string());
    match me.shoot_with(&req, Some(chrome)).0 {
        Outcome::Result(v) => v,
        Outcome::Reached(r) => panic!("the page was stopped, not judged: {:?}", r.url),
    }
}

macro_rules! page {
    ($css:literal, $body:literal) => {
        concat!("<!doctype html><meta charset=utf-8><title>h</title><style>body{margin:0}", $css, "</style><h1>Dashboard</h1><p>Real content that renders every time.</p>", $body)
    };
}

const MENU: &str = ".m{position:absolute;left:20px;top:200px;width:120px;height:30px;background:#ddd}.d{display:none;position:absolute;top:30px;left:0;width:200px;height:80px;background:#fee}";

fn list(v: &Value, key: &str) -> Vec<String> {
    match v.get("hover").and_then(|h| h.get(key)) {
        Some(Value::List(l)) => l.iter().filter_map(Value::as_str).map(str::to_string).collect(),
        other => panic!("no hover.{key}: {other:?}"),
    }
}

#[test]
fn a_hover_reveal_that_works_is_verified_by_a_real_mouse_move_and_the_page_passes() {
    let _g = serial();
    let v = shoot("works", page!(".m{position:absolute;left:20px;top:200px;width:120px;height:30px;background:#ddd}.d{display:none;position:absolute;top:30px;left:0;width:200px;height:80px;background:#fee}.m:hover .d{display:block}", "<div class=m>Menu<div class=d>Panel text</div></div>"));
    assert_eq!(str_of(&v, "verdict"), "pass", "{v:?}");
    assert_eq!(list(&v, "verified"), vec![".m:hover .d".to_string()], "{v:?}");
    assert!(list(&v, "still_hidden").is_empty());
}

#[test]
fn a_reveal_the_page_broke_is_unverifiable_hover_naming_the_selector() {
    // the rule says block, a later `!important` keeps it none: the mouse landed and nothing showed
    let _g = serial();
    let v = shoot("broken", page!(".m{position:absolute;left:20px;top:200px;width:120px;height:30px;background:#ddd}.d{display:none !important;position:absolute;top:30px;left:0;width:200px;height:80px;background:#fee}.m:hover .d{display:block}", "<div class=m>Menu<div class=d>Panel text</div></div>"));
    assert_eq!(str_of(&v, "verdict"), "unverifiable:hover", "{v:?}");
    let reason = str_of(&v, "reason");
    assert!(reason.starts_with("iris hovered 0 selector(s) and saw their content; 1 remain unseen: 1 that a real mouse move did not reveal (.m:hover .d)"), "{reason}");
    assert_eq!(list(&v, "still_hidden"), vec![".m:hover .d".to_string()]);
}

#[test]
fn a_rule_inside_media_hover_is_unreachable_by_any_mouse_and_is_never_a_pass() {
    // `(hover: hover)` is false on this binary and no emulation changes it: the move cannot reveal it, so trying would be theatre
    let _g = serial();
    let v = shoot("media", page!(".m{position:absolute;left:20px;top:200px;width:120px;height:30px;background:#ddd}.d{display:none;position:absolute;top:30px;left:0;width:200px;height:80px;background:#fee}@media (hover: hover){.m:hover .d{display:block}}", "<div class=m>Menu<div class=d>Panel text</div></div>"));
    assert_eq!(str_of(&v, "verdict"), "unverifiable:hover", "{v:?}");
    assert!(str_of(&v, "reason").contains("1 inside @media (hover: hover), which is false on this binary, so no mouse move can reveal it"), "{}", str_of(&v, "reason"));
}

#[test]
fn the_pointer_is_parked_so_the_panel_iris_opened_does_not_cover_the_readings_that_follow() {
    // R-04: the panel opens over a button; if the pointer stayed on the menu the occlusion sweep would see the panel cover the button
    let _g = serial();
    let v = shoot(
        "parked",
        page!(".m{position:absolute;left:20px;top:200px;width:120px;height:30px;background:#ddd}.d{display:none;position:absolute;top:30px;left:0;width:300px;height:200px;background:#fee}.m:hover .d{display:block}.b{position:absolute;left:20px;top:240px;width:150px;height:40px}", "<div class=m>Menu<div class=d>Panel text</div></div><button class=b>Pay now</button>"),
    );
    assert_eq!(str_of(&v, "verdict"), "pass", "{v:?}");
    assert_eq!(list(&v, "verified"), vec![".m:hover .d".to_string()]);
}

#[test]
fn a_dialog_a_hover_handler_raises_is_the_verdict_not_the_reveal() {
    // the dialog is raised BY the visit; `unverified:dialog` ranks above the hover arms, so what iris read is the page after its answer
    let _g = serial();
    let v = shoot(
        "dialog",
        page!(".m{position:absolute;left:20px;top:200px;width:120px;height:30px;background:#ddd}.d{display:none;position:absolute;top:30px;left:0;width:200px;height:80px;background:#fee}.m:hover .d{display:block}", "<div class=m onmouseover=\"alert('hover!')\">Menu<div class=d>Panel text</div></div>"),
    );
    assert_eq!(str_of(&v, "arm"), "unverified:dialog", "{v:?}");
}

#[test]
fn a_page_with_nothing_gated_visits_nothing_and_says_so() {
    let _g = serial();
    let v = shoot("none", page!("", ""));
    assert_eq!(str_of(&v, "verdict"), "pass", "{v:?}");
    assert!(list(&v, "verified").is_empty() && list(&v, "still_hidden").is_empty() && list(&v, "plain").is_empty());
    assert_eq!(MENU.len() > 0, true);
}

/// TWO RULES ON ONE HOVER TARGET: after the first reveal the pointer is still over `.m`, so the second selector's content is OPEN, and a reveal can only be
/// told from something that was hidden. The visit PARKS the pointer off the page (`-1, -1`) and looks again. A pointer parked on the page (5, 5 is over `.m`
/// here) leaves the second one open, and a page whose reveal works reads `unverifiable:hover` ("not-hidden-at-rest").
#[test]
fn two_rules_on_one_target_are_both_verified_because_the_pointer_is_parked_off_the_page_between_them() {
    let _g = serial();
    let v = shoot(
        "two-rules",
        page!(
            ".m{position:absolute;left:3px;top:3px;width:200px;height:60px;background:#ddd}.a,.b{display:none;position:absolute;left:210px;width:100px;height:30px;background:#fee}.a{top:0}.b{top:40px}.m:hover .a{display:block}.m:hover .b{display:block}",
            "<div class=m>Menu<div class=a>A</div><div class=b>B</div></div>"
        ),
    );
    assert_eq!(str_of(&v, "verdict"), "pass", "{v:?}");
    assert_eq!(list(&v, "verified"), vec![".m:hover .a".to_string(), ".m:hover .b".to_string()], "{v:?}");
    assert!(list(&v, "still_hidden").is_empty(), "{v:?}");
}

/// A reveal that FADES OUT: the content is hidden only after a 0.5 s transition. The visit waits for the watched element to be hidden before it aims at the
/// next one, and a page whose reveal works is `pass` however slowly it closes.
#[test]
fn a_reveal_that_fades_out_slowly_is_still_verified_for_every_rule_on_its_target() {
    let _g = serial();
    let v = shoot(
        "fade-out",
        page!(
            ".m{position:absolute;left:300px;top:300px;width:200px;height:60px;background:#ddd}.a,.b{opacity:0;visibility:hidden;transition:opacity .5s,visibility 0s .5s;position:absolute;left:210px;width:100px;height:30px;background:#fee}.a{top:0}.b{top:40px}.m:hover .a{opacity:1;visibility:visible;transition:opacity .05s,visibility 0s}.m:hover .b{opacity:1;visibility:visible;transition:opacity .05s,visibility 0s}",
            "<div class=m>Menu<div class=a>A</div><div class=b>B</div></div>"
        ),
    );
    assert_eq!(str_of(&v, "verdict"), "pass", "{v:?}");
    assert_eq!(list(&v, "verified"), vec![".m:hover .a".to_string(), ".m:hover .b".to_string()], "{v:?}");
}

/// THE CONSOLE IS READ BEFORE THE VISIT (review P8-30, finding 1). The visit is iris's own mouse move: a page whose `onmouseover` throws raises its error
/// BECAUSE iris hovered, and the frozen Python reads the console before `hover_visit`, so it never sees it. Read after the visit, a `pass` came out
/// `fail:console`, and under `--bounce` `fail:remount` ("the first mount was clean, but 1 new console error(s) appeared after the bounce").
const THROWS_ON_HOVER: &str = page!(".s{display:none}.m:hover .s{display:block}", "<div class=m onmouseover=\"throw new Error('hover threw')\">Menu<div class=s>secret item</div></div>");
const LOGS_ON_HOVER: &str = page!(".s{display:none}.m:hover .s{display:block}", "<div class=m onmouseover=\"console.error('hover logged')\">Menu<div class=s>secret item</div></div>");

#[test]
fn an_error_the_pages_own_mouseover_handler_throws_for_irises_mouse_move_is_not_a_console_error() {
    let _g = serial();
    for (name, html) in [("throws-on-hover", THROWS_ON_HOVER), ("logs-on-hover", LOGS_ON_HOVER)] {
        let v = shoot(name, html);
        assert_eq!(str_of(&v, "verdict"), "pass", "{name}: {v:?}");
        assert!(str_of(&v, "reason").contains("console clean"), "{name}: {}", str_of(&v, "reason"));
        assert_eq!(list(&v, "verified"), vec![".m:hover .s".to_string()], "{name}: the visit still ran: {v:?}");
    }
}

#[test]
fn the_same_page_under_bounce_is_not_fail_remount_for_an_error_iris_raised() {
    let _g = serial();
    let v = shoot_with("throws-on-hover-bounce", THROWS_ON_HOVER, true);
    assert_eq!(str_of(&v, "verdict"), "pass", "{v:?}");
    assert!(str_of(&v, "reason").contains("console clean, survived bounce"), "{}", str_of(&v, "reason"));
}

/// A HOVER THAT NAVIGATES THE PAGE (review P8-30, finding 3): the watch the visit then asks runs in a world that belongs to the document the mouse left.
/// The Python's `_hover_await` does not retry a stale context, so the selector reads `browser-error` ("iris could not visit"), never `stayed-hidden`
/// ("a real mouse move did not reveal"), which the Python's own comment calls "the opposite of what iris knows".
#[test]
fn a_hover_that_navigates_the_page_is_a_selector_iris_could_not_visit_not_one_the_mouse_did_not_reveal() {
    let _g = serial();
    let v = shoot(
        "navigates",
        page!(".s{display:none}.m:hover .s{display:block}", "<div class=m onmouseover=\"if(location.pathname=='/')location.href='/next'\">Menu<div class=s>secret item</div></div>"),
    );
    assert_eq!(str_of(&v, "verdict"), "unverifiable:hover", "{v:?}");
    let reason = str_of(&v, "reason");
    assert!(reason.contains("1 that iris could not visit (browser-error) (.m:hover .s)"), "{reason}");
    assert!(!reason.contains("did not reveal"), "{reason}");
    assert_eq!(list(&v, "still_hidden"), vec![".m:hover .s".to_string()]);
}

const WORKS: &str = page!(".m{position:absolute;left:20px;top:200px;width:120px;height:30px;background:#ddd}.d{display:none;position:absolute;top:30px;left:0;width:200px;height:80px;background:#fee}.m:hover .d{display:block}", "<div class=m>Menu<div class=d>Panel text</div></div>");
const BROKEN: &str = page!(".m{position:absolute;left:20px;top:200px;width:120px;height:30px;background:#ddd}.d{display:none !important;position:absolute;top:30px;left:0;width:200px;height:80px;background:#fee}.m:hover .d{display:block}", "<div class=m>Menu<div class=d>Panel text</div></div>");
const MEDIA: &str = page!(".m{position:absolute;left:20px;top:200px;width:120px;height:30px;background:#ddd}.d{display:none;position:absolute;top:30px;left:0;width:200px;height:80px;background:#fee}@media (hover: hover){.m:hover .d{display:block}}", "<div class=m>Menu<div class=d>Panel text</div></div>");
const CLEAN: &str = page!("", "");

fn hover_media_matches(v: &Value) -> Option<bool> {
    match v.get("hover").and_then(|h| h.get("hover_media_matches")) {
        Some(Value::Bool(b)) => Some(*b),
        _ => None,
    }
}

/// The DESKTOP hover and pointer values: what a hover-capable browser reports for itself (measured: these make the pinned 151 report `(hover: hover)` and `(pointer: fine)` as 161 does).
const DESKTOP_BLINK_SETTINGS: &str = "--blink-settings=primaryHoverType=2,availableHoverTypes=2,primaryPointerType=4,availablePointerTypes=4";

/// A shell wrapper around the pinned browser that always puts the desktop blink settings on the line. `drop_iris_flag` says whether iris's own `--blink-settings` is removed first
/// (the browser then ignores the launch flag, or a caller's own settings undo it) or left in place AFTER the desktop one (Chrome keeps the LAST `--blink-settings`, so iris's flag
/// is what decides, and a launch with no such flag leaves the browser hover-capable). `--version` goes straight through, so the doctor-style probe still reads a version.
fn wrapper_with_desktop_settings(dir: &std::path::Path, file: &str, drop_iris_flag: bool) -> std::ffi::OsString {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(file);
    let loop_body = if drop_iris_flag {
        "n=$#; i=0\nwhile [ $i -lt $n ]; do a=\"$1\"; shift; case \"$a\" in --blink-settings=*|-blink-settings=*) ;; *) set -- \"$@\" \"$a\";; esac; i=$((i+1)); done\n"
    } else {
        ""
    };
    let script = format!(
        "#!/bin/sh\ncase \"$1\" in --version|-version) exec '{real}' \"$@\";; esac\n{loop_body}exec '{real}' {desktop} \"$@\"\n",
        real = common::chrome().display(),
        desktop = DESKTOP_BLINK_SETTINGS,
    );
    std::fs::write(&path, script).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path.into_os_string()
}

/// The pinned browser behind a wrapper that drops iris's `--blink-settings` and puts the DESKTOP values in their place: what a browser that ignores the launch flag, or a
/// caller whose own blink settings undo it, looks like. The wrapper adds the desktop flag whether or not iris sent one, so the test stands with or without the launch flag.
fn defeating_wrapper(dir: &std::path::Path) -> std::ffi::OsString {
    wrapper_with_desktop_settings(dir, "defeat-the-hover-flag", true)
}

/// The pinned browser behind a wrapper that puts the desktop values BEFORE whatever iris sends and keeps iris's flag. The pinned 151 reports no hover by itself, so a test on it
/// alone cannot fail when iris stops sending its flag; behind this wrapper the browser is hover-capable unless iris's own, later, flag says otherwise.
fn desktop_first_wrapper(dir: &std::path::Path) -> std::ffi::OsString {
    wrapper_with_desktop_settings(dir, "desktop-before-the-hover-flag", false)
}

/// THE BACKSTOP (never a false green): a browser that reports a hover-capable pointer makes the scan return before it reads a stylesheet, so nothing is gated and nothing is
/// visited. Every page then reads `unverifiable:hover` ("hover was not examined"), the broken dropdown that used to PASS on Chrome 161 included, and a working one too: iris did not
/// look, so it does not say it did.
#[test]
fn a_browser_that_reports_a_hover_capable_pointer_never_passes_a_page_it_did_not_examine_for_hover() {
    let _g = serial();
    let scratch = Private::new("defeat-wrapper");
    let wrapper = defeating_wrapper(&scratch.root);
    for (name, html) in [("defeated-works", WORKS), ("defeated-broken", BROKEN), ("defeated-media", MEDIA), ("defeated-clean", CLEAN)] {
        let v = shoot_on(name, html, false, Some(wrapper.clone()));
        assert_eq!(hover_media_matches(&v), Some(true), "{name}: the wrapper did not make the browser hover-capable, so this proves nothing: {v:?}");
        assert_eq!(str_of(&v, "verdict"), "unverifiable:hover", "{name}: {v:?}");
        assert_eq!(str_of(&v, "arm"), "unverifiable:hover", "{name}: {v:?}");
        let reason = str_of(&v, "reason");
        assert!(reason.starts_with("this browser reports a hover-capable pointer ((hover: hover) matches)"), "{name}: {reason}");
        assert!(reason.contains("whether this page hides content behind hover was not examined"), "{name}: {reason}");
        assert!(list(&v, "verified").is_empty(), "{name}: nothing was visited, so nothing may read verified: {v:?}");
    }
}

/// With the launch flag (the default line), the same pages read as they do on a browser that reports no hover by itself, whichever browser `IRIS_CHROME` names.
/// The pinned 151 reports no hover with or without the flag, so the pages alone prove nothing about it: the second half runs the pages behind a wrapper that makes the browser
/// hover-capable BEFORE iris's flag, so they read as hover-less only because the launch asked for it (a launch that sends no flag leaves `hover_media_matches` true here).
#[test]
fn the_launch_asks_for_no_hover_so_the_pages_read_as_they_do_on_a_browser_without_one() {
    let _g = serial();
    let v = shoot("flag-works", WORKS);
    assert_eq!(hover_media_matches(&v), Some(false), "{v:?}");
    assert_eq!(str_of(&v, "verdict"), "pass", "{v:?}");
    assert_eq!(list(&v, "verified"), vec![".m:hover .d".to_string()], "a working dropdown passes WITH a recorded visit: {v:?}");
    let v = shoot("flag-broken", BROKEN);
    assert_eq!(hover_media_matches(&v), Some(false), "{v:?}");
    assert_eq!(str_of(&v, "verdict"), "unverifiable:hover", "{v:?}");
    assert_eq!(list(&v, "still_hidden"), vec![".m:hover .d".to_string()], "{v:?}");

    let scratch = Private::new("desktop-first-wrapper");
    let wrapper = desktop_first_wrapper(&scratch.root);
    let v = shoot_on("flag-wins-works", WORKS, false, Some(wrapper.clone()));
    assert_eq!(hover_media_matches(&v), Some(false), "the launch's own flag did not outrank the browser's desktop settings: {v:?}");
    assert_eq!(str_of(&v, "verdict"), "pass", "{v:?}");
    assert_eq!(list(&v, "verified"), vec![".m:hover .d".to_string()], "{v:?}");
    let v = shoot_on("flag-wins-broken", BROKEN, false, Some(wrapper));
    assert_eq!(hover_media_matches(&v), Some(false), "{v:?}");
    assert_eq!(str_of(&v, "verdict"), "unverifiable:hover", "{v:?}");
    assert_eq!(list(&v, "still_hidden"), vec![".m:hover .d".to_string()], "{v:?}");
}

/// The same pages on a NEWER browser, named by `IRIS_TEST_CHROME_NEWER` (Chrome for Testing 161 reports `(hover: hover)` on its own; the gate has only the pin). Run by hand:
/// `IRIS_TEST_CHROME_NEWER=/abs/path/chrome-headless-shell cargo test -p iris-ritual --test hover_real -- --ignored --test-threads=1`. Pointed at the pin it is green too.
#[test]
#[ignore = "needs a newer Chrome than the gate's pin: set IRIS_TEST_CHROME_NEWER=/abs/path/to/chrome-headless-shell and run with --ignored"]
fn on_a_newer_chrome_a_broken_reveal_is_unverifiable_hover_and_a_working_one_passes_with_a_recorded_visit() {
    let _g = serial();
    let newer = std::env::var_os("IRIS_TEST_CHROME_NEWER").filter(|v| !v.is_empty()).expect("IRIS_TEST_CHROME_NEWER is not set: name the newer chrome-headless-shell this ignored test runs against");
    assert!(std::path::Path::new(&newer).exists(), "IRIS_TEST_CHROME_NEWER names {newer:?} and nothing is there");
    let on = |name: &str, html: &'static str| shoot_on(name, html, false, Some(newer.clone()));
    let v = on("newer-works", WORKS);
    assert_eq!(hover_media_matches(&v), Some(false), "the launch flag did not make this browser report no hover: {v:?}");
    assert_eq!(str_of(&v, "verdict"), "pass", "{v:?}");
    assert_eq!(list(&v, "verified"), vec![".m:hover .d".to_string()], "a pass without a recorded visit is a pass without looking: {v:?}");
    let v = on("newer-broken", BROKEN);
    assert_eq!(str_of(&v, "verdict"), "unverifiable:hover", "{v:?}");
    assert!(str_of(&v, "reason").starts_with("iris hovered 0 selector(s) and saw their content; 1 remain unseen: 1 that a real mouse move did not reveal (.m:hover .d)"), "{}", str_of(&v, "reason"));
    let v = on("newer-media", MEDIA);
    assert_eq!(str_of(&v, "verdict"), "unverifiable:hover", "{v:?}");
    assert!(str_of(&v, "reason").contains("1 inside @media (hover: hover), which is false on this binary, so no mouse move can reveal it"), "{}", str_of(&v, "reason"));
    let v = on("newer-clean", CLEAN);
    assert_eq!(str_of(&v, "verdict"), "pass", "{v:?}");
}
