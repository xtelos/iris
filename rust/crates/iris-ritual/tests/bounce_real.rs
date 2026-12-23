//! P8-30, against the real browser: `--bounce`. A fresh load cannot see remount death: the route is loaded, left, and loaded again three times, and what
//! the first mount showed is the baseline the last one is compared with. A canvas that painted and is empty now, a mount that threw after the bounce, a
//! page that is blank or empty now are `fail:remount`; a first mount that was never clean or never held still is no baseline; and a pass says what the
//! bounce could not vouch for.
//!
//! **Without a browser these tests FAIL and never skip** (`common::chrome`).

mod common;


use common::*;
use iris_ritual::oneshot::{Judge, Outcome};
use iris_verdict::Value;

fn shoot(name: &str, html: &'static str, bounce: bool, settle: Option<f64>) -> Value {
    let me = Private::new(name);
    let site = Fixture::start(move |_, _| Reply::html(html));
    let mut req = request(&site.url("/"));
    req.settle = settle;
    req.bounce = bounce;
    req.judge = Some(Judge { contrast: false, a11y: false, ledger: me.root.join("graduation.json"), planted: iris_ritual::assets::planted_dir(), root: iris_ritual::assets::root() });
    match me.shoot(&req).0 {
        Outcome::Result(v) => v,
        Outcome::Reached(r) => panic!("the page was not judged: {r:?}"),
    }
}

/// A page whose canvas paints on its FIRST mount in a tab and not after (`sessionStorage` counts the mounts), with text so the capture is not blank.
const DIES_ON_REMOUNT: &str = "<!doctype html><meta charset=utf-8><title>c</title><h1>Scene</h1><p>Real content that renders every time.</p><canvas id=c width=200 height=100></canvas><script>var n=+(sessionStorage.getItem('n')||0);sessionStorage.setItem('n',n+1);var x=document.getElementById('c').getContext('2d');if(n==0){x.fillStyle='#c00';x.fillRect(0,0,200,100)}</script>";
const SURVIVES: &str = "<!doctype html><meta charset=utf-8><title>c</title><h1>Scene</h1><p>Real content that renders every time.</p><canvas id=c width=200 height=100></canvas><script>var x=document.getElementById('c').getContext('2d');x.fillStyle='#c00';x.fillRect(0,0,200,100)</script>";

#[test]
fn a_canvas_that_painted_on_first_mount_and_is_empty_after_the_bounce_is_fail_remount() {
    let _g = serial();
    let v = shoot("dies", DIES_ON_REMOUNT, true, None);
    assert_eq!(str_of(&v, "verdict"), "fail:remount", "{v:?}");
    assert!(str_of(&v, "reason").contains("1 canvas(es) painted on first mount and are empty now (200x100, "), "{}", str_of(&v, "reason"));
    assert_eq!(v.get("bounce_tested"), Some(&Value::Bool(true)));
}

#[test]
fn without_the_flag_the_same_page_passes_and_says_the_canvas_was_never_bounce_tested() {
    let _g = serial();
    let v = shoot("not-bounced", DIES_ON_REMOUNT, false, None);
    assert_eq!(str_of(&v, "verdict"), "pass", "{v:?}");
    assert!(str_of(&v, "reason").contains("1 canvas(es) on this page were NOT bounce-tested"), "{}", str_of(&v, "reason"));
    assert_eq!(v.get("bounce_tested"), Some(&Value::Bool(false)));
}

#[test]
fn a_canvas_that_survives_the_bounce_passes_and_says_so() {
    let _g = serial();
    let v = shoot("survives", SURVIVES, true, None);
    assert_eq!(str_of(&v, "verdict"), "pass", "{v:?}");
    assert!(str_of(&v, "reason").contains(", survived bounce"), "{}", str_of(&v, "reason"));
}

#[test]
fn a_mount_that_throws_only_after_the_bounce_is_fail_remount_against_a_clean_first_mount() {
    let _g = serial();
    let v = shoot("throws", "<!doctype html><meta charset=utf-8><title>c</title><h1>App</h1><p>Real content that renders every time.</p><script>var n=+(sessionStorage.getItem('n')||0);sessionStorage.setItem('n',n+1);if(n>0)console.error('mount failed the second time')</script>", true, None);
    assert_eq!(str_of(&v, "verdict"), "fail:remount", "{v:?}");
    assert!(str_of(&v, "reason").starts_with("first mount was clean, but "), "{}", str_of(&v, "reason"));
    assert!(str_of(&v, "reason").contains("new console error(s) appeared after the bounce"), "{}", str_of(&v, "reason"));
}

#[test]
fn a_first_mount_that_was_noisy_is_no_baseline_and_the_console_arm_speaks_for_itself() {
    let _g = serial();
    let v = shoot("noisy", "<!doctype html><meta charset=utf-8><title>c</title><h1>App</h1><p>Real content that renders every time.</p><script>console.error('always')</script>", true, None);
    assert_eq!(str_of(&v, "verdict"), "fail:console", "no baseline, so no remount verdict: {v:?}");
}
