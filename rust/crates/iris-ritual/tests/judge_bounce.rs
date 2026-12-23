//! P8-30: the judge's reading of a bounced route, held without a browser. `fail:remount` is emittable only against a first mount that was clean (a baseline),
//! except for a canvas iris SAW painted and now sees empty, which needs none. Each term of the baseline has a test that fails when the term is dropped: a
//! first mount that was blank, empty, noisy, unmeasured or never held still is no baseline, so a console error after the bounce is then `fail:console` (what
//! the page showed), never a `fail:remount` that claims a comparison iris could not make.

use std::collections::HashMap;
use std::path::PathBuf;

use iris_ritual::graduation::Ctx;
use iris_ritual::verify::{judge, Dom, DomState, Evidence};
use iris_verdict::Value;

fn canvas(painted: i64) -> Value {
    Value::Dict(vec![("w".into(), Value::Int(200)), ("h".into(), Value::Int(100)), ("read_ok".into(), Value::Bool(true)), ("painted".into(), Value::Int(painted))])
}

/// A bounced route whose first mount was clean and whose last mount is fine too.
fn clean() -> Evidence {
    Evidence {
        url: "http://127.0.0.1:1/".into(),
        png: Some(vec![7; 5000]),
        dom: Some(Dom { state: DomState::Content, frames: Vec::new(), total: 0, truncated: None, closed: None }),
        bounced: true,
        pre_bounce_png: Some(vec![7; 5000]),
        pre_bounce_dom: Some(DomState::Content),
        pre_bounce_console_errors: Some(Vec::new()),
        pre_bounce_settled: Some(true),
        pre_bounce_canvas: Some(vec![canvas(5000)]),
        canvas: Some(vec![canvas(5000)]),
        ..Evidence::default()
    }
}

fn judged(ev: &Evidence) -> Value {
    let env: HashMap<String, String> = HashMap::new();
    let ctx = Ctx::new(&env, PathBuf::from("/nonexistent/graduation.json"), PathBuf::from("/nonexistent/planted"), PathBuf::from("/nonexistent"));
    judge(&ctx, ev)
}

fn verdict(v: &Value) -> &str {
    v.get("verdict").and_then(Value::as_str).unwrap_or("?")
}

fn reason(v: &Value) -> &str {
    v.get("reason").and_then(Value::as_str).unwrap_or("")
}

#[test]
fn a_clean_first_mount_and_a_clean_last_one_pass_and_say_they_survived() {
    let v = judged(&clean());
    assert_eq!(verdict(&v), "pass", "{v:?}");
    assert!(reason(&v).contains("survived bounce"), "{}", reason(&v));
}

#[test]
fn a_console_error_after_a_clean_first_mount_is_fail_remount() {
    let mut ev = clean();
    ev.console_errors = vec!["boom".into()];
    let v = judged(&ev);
    assert_eq!(verdict(&v), "fail:remount", "{v:?}");
    assert!(reason(&v).starts_with("first mount was clean, but 1 new console error(s) appeared after the bounce"), "{}", reason(&v));
}

/// The same console error, against a first mount that is no baseline: the page threw, and that is what is said. A drop of any one term of the baseline turns
/// this into a `fail:remount` over a comparison that was never made.
fn no_baseline(name: &str, spoil: impl Fn(&mut Evidence)) {
    let mut ev = clean();
    spoil(&mut ev);
    ev.console_errors = vec!["boom".into()];
    let v = judged(&ev);
    assert_eq!(verdict(&v), "fail:console", "{name}: no baseline, so the page's own error is what is said: {v:?}");
}

#[test]
fn a_blank_first_mount_is_no_baseline() {
    no_baseline("blank", |ev| ev.pre_bounce_png = Some(vec![7; 100]));
    no_baseline("no capture", |ev| ev.pre_bounce_png = None);
}

#[test]
fn an_empty_first_mount_is_no_baseline() {
    no_baseline("empty", |ev| ev.pre_bounce_dom = Some(DomState::Empty));
}

#[test]
fn a_noisy_or_unmeasured_first_console_is_no_baseline() {
    no_baseline("noisy", |ev| ev.pre_bounce_console_errors = Some(vec!["old".into()]));
    no_baseline("unmeasured", |ev| ev.pre_bounce_console_errors = None);
}

#[test]
fn a_first_mount_that_never_held_still_is_no_baseline() {
    no_baseline("never settled", |ev| ev.pre_bounce_settled = Some(false));
}

/// Nobody asked for a settle budget: `None` is not "never held still", and requiring a stillness nobody measured would delete `fail:remount`.
#[test]
fn a_first_mount_nobody_watched_is_still_a_baseline() {
    let mut ev = clean();
    ev.pre_bounce_settled = None;
    ev.console_errors = vec!["boom".into()];
    assert_eq!(verdict(&judged(&ev)), "fail:remount");
}

#[test]
fn a_canvas_that_went_dark_is_fail_remount_with_or_without_a_baseline() {
    for (name, spoil) in [("with a baseline", false), ("with no baseline", true)] {
        let mut ev = clean();
        ev.canvas = Some(vec![canvas(0)]);
        if spoil {
            ev.pre_bounce_png = Some(vec![7; 100]);
        }
        let v = judged(&ev);
        assert_eq!(verdict(&v), "fail:remount", "{name}: {v:?}");
        assert!(reason(&v).contains("1 canvas(es) painted on first mount and are empty now (200x100, 5000 pixels before)"), "{name}: {}", reason(&v));
    }
}

#[test]
fn a_first_mount_that_never_held_still_and_nothing_else_is_unverified_no_baseline() {
    let mut ev = clean();
    ev.pre_bounce_settled = Some(false);
    let v = judged(&ev);
    assert_eq!(verdict(&v), "unverified", "{v:?}");
    assert_eq!(v.get("arm").and_then(Value::as_str), Some("unverified:no-baseline"), "{v:?}");
}
