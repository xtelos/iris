//! P8-30 (T-09, the dialog answered from the event path): the `unverified:dialog` arm, against the real browser. A page that raises an `alert`, `confirm` or `prompt` is never a `pass`: iris
//! answered the dialog, so what it read is the page AFTER that answer. The results are the frozen Python's (the `st-vt-dialogs-*`, `bt-dlg-*` and
//! `st-twin-dialog` cases hold the full result equal); this file holds the behaviour with the handling removed in mind: each test fails when the arm
//! is taken out of `judge_arms`.
//!
//! **Without a browser these tests FAIL and never skip** (`common::chrome`).

mod common;


use common::*;
use iris_ritual::oneshot::{Judge, Outcome};
use iris_verdict::Value;

fn shoot(name: &str, html: &'static str) -> Value {
    let me = Private::new(name);
    let site = Fixture::start(move |_, _| Reply::html(html));
    let mut req = request(&site.url("/"));
    req.settle = Some(0.0);
    req.judge = Some(Judge { contrast: false, a11y: false, ledger: me.root.join("graduation.json"), planted: iris_ritual::assets::planted_dir(), root: iris_ritual::assets::root() });
    match me.shoot(&req).0 {
        Outcome::Result(v) => v,
        Outcome::Reached(r) => panic!("the page was stopped, not judged: {:?}", r.url),
    }
}

fn dialogs(v: &Value) -> &[Value] {
    match v.get("dialogs") {
        Some(Value::List(l)) => l,
        other => panic!("no dialogs list: {other:?}"),
    }
}

const PAGE: &str = "<!doctype html><meta charset=utf-8><title>d</title><h1>Dashboard</h1><p>Real content that renders every time.</p>";

#[test]
fn an_alert_on_load_is_unverified_dialog_never_a_pass() {
    let _g = serial();
    let v = shoot("alert-load", "<!doctype html><meta charset=utf-8><title>d</title><h1>Dashboard</h1><p>Real content that renders every time.</p><script>alert('hello from the page');</script>");
    assert_eq!(str_of(&v, "verdict"), "unverified", "{v:?}");
    assert_eq!(str_of(&v, "arm"), "unverified:dialog");
    assert!(str_of(&v, "reason").starts_with("the page opened alert('hello from the page') and iris dismissed it; what iris read of the page is the page AFTER that answer"), "{}", str_of(&v, "reason"));
    let d = dialogs(&v);
    assert_eq!(d.len(), 1, "one alert is one dialog, never counted twice");
    assert_eq!(d[0].get("type"), Some(&Value::Str("alert".into())));
    assert_eq!(d[0].get("answer"), Some(&Value::Str("dismissed".into())));
    assert_eq!(d[0].get("own_navigation"), Some(&Value::Bool(true)), "raised while iris's own navigation was loading, as the Python's golden says");
    assert!(matches!(d[0].get("at"), Some(Value::Float(f)) if *f > 1.0e9));
}

#[test]
fn two_dialogs_are_two_entries_and_the_sentence_names_both() {
    let _g = serial();
    let v = shoot("two-alerts", "<!doctype html><meta charset=utf-8><h1>Dashboard</h1><p>Real content that renders every time.</p><script>alert('a');confirm('b');</script>");
    assert_eq!(str_of(&v, "arm"), "unverified:dialog");
    assert_eq!(dialogs(&v).len(), 2);
    let reason = str_of(&v, "reason");
    assert!(reason.contains("alert('a') and iris dismissed it; the page opened confirm('b') and iris dismissed it (answered false); what"), "{reason}");
}

#[test]
fn a_dialog_outranks_a_console_error_but_not_a_failed_network() {
    // below `fail:network`, above everything that reads the capture: the console arm is below it
    let _g = serial();
    let v = shoot("alert-and-throw", "<!doctype html><meta charset=utf-8><h1>Dashboard</h1><p>Real content that renders every time.</p><script>alert('x');throw new Error('boom');</script>");
    assert_eq!(str_of(&v, "arm"), "unverified:dialog", "{v:?}");
}

#[test]
fn a_page_with_no_dialog_still_passes_and_says_none_were_raised() {
    let _g = serial();
    let v = shoot("none", PAGE);
    assert_eq!(str_of(&v, "verdict"), "pass", "{v:?}");
    assert!(dialogs(&v).is_empty(), "measured, none raised: an empty list, never null");
}
