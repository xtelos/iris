//! P8-30: `fail:status` and the withdrawal of a header-less probe's refusal, against the real browser (the cases `bt-nd-a-server-that-refuses-everyone-
//! still-fails`, `st-vt-moved-*` and `st-vt-ritual-01` hold the whole result equal to the frozen Python's; this file holds the behaviour).
//!
//! The probe is a bare GET with no `User-Agent`; Chrome's request has one. A server that tells them apart (a bot filter) answers the probe 403 and
//! Chrome the real page. The Python withdraws the probe's claim in that case, says so on the sentence a caller quotes, and never withdraws it when
//! the refused request IS the document Chrome was asked for.
//!
//! **Without a browser these tests FAIL and never skip** (`common::chrome`).

mod common;


use common::*;
use iris_ritual::oneshot::{Judge, Outcome};
use iris_verdict::Value;

const PAGE: &str = "<!doctype html><meta charset=utf-8><title>s</title><h1>Dashboard</h1><p>Real content that renders every time.</p>";

fn shoot(name: &str, handler: impl Fn(&Seen, usize) -> Reply + Send + Sync + 'static) -> Value {
    let me = Private::new(name);
    let site = Fixture::start(handler);
    let mut req = request(&site.url("/"));
    req.settle = Some(0.0);
    req.judge = Some(Judge { contrast: false, a11y: false, ledger: me.root.join("graduation.json"), planted: iris_ritual::assets::planted_dir(), root: iris_ritual::assets::root() });
    match me.shoot(&req).0 {
        Outcome::Result(v) => v,
        Outcome::Reached(r) => panic!("the page was stopped, not judged: {:?}", r.url),
    }
}

#[test]
fn a_page_every_client_is_refused_is_fail_status_above_fail_network() {
    let _g = serial();
    let v = shoot("refuse-all", |_, _| Reply { status: 403, headers: vec![("Content-Type".into(), "text/html".into())], body: PAGE.as_bytes().to_vec() });
    assert_eq!(str_of(&v, "verdict"), "fail:status", "{v:?}");
    assert!(str_of(&v, "reason").starts_with("server answered 403 (http://127.0.0.1:"), "{}", str_of(&v, "reason"));
    assert!(str_of(&v, "reason").ends_with("); iris did not observe the intended page"));
    assert_eq!(v.get("status_withdrawn"), Some(&Value::Null));
}

#[test]
fn a_404_error_page_is_fail_status_not_a_render_that_looks_fine() {
    let _g = serial();
    let v = shoot("404", |_, _| Reply { status: 404, headers: vec![("Content-Type".into(), "text/html".into())], body: PAGE.as_bytes().to_vec() });
    assert_eq!(str_of(&v, "verdict"), "fail:status", "{v:?}");
}

#[test]
fn a_probe_refused_and_chrome_served_is_withdrawn_and_says_so() {
    let _g = serial();
    // 403 to the header-less probe, the page to a request that carries a User-Agent
    let v = shoot("withdrawn", |seen, _| {
        if seen.browser { Reply::html(PAGE) } else { Reply { status: 403, headers: vec![], body: b"no".to_vec() } }
    });
    assert_eq!(str_of(&v, "verdict"), "pass", "{v:?}");
    assert_eq!(v.get("status_withdrawn"), Some(&Value::Int(403)));
    assert!(str_of(&v, "reason").contains("(iris withdrew the header-less probe's 403: Chrome was served this document, so NO status was judged"), "{}", str_of(&v, "reason"));
    let pf = v.get("preflight").expect("a preflight");
    assert_eq!(pf.get("status"), Some(&Value::Null), "the claim is withdrawn, not kept");
    assert!(pf.get("reason").and_then(Value::as_str).is_some_and(|r| r.starts_with("the header-less probe answered 403, which is what a bot filter commonly answers")));
}
