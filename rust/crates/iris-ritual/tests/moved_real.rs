//! P8-30, against the real browser: where the document ENDED against where it was asked for. Another origin is `unverified:elsewhere` (a page iris
//! never photographed is not a `pass`, whatever it holds); another path of the same origin is judged and SAID on the sentence and in `moved`.
//!
//! **Without a browser these tests FAIL and never skip** (`common::chrome`).

mod common;


use common::*;
use iris_ritual::oneshot::{Judge, Outcome};
use iris_verdict::Value;

fn shoot_at(name: &str, url: &str) -> Value {
    let me = Private::new(name);
    let mut req = request(url);
    req.settle = None;
    req.judge = Some(Judge { contrast: false, a11y: false, ledger: me.root.join("graduation.json"), planted: iris_ritual::assets::planted_dir(), root: iris_ritual::assets::root() });
    match me.shoot(&req).0 {
        Outcome::Result(v) => v,
        Outcome::Reached(r) => panic!("the page was stopped, not judged: {:?}", r.url),
    }
}

const TEXT: &str = "<!doctype html><meta charset=utf-8><title>t</title><h1>Dashboard</h1><p>Real content that renders every time.</p>";

#[test]
fn a_document_that_ended_on_another_origin_is_elsewhere_never_a_pass() {
    let other = Fixture::start(|_, _| Reply::html(&format!("{TEXT}<p>somebody else's website</p>")));
    let target = other.url("/");
    let first = Fixture::start(move |_, _| Reply::html(&format!("{TEXT}<script>location.replace('{target}')</script>")));
    let _g = serial();
    let v = shoot_at("elsewhere", &first.url("/"));
    assert_eq!(str_of(&v, "verdict"), "unverified", "{v:?}");
    assert_eq!(str_of(&v, "arm"), "unverified:elsewhere");
    let reason = str_of(&v, "reason");
    assert!(reason.starts_with(&format!("the document ended on http://127.0.0.1:{}, not http://127.0.0.1:{}; iris photographed a different origin than the one asked for (final url http://127.0.0.1:{}/)", other.port, first.port, other.port)), "{reason}");
    assert_eq!(str_of(&v, "final_url"), other.url("/"));
    assert_eq!(v.get("moved"), Some(&Value::Null), "another origin is `elsewhere`, never `moved`");
}

#[test]
fn a_same_origin_path_move_is_judged_and_said_on_the_sentence() {
    let site = Fixture::start(|seen, _| {
        if seen.path.starts_with("/b") {
            Reply::html(&format!("{TEXT}<p>the page it moved to</p>"))
        } else {
            Reply::html(&format!("{TEXT}<script>location.replace('/b')</script>"))
        }
    });
    let _g = serial();
    let v = shoot_at("moved", &site.url("/a"));
    assert_eq!(str_of(&v, "verdict"), "pass", "{v:?}");
    let reason = str_of(&v, "reason");
    assert!(reason.contains(&format!("(the document ended on http://127.0.0.1:{p}/b, not http://127.0.0.1:{p}/a; iris judged the page it ended on)", p = site.port)), "{reason}");
    let moved = v.get("moved").expect("moved");
    assert_eq!(moved.get("asked"), Some(&Value::Str(site.url("/a"))));
    assert_eq!(moved.get("ended"), Some(&Value::Str(site.url("/b"))));
}

#[test]
fn a_trailing_slash_and_a_fragment_the_app_adds_are_not_a_move() {
    let site = Fixture::start(|_, _| Reply::html(&format!("{TEXT}<script>history.replaceState(null,'','/x/#top')</script>")));
    let _g = serial();
    let v = shoot_at("not-moved", &site.url("/x"));
    assert_eq!(str_of(&v, "verdict"), "pass", "{v:?}");
    assert_eq!(v.get("moved"), Some(&Value::Null));
    assert!(!str_of(&v, "reason").contains("the document ended on"), "{}", str_of(&v, "reason"));
}

#[test]
fn a_hash_route_the_caller_addressed_that_the_app_rewrote_is_a_move() {
    let site = Fixture::start(|_, _| Reply::html(&format!("{TEXT}<script>if(location.hash==='#diagram/overview')location.replace('#archive?view=grid')</script>")));
    let _g = serial();
    let v = shoot_at("hash-moved", &format!("{}#diagram/overview", site.url("/h")));
    assert_eq!(str_of(&v, "verdict"), "pass", "{v:?}");
    assert!(v.get("moved").is_some_and(|m| matches!(m, Value::Dict(_))), "{v:?}");
    assert!(str_of(&v, "reason").contains("iris judged the page it ended on"), "{}", str_of(&v, "reason"));
}
