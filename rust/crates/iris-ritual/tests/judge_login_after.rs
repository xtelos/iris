//! P8-39: the judge's two arms for a page iris never got to as asked, held without a browser. `unverified:login` sits ABOVE `fail:network` (an app that answers a wrong
//! password with 401 makes the login POST an in-scope failed request, and calling the APP broken over that is what the arm exists to refuse) and `unverified:after` sits BELOW it
//! (a request that failed is frequently the CAUSE of the control the flow could not find) and above the dialog arm. Neither can read as a pass, and a login that worked and a
//! state that opened move nothing.

use std::collections::HashMap;
use std::path::PathBuf;

use iris_ritual::graduation::Ctx;
use iris_ritual::netwatch::Network;
use iris_ritual::verify::{judge, Dom, DomState, Evidence};
use iris_verdict::Value;

fn clean() -> Evidence {
    Evidence {
        url: "http://127.0.0.1:1/".into(),
        png: Some(vec![7; 5000]),
        dom: Some(Dom { state: DomState::Content, frames: Vec::new(), total: 0, truncated: None, closed: None }),
        ..Evidence::default()
    }
}

fn judged(ev: &Evidence) -> Value {
    let env: HashMap<String, String> = HashMap::new();
    let ctx = Ctx::new(&env, PathBuf::from("/nonexistent/graduation.json"), PathBuf::from("/nonexistent/planted"), PathBuf::from("/nonexistent"));
    judge(&ctx, ev)
}

fn word<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("?")
}

fn state(s: &str, reason: &str) -> Value {
    Value::Dict(vec![("state".into(), Value::Str(s.into())), ("reason".into(), Value::Str(reason.into()))])
}

fn failing_network() -> Network {
    Network { state: "fail:network".into(), reason: "1 in-scope request(s) failed: POST /login 401".into(), policy: None, origin: None, failures: Vec::new(), counted: 1, total: 1, dropped: 0, excused: Vec::new(), blocked: Vec::new(), navigated_away: Vec::new() }
}

#[test]
fn a_login_that_did_not_work_is_unverified_login_and_never_a_pass() {
    let mut ev = clean();
    ev.login = Some(state("failed", "the recorded login did not complete at step 3"));
    let v = judged(&ev);
    assert_eq!(word(&v, "verdict"), "unverified", "{v:?}");
    assert_eq!(word(&v, "arm"), "unverified:login", "{v:?}");
    assert_eq!(word(&v, "reason"), "the recorded login did not complete at step 3");
    for s in ["refused", "failed", ""] {
        let mut ev = clean();
        ev.login = Some(state(s, "x"));
        assert_eq!(word(&judged(&ev), "arm"), "unverified:login", "state {s:?}");
    }
}

#[test]
fn a_login_that_worked_moves_nothing() {
    let mut ev = clean();
    ev.login = Some(state("signed-in", ""));
    assert_eq!(word(&judged(&ev), "verdict"), "pass");
}

#[test]
fn arm_pair_6_the_login_outranks_a_failed_request_the_wrong_password_caused() {
    let mut ev = clean();
    ev.network = Some(failing_network());
    assert_eq!(word(&judged(&ev), "verdict"), "fail:network", "the control: the network arm fires without a login");
    ev.login = Some(state("failed", "wrong password"));
    let v = judged(&ev);
    assert_eq!(word(&v, "arm"), "unverified:login", "{v:?}");
    assert_eq!(word(&v, "verdict"), "unverified");
}

#[test]
fn a_flow_that_did_not_open_the_state_is_unverified_after_and_never_a_pass() {
    for s in ["refused", "failed"] {
        let mut ev = clean();
        ev.after = Some(state(s, "the flow did not complete"));
        let v = judged(&ev);
        assert_eq!(word(&v, "verdict"), "unverified", "{v:?}");
        assert_eq!(word(&v, "arm"), "unverified:after", "{v:?}");
        assert_eq!(word(&v, "reason"), "the flow did not complete");
    }
    let mut ev = clean();
    ev.after = Some(state("opened", ""));
    assert_eq!(word(&judged(&ev), "verdict"), "pass", "an opened state moves nothing");
}

#[test]
fn arm_pair_7_a_failed_request_outranks_the_flow() {
    let mut ev = clean();
    ev.network = Some(failing_network());
    ev.after = Some(state("failed", "no such control"));
    let v = judged(&ev);
    assert_eq!(word(&v, "verdict"), "fail:network", "the request that failed is the more definite of the two: {v:?}");
    ev.network = None;
    assert_eq!(word(&judged(&ev), "arm"), "unverified:after");
}

#[test]
fn the_login_arm_outranks_the_after_arm() {
    let mut ev = clean();
    ev.login = Some(state("failed", "the login's own reason"));
    ev.after = Some(state("refused", "the flow's reason"));
    let v = judged(&ev);
    assert_eq!(word(&v, "arm"), "unverified:login");
    assert_eq!(word(&v, "reason"), "the login's own reason");
}

#[test]
fn a_move_is_read_from_where_the_document_landed_and_not_where_the_flow_took_it() {
    let mut ev = clean();
    ev.url = "http://127.0.0.1:1/a".into();
    ev.stay = true;
    ev.final_url = Some("http://127.0.0.1:1/b".into());
    ev.landed_url = Some("http://127.0.0.1:1/a".into());
    assert_eq!(word(&judged(&ev), "verdict"), "pass", "the flow navigated on purpose, the document landed where it was asked");
    ev.landed_url = Some("http://127.0.0.1:1/c".into());
    assert_eq!(word(&judged(&ev), "arm"), "unverified:moved");
    ev.landed_url = Some(String::new());
    assert_ne!(word(&judged(&ev), "arm"), "unverified:moved", "an unreadable landing is not a move (and never the post-flow url)");
}
