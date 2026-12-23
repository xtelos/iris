//! C-10 (2026-12-02): an overflow reading that could not be taken is `unverified:overflow`, never a pass, held without a browser. `overflow_read` answers
//! `None` only when its probe failed (the world could not be made, the call timed out or threw, the answer was not a JSON object), and a `None` that reached no arm
//! made a page that panned 1720 px sideways a `pass` when a `<form>` control named `getBoundingClientRect` threw the probe. The run says it asked
//! (`Evidence::overflow_asked`); a hand-built Evidence and the early exits leave it off and reach no arm, as before.

use std::collections::HashMap;
use std::path::PathBuf;

use iris_ritual::graduation::Ctx;
use iris_ritual::verify::{judge, Dom, DomState, Evidence};
use iris_verdict::Value;

/// A page that was looked at and is fine in every other way.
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

fn field<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("?")
}

fn reading(overflow: i64) -> Value {
    Value::Dict(vec![("overflow".into(), Value::Int(overflow)), ("client_width".into(), Value::Int(1265)), ("culprits".into(), Value::List(Vec::new()))])
}

#[test]
fn a_page_whose_geometry_could_not_be_read_is_unverified_overflow() {
    let mut ev = clean();
    ev.overflow_asked = true;
    let v = judged(&ev);
    assert_eq!((field(&v, "verdict"), field(&v, "arm")), ("unverified", "unverified:overflow"), "{v:?}");
    assert!(field(&v, "reason").starts_with("iris could not read this page's horizontal geometry"), "{}", field(&v, "reason"));
}

#[test]
fn a_hand_built_evidence_that_never_asked_is_not_blamed() {
    let v = judged(&clean());
    assert_eq!(field(&v, "verdict"), "pass", "{v:?}");
}

#[test]
fn a_reading_that_was_taken_and_found_nothing_is_a_pass() {
    let mut ev = clean();
    ev.overflow_asked = true;
    ev.overflow = Some(reading(0));
    let v = judged(&ev);
    assert_eq!(field(&v, "verdict"), "pass", "{v:?}");
}

#[test]
fn a_page_declared_to_scroll_sideways_is_not_blamed_for_a_reading_that_decides_nothing() {
    let mut ev = clean();
    ev.overflow_asked = true;
    ev.wide_by_design = true;
    let v = judged(&ev);
    assert_eq!(field(&v, "verdict"), "pass", "{v:?}");
}

#[test]
fn the_unread_arm_sits_at_the_overflow_rank_below_a_broken_image_and_above_an_occluded_control() {
    // a broken image of the page's own outranks it (`fail:images` is above `unverified:overflow`)
    let mut ev = clean();
    ev.overflow_asked = true;
    ev.images = Some(Value::Dict(vec![
        ("broken_total".into(), Value::Int(1)),
        ("groups".into(), Value::List(vec![Value::Dict(vec![
            ("origin".into(), Value::Str("http://127.0.0.1:1".into())), ("count".into(), Value::Int(1)),
            ("entries".into(), Value::List(vec![Value::Dict(vec![("src".into(), Value::Str("http://127.0.0.1:1/x.png".into())), ("alt".into(), Value::Str("x".into())), ("i".into(), Value::Int(0))])])),
        ])])),
    ]));
    let v = judged(&ev);
    assert_eq!(field(&v, "verdict"), "fail:images", "{v:?}");
}

/// The occlusion reading `occlusion.read` gives a page with one covered control (the shape the Python test builds).
fn occluded_page() -> Value {
    let s = |t: &str| Value::Str(t.into());
    Value::Dict(vec![
        ("occluded".into(), Value::List(vec![Value::Dict(vec![("name".into(), s("button")), ("covered_by".into(), s("div")), ("text".into(), s("Pay")), ("cover".into(), s(""))])])),
        ("occluded_total".into(), Value::Int(1)),
        ("scroll_clears".into(), Value::List(Vec::new())),
        ("scroll_clears_total".into(), Value::Int(0)),
        ("below_fold".into(), Value::Int(0)),
        ("controls".into(), Value::Int(1)),
        ("tested".into(), Value::Int(1)),
        ("hit_testable".into(), Value::Int(1)),
        ("in_view".into(), Value::Int(1)),
        ("not_interactive".into(), Value::Int(0)),
        ("unmeasured".into(), Value::Int(0)),
        ("unreached".into(), Value::Int(0)),
        ("truncated".into(), Value::Bool(false)),
        ("unread_scopes".into(), Value::Int(0)),
    ])
}

#[test]
fn the_unread_arm_outranks_an_occluded_control_and_the_occluded_arm_is_what_it_outranks() {
    // the premise: with a reading taken, the covered control is the finding
    let mut ev = clean();
    ev.overflow_asked = true;
    ev.overflow = Some(reading(0));
    ev.occlusion = Some(occluded_page());
    let v = judged(&ev);
    assert_eq!(field(&v, "arm"), "unverified:occluded", "{v:?}");
    // with the geometry unread, the overflow arm answers first
    ev.overflow = None;
    let v = judged(&ev);
    assert_eq!((field(&v, "verdict"), field(&v, "arm")), ("unverified", "unverified:overflow"), "{v:?}");
}

/// What the probe answers when a NaN was JSON-ed: every number null, the culprits still listed.
fn nulled() -> Value {
    Value::Dict(vec![
        ("overflow".into(), Value::Null),
        ("scroll_width".into(), Value::Null),
        ("client_width".into(), Value::Null),
        ("culprits".into(), Value::List(vec![Value::Dict(vec![("name".into(), Value::Str("div".into())), ("right".into(), Value::Int(3000)), ("text".into(), Value::Str(String::new()))])])),
    ])
}

#[test]
fn a_dict_whose_overflow_is_not_a_number_is_the_same_arm() {
    let mut ev = clean();
    ev.overflow_asked = true;
    ev.overflow = Some(nulled());
    let v = judged(&ev);
    assert_eq!((field(&v, "verdict"), field(&v, "arm")), ("unverified", "unverified:overflow"), "{v:?}");
    ev.wide_by_design = true;
    assert_eq!(field(&judged(&ev), "verdict"), "pass", "a page declared to scroll sideways is not blamed");
    ev.wide_by_design = false;
    ev.overflow_asked = false;
    assert_eq!(field(&judged(&ev), "verdict"), "pass", "a hand-built Evidence that never asked is not blamed");
}

#[test]
fn the_unread_test_is_none_or_a_dict_with_no_finite_number() {
    use iris_ritual::readings::overflow_unread;
    assert!(overflow_unread(None));
    assert!(overflow_unread(Some(&nulled())));
    assert!(overflow_unread(Some(&Value::Dict(vec![("overflow".into(), Value::Bool(true))]))));
    assert!(overflow_unread(Some(&Value::Dict(vec![("overflow".into(), Value::Float(f64::NAN))]))));
    assert!(!overflow_unread(Some(&reading(0))));
    assert!(!overflow_unread(Some(&Value::Dict(vec![("overflow".into(), Value::Float(0.5))]))));
}
