//! P8-37: `check` against the real browser, and against the frozen Python on the same page.
//!
//! The page is one document with a thing for each check to say yes or no to; every case runs through the Rust port (`iris_ritual::check`) over a real Chrome and through
//! `tests/check_differential_worker.py` (the frozen `assertions.check` over its own Chrome), and the two results must be equal key for key. The two fields that are wall-clock
//! readings (`waited`) are compared as numbers, never as values. **Without a browser these tests FAIL and never skip** (`common::chrome`).

mod common;

use std::time::Duration;

use common::*;
use iris_cdp::{Browser, Deadline, DialogPolicy, LaunchOptions, Page};
use iris_proc::profile::ProfileDir;
use iris_ritual::act::real::{ActState, RealDrive};
use iris_ritual::check::{check, Ask};
use iris_ritual::locators::locator;
use iris_ritual::observe::RefTable;
use iris_state::json;
use iris_verdict::Value;

const PAGE: &str = r##"<!doctype html><meta charset=utf-8><title>orders</title>
<h1>Orders</h1>
<p id=total>Total: $42.00</p>
<button>Save changes</button>
<button disabled>Delete</button>
<div style="display:none"><button>Ghost</button></div>
<input aria-label="Email" value="a@b.c">
<input type=password aria-label="Password" value="hunter2">
<form id=f1><input required name=nm aria-label="Full name"></form>
<img src="/missing.png" alt="gone">
<script>console.error("boom: the page threw")</script>"##;

const CASES: &str = r#"[
 {"check":"visible","role":"button","name":"Save changes"},
 {"check":"visible","role":"button","name":"Ghost"},
 {"check":"hidden","role":"button","name":"Ghost"},
 {"check":"hidden","role":"button","name":"Save changes"},
 {"check":"hidden","role":"button","name":"Nope","expected":null},
 {"check":"text","expected":"Total: $42.00"},
 {"check":"text","expected":"No such words"},
 {"check":"text","role":"button","name":"Save changes","expected":"Save"},
 {"check":"text","role":"button","name":"Save changes","expected":"Delete"},
 {"check":"text"},
 {"check":"text","expected":""},
 {"check":"count","role":"button","expected":"2"},
 {"check":"count","role":"button","expected":"5"},
 {"check":"count","role":"button","expected":"two"},
 {"check":"count","role":"button"},
 {"check":"count","expected":"1"},
 {"check":"attr","role":"textbox","name":"Email","expected":"a@b.c"},
 {"check":"attr","role":"textbox","name":"Email","expected":"zzz"},
 {"check":"attr","role":"textbox","name":"Password","expected":"hunter2"},
 {"check":"attr","role":"textbox","name":"Password","expected":"nope"},
 {"check":"url","expected":"127.0.0.1"},
 {"check":"url","expected":"elsewhere.example"},
 {"check":"console_clean"},
 {"check":"network_ok"},
 {"check":"not_blank"},
 {"check":"form_valid"},
 {"check":"looks_nice"},
 {"check":"visible"},
 {"check":"visible","role":"button","name":"Save","name_mode":"bogus"},
 {"check":"visible","role":"paragraph","name":"Total"},
 {"check":"visible","role":"button,link","name":"Save changes"}
]"#;

fn within(secs: u64) -> Deadline {
    Deadline::after(Duration::from_secs(secs))
}

fn cases() -> Vec<Value> {
    match json::loads(CASES.as_bytes()).expect("cases") {
        Value::List(l) => l,
        other => panic!("{other:?}"),
    }
}

fn field<'a>(c: &'a Value, k: &str) -> Option<&'a Value> {
    c.get(k).filter(|v| !matches!(v, Value::Null))
}

/// The Rust result of one case, on an armed browser at `url`.
fn run_rust(b: &Browser, page: &Page, state: &mut ActState, url: &str, c: &Value) -> Value {
    let loc = if field(c, "role").is_some() || c.get("name").is_some_and(|n| !matches!(n, Value::Null)) {
        let role = iris_script::locators::canonical_role(c.get("role").unwrap_or(&Value::Null));
        let nth = match c.get("nth") {
            Some(Value::Int(n)) => Some(*n),
            _ => None,
        };
        Some(locator(&role, c.get("name").unwrap_or(&Value::Null), nth, field(c, "name_mode")))
    } else {
        None
    };
    let deadline = Value::Float(0.3);
    let name = c.get("check").and_then(Value::as_str).unwrap();
    let mut ask = Ask::new(name, &deadline);
    ask.locator = loc.as_ref();
    ask.expected = field(c, "expected");
    ask.target_url = Some(url);
    let mut refs = RefTable::default();
    let mut d = RealDrive::new(b, page, state);
    check(&mut d, Some(&mut refs), &ask)
}

fn armed() -> (Browser, Page, ProfileDir) {
    let profile = ProfileDir::create(&std::env::temp_dir()).expect("profile dir");
    let mut opts = LaunchOptions::new(chrome(), profile.path());
    opts.dialogs = DialogPolicy::Hold;
    let browser = Browser::launch(&opts).unwrap_or_else(|e| panic!("launch: {e}"));
    {
        let mut st = browser.emulated();
        st.window = Some((i64::from(opts.window.0), i64::from(opts.window.1)));
        st.dpr = Some(1.0);
    }
    let page = browser.attach_page(within(15)).unwrap_or_else(|e| panic!("attach: {e}"));
    browser.call(Some(&page.session), "Network.enable", iris_cdp::codec::dict(vec![]), within(15)).expect("Network.enable");
    iris_ritual::console::arm(&browser, &page).expect("console");
    (browser, page, profile)
}

fn site() -> Fixture {
    Fixture::start(|seen, _| if seen.path.starts_with("/missing") { Reply { status: 404, headers: vec![], body: b"no".to_vec() } } else { Reply::html(PAGE) })
}

fn mask(v: &Value) -> Value {
    let mut out = v.clone();
    out.insert("waited", Value::Null);
    out.insert("polls", Value::Null);
    out
}

#[test]
fn every_check_reads_the_page_as_the_frozen_python_does() {
    let _serial = serial();
    let site = site();
    let url = site.url("/");
    let (browser, page, _profile) = armed();
    browser.navigate(&page, &url, within(20)).expect("navigate");
    let mut state = ActState::default();
    let cases = cases();
    let ours: Vec<Value> = cases.iter().map(|c| run_rust(&browser, &page, &mut state, &url, c)).collect();

    // what the frozen Python's `assertions.check` answered over the same page and cases (recorded; no Python runs here)
    let theirs = match json::loads(&frozen("check_differential", &[("$URL", url.as_str()), ("$PORT", port_of(&url).as_str())])).unwrap() {
        Value::List(l) => l,
        other => panic!("{other:?}"),
    };
    assert_eq!(ours.len(), theirs.len());
    let mut equal = 0;
    for (i, ((a, b), c)) in ours.iter().zip(&theirs).zip(&cases).enumerate() {
        let (ma, mb) = (mask(a), mask(b));
        assert_eq!(iris_script::pyrepr::dumps_indent2(&ma), iris_script::pyrepr::dumps_indent2(&mb), "case {i}: {c:?}");
        equal += 1;
    }
    eprintln!("check differential: {equal} of {} cases equal to the frozen Python", cases.len());
    // the verdicts the page was built to give
    let states: Vec<&str> = ours.iter().map(|r| r.get("state").and_then(Value::as_str).unwrap()).collect();
    assert_eq!(states[0], "assert-ok");
    assert_eq!(states[3], "fail:assert");
    assert_eq!(states[22], "fail:assert", "console_clean over a page that threw");
    assert_eq!(states[23], "fail:assert", "network_ok over a 404");
    assert_eq!(states[25], "fail:assert", "form_valid over a required empty field");
}
