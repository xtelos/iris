//! P8-37: `wait` against the real browser, and against the frozen Python on the same page.
//!
//! Every case runs through the Rust port (`iris_ritual::wait::run_step`) over a real Chrome and through `tests/wait_differential_worker.py` (the frozen `waits.run_step` over
//! its own Chrome), and the two results must be equal key for key, with the readings of the clock (`elapsed`, `polls`, and the seconds a sentence prints) masked: they are the
//! only fields two runs of one wait can differ in. **Without a browser these tests FAIL and never skip** (`common::chrome`).

mod common;

use std::time::Duration;

use common::*;
use iris_cdp::{Browser, Deadline, DialogPolicy, LaunchOptions, Page};
use iris_proc::profile::ProfileDir;
use iris_ritual::act::real::{ActState, RealDrive};
use iris_ritual::wait;
use iris_state::json;
use iris_verdict::Value;

const PAGE: &str = r##"<!doctype html><meta charset=utf-8><title>orders</title>
<h1>Orders</h1>
<p id=total>Total: $42.00</p>
<button>Save changes</button>
<button disabled>Delete</button>
<div style="display:none"><button>Ghost</button></div>
<button id=soon>Soon gone</button>
<script>
setTimeout(function(){document.getElementById('soon').remove();var b=document.createElement('button');b.textContent='Later';document.body.appendChild(b);},400);
</script>"##;

const CASES: &str = r#"[
 {"until":"present","locator":{"role":"button","name":"Later"},"timeout":4},
 {"until":"absent","locator":{"role":"button","name":"Soon gone"},"timeout":4},
 {"until":"visible","locator":{"role":"button","name":"Save changes"},"timeout":2},
 {"until":"visible","locator":{"role":"button","name":"Ghost"},"timeout":0.4},
 {"until":"hidden","locator":{"role":"button","name":"Ghost"},"timeout":3},
 {"until":"hidden","locator":{"role":"button","name":"Save changes"},"timeout":0.4},
 {"until":"enabled","locator":{"role":"button","name":"Save changes"},"timeout":2},
 {"until":"enabled","locator":{"role":"button","name":"Delete"},"timeout":0.4},
 {"until":"disabled","locator":{"role":"button","name":"Delete"},"timeout":2},
 {"until":"disabled","locator":{"role":"button","name":"Save changes"},"timeout":0.4},
 {"until":"enabled","locator":{"role":"button","name":"Nope"},"timeout":0.4},
 {"until":"present","locator":{"role":"button","name":"Save changes"},"timeout":2},
 {"until":"present","locator":{"role":"button","name":"Nope"},"timeout":0.4},
 {"until":"present","locator":{"role":"button","name":"Ghost"},"timeout":0.4},
 {"until":"present","locator":{"role":"heading","name":"Orders"},"timeout":2},
 {"until":"present","text":"Total: $42.00","timeout":2},
 {"until":"present","text":"No such words","timeout":0.4},
 {"until":"absent","locator":{"role":"button","name":"Nope"},"timeout":4},
 {"until":"absent","locator":{"role":"heading","name":"Nope"},"timeout":4},
 {"until":"absent","text":"No such words","timeout":4},
 {"until":"absent","locator":{"role":"button","name":"Save changes"},"timeout":0.4},
 {"until":"absent","locator":{"role":"button","name":"Ghost"},"timeout":0.4},
 {"until":"absent","text":"Total","timeout":0.4},
 {"until":"url","url":"@URL@","timeout":2},
 {"until":"url","url":"http://elsewhere.example/","timeout":0.4},
 {"until":"url-prefix","url":"http://127.0.0.1","timeout":2},
 {"until":"url-prefix","url":"https://","timeout":0.4},
 {"until":"network-idle","idle_ms":100,"timeout":4},
 {"until":"network-idle","idle_ms":5000,"timeout":0.4},
 {"until":"visible","locator":{"role":"button","name":"Save changes"},"timeout":500},
 {"until":"network-idle","idle_ms":9,"timeout":2},
 {"until":"soon"},
 {"until":"visible"},
 {"until":"url","url":"http://x/{{pass}}"},
 {"until":"absent","text":"x","locator":{"role":"button","name":"Go"}},
 "not an object"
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

/// Launched with NO domain armed: a `network-idle` wait borrows Network itself.
fn launched() -> (Browser, Page, ProfileDir) {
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
    (browser, page, profile)
}

/// Replace the seconds and the poll counts a sentence prints with a marker.
fn clean(reason: &str, until: &str) -> String {
    if until == "network-idle" {
        return reason.split(" for ").next().unwrap_or("").split(" quiet").next().unwrap_or("").to_string();
    }
    let mut out = reason.to_string();
    if let Some(a) = out.find(" after ") {
        if let Some(b) = out[a..].find("): ") {
            out.replace_range(a..a + b + 1, " after <T>");
        }
    }
    if let Some(a) = out.find("(waited ") {
        if let Some(b) = out[a..].find(" poll") {
            let tail = out[a + b..].find(')').map_or(out.len(), |t| a + b + t + 1);
            out.replace_range(a..tail, "(waited <T>)");
        }
    }
    out
}

fn mask(v: &Value) -> Value {
    let mut out = v.clone();
    out.insert("elapsed", Value::Null);
    out.insert("polls", Value::Null);
    let until = v.get("until").and_then(Value::as_str).unwrap_or("").to_string();
    if let Some(Value::Str(r)) = v.get("reason") {
        out.insert("reason", Value::Str(clean(r, &until)));
    }
    out
}

#[test]
fn every_wait_reads_the_page_as_the_frozen_python_does() {
    let _serial = serial();
    let site = Fixture::start(|_, _| Reply::html(PAGE));
    let url = site.url("/");
    let cases = cases();
    // what the frozen Python's `waits.run_step` answered over the same page and cases (recorded; no Python runs here)
    let theirs = match json::loads(&frozen("wait_differential", &[("$URL", url.as_str()), ("$PORT", port_of(&url).as_str())])).unwrap() {
        Value::List(l) => l,
        other => panic!("{other:?}"),
    };

    let (browser, page, _profile) = launched();
    browser.navigate(&page, &url, within(20)).expect("navigate");
    let mut state = ActState::default();
    let ours: Vec<Value> = cases
        .iter()
        .map(|c| {
            let step = json::loads(iris_script::pyrepr::dumps_indent2(c).replace("@URL@", &url).as_bytes()).expect("step");
            let mut d = RealDrive::new(&browser, &page, &mut state);
            wait::run_step(&mut d, &step, None, None)
        })
        .collect();
    assert_eq!(ours.len(), theirs.len());
    let mut equal = 0;
    for (i, ((a, b), c)) in ours.iter().zip(&theirs).zip(&cases).enumerate() {
        let (ma, mb) = (mask(a), mask(b));
        assert_eq!(iris_script::pyrepr::dumps_indent2(&ma), iris_script::pyrepr::dumps_indent2(&mb), "case {i}: {c:?}");
        equal += 1;
    }
    eprintln!("wait differential: {equal} of {} cases equal to the frozen Python", cases.len());
    let states: Vec<&str> = ours.iter().map(|r| r.get("state").and_then(Value::as_str).unwrap()).collect();
    assert_eq!(states[0], "waited", "a button that appears after 400 ms");
    assert_eq!(states[3], "unverified:wait-timeout", "visible over a display:none button");
    assert_eq!(states[7], "unverified:wait-timeout", "enabled over a disabled button");
    assert_eq!(states[28], "unverified:wait-timeout");
    assert_eq!(states[32], "unverified:bad-value");
}
