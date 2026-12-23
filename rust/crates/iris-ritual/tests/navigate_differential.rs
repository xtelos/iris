//! P8-37: the `navigate` step against the real browser, and against the frozen Python on the same site.
//!
//! Every case runs through the Rust port (`iris_ritual::wait::navigate_step` over [`RealDrive`]) in a real Chrome and through `tests/navigate_differential_worker.py` (the frozen
//! `waits.navigate_step` over its own Chrome), one browser each, the cases in order, and the two results must be equal key for key. Only the clock is masked (`elapsed` and the
//! `in N.NNNs` of a sentence): the one field two runs of one step can differ in. The ref table's generation after each step is compared too (a navigation that was SENT starts a new
//! one, one that was refused before it did not). **Without a browser these tests FAIL and never skip** (`common::chrome`).
//!
//! Named difference, asserted rather than compared: a url with an unclosed IPv6 bracket after a scheme `chromeurl` does not read (`1x://[abc/`) makes the frozen step raise `ValueError`
//! out of `urljoin`, which its docstring ("Never raises") does not allow; the port answers `refused:scheme`.

mod common;

use std::time::Duration;

use common::*;
use iris_cdp::{Browser, Deadline, DialogPolicy, LaunchOptions, Page};
use iris_proc::profile::ProfileDir;
use iris_ritual::act::real::{ActState, RealDrive};
use iris_ritual::observe::RefTable;
use iris_ritual::wait;
use iris_state::json;
use iris_verdict::Value;

const CASES: &str = r#"[
 {"step": {"url": "/next"}},
 {"step": {"url": "@URL@abs"}},
 {"step": {"url": "../up?q=1#h"}},
 {"step": {"url": "?q=2"}},
 {"step": {"url": "/old"}},
 {"step": {"url": "/old#/a"}},
 {"step": {"url": "/away"}},
 {"step": {"url": "http://127.0.0.1:1/"}},
 {"step": {"url": "/from-an-error-page"}},
 {"step": {"url": "@URL@nodoc"}},
 {"step": {"url": "@URL@dl"}},
 {"step": {"url": "@URL@hang", "timeout": 2}},
 {"step": {"url": "@URL@ok", "timeout": 500}},
 {"step": {"url": "@URL@ok", "timeout": 0.1}},
 {"step": {"url": "http://user:secret@127.0.0.1:@PORT@/withuser"}},
 {"step": {"url": "file:///etc/hostname"}},
 {"step": {"url": "javascript:alert(1)"}},
 {"step": {"url": "chrome://version"}},
 {"step": {"url": "view-source:file:///etc/passwd"}},
 {"step": {"url": "ftp://example.com/x"}},
 {"step": {"url": "//evil.example/x"}},
 {"step": {"url": "\\\\evil.example\\x"}},
 {"step": {"url": "data:text/html,<p>inline</p>"}},
 {"step": {"url": "about:blank"}},
 {"step": {"url": "/after-blank"}},
 {"step": {"url": "http:evil.example"}},
 {"step": {"url": "http://h\\x"}},
 {"step": {"url": "http://"}},
 {"step": {"url": "http:///x"}},
 {"step": {"url": "http://exa mple/"}},
 {"step": {"url": "https:/x"}},
 {"step": {"url": "http://u@:80/x"}},
 {"step": {"url": "http://127.0.0.1:@PORT@/ok"}},
 {"step": {"url": "file:///etc/hostname"}, "allow": ["file"]},
 {"step": {"url": "/after-file"}, "allow": ["file"]},
 {"step": {"url": "http://127.0.0.1:@PORT@/back"}},
 {"step": {}},
 {"step": {"url": 5}},
 {"step": {"url": "   "}},
 {"step": {"url": "http://x/{{pass}}"}},
 {"step": "not an object"},
 {"step": {"url": "/x", "timeout": "soon"}},
 {"step": {"url": "1x://[abc/"}, "raises": true}
]"#;

fn within(secs: u64) -> Deadline {
    Deadline::after(Duration::from_secs(secs))
}

fn site(port: u16) -> Fixture {
    Fixture::start_on(port, |seen, _| match seen.path.split(['?', '#']).next().unwrap_or("") {
        "/old" => Reply { status: 302, headers: vec![("Location".into(), "/new".into())], body: vec![] },
        "/away" => Reply { status: 302, headers: vec![("Location".into(), format!("http://{}/landed", seen.host.replace("127.0.0.1", "localhost")))], body: vec![] },
        "/nodoc" => Reply { status: 204, headers: vec![], body: vec![] },
        "/dl" => Reply { status: 200, headers: vec![("Content-Type".into(), "application/octet-stream".into()), ("Content-Disposition".into(), "attachment; filename=\"f.bin\"".into())], body: b"bytes".to_vec() },
        "/hang" => Reply::html("<!doctype html><title>hang</title><p>waiting</p><img src=\"/stall\">"),
        "/stall" => {
            std::thread::sleep(Duration::from_secs(6));
            Reply { status: 200, headers: vec![("Content-Type".into(), "image/gif".into())], body: vec![] }
        }
        other => Reply::html(&format!("<!doctype html><title>{other}</title><p>{other}</p>")),
    })
}

/// Launched with NO domain armed, as the worker's Python browser is.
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

/// `in 0.123s` and the elapsed seconds are the clock's: masked.
fn mask(v: &Value) -> Value {
    let mut out = v.clone();
    out.insert("elapsed", Value::Null);
    if let Some(Value::Str(r)) = v.get("reason") {
        let mut s = r.clone();
        if let Some(at) = s.find(" in ") {
            let tail = &s[at + 4..];
            let digits = tail.bytes().take_while(|b| b.is_ascii_digit() || *b == b'.').count();
            if digits > 0 && tail[digits..].starts_with('s') {
                s.replace_range(at + 4..at + 4 + digits, "<T>");
            }
        }
        out.insert("reason", Value::Str(s));
    }
    out
}

#[test]
fn every_navigate_step_ends_where_the_frozen_python_says_it_does() {
    let _serial = serial();
    let port = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap().local_addr().unwrap().port();
    let site = site(port);
    let url = site.url("/");
    let cases_text = CASES.replace("@PORT@", &port.to_string());
    let cases = match json::loads(cases_text.as_bytes()).expect("cases") {
        Value::List(l) => l,
        other => panic!("{other:?}"),
    };
    // what the frozen Python's `waits.navigate_step` answered over the same site and cases (recorded; no Python runs here)
    let theirs = match json::loads(&frozen("navigate_differential", &[("$URL", url.as_str()), ("$PORT", port_of(&url).as_str())])).unwrap() {
        Value::List(l) => l,
        other => panic!("{other:?}"),
    };
    assert_eq!(theirs.len(), cases.len());

    let (browser, page, _profile) = launched();
    browser.navigate(&page, &url, within(20)).expect("navigate");
    let mut state = ActState::default();
    let mut refs = RefTable::default();
    let mut equal = 0;
    let mut states = Vec::new();
    for (i, (case, theirs)) in cases.iter().zip(&theirs).enumerate() {
        let step = case.get("step").cloned().unwrap().to_owned();
        let step = json::loads(iris_script::pyrepr::dumps_indent2(&step).replace("@URL@", &url).as_bytes()).expect("step");
        let allow: Vec<String> = match case.get("allow") {
            Some(Value::List(l)) => l.iter().filter_map(|v| v.as_str().map(str::to_string)).collect(),
            _ => vec![],
        };
        let mut d = RealDrive::new(&browser, &page, &mut state);
        let ours = wait::navigate_step(&mut d, Some(&mut refs), &step, None, None, Some(&allow));
        if case.get("raises").is_some() {
            let raised = theirs.get("raised").and_then(Value::as_str).unwrap_or_else(|| panic!("the frozen step was expected to raise: {theirs:?}"));
            assert!(raised.starts_with("ValueError"), "{raised}");
            assert_eq!(ours.get("state").and_then(Value::as_str), Some("refused:scheme"), "{ours:?}");
            continue;
        }
        let theirs_result = theirs.get("result").unwrap_or_else(|| panic!("case {i}: the frozen step raised: {theirs:?}"));
        assert_eq!(iris_script::pyrepr::dumps_indent2(&mask(&ours)), iris_script::pyrepr::dumps_indent2(&mask(theirs_result)), "case {i}: {case:?}");
        assert_eq!(Value::Int(refs.generation), theirs.get("generation").cloned().unwrap(), "case {i}: the ref generation after {case:?}");
        states.push(ours.get("state").and_then(Value::as_str).unwrap().to_string());
        equal += 1;
    }
    eprintln!("navigate differential: {equal} of {} cases equal to the frozen Python ({} named difference)", cases.len(), cases.len() - equal);
    for want in ["navigated", "unverified:elsewhere", "unverified:no-document", "unverified:wait-timeout", "refused:scheme", "refused:url", "unverified:bad-value"] {
        assert!(states.iter().any(|s| s == want), "no case reached {want}: {states:?}");
    }
}
