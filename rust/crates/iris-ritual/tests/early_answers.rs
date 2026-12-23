//! Answers that need no browser at all (P8-27, review findings 4 and the security review's F-1): the sentence that says a run was not isolated,
//! and a target whose host is not a name.

mod common;

use std::ffi::OsString;
use std::net::TcpListener;

use common::*;
use iris_ritual::result::BLACKHOLE_OFF_NOTE;
use iris_verdict::Value;

fn no_browser() -> Option<OsString> {
    Some(OsString::from("/nonexistent"))
}

#[test]
fn a_no_browser_answer_under_allow_all_hosts_says_the_blackhole_was_off() {
    // The conformance opt-in made `stdout.reason` free text for this case, so the clause is pinned here: `blackhole: false` and
    // `isolation: off` are Exact in the case, the sentence is not.
    let me = Private::new("alloff");
    let mut req = request("http://localhost:1/");
    req.allow_all_hosts = true;
    let (out, launched) = me.shoot_with(&req, no_browser());
    let v = result(&out);
    assert_eq!(str_of(v, "arm"), "refused:no-browser");
    let reason = str_of(v, "reason");
    assert!(reason.ends_with(&format!(" ({BLACKHOLE_OFF_NOTE})")), "{reason}");
    assert!(reason.contains("did NOT blackhole third-party hosts"), "{reason}");
    assert_eq!(v.get("blackhole"), Some(&Value::Bool(false)));
    assert_eq!(str_of(v, "isolation"), "off");
    assert!(launched.is_empty());
    // the default run says no such thing
    let (out, _) = me.shoot_with(&request("http://localhost:1/"), no_browser());
    assert!(!str_of(result(&out), "reason").contains("blackhole"), "{}", str_of(result(&out), "reason"));
}

#[test]
fn a_target_whose_host_holds_a_star_is_refused_before_anything_is_dialled() {
    // C-32 (F-1): the frozen Python reads `http://victim.localhost:P\@*:P/` as host `*`, passes its preflight (glibc resolves `*` to loopback with a
    // port) and builds `MAP * ~NOTFOUND, EXCLUDE *`: no blackhole, and the verdict still says `blackhole: true`. The Rust never builds that rule.
    let me = Private::new("star");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let urls = [
        format!("http://victim.localhost:{port}\\@*:{port}/"),
        format!("http://*:{port}/"),
        format!("http://a*b.test:{port}/"),
        format!("http://*.localhost:{port}/"),
        format!("view-source:http://*:{port}/"),
    ];
    for url in &urls {
        for all_hosts in [false, true] {
            let mut req = request(url);
            req.allow_all_hosts = all_hosts;
            req.allow_schemes = vec!["view-source".to_string()];
            let (out, launched) = me.shoot_with(&req, Some(OsString::from("/bin/true")));
            let v = result(&out);
            assert_eq!(str_of(v, "verdict"), "unverified", "{url}");
            assert_eq!(str_of(v, "arm"), "refused:scheme", "{url}");
            let reason = str_of(v, "reason");
            assert!(reason.starts_with("refused:scheme: the target's host "), "{url}: {reason}");
            // the reason is true in each mode: with a rule it says what the rule would do, without one it does not claim a rule
            if all_hosts {
                assert!(reason.contains("no resolver rule is built under --allow-all-hosts") && !reason.contains("turn the blackhole off"), "{url}: {reason}");
            } else {
                assert!(reason.contains("`EXCLUDE *` and turn the blackhole off"), "{url}: {reason}");
            }
            assert_eq!(v.get("resolver_rule"), Some(&Value::Null), "{url}: no rule was built");
            assert!(launched.is_empty(), "{url}: nothing was launched");
        }
    }
    assert!(listener.accept().is_err(), "nothing connected to the port the url names");
}

/// What the frozen `bin/iris shoot URL --json` answered in a private root, with a browser that exists (so the answer is not no-browser) and a preflight that fails before any launch: RECORDED from the
/// frozen tree at the cutover (`tests/data/frozen/early_answers.json`, `$ROOT` the run's private root). No Python runs here, and a url with no recorded answer fails.
fn python_answer(me: &Private, url: &str) -> Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/frozen/early_answers.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("the frozen Python's recorded answers {} are missing: {e}", path.display())).replace("$ROOT", &me.root.to_string_lossy());
    let doc = iris_state::json::loads(text.as_bytes()).expect("the recording parses");
    doc.get("answers").and_then(|a| a.get(url)).unwrap_or_else(|| panic!("the frozen Python's recording has no answer for {url}")).clone()
}

#[test]
fn every_other_odd_host_answers_what_the_frozen_python_answers() {
    // The guard is narrow on purpose (C-32): these fail the preflight in the Python and never reach a rule, so the Rust must give the Python's
    // own answer, state and reason and key set, not a refusal of its own.
    let me = Private::new("follow");
    for url in ["http://a,b:1/", "http://a b:1/", "http://a\\b:1/", "http://%2A:1/", "http://%2a.test:1/", "http://a_b.test:1/"] {
        let (out, launched) = me.shoot_with(&request(url), Some(OsString::from("/bin/true")));
        let rust = result(&out);
        let python = python_answer(&me, url);
        assert_eq!(rust, &python, "{url}:\n rust   {rust:?}\n python {python:?}");
        assert_ne!(str_of(rust, "arm"), "refused:scheme", "{url}");
        assert!(launched.is_empty(), "{url}");
    }
}

#[test]
fn a_plain_host_is_not_refused_by_that_guard() {
    let me = Private::new("plainhost");
    for url in ["http://localhost:1/", "http://127.0.0.1:1/", "http://[::1]:1/", "http://a_b.test:1/", "http://h-1.test.:1/"] {
        let (out, _) = me.shoot_with(&request(url), no_browser());
        assert_eq!(str_of(result(&out), "arm"), "refused:no-browser", "{url}");
    }
}

fn ready_flags(role: Option<&str>, name: Option<&str>, nth: Option<&str>, text: Option<&str>, timeout: Option<f64>) -> iris_ritual::ready::Flags {
    iris_ritual::ready::Flags { role: role.map(str::to_string), name: name.map(str::to_string), nth: nth.map(str::to_string), text: text.map(str::to_string), timeout }
}

#[test]
fn a_readiness_condition_iris_cannot_read_is_refused_before_a_browser_and_in_the_pythons_order() {
    // P7-25, `cli.cmd_shoot`: the `--ready-*` check comes after the target policy and the allow-host list and BEFORE the window, so a refusal of
    // one is not the answer to another, and nothing is spawned for any of them.
    let me = Private::new("ready-refused");
    let mut req = request("http://127.0.0.1:1/");
    req.ready = ready_flags(None, None, None, None, Some(3.0));
    let (out, launched) = me.shoot_with(&req, no_browser());
    let v = result(&out);
    assert_eq!(str_of(v, "arm"), "unverified:not-looked");
    assert_eq!(str_of(v, "reason"), "invalid --ready-*: --ready-timeout needs a condition: --ready-role and --ready-name, or --ready-text");
    assert!(launched.is_empty());
    // before the window: a bad window beside a bad condition is the condition's answer, and the viewport is the documented default, not null
    let mut both = request("http://127.0.0.1:1/");
    both.window = Some("garbage".to_string());
    both.ready = ready_flags(None, None, None, Some(""), None);
    let (out, _) = me.shoot_with(&both, no_browser());
    assert!(str_of(result(&out), "reason").starts_with("invalid --ready-*: --ready text is empty"));
    assert_eq!(result(&out).get("viewport"), Some(&Value::List(vec![Value::Int(1280), Value::Int(800)])));
    // after the allow-host list
    let mut hosts = request("http://127.0.0.1:1/");
    hosts.allow_hosts = Some(vec!["*".to_string()]);
    hosts.ready = ready_flags(None, None, None, None, Some(1.0));
    let (out, _) = me.shoot_with(&hosts, no_browser());
    assert_eq!(str_of(result(&out), "arm"), "refused:allow-host");
    // a good condition passes the parser and reaches the browser check, which is where there is none
    let mut good = request("http://127.0.0.1:1/");
    good.ready = ready_flags(Some("button"), Some("Save"), Some("0"), None, Some(2.0));
    let (out, _) = me.shoot_with(&good, no_browser());
    assert_eq!(str_of(result(&out), "arm"), "refused:no-browser");
}
