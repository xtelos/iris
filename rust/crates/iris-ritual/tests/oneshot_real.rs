//! The one-shot driver against the real browser and real servers (P8-27): every one-shot is a cold browser, the launch is contained and
//! carries the blackhole and never a port, and the answers that return before a page is judged are named non-passes.
//!
//! Each test names the requirement it holds. The tests of this binary run one at a time (`serial`).

mod common;

use std::time::{Duration, Instant};

use common::*;
use iris_proc::slots;
use iris_ritual::oneshot::Outcome;
use iris_verdict::Value;

const PAGE: &str = "<!doctype html><meta charset=utf-8><h1>Dashboard</h1><p>Real content that renders every time.</p>";

fn ok_page() -> Fixture {
    Fixture::start(|_, _| Reply::html(PAGE))
}

fn arm(v: &Value) -> &str {
    str_of(v, "arm")
}

#[test]
fn every_one_shot_is_a_cold_browser_and_everything_is_gone_when_it_returns() {
    // SPEC "Warm browser" / C-11: a one-shot starts a new process in a new profile directory and ends both before it returns.
    let _g = serial();
    let me = Private::new("cold");
    let site = ok_page();
    let (out, launched) = me.shoot(&request(&site.url("/")));
    assert!(matches!(out, Outcome::Reached(_)), "{out:?}");
    assert_eq!(launched.len(), 1);
    let l = &launched[0];
    let name = l.profile_dir.file_name().unwrap().to_string_lossy().into_owned();
    assert!(name.starts_with("iris-session-p"), "a profile directory that names its creator: {name}");
    assert!(l.profile_dir.starts_with(me.tmp()), "inside the private temporary directory");
    assert!(pid_gone(l.pid), "the browser {} must be gone when the one-shot returns", l.pid);
    assert!(!l.profile_dir.exists(), "the profile directory {} must be removed", l.profile_dir.display());
    assert!(me.profile_dirs().is_empty(), "nothing is left behind: {:?}", me.profile_dirs());
    // the slot is given back: the pool can be taken whole again
    let dir = slots::slot_dir(&me.root.join("sessions.json"));
    let (k, _) = slots::slot_count(&TestEnv(&me.env), slots::default_slots());
    let held: Vec<_> = (0..k).map(|_| slots::acquire(&dir, k, Duration::ZERO).expect("every slot is free again")).collect();
    assert_eq!(held.len(), k);
}

struct TestEnv<'a>(&'a std::collections::HashMap<String, String>);
impl slots::Env for TestEnv<'_> {
    fn get(&self, name: &str) -> Option<String> {
        self.0.get(name).cloned()
    }
}

#[test]
fn a_second_one_shot_shares_nothing_with_the_first() {
    // A cookie the first run's page was given never reaches the second: a different process, a different profile, no state carried.
    let _g = serial();
    let me = Private::new("cookie");
    let site = Fixture::start(|seen, _| {
        let mut r = Reply::html(PAGE);
        if seen.path == "/" {
            r.headers.push(("Set-Cookie".into(), "jar=first; Path=/; Max-Age=3600".into()));
        }
        r
    });
    let (a, la) = me.shoot(&request(&site.url("/")));
    let (b, lb) = me.shoot(&request(&site.url("/")));
    assert!(matches!(a, Outcome::Reached(_)) && matches!(b, Outcome::Reached(_)));
    assert_ne!(la[0].pid, lb[0].pid, "a new browser process each time");
    assert_ne!(la[0].profile_dir, lb[0].profile_dir, "a new profile directory each time");
    // the preflight is a bare GET with no cookie; the browser's navigations are the ones that could carry a jar
    let carried: Vec<_> = site.requests().into_iter().filter_map(|s| s.cookie).collect();
    assert!(carried.is_empty(), "a cold browser sends no cookie it was given by an earlier run: {carried:?}");
}

#[test]
fn the_launch_line_is_the_pipe_with_the_blackhole_and_a_contained_profile_and_never_a_port() {
    // T-01, T-04, SPEC C-8.
    let _g = serial();
    let me = Private::new("line");
    let site = ok_page();
    let (_, launched) = me.shoot(&request(&site.url("/")));
    let args = &launched[0].args;
    assert_eq!(args.iter().filter(|a| *a == "--remote-debugging-pipe").count(), 1);
    assert!(args.contains(&"--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1".to_string()), "{args:?}");
    assert!(args.iter().any(|a| a.starts_with("--user-data-dir=") && a.contains("/iris-session-p")), "{args:?}");
    assert_eq!(args.last().map(String::as_str), Some("about:blank"));
    for forbidden in ["port", "address", "screenshot", "print-to-pdf", "dump-dom", "socket"] {
        assert!(!args.iter().any(|a| a.to_ascii_lowercase().contains(forbidden)), "no `{forbidden}` anywhere in {args:?}");
    }
}

#[test]
fn allow_all_hosts_omits_the_resolver_flag_and_the_default_blackholes_a_third_party() {
    // T-04: the default stops a third party host from resolving; `--allow-all-hosts` leaves the flag out entirely, and the page reaches it.
    let _g = serial();
    let me = Private::new("blackhole");
    let third = Fixture::start(|_, _| Reply { status: 200, headers: vec![("Content-Type".into(), "image/gif".into())], body: b"GIF89a".to_vec() });
    let page = format!("<!doctype html><meta charset=utf-8><h1>x</h1><img src=\"http://localhost:{}/p.gif\">", third.port);
    let site = Fixture::start(move |_, _| Reply::html(&page));
    let (a, _) = me.shoot(&request(&site.url("/")));
    assert!(matches!(a, Outcome::Reached(_)));
    assert!(third.requests().is_empty(), "the blackhole stopped `localhost` resolving: {:?}", third.requests());
    let mut open = request(&site.url("/"));
    open.allow_all_hosts = true;
    let (b, launched) = me.shoot(&open);
    assert!(matches!(b, Outcome::Reached(_)));
    assert!(!launched[0].args.iter().any(|a| a.starts_with("--host-resolver-rules")), "{:?}", launched[0].args);
    assert!(!third.requests().is_empty(), "with the blackhole off the page reached the third party");
}

#[test]
fn a_star_dot_wildcard_spares_a_dot_b_and_does_not_spare_the_bare_name() {
    // T-05: `EXCLUDE *.a.localhost` matches `b.a.localhost` and `x.b.a.localhost` and does NOT match `a.localhost` (or `localhost`).
    let _g = serial();
    let me = Private::new("wildcard");
    let third = Fixture::start(|_, _| Reply { status: 200, headers: vec![("Content-Type".into(), "image/gif".into())], body: b"GIF89a".to_vec() });
    let p = third.port;
    let page = format!(
        "<!doctype html><meta charset=utf-8><h1>x</h1><img src=\"http://b.a.localhost:{p}/1.gif\"><img src=\"http://x.b.a.localhost:{p}/2.gif\"><img src=\"http://a.localhost:{p}/3.gif\"><img src=\"http://localhost:{p}/4.gif\">"
    );
    let site = Fixture::start(move |_, _| Reply::html(&page));
    let mut req = request(&site.url("/"));
    req.allow_hosts = Some(vec!["*.a.localhost".to_string()]);
    req.allow_internal_hosts = true;
    let (out, launched) = me.shoot(&req);
    assert!(matches!(out, Outcome::Reached(_)), "{out:?}");
    assert!(launched[0].args.contains(&"--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE *.a.localhost".to_string()), "{:?}", launched[0].args);
    let hosts: Vec<String> = third.requests().into_iter().map(|s| s.host).collect();
    assert!(hosts.contains(&format!("b.a.localhost:{p}")), "{hosts:?}");
    assert!(hosts.contains(&format!("x.b.a.localhost:{p}")), "{hosts:?}");
    assert!(!hosts.contains(&format!("a.localhost:{p}")), "`*.a.localhost` does not match `a.localhost`: {hosts:?}");
    assert!(!hosts.contains(&format!("localhost:{p}")), "the bare name stays blackholed: {hosts:?}");
}

#[test]
fn a_server_that_answers_503_is_fail_status_and_no_browser_starts() {
    let _g = serial();
    let me = Private::new("five03");
    let site = Fixture::start(|_, _| Reply { status: 503, headers: vec![], body: b"down".to_vec() });
    let (out, launched) = me.shoot(&request(&site.url("/")));
    let v = result(&out);
    assert_eq!(str_of(v, "verdict"), "fail:status");
    assert_eq!(arm(v), "fail:status");
    assert!(str_of(v, "reason").starts_with("server answered 503 (http://127.0.0.1:"), "{}", str_of(v, "reason"));
    assert!(launched.is_empty(), "a target that cannot answer starts no browser");
    assert!(me.profile_dirs().is_empty());
}

#[test]
fn a_closed_port_is_unreachable_inside_its_bound_and_no_browser_starts() {
    let _g = serial();
    let me = Private::new("closed");
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let t = Instant::now();
    let (out, launched) = me.shoot(&request(&format!("http://127.0.0.1:{port}/")));
    let v = result(&out);
    assert_eq!(str_of(v, "verdict"), "unreachable");
    assert!(str_of(v, "reason").starts_with(&format!("nothing listening on :{port} (ConnectionRefusedError")), "{}", str_of(v, "reason"));
    assert!(launched.is_empty());
    assert!(t.elapsed() < Duration::from_secs(8), "two preflights of 2 s at most each");
}

#[test]
fn a_navigation_that_produces_no_document_is_unverified_no_document_of_its_own_kind() {
    // T-02, T-03: `Page.navigate` answers on commit and BEFORE its own frameNavigated, so "no document" is read from the loader's life.
    let _g = serial();
    let me = Private::new("nodoc");
    let site = Fixture::start(|seen, _| match seen.path.as_str() {
        "/nocontent" => Reply { status: 204, headers: vec![], body: vec![] },
        "/file" => Reply { status: 200, headers: vec![("Content-Type".into(), "application/octet-stream".into()), ("Content-Disposition".into(), "attachment; filename=x.bin".into())], body: b"BIN".to_vec() },
        _ => Reply::html(PAGE),
    });
    for (path, kind) in [("/nocontent", "no-content"), ("/file", "download")] {
        let (out, launched) = me.shoot(&request(&site.url(path)));
        let v = result(&out);
        assert_eq!(str_of(v, "verdict"), "unverified", "{path}");
        assert_eq!(arm(v), "unverified:no-document", "{path}");
        let nav = v.get("navigation").unwrap_or_else(|| panic!("no navigation for {path}: {v:?}"));
        assert_eq!(str_of(nav, "kind"), kind, "{path}");
        assert_eq!(nav.get("is_download"), Some(&Value::Bool(kind == "download")));
        assert_eq!(str_of(v, "reason"), str_of(nav, "reason"), "the navigation's own sentence is the reason");
        assert_eq!(v.get("png_bytes"), Some(&Value::Int(0)), "no capture is taken of a tab that is not the page");
        assert!(pid_gone(launched[0].pid) && !launched[0].profile_dir.exists(), "{path}: torn down");
    }
}

#[test]
fn an_armed_test_clock_refuses_before_anything_is_created() {
    // SPEC C-30: armed, every browser launch is refused by the named state before any existence check, slot or spawn.
    let _g = serial();
    let mut me = Private::new("clock");
    me.set("IRIS_TEST_CLOCK", "1700000000,0.25");
    let site = ok_page();
    let (out, launched) = me.shoot(&request(&site.url("/")));
    let v = result(&out);
    assert_eq!(arm(v), "refused:test-clock");
    assert!(str_of(v, "reason").starts_with("refused:test-clock: IRIS_TEST_CLOCK is armed"), "{}", str_of(v, "reason"));
    assert!(launched.is_empty(), "nothing is spawned");
    assert!(me.profile_dirs().is_empty(), "no profile directory is made");
    assert!(!slots::slot_dir(&me.root.join("sessions.json")).exists(), "no slot file or directory is created");
    assert_eq!(v.get("busy"), Some(&Value::Null));
}

#[test]
fn a_held_slot_is_refused_busy_with_its_facts_and_nothing_starts() {
    let _g = serial();
    let mut me = Private::new("busy");
    me.set("IRIS_BROWSER_SLOTS", "1");
    me.set("IRIS_BROWSER_SLOT_WAIT", "0");
    let dir = slots::slot_dir(&me.root.join("sessions.json"));
    let _held = slots::acquire(&dir, 1, Duration::ZERO).expect("the only slot");
    let site = ok_page();
    let (out, launched) = me.shoot(&request(&site.url("/")));
    let v = result(&out);
    assert_eq!(arm(v), "refused:busy");
    assert!(str_of(v, "reason").starts_with("refused:busy: iris already runs 1 browser(s) at once on this box"), "{}", str_of(v, "reason"));
    let busy = v.get("busy").expect("busy");
    let Value::Dict(keys) = busy else { panic!("{busy:?}") };
    let names: Vec<&str> = keys.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(names, ["slots", "waited", "wait", "holders", "unusable"]);
    assert!(launched.is_empty() && me.profile_dirs().is_empty());
}

#[test]
fn a_browser_that_never_answers_is_a_named_non_pass_inside_its_deadline() {
    // The attach is the first question: a browser that reads it and never answers is a CDP timeout at the attach budget, in the Python's words.
    let _g = serial();
    let me = Private::new("quiet");
    let stub = me.root.join("quiet-browser");
    std::fs::write(&stub, "#!/bin/sh\nexec sleep 100\n").unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let site = ok_page();
    let t = Instant::now();
    let (out, launched) = me.shoot_with(&request(&site.url("/")), Some(stub.clone().into_os_string()));
    let took = t.elapsed();
    let v = result(&out);
    assert_eq!(str_of(v, "verdict"), "unverified");
    assert_eq!(arm(v), "unverified:not-looked");
    let reason = str_of(v, "reason");
    assert!(reason.starts_with("browser failed during capture: CDP timeout after 15.0s waiting for id="), "{reason}");
    assert!(took < Duration::from_secs(25), "inside its deadline: {took:?}");
    assert!(pid_gone(launched[0].pid), "the quiet browser is ended");
    assert!(me.profile_dirs().is_empty());
}

#[test]
fn a_page_whose_script_never_returns_is_the_browsers_silence_and_not_a_slow_load() {
    // Review finding 2: the frozen Python re-raises a `CdpTimeout` from the readyState poll ("A TIMEOUT IS A BUSY PAGE, NOT A MISSING WORLD"), so a
    // page whose main thread is spinning is `CDP timeout after 30.0s waiting for id=N`. The Rust used to word it as a stalled load
    // ("page did not reach readyState 'complete'"), which sends the reader looking for a subresource when the page's own script is the cause.
    let _g = serial();
    let me = Private::new("busy");
    // The frame tree and the world are answered while the page still loads (a hanging image keeps `readyState` from `complete`); the script
    // starts spinning 400 ms later, so the silent call is the readyState probe, deterministically, and not whichever call raced the script.
    let site = Fixture::start(|seen, _| {
        if seen.path == "/never" {
            std::thread::sleep(Duration::from_secs(90));
        }
        Reply::html("<!doctype html><img src=\"/never\"><script>setTimeout(function () { while (true) {} }, 400)</script>")
    });
    let t = Instant::now();
    let (out, launched) = me.shoot(&request(&site.url("/")));
    let took = t.elapsed();
    let v = result(&out);
    assert_eq!(str_of(v, "verdict"), "unverified");
    assert_eq!(arm(v), "unverified:not-looked");
    let reason = str_of(v, "reason");
    // the Python prints the time the silent call was GIVEN (what was left of the 30 s when it went out: about 29.6 here, the page's script
    // spins 400 ms in), never the budget
    let rest = reason.strip_prefix("browser failed during capture: CDP timeout after ").unwrap_or_else(|| panic!("{reason}"));
    let (figure, tail) = rest.split_once("s waiting for id=").unwrap_or_else(|| panic!("{reason}"));
    let figure: f64 = figure.parse().unwrap_or_else(|_| panic!("{reason}"));
    assert!((29.0..=29.9).contains(&figure), "the call went out about 400 ms into the 30 s: {reason}");
    assert!(tail.chars().all(|c| c.is_ascii_digit()) && !tail.is_empty(), "{reason}");
    assert!(!reason.contains("readyState"), "{reason}");
    assert!(took < Duration::from_secs(45), "inside its deadline: {took:?}");
    assert!(pid_gone(launched[0].pid) && !launched[0].profile_dir.exists(), "a spinning page does not keep the browser");
}
