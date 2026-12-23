//! P8-28 against the real browser: the settle watch, the console and the network of a one-shot, on real pages.
//!
//! **The differential.** `settle_differential` runs the ten `--settle` cases of the row (`conformance/cases/P8-30/st-vt-capture-settle-*`, moved there by C-16) through the
//! Rust driver on the case's own fixture and holds what the SAMPLER answered to what the frozen Python's golden says: `settled` equal, the reason
//! equal word for word when the page was not still, and the time inside the bounds the windows allow. Those cases are not answerable WHOLE by Rust
//! until P8-29 and P8-30 (their goldens carry the checks' readings), so this is where the settle half of each is proved equal.
//!
//! **What a starved box can and cannot change.** The loop's shape is proved on a virtual clock (`settle_loop.rs`, which cannot flake). THIS file runs
//! real time, and only some of its assertions are load-proof: a page that never changes stays unsettled however slow the box is, and a bound on time
//! is a floor taken from the windows, never a ceiling tuned to a quiet machine (the ceiling is only a runaway guard). The `settled: true`
//! assertions are NOT load-proof, ten in all: eight of the differential's ten goldens are `true`, and the late mount and the late
//! closed-root mount are two more. A box starved enough that the watch begins after the page's own mount (600 to 2000 ms), or that does not give
//! the sampler the CPU (`unverified:unsettled`, the reason this binary is in the `quiet` group of `rust/.config/nextest.toml`, which `bin/gate` runs alone), reads `false` there. The
//! gate has NO `UNDECIDED` path, so that is a hard red that reports the box and not the code: re-run it on a quiet box before reading it as a
//! defect (`docs/gotchas/testing-and-gate.md`). No assertion is skipped or loosened for that. The tests of this binary run one at a time (the `quiet` group, and `serial`).

mod common;

use std::collections::HashMap;
use std::time::Instant;

use common::*;
use iris_ritual::consts;
use iris_ritual::oneshot::{Outcome, Reached};
use iris_ritual::settle;
use iris_verdict::Value;

fn reached(out: Outcome) -> Reached {
    match out {
        Outcome::Reached(r) => r,
        Outcome::Result(v) => panic!("a result where the page was to be reached: {v:?}"),
    }
}

fn watch(me: &Private, url: &str, settle: Option<f64>, window: Option<&str>) -> (Reached, f64) {
    let mut req = request(url);
    req.settle = settle;
    req.window = window.map(str::to_string);
    let started = Instant::now();
    let (out, _) = me.shoot(&req);
    (reached(out), started.elapsed().as_secs_f64())
}

fn conformance(rel: &str) -> Value {
    let path = format!("{}/../../../conformance/{rel}", env!("CARGO_MANIFEST_DIR"));
    iris_state::json::loads(&std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))).unwrap()
}

/// The whole of a page served from a case's `fixture.routes`: path to body, with the `%%` the Python's page server reads as `%`.
fn routes_of(case: &Value) -> HashMap<String, String> {
    let Some(Value::Dict(routes)) = case.get("fixture").and_then(|f| f.get("routes")) else { panic!("no routes") };
    routes.iter().map(|(p, r)| (p.clone(), r.get("body").and_then(Value::as_str).unwrap().replace("%%", "%"))).collect()
}

fn float(v: &Value) -> f64 {
    match v {
        Value::Float(f) => *f,
        Value::Int(n) => *n as f64,
        other => panic!("not a number: {other:?}"),
    }
}

/// The floor of the time a watch of `budget` pays (C-11: the Python's own rule): a pass is only started while a whole window is left.
fn paid_at_least(budget: f64) -> f64 {
    budget - settle::window_for(budget).max(consts::SETTLE_INTERVAL) - 0.05
}

#[test]
fn settle_differential_against_the_frozen_pythons_goldens() {
    // C-11 (the settle windows are unchanged) and the browser-cdp gotchas on the sampler: its answer on each case page is the Python's, word for word.
    let _g = serial();
    let me = Private::new("settle-diff");
    let ids = ["01", "02", "07", "08", "10", "11", "12", "15", "16", "17"];
    let mut table = Vec::new();
    for id in ids {
        let case_id = format!("st-vt-capture-settle-{id}");
        let case = conformance(&format!("cases/P8-30/{case_id}.json"));
        let golden = conformance(&format!("goldens/P8-30/{case_id}.json"));
        let want = golden.get("observed").and_then(|o| o.get("stdout")).unwrap();
        let argv: Vec<&str> = match case.get("argv") {
            Some(Value::List(a)) => a.iter().filter_map(Value::as_str).collect(),
            _ => panic!("no argv"),
        };
        let budget: f64 = argv[argv.iter().position(|a| *a == "--settle").unwrap() + 1].parse().unwrap();
        let routes = routes_of(&case);
        let site = Fixture::start(move |seen, _| match routes.get(&seen.path) {
            Some(body) => Reply::html(body),
            None => Reply { status: 404, headers: vec![], body: b"not found".to_vec() },
        });
        let (r, wall) = watch(&me, &site.url("/"), Some(budget), Some("900x650"));
        let golden_settled = want.get("settled");
        let golden_reason = want.get("reason").and_then(Value::as_str).unwrap_or("");
        let golden_watched = want.get("watched").map_or(0.0, float);
        assert_eq!(r.watch.settled.map(Value::Bool), golden_settled.cloned(), "{case_id}: settled (Rust {:?}, Python {golden_settled:?}, why {:?})", r.watch.settled, r.watch.why);
        if r.watch.settled == Some(false) {
            // the unsettled reasons are the Python's sentences: `unverified:unsettled`'s reason is this one, quoted into the verdict
            assert!(golden_reason.starts_with(r.watch.why.as_deref().unwrap()), "{case_id}: the reason differs\n  rust:   {:?}\n  python: {golden_reason:?}", r.watch.why);
            assert!(r.watch.watched >= paid_at_least(budget), "{case_id}: watched {:.2}s of a {budget}s budget", r.watch.watched);
        } else {
            assert_eq!(r.watch.why, None, "{case_id}");
            assert!(r.watch.watched < budget + 5.0, "{case_id}: a settled page stops inside its budget, not far past it ({:.2}s)", r.watch.watched);
        }
        assert!(r.watch.watched <= budget + 20.0, "{case_id}: runaway guard, watched {:.2}s", r.watch.watched);
        table.push(format!("{case_id}: budget {budget}, rust settled {:?} watched {:.2}s (python {golden_watched:.2}s), wall {wall:.1}s", r.watch.settled, r.watch.watched));
    }
    eprintln!("{}", table.join("\n"));
}

#[test]
fn a_page_that_never_changes_pays_its_budget_and_is_unsettled_with_the_time_measured() {
    // THE ROW'S DONE-WHEN, on a real page: nothing ever changes, so a hold is no evidence. A page that had already finished and one stuck on a
    // loading state read the same, and iris says it cannot tell, after the budget is spent (never early).
    let _g = serial();
    let me = Private::new("settle-static");
    let site = Fixture::start(|_, _| Reply::html("<!doctype html><meta charset=utf-8><nav><a href=\"#\">Home</a></nav><h1>Done</h1><p>Real content, finished before iris looked.</p><button>Go</button>"));
    for budget in [1.0, 3.0] {
        let (r, wall) = watch(&me, &site.url("/"), Some(budget), None);
        eprintln!("never-changing page, budget {budget}s: settled {:?}, watched {:.2}s, wall {wall:.2}s", r.watch.settled, r.watch.watched);
        assert_eq!(r.watch.settled, Some(false), "unverified:unsettled, never a pass");
        assert!(r.watch.watched >= paid_at_least(budget), "it paid {:.2}s of {budget}s", r.watch.watched);
        assert!(wall >= paid_at_least(budget), "and the wall clock agrees ({wall:.2}s)");
        assert_eq!(r.watch.why, Some(format!("nothing on this page changed during the whole {budget:.1}s settle budget, so iris cannot tell a page that had already finished from one still showing a loading state; capture it with settle 0 if this app does not mount late")));
    }
}

#[test]
fn a_page_that_mounts_late_settles_on_the_mount_and_the_default_is_the_old_sleep() {
    let _g = serial();
    let me = Private::new("settle-mount");
    let site = Fixture::start(|_, _| {
        Reply::html("<!doctype html><meta charset=utf-8><nav><a href=\"#\">Home</a></nav><div id=app></div><script>setTimeout(function(){document.getElementById('app').innerHTML='<h1>Orders</h1><p>Loaded.</p><button>New</button>'},600)</script>")
    });
    let (r, _) = watch(&me, &site.url("/"), Some(6.0), None);
    assert_eq!(r.watch.settled, Some(true), "{:?}", r.watch.why);
    assert!(r.watch.watched < 6.0, "settled before the budget ran out ({:.2}s)", r.watch.watched);
    let (r, wall) = watch(&me, &site.url("/"), None, None);
    assert_eq!((r.watch.settled, r.watch.watched), (None, consts::CONSOLE_SETTLE_SECONDS), "nobody asked iris to watch, so it claims nothing");
    assert!(wall >= consts::CONSOLE_SETTLE_SECONDS);
}

#[test]
fn a_page_with_more_closed_roots_than_iris_resolves_is_never_called_still() {
    // I-15's twin for the watch: a reading iris could not take says nothing about the page. 1001 closed roots is one past ROOT_LIMIT, so one is
    // unread, so the digest would be a digest of PART of the page, and a part compared with a part calls the page unchanged over the rest.
    let _g = serial();
    let me = Private::new("settle-closed");
    let site = Fixture::start(|_, _| {
        Reply::html("<!doctype html><meta charset=utf-8><button>Go</button><script>for (var i = 0; i < 1001; i++) { document.body.appendChild(document.createElement('div')).attachShadow({mode: 'closed'}); }</script>")
    });
    let (r, _) = watch(&me, &site.url("/"), Some(3.0), None);
    assert_eq!(r.watch.settled, Some(false));
    assert_eq!(r.watch.why.as_deref(), Some("iris could not read what this page was showing, so it cannot say whether the page had finished rendering"));
}

#[test]
fn a_closed_shadow_root_that_mounts_late_moves_the_digest_and_is_watched() {
    // P7-27: a closed-root-only mount is seen through the roots CDP discovers, so the watch settles on it instead of at once.
    let _g = serial();
    let me = Private::new("settle-closed-mount");
    let site = Fixture::start(|_, _| {
        Reply::html("<!doctype html><meta charset=utf-8><nav><a href=\"#\">Home</a></nav><div id=host></div><script>var r = document.getElementById('host').attachShadow({mode: 'closed'}); setTimeout(function(){ r.innerHTML = '<h1>Late</h1><p>Inside a closed root, long enough to count.</p>'; }, 700);</script>")
    });
    let (r, _) = watch(&me, &site.url("/"), Some(6.0), None);
    assert_eq!(r.watch.settled, Some(true), "{:?}", r.watch.why);
    assert!(r.watch.watched > 0.7, "it waited for the mount inside the closed root ({:.2}s)", r.watch.watched);
}

#[test]
fn the_console_and_the_network_are_read_from_before_the_navigation() {
    // T-21 (network idle sees only requests that start after `Network.enable`): the domains are armed BEFORE the first navigation (`_netwatch.arm`, `arm_console`), so the errors a page throws at document start and the
    // requests that built it are in the run's evidence; a same-origin 500 is the app's fault and a cross-origin failure is iris's own sandbox.
    let _g = serial();
    let me = Private::new("evidence");
    let site = Fixture::start(|seen, _| match seen.path.as_str() {
        "/api" => Reply { status: 500, headers: vec![], body: b"boom".to_vec() },
        _ => Reply::html("<!doctype html><meta charset=utf-8><h1>App</h1><script>console.error('failed:', 500, true); fetch('/api'); fetch('http://cdn.example.invalid/x.js').catch(function(){}); setTimeout(function(){ throw new Error('BOOM'); }, 20);</script>"),
    });
    let (r, _) = watch(&me, &site.url("/"), Some(2.0), None);
    assert!(r.console.iter().any(|l| l.starts_with("console.error: failed: 500 True")), "{:?}", r.console);
    assert!(r.console.iter().any(|l| l.starts_with("exception: ") && l.contains("BOOM")), "{:?}", r.console);
    assert_eq!(r.network.state, "fail:network", "{:?}", r.network);
    assert!(r.network.reason.contains("/api answered 500"), "{}", r.network.reason);
    assert!(r.network.failures.iter().all(|f| f.url.as_deref().is_some_and(|u| u.contains("127.0.0.1"))), "the sandbox's own kill is not the app's failure: {:?}", r.network.failures);
    assert!(r.network.counted >= 2, "the document and the api call were counted: {:?}", r.network);
}

#[test]
fn a_host_a_profile_file_declares_is_held_to_account_by_the_network_arm() {
    // THE NETWORK ARM IS SCOPED WITH THE PLAN'S EFFECTIVE HOSTS (`preflight.plan(...)[2]`, `cli.cmd_shoot`), not with the call's list alone: a profile (iris ships none, so a
    // profile FILE) serves `localhost:<port>` (a profile origin is the host's own spelling of `127.0.0.1:<port>`) and declares `*.clerk.accounts.dev`, a host the resolver rule
    // spares. That request is REALLY made, so when it fails, the failure is the app's, or the permission is an amnesty and a broken sign-in provider reads `network-clean`.
    // The page loads an image from that host (an image needs no CORS to produce a `loadingFailed`), and the arm must say `fail:network` naming it. It rests on the box
    // resolving that name to nothing good (an NXDOMAIN, a refusal or an error status are all a failure; a name that answered 200 would read clean, and no box does for
    // this name), and gives the request seconds, not a race.
    let _g = serial();
    let me = Private::new("profile-scope");
    let site = Fixture::start(|_, _| Reply::html("<!doctype html><meta charset=utf-8><h1>App</h1><script>new Image().src = 'https://x.clerk.accounts.dev/a.png';</script>"));
    {
        use std::os::unix::fs::PermissionsExt;
        let profiles = me.root.join("home/.config/iris/profiles");
        std::fs::create_dir_all(&profiles).unwrap();
        let file = profiles.join("demo.json");
        let port = site.url("/").rsplit(':').next().unwrap().trim_end_matches('/').to_string();
        std::fs::write(&file, format!(r#"{{"format": 1, "name": "demo", "port": {port}, "routes": ["/"], "allow_hosts": ["*.clerk.accounts.dev"]}}"#)).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let (r, _) = watch(&me, &site.url("/"), Some(5.0), None);
    assert_eq!(r.network.state, "fail:network", "{:?}", r.network);
    assert!(r.network.failures.iter().any(|f| f.url.as_deref().is_some_and(|u| u.contains("x.clerk.accounts.dev"))), "the declared host's failure is listed: {:?}", r.network.failures);
    assert!(r.network.counted >= 2, "the document and the image were counted: {:?}", r.network);
    drop(site);
    // the same page on a port NO profile serves has no such host in scope: the failure is iris's own sandbox, never the app's
    let other = Fixture::start(|_, _| Reply::html("<!doctype html><meta charset=utf-8><h1>App</h1><script>new Image().src = 'https://x.clerk.accounts.dev/a.png';</script>"));
    let (r, _) = watch(&me, &other.url("/"), Some(3.0), None);
    assert_eq!(r.network.state, "network-clean", "{:?}", r.network);
}

#[test]
fn a_clean_page_has_a_clean_console_and_a_clean_network() {
    let _g = serial();
    let me = Private::new("clean");
    let site = Fixture::start(|_, _| Reply::html("<!doctype html><meta charset=utf-8><h1>Fine</h1>"));
    let (r, _) = watch(&me, &site.url("/"), None, None);
    assert!(r.console.is_empty(), "{:?}", r.console);
    assert_eq!(r.network.state, "network-clean");
    assert_eq!(r.network.reason, "1 in-scope request(s), none failed");
    assert_eq!(r.ready, None, "no condition was declared, so no wait ran");
}

#[test]
fn a_declared_readiness_condition_is_waited_for_and_its_outcome_travels_with_the_run() {
    let _g = serial();
    let me = Private::new("ready-read");
    let site = Fixture::start(|_, _| Reply::html("<!doctype html><meta charset=utf-8><button>Save</button>"));
    let mut req = request(&site.url("/"));
    req.ready.role = Some("button".into());
    req.ready.name = Some("Save".into());
    let (out, _) = me.shoot(&req);
    let r = reached(out);
    let ready = r.ready.expect("the wait ran");
    assert_eq!(ready.get("met"), Some(&iris_verdict::Value::Bool(true)), "{ready:?}");
    assert_eq!(ready.get("asked").and_then(iris_verdict::Value::as_str), Some("button \"Save\""));
    assert_eq!(ready.get("rewatched"), Some(&iris_verdict::Value::Bool(false)));
}
