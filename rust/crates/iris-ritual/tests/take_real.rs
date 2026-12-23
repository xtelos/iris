//! P8-44 stage 3, against the real browser: the rehearsal take (`iris_ritual::take::rehearse`) end to end, and what a take leaves behind.
//!
//! * a rehearsal DISPATCHES (the click lands), keeps `verdict`, adds `filmed: false` and is never a pass (done-when 3);
//! * a take leaves no profile directory behind, over 50 takes and over a browser that dies mid-take (done-when 4);
//! * the ledger a rehearsal reports is the ledger the relay-free flow replay reports for the same steps (the constraint-1 control, as far as a rehearsal can state it: stage 4 extends
//!   it to a take with a camera).
//!
//! **Without a browser these tests FAIL and never skip** (`common::chrome`).

mod common;

use std::time::{Duration, Instant};

use common::*;
use iris_browser::discover::Mode;
use iris_browser::pin::Target;
use iris_ritual::oneshot::{open_for_record, World};
use iris_ritual::recorder::{self, Ask, Plan};
use iris_ritual::signin::{self, Login};
use iris_ritual::take::{self, Ended};
use iris_ritual::take_login::{Profiled, TakeLogin};
use iris_script::flow::FlowRoots;
use iris_state::dirs::Platform;
use iris_state::outpath::Door;
use iris_verdict::Value;

const PAGE: &str = "<!doctype html><title>Take</title><style>body{margin:0;font:16px system-ui}button{font-size:18px;padding:10px;margin:8px}</style><button id=go>Go</button><div id=out>ready</div>\
<script>document.getElementById('go').onclick=function(){document.getElementById('out').textContent='went';};</script>";

fn plan_of(p: &Private, screenplay: &str, url: &str) -> Plan {
    let file = p.root.join("sp.json");
    std::fs::write(&file, screenplay).unwrap();
    let ask = Ask { path: file.to_string_lossy().into_owned(), url: Some(url.to_string()), rehearse: true, direct: true, allow_schemes: vec![], ..Ask::default() };
    let roots = FlowRoots { config: p.root.join("home/.config/iris").to_string_lossy().into_owned(), checkout: None };
    let door = Door::new(&p.env);
    match recorder::plan(&ask, &roots, &door) {
        Ok(plan) => plan,
        Err(e) => panic!("the screenplay does not plan: {e:?}"),
    }
}

fn world(p: &Private) -> World<'_> {
    World { env: &p.env, chrome_override: Some(chrome().into_os_string()), platform: Platform::Linux, target: Target::current(), discovery: Mode::PythonParity, scheme_env: None }
}

/// One rehearsal of `plan` the way `record_cli::rehearsal` runs it: open, take, close. Returns the answer and the contained profile directory it ran in.
fn rehearse(p: &Private, plan: &Plan) -> (Value, std::path::PathBuf) {
    let w = world(p);
    let rec = open_for_record(&w, &chrome(), (plan.width, plan.height), vec![]).unwrap_or_else(|e| panic!("open: {e:?}"));
    let dir = rec.profile_dir();
    let mut act = iris_ritual::act::real::ActState::default();
    let res = {
        let mut d = iris_ritual::act::real::RealDrive::new(rec.browser(), rec.page(), &mut act);
        let began = iris_ritual::act::Drive::monotonic(&mut d);
        match take::rehearse(&mut d, plan, began + plan.deadline_seconds) {
            Ok(Ended::Result(r)) => r,
            Err(e) => panic!("the take raised: {e:?}"),
        }
    };
    assert_eq!(rec.close(), "closed");
    (res, dir)
}

/// The frozen Python's recorded answer for `id` (a case of this row): the oracle of an exit code and a state. `conformance/goldens/P8-44/<id>.json`, `observed`.
fn golden(id: &str) -> Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).ancestors().nth(3).expect("the checkout").join(format!("conformance/goldens/P8-44/{id}.json"));
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    iris_script::pyjson::loads_text(&bytes).unwrap_or_else(|_| panic!("{}: not JSON", path.display())).get("observed").cloned().expect("a golden's observed answer")
}

/// The exit code `record_cli::rehearsal` gives a rehearsal's answer: 0 only over a fully resolved ledger (`cmd_record`: `0 if rehearsal_resolved(res) else 1`).
fn exit_of(res: &Value) -> i64 {
    i64::from(!take::resolved(res))
}

fn click_go() -> String {
    r#"{"format": 2, "header": {"record": {"width": 640, "height": 400}}, "steps": [
        {"kind": "act", "verb": "click", "locator": {"role": "button", "name": "Go"}},
        {"kind": "check", "check": "text", "expected": "went"}]}"#
        .to_string()
}

/// Done-when 3: it dispatches, keeps `verdict` and is never a pass. The click LANDED (the page says so), the state is `rehearsed`, `filmed` is false, and no file was written.
#[test]
fn a_rehearsal_dispatches_keeps_the_verdict_and_is_never_a_pass() {
    let _g = serial();
    let site = Fixture::start(|_, _| Reply::html(PAGE));
    let p = Private::new("take-dispatch");
    let plan = plan_of(&p, &click_go(), &site.url("/"));
    let (res, _) = rehearse(&p, &plan);
    assert_eq!(str_of(&res, "state"), "rehearsed", "{res:?}");
    assert_eq!(res.get("filmed"), Some(&Value::Bool(false)));
    assert_eq!(str_of(&res, "verdict"), "acted", "the verdict is KEPT: the constraint-1 control compares it with a take's: {res:?}");
    assert_eq!(res.get("out"), Some(&Value::Null));
    assert_eq!(res.get("bytes"), Some(&Value::Null));
    assert!(str_of(&res, "reason").ends_with("This is not a verification of the app"), "{}", str_of(&res, "reason"));
    // the app's state WAS changed: the check that reads the page after the click says it
    let Some(Value::List(steps)) = res.get("steps") else { panic!("{res:?}") };
    assert_eq!(steps.len(), 2);
    assert!(steps.iter().all(|s| str_of(s, "resolution") == "resolved"), "{steps:?}");
    assert!(take::resolved(&res), "every step resolved: exit 0");
    // and the reason names what a rehearsal is
    assert!(str_of(&res, "reason").starts_with("rehearsal, NOT a take: 2 step(s)"), "{}", str_of(&res, "reason"));
    assert!(p.profile_dirs().is_empty(), "the profile directory went with the browser: {:?}", p.profile_dirs());
}

/// A rehearsal ends at the first step that is not resolved and says which were never reached: the exit is 1 and the verdict names the failed step.
#[test]
fn a_rehearsal_stops_at_the_first_unresolved_step_and_lists_the_rest_not_attempted() {
    let _g = serial();
    let site = Fixture::start(|_, _| Reply::html(PAGE));
    let p = Private::new("take-stops");
    let doc = r#"{"format": 2, "header": {"record": {"width": 640, "height": 400}}, "steps": [
        {"kind": "act", "verb": "click", "locator": {"role": "button", "name": "Nope"}},
        {"kind": "act", "verb": "click", "locator": {"role": "button", "name": "Go"}}]}"#;
    let plan = plan_of(&p, doc, &site.url("/"));
    let (res, _) = rehearse(&p, &plan);
    assert_eq!(str_of(&res, "state"), "rehearsed");
    assert_eq!(str_of(&res, "verdict"), "fail:locator");
    assert_eq!(res.get("failed_step"), Some(&Value::Int(1)));
    let Some(Value::List(steps)) = res.get("steps") else { panic!() };
    assert_eq!(str_of(&steps[0], "resolution"), "missing");
    assert_eq!(str_of(&steps[1], "state"), "not-attempted", "the second click never ran: {steps:?}");
    assert!(!take::resolved(&res));
}

/// Done-when 4, the loop: no profile directory is left after 50 takes. Each is a whole take over the real browser on a blank tab (no mount to wait out), and the private temporary
/// directory is empty of `iris-*` directories after every one of them. The fifty are spread over five tests of ten (nextest runs each test as its own process, and every take is real browser time),
/// each with a private world and the same assertions after every take.
fn fifty_takes_part(part: usize) {
    let _g = serial();
    let p = Private::new(&format!("take-fifty-{part}"));
    let doc = r#"{"format": 2, "header": {"record": {"width": 320, "height": 200}}, "steps": [{"kind": "pause", "seconds": 0}]}"#;
    let plan = plan_of(&p, doc, "about:blank");
    let began = Instant::now();
    for i in part * 10..(part + 1) * 10 {
        let (res, dir) = rehearse(&p, &plan);
        assert_eq!(str_of(&res, "state"), "rehearsed", "take {i}: {res:?}");
        assert!(!dir.exists(), "take {i} left its profile directory {}", dir.display());
        assert!(p.profile_dirs().is_empty(), "take {i} left {:?}", p.profile_dirs());
    }
    // The fifty's 600 s cap, scaled to this part's share of it (ten of the fifty, 120 s): a 5x slowdown per take still fails.
    assert!(began.elapsed() < Duration::from_secs(600 * 10 / 50), "ten takes took {:?}", began.elapsed());
}

#[test]
fn no_profile_directory_is_left_after_takes_0_to_9_of_fifty() {
    fifty_takes_part(0);
}

#[test]
fn no_profile_directory_is_left_after_takes_10_to_19_of_fifty() {
    fifty_takes_part(1);
}

#[test]
fn no_profile_directory_is_left_after_takes_20_to_29_of_fifty() {
    fifty_takes_part(2);
}

#[test]
fn no_profile_directory_is_left_after_takes_30_to_39_of_fifty() {
    fifty_takes_part(3);
}

#[test]
fn no_profile_directory_is_left_after_takes_40_to_49_of_fifty() {
    fifty_takes_part(4);
}

/// Done-when 4, the browser that dies: the take is killed from outside in the middle of a pause, and whatever the answer says the profile directory is gone once the take is over.
#[test]
fn a_browser_that_dies_mid_take_leaves_no_profile_directory() {
    let _g = serial();
    let p = Private::new("take-dies");
    let doc = r#"{"format": 2, "header": {"record": {"width": 320, "height": 200}}, "steps": [{"kind": "pause", "seconds": 2}, {"kind": "pause", "seconds": 0}]}"#;
    let plan = plan_of(&p, doc, "about:blank");
    let w = world(&p);
    let rec = open_for_record(&w, &chrome(), (plan.width, plan.height), vec![]).unwrap_or_else(|e| panic!("open: {e:?}"));
    let dir = rec.profile_dir();
    // the identity this test's own handle recorded at spawn (pid and start time), ended through iris-proc's identity-checked door: only a process that still has that start time and still runs the binary is signalled
    let pid = rec.browser().pid();
    let started = rec.browser().starttime().expect("the start time recorded at spawn");
    let exe = chrome();
    let killer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(500));
        iris_proc::tree::kill_if_exe(&[(pid, started)], &exe.to_string_lossy())
    });
    let mut act = iris_ritual::act::real::ActState::default();
    {
        let mut d = iris_ritual::act::real::RealDrive::new(rec.browser(), rec.page(), &mut act);
        let began = iris_ritual::act::Drive::monotonic(&mut d);
        let _ = take::rehearse(&mut d, &plan, began + plan.deadline_seconds);
    }
    assert_eq!(killer.join().unwrap(), 1, "the browser the handle recorded was not signalled");
    assert_eq!(rec.close(), "closed");
    assert!(!dir.exists(), "a browser that died left {}", dir.display());
    assert!(p.profile_dirs().is_empty(), "{:?}", p.profile_dirs());
}

/// The take's own bound (`recorder.MAX_TAKE_SECONDS`, here the `deadline_seconds` a caller may give, clamped to 1 s at the least): the first pause runs past it, the second step is
/// `unverified:take-deadline` and never runs, and the rehearsal is `rehearsed` with `filmed: false` and exits 1, as the frozen Python's `st-cli-record-the-take-outlasts-its-bound` recorded.
#[test]
fn a_rehearsal_that_outlasts_its_bound_is_unverified_never_a_pass_and_exits_one_as_the_python_does() {
    let _g = serial();
    // the case's own page and screenplay: the target's mount is part of the take's time, which is what the Python's bound was reached in
    let site = Fixture::start(|_, _| Reply::html("<!doctype html><meta charset=utf-8><title>Go</title><style>body{margin:0;font:16px sans-serif}</style><h1>Dashboard</h1><button>Go</button><p>Real content that renders every time.</p>"));
    let p = Private::new("take-bound");
    let doc = r#"{"format": 2, "header": {"record": {"width": 640, "height": 400}}, "steps": [{"kind": "pause", "seconds": 1.5}, {"kind": "pause", "seconds": 0.1}]}"#;
    let file = p.root.join("sp.json");
    std::fs::write(&file, doc).unwrap();
    let ask = Ask { path: file.to_string_lossy().into_owned(), url: Some(site.url("/index.html")), rehearse: true, direct: true, allow_schemes: vec![], deadline_seconds: Some(1.0), ..Ask::default() };
    let roots = FlowRoots { config: p.root.join("home/.config/iris").to_string_lossy().into_owned(), checkout: None };
    let plan = match recorder::plan(&ask, &roots, &Door::new(&p.env)) {
        Ok(plan) => plan,
        Err(e) => panic!("the screenplay does not plan: {e:?}"),
    };
    assert_eq!(plan.deadline_seconds, 1.0, "the bound the case asks for");
    let (res, _) = rehearse(&p, &plan);
    let python = golden("st-cli-record-the-take-outlasts-its-bound");
    let want = python.get("stdout").expect("the Python's answer");
    for key in ["state", "verdict", "failed_step", "filmed"] {
        assert_eq!(res.get(key), want.get(key), "`{key}`: {res:?}");
    }
    assert_eq!(str_of(&res, "verdict"), "unverified:take-deadline");
    assert_eq!(res.get("filmed"), Some(&Value::Bool(false)));
    let states = |v: &Value| -> Vec<String> {
        match v.get("steps") {
            Some(Value::List(rows)) => rows.iter().map(|r| format!("{}/{}", str_of(r, "state"), str_of(r, "resolution"))).collect(),
            _ => Vec::new(),
        }
    };
    assert_eq!(states(&res), states(want));
    assert!(!take::resolved(&res), "a rehearsal past its bound did not resolve every step");
    assert_eq!(python.get("exit"), Some(&Value::Int(exit_of(&res))), "the exit code is the frozen Python's");
}

// ---- P8-44 stage 5: a rehearsal that signs in first ---------------------------------------------------------------------------------------------------------------------------------------

const PASSWORD: &str = "s3cret-p844-rehearse";

/// A sign-in page (Username, Password, Sign in; a Sign out button once the right password is typed) and, for every other path, the take's own page.
fn login_site() -> Fixture {
    Fixture::start(|seen, _| {
        let path = seen.path.split('?').next().unwrap_or("/").to_string();
        if path == "/login" {
            Reply::html(&format!(
                r#"<!doctype html><meta charset=utf-8><title>Sign in</title><h1>Sign in</h1><input type=text aria-label=Username><input type=password aria-label=Password><button onclick="go()">Sign in</button><div id=out></div>
<script>function go(){{var p=document.querySelector('[aria-label=Password]').value;if(p==='{PASSWORD}'){{document.getElementById('out').innerHTML='<button>Sign out</button>';}}}}</script>"#
            ))
        } else {
            Reply::html(PAGE)
        }
    })
}

/// The private world of a sign-in: a credentials file (`demo` is right) and the flow it names, under the private config directory (the real ones are never read).
fn login_world(name: &str) -> Private {
    let me = Private::new(name);
    let cfg = me.root.join("home/.config/iris");
    std::fs::create_dir_all(cfg.join("flows")).unwrap();
    std::fs::write(cfg.join("credentials.json"), format!(r#"{{"demo": {{"user": "ann", "password": "{PASSWORD}"}}}}"#)).unwrap();
    std::fs::write(
        cfg.join("flows/app-login.json"),
        r#"{"format": 3, "header": null, "steps": [
 {"kind": "act", "verb": "type", "locator": {"role": "textbox", "name": "Username", "nth": null}, "value": "{{user}}", "fast": true},
 {"kind": "act", "verb": "type", "locator": {"role": "textbox", "name": "Password", "nth": null}, "value": "{{pass}}", "fast": true},
 {"kind": "act", "verb": "click", "locator": {"role": "button", "name": "Sign in", "nth": null}, "value": null, "fast": false},
 {"kind": "check", "check": "visible", "locator": {"role": "button", "name": "Sign out", "nth": null}, "expected": null}]}"#,
    )
    .unwrap();
    me
}

/// One rehearsal the way `record_cli::rehearsal` runs a profiled one: open, sign in, take, close.
fn rehearse_signed(p: &Private, plan: &Plan, login_url: &str, cred: &str) -> Value {
    let w = world(p);
    let rec = open_for_record(&w, &chrome(), (plan.width, plan.height), vec![]).unwrap_or_else(|e| panic!("open: {e:?}"));
    let login = Login { flow: "app-login.json".to_string(), cred: cred.to_string() };
    let roots = FlowRoots { config: p.root.join("home/.config/iris/flows").to_string_lossy().into_owned(), checkout: None };
    let profiled = Profiled { login: Some(TakeLogin { login: &login, url: Some(login_url), settle: 0.0, ctx: signin::Ctx { platform: Platform::Linux, env: &p.env, roots: &roots } }), check: None };
    let mut act = iris_ritual::act::real::ActState::default();
    let res = {
        let mut d = iris_ritual::act::real::RealDrive::new(rec.browser(), rec.page(), &mut act);
        let began = iris_ritual::act::Drive::monotonic(&mut d);
        match take::rehearse_with(&mut d, plan, began + plan.deadline_seconds, &profiled) {
            Ok(Ended::Result(r)) => r,
            Err(e) => panic!("the take raised: {e:?}"),
        }
    };
    assert_eq!(rec.close(), "closed");
    res
}

/// `test_the_sign_in_is_reported_and_the_password_is_not` (P7-36 M1): a rehearsal signs in first (it dispatches exactly as a take does), reports it as `login` and says so, and the password is
/// in nothing the result holds.
#[test]
fn a_rehearsal_signs_in_first_and_reports_it_and_never_the_password() {
    let _g = serial();
    let site = login_site();
    let p = login_world("take-login-ok");
    let plan = plan_of(&p, &click_go(), &site.url("/dash"));
    let res = rehearse_signed(&p, &plan, &site.url("/login"), "demo");
    assert_eq!(str_of(&res, "state"), "rehearsed", "{res:?}");
    let login = res.get("login").expect("a sign-in was dispatched and typed credentials");
    assert_eq!(str_of(login, "state"), "signed-in", "{login:?}");
    let Some(Value::List(steps)) = res.get("steps") else { panic!("{res:?}") };
    assert!(steps.iter().all(|s| str_of(s, "resolution") == "resolved"), "{steps:?}");
    assert!(str_of(&res, "reason").contains("iris signed in first (see `login`)."), "{}", str_of(&res, "reason"));
    let blob = format!("{res:?}");
    assert!(!blob.contains(PASSWORD), "the password is in the result");
    let seen: Vec<String> = site.requests().into_iter().map(|r| r.path).collect();
    assert!(seen.iter().any(|x| x.starts_with("/login")) && seen.iter().any(|x| x.starts_with("/dash")), "{seen:?}");
    assert!(p.profile_dirs().is_empty(), "{:?}", p.profile_dirs());
}

/// `test_a_login_that_cannot_run_still_refuses_before_the_screenplay`: a credential key the file does not hold is `refused:login`, no step is dispatched and the target is never even requested.
#[test]
fn a_login_that_cannot_run_refuses_before_the_screenplay_and_dispatches_nothing() {
    let _g = serial();
    let site = login_site();
    let p = login_world("take-login-no-cred");
    let plan = plan_of(&p, &click_go(), &site.url("/dash"));
    let res = rehearse_signed(&p, &plan, &site.url("/login"), "nope");
    assert_eq!(str_of(&res, "state"), "refused:login", "{res:?}");
    // the exit code and the state are the frozen Python's own (`st-cli-record-rehearse-no-credential-refuses-the-login`, owner P8-44): a refused login is exit 1 and never a pass
    let python = golden("st-cli-record-rehearse-no-credential-refuses-the-login");
    assert_eq!(python.get("exit"), Some(&Value::Int(exit_of(&res))), "the exit code of a refused login");
    assert_eq!(python.get("stdout").and_then(|s| s.get("state")).and_then(Value::as_str), Some("refused:login"));
    assert_ne!(res.get("filmed"), Some(&Value::Bool(true)), "a refused login filmed nothing");
    assert_eq!(res.get("steps"), Some(&Value::List(vec![])), "the screenplay was dispatched: {res:?}");
    assert!(str_of(&res, "reason").starts_with("iris could not sign in, so the screenplay was not dispatched: "), "{}", str_of(&res, "reason"));
    assert!(!format!("{res:?}").contains(PASSWORD));
    let seen: Vec<String> = site.requests().into_iter().map(|r| r.path).collect();
    assert!(!seen.iter().any(|x| x.starts_with("/dash")), "the target was loaded after a failed sign-in: {seen:?}");
    assert!(p.profile_dirs().is_empty(), "{:?}", p.profile_dirs());
}
