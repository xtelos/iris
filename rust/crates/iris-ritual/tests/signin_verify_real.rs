//! P8-39, I-5 and the verify path: a profile's sign-in and `--after` through the one-shot driver (`oneshot::shoot` with a `Request` that carries a `LoginAsk` and an `after`), against a loopback
//! app and a PRIVATE world (`HOME`, `XDG_CONFIG_HOME`, a `credentials.json` and a `flows/` directory made here; the real ones are never read).
//!
//! **THE CANARY.** The password is a value that appears nowhere else. The app echoes it the way a careless one does (the console, the URL, an `alert`, the page text, a console line the route
//! writes on a later load), and the whole result is searched in every form `withhold.forms` lists: raw, percent-encoded, JSON-escaped, HTML-escaped. It must be nowhere, and the redaction
//! mark must be, so the absence is a scrub and not a page that never echoed. `tests/test_signin_canary_mutant` in the report shows each of these fail with the door scrub removed.
//!
//! **Without a browser these tests FAIL and never skip** (`common::chrome`).

mod common;


use common::*;
use iris_ritual::oneshot::{Judge, LoginAsk, Outcome};
use iris_ritual::signin::Login;
use iris_script::flow::FlowRoots;
use iris_verdict::Value;

const PASSWORD: &str = "canary-pw-9Zq!x";
const TYPED: &str = "typed-canary-7Kp<q>";

/// The sign-in page, the route behind it (403 to an anonymous visitor, as a protected route is) and a page that echoes a typed secret.
fn app() -> Fixture {
    Fixture::start(|seen, _| {
        let signed = seen.cookie.as_deref().is_some_and(|c| c.contains("sid=ok"));
        let path = seen.path.split('?').next().unwrap_or("/").to_string();
        match path.as_str() {
            "/login" => Reply::html(&format!(
                r##"<!doctype html><meta charset=utf-8><title>Sign in</title><h1>Sign in</h1>
<input type=text aria-label=Username><input type=password aria-label=Password><button onclick="go()">Sign in</button><div id=out></div>
<script>
console.error('sign-in page noise');fetch('/sign-in-missing.json');
function go(){{
  var u=document.querySelector('[aria-label=Username]').value, p=document.querySelector('[aria-label=Password]').value, out=document.getElementById('out');
  localStorage.pw=p;
  if(p==='{PASSWORD}'){{ document.cookie='sid=ok;path=/'; out.innerHTML='<button>Sign out</button> hello '+u; }}
  else {{ console.error('login failed for '+p); history.replaceState(null,'','#'+encodeURIComponent(p)); alert('Wrong password: '+p); out.textContent='denied '+u+' with '+p; }}
}}
</script>"##
            )),
            // 200 to everyone: a route whose preflight is clean, so a failed sign-in is judged by the login arm and not outranked by `fail:status` (which outranks it, as in the frozen Python)
            "/open" => Reply::html(&format!("<!doctype html><meta charset=utf-8><title>Open</title><h1>{}</h1><p>Real content that renders every time.</p>", if signed { "Dashboard" } else { "Access denied" })),
            "/app" if signed => Reply::html(
                r##"<!doctype html><meta charset=utf-8><title>App</title><h1>Dashboard</h1><p>Real content that renders every time.</p>
<script>if(location.search.indexOf('leak')>=0)console.error('payload '+localStorage.pw);if(location.search.indexOf('api')>=0)fetch('/route-missing.json');</script>"##,
            ),
            "/app" => Reply { status: 403, ..Reply::html("<!doctype html><meta charset=utf-8><title>No</title><p>APP: Access denied</p>") },
            "/echo" => Reply::html(
                r##"<!doctype html><meta charset=utf-8><title>Echo</title><h1>Echo</h1><p>Real content that renders every time.</p>
<input type=password aria-label=Secret><button onclick="var v=document.querySelector('[aria-label=Secret]').value;console.error('echo '+v);document.getElementById('o').textContent='shown '+v">Show</button><div id=o></div>"##,
            ),
            _ => Reply { status: 404, ..Reply::html("nope") },
        }
    })
}

/// The private world: a credentials file (`canary` is right, `wrong` is not), the sign-in flow, an `--after` flow that types a secret.
fn world(name: &str, site: &Fixture) -> Private {
    let me = Private::new(name);
    let cfg = me.root.join("home/.config/iris");
    std::fs::create_dir_all(cfg.join("flows")).unwrap();
    std::fs::write(cfg.join("credentials.json"), format!(r#"{{"canary": {{"user": "ann", "password": "{PASSWORD}"}}, "wrong": {{"user": "ann", "password": "wrong-pw-1234"}}}}"#)).unwrap();
    std::fs::write(
        cfg.join("flows/app-login.json"),
        r#"{"format": 3, "header": null, "steps": [
 {"kind": "act", "verb": "type", "locator": {"role": "textbox", "name": "Username", "nth": null}, "value": "{{user}}", "fast": true},
 {"kind": "act", "verb": "type", "locator": {"role": "textbox", "name": "Password", "nth": null}, "value": "{{pass}}", "fast": true},
 {"kind": "act", "verb": "click", "locator": {"role": "button", "name": "Sign in", "nth": null}, "value": null, "fast": false},
 {"kind": "check", "check": "visible", "locator": {"role": "button", "name": "Sign out", "nth": null}, "expected": null}]}"#,
    )
    .unwrap();
    let typed = serde_json_escape(TYPED);
    std::fs::write(
        cfg.join("flows/echo-after.json"),
        format!(
            r#"{{"format": 3, "header": null, "steps": [
 {{"kind": "act", "verb": "type", "locator": {{"role": "textbox", "name": "Secret", "nth": null}}, "value": "{typed}", "fast": true}},
 {{"kind": "act", "verb": "click", "locator": {{"role": "button", "name": "Show", "nth": null}}, "value": null, "fast": false}},
 {{"kind": "check", "check": "visible", "locator": {{"role": "button", "name": "Show", "nth": null}}, "expected": null}}]}}"#
        ),
    )
    .unwrap();
    let _ = site;
    me
}

fn serde_json_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn request_for(me: &Private, url: &str, login_url: Option<String>, cred: Option<&str>, after: Option<&str>) -> iris_ritual::oneshot::Request {
    let mut req = request(url);
    req.settle = None;
    req.judge = Some(Judge { contrast: false, a11y: false, ledger: me.root.join("graduation.json"), planted: iris_ritual::assets::planted_dir(), root: iris_ritual::assets::root() });
    req.flow_roots = Some(FlowRoots { config: me.root.join("home/.config/iris/flows").to_string_lossy().into_owned(), checkout: None });
    req.login = cred.map(|c| LoginAsk { login: Login { flow: "app-login.json".to_string(), cred: c.to_string() }, url: login_url });
    req.after = after.map(str::to_string);
    req
}

fn run(me: &Private, req: &iris_ritual::oneshot::Request) -> Value {
    match me.shoot(req).0 {
        Outcome::Result(v) => v,
        Outcome::Reached(r) => panic!("the page was stopped, not judged: {:?}", r.url),
    }
}

/// Every form `withhold.forms` lists that a page can put a secret in: raw, percent-encoded, JSON-escaped, HTML-escaped.
fn forms(secret: &str) -> Vec<String> {
    let pct: String = secret.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect();
    let html = secret.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;");
    let mut v = vec![secret.to_string(), pct, serde_json_escape(secret), html];
    v.sort();
    v.dedup();
    v
}

fn assert_absent(result: &Value, secret: &str, what: &str) {
    let text = format!("{result:?}");
    let json = iris_state::json::dumps_indent2(result);
    for form in forms(secret) {
        assert!(!text.contains(&form), "{what}: the secret ({} bytes) is in the result in the form {form:?}", secret.len());
        assert!(!json.contains(&form), "{what}: the secret is in the JSON of the result in the form {form:?}");
    }
}

#[test]
fn a_sign_in_that_worked_judges_the_route_not_the_sign_in_page_and_withdraws_the_stale_status() {
    let site = app();
    let me = world("signin-ok", &site);
    let _g = serial();
    let req = request_for(&me, &site.url("/app"), Some(site.url("/login")), Some("canary"), None);
    let v = run(&me, &req);
    assert_eq!(str_of(&v, "verdict"), "pass", "{v:?}");
    let login = v.get("login").expect("login");
    assert_eq!(login.get("state").and_then(Value::as_str), Some("signed-in"), "{login:?}");
    // the preflight was anonymous (403) and is stale: iris stops claiming a status rather than claiming a wrong one
    let pf = v.get("preflight").expect("preflight");
    assert_eq!(pf.get("status"), Some(&Value::Null), "{pf:?}");
    assert!(pf.get("reason").and_then(Value::as_str).is_some_and(|r| r.contains("the pre-login probe answered 403")), "{pf:?}");
    assert_eq!(str_of(&v, "final_url"), site.url("/app"), "the route, loaded again after the sign-in");
    assert_absent(&v, PASSWORD, "a sign-in that worked");
}

#[test]
fn a_dev_build_that_logs_its_own_payload_leaks_nothing_through_the_door() {
    let site = app();
    let me = world("signin-leak", &site);
    let _g = serial();
    let req = request_for(&me, &site.url("/app?leak"), Some(site.url("/login")), Some("canary"), None);
    let v = run(&me, &req);
    assert_eq!(str_of(&v, "verdict"), "fail:console", "the route logged an error: {v:?}");
    let text = format!("{v:?}");
    assert!(text.contains("[redacted]"), "the page DID echo the password, so the scrub must have left its mark: {text}");
    assert_absent(&v, PASSWORD, "a route that echoes the password into its console");
}

#[test]
fn the_sign_in_pages_console_and_requests_are_filed_under_login_and_not_blamed_on_the_route() {
    let site = app();
    let me = world("signin-boundary", &site);
    let _g = serial();
    let v = run(&me, &request_for(&me, &site.url("/app"), Some(site.url("/login")), Some("canary"), None));
    assert_eq!(str_of(&v, "verdict"), "pass", "the route is clean and the sign-in page's own noise is not its: {v:?}");
    assert_eq!(v.get("console_errors"), Some(&Value::List(vec![])), "{v:?}");
    let noise = format!("{:?}", v.get("login").and_then(|l| l.get("console_errors")));
    assert!(noise.contains("sign-in page noise"), "the sign-in page's console error stays readable under login: {noise}");
    let net = v.get("network").expect("network");
    assert_eq!(net.get("state").and_then(Value::as_str), Some("network-clean"), "the sign-in page's failed request is not the route's: {net:?}");
}

#[test]
fn the_routes_own_failed_request_survives_the_login_boundary() {
    let site = app();
    let me = world("signin-route-network", &site);
    let _g = serial();
    let v = run(&me, &request_for(&me, &site.url("/app?api"), Some(site.url("/login")), Some("canary"), None));
    assert_eq!(str_of(&v, "verdict"), "fail:network", "{v:?}");
    assert!(str_of(&v, "reason").contains("route-missing.json"), "{}", str_of(&v, "reason"));
}

#[test]
fn a_wrong_password_is_unverified_login_and_the_page_that_echoes_it_leaks_nothing() {
    let site = app();
    let me = world("signin-wrong", &site);
    let _g = serial();
    let req = request_for(&me, &site.url("/open"), Some(site.url("/login")), Some("wrong"), None);
    let v = run(&me, &req);
    assert_eq!(str_of(&v, "verdict"), "unverified", "{v:?}");
    assert_eq!(str_of(&v, "arm"), "unverified:login", "{v:?}");
    let login = v.get("login").expect("login");
    assert_ne!(login.get("state").and_then(Value::as_str), Some("signed-in"), "{login:?}");
    let text = format!("{v:?}");
    assert!(text.contains("[redacted]"), "the sign-in page echoed the password into its console, its URL, an alert and its text: {text}");
    assert_absent(&v, "wrong-pw-1234", "a wrong password");
}

#[test]
fn an_after_flow_that_types_a_secret_into_a_page_that_echoes_it_leaks_nothing() {
    let site = app();
    let me = world("after-echo", &site);
    let _g = serial();
    let req = request_for(&me, &site.url("/echo"), None, None, Some("echo-after.json"));
    let v = run(&me, &req);
    assert_eq!(v.get("after").and_then(|a| a.get("state")).and_then(Value::as_str), Some("opened"), "{v:?}");
    assert_eq!(str_of(&v, "verdict"), "fail:console", "the page logged what was typed: {v:?}");
    let text = format!("{v:?}");
    assert!(text.contains("[redacted]"), "{text}");
    assert_absent(&v, TYPED, "an --after flow that typed into a password field");
}

#[test]
fn a_403_to_an_anonymous_probe_outranks_a_failed_login_as_the_frozen_python_ranks_it() {
    let site = app();
    let me = world("signin-403", &site);
    let _g = serial();
    let req = request_for(&me, &site.url("/app"), Some(site.url("/login")), Some("wrong"), None);
    let v = run(&me, &req);
    assert_eq!(str_of(&v, "verdict"), "fail:status", "{}", str_of(&v, "reason"));
    assert_ne!(str_of(&v, "verdict"), "pass");
    assert_absent(&v, "wrong-pw-1234", "a wrong password under a 403");
}

#[test]
fn an_after_flow_is_not_dispatched_at_a_sign_in_page_that_did_not_sign_in() {
    let site = app();
    let me = world("after-refused", &site);
    let _g = serial();
    let req = request_for(&me, &site.url("/open"), Some(site.url("/login")), Some("wrong"), Some("echo-after.json"));
    let v = run(&me, &req);
    assert_eq!(str_of(&v, "arm"), "unverified:login", "the login's reason is the useful one: {v:?}");
    let after = v.get("after").expect("after");
    assert_eq!(after.get("state").and_then(Value::as_str), Some("refused"), "{after:?}");
    assert_eq!(after.get("flow"), Some(&Value::Null));
}

#[test]
fn a_readiness_wait_is_not_paid_on_a_page_a_failed_sign_in_or_flow_says_is_the_wrong_one() {
    let site = app();
    let me = world("ready-skip", &site);
    let _g = serial();
    let ask = |req: &mut iris_ritual::oneshot::Request| {
        req.ready = iris_ritual::ready::Flags { role: Some("heading".into()), name: Some("Never there".into()), timeout: Some(20.0), ..Default::default() };
    };
    let mut req = request_for(&me, &site.url("/open"), Some(site.url("/login")), Some("wrong"), None);
    ask(&mut req);
    let t = std::time::Instant::now();
    let v = run(&me, &req);
    assert_eq!(str_of(&v, "arm"), "unverified:login", "{v:?}");
    let ready = v.get("ready").expect("ready");
    assert_eq!(ready.get("met"), Some(&Value::Bool(false)), "{ready:?}");
    assert_eq!(ready.get("polls"), Some(&Value::Int(0)), "{ready:?}");
    assert!(str_of(ready, "reason").starts_with("not evaluated: the sign-in did not succeed, so iris is not on the page the condition describes"), "{ready:?}");
    assert!(t.elapsed().as_secs() < 18, "the 20 s condition was waited for on the wrong page");
    // and a flow that never opened its state
    let mut req = request_for(&me, &site.url("/open"), None, None, Some("no-such-flow.json"));
    ask(&mut req);
    let v = run(&me, &req);
    assert_eq!(str_of(&v, "arm"), "unverified:after", "{v:?}");
    let ready = v.get("ready").expect("ready");
    assert!(str_of(ready, "reason").starts_with("not evaluated: the state the `--after` flow was to open was never reached"), "{ready:?}");
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------
// `session open --login`: `signin::sign_in_session` on a live session
// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------

use iris_browser::discover::Mode;
use iris_browser::pin::Target;
use iris_ritual::act::real::ActState;
use iris_ritual::oneshot::World;
use iris_ritual::sessions::{Host, OpenRequest};
use iris_ritual::signin::{sign_in_session, Ctx, SessionLogin};
use iris_state::dirs::Platform;

fn in_session(me: &Private, site: &Fixture, to: &str, cred: &str) -> (Value, Value) {
    let world = World { env: &me.env, chrome_override: Some(chrome().into_os_string()), platform: Platform::Linux, target: Target::current(), discovery: Mode::PythonParity, scheme_env: None };
    let host = Host::new(world, "cli").expect("a host over the private root");
    let url = site.url(to);
    let opened = host.open(&OpenRequest { url: url.clone(), ttl: Some(Value::Float(120.0)), dpr: 1, held: true, ..OpenRequest::default() });
    assert_eq!(str_of(&opened, "state"), "opened", "{opened:?}");
    let sid = str_of(&opened, "session").to_string();
    let roots = FlowRoots { config: me.root.join("home/.config/iris/flows").to_string_lossy().into_owned(), checkout: None };
    let login = Login { flow: "app-login.json".to_string(), cred: cred.to_string() };
    let login_url = site.url("/login");
    let signed = host
        .with_session(&sid, |sess| {
            let mut state = ActState::default();
            let cfg = SessionLogin { ctx: Ctx { platform: Platform::Linux, env: &me.env, roots: &roots }, login: &login, login_url: Some(&login_url), url: &url, settle: 0.0 };
            sign_in_session(sess, &mut state, &cfg)
        })
        .expect("the session is held by this process");
    let closed = host.close(&sid, "close");
    (signed, closed)
}

#[test]
fn a_session_signs_in_where_the_form_is_and_lands_on_the_route() {
    let site = app();
    let me = world("session-login-ok", &site);
    let _g = serial();
    let (signed, closed) = in_session(&me, &site, "/app", "canary");
    assert_eq!(signed.get("state").and_then(Value::as_str), Some("signed-in"), "{signed:?}");
    assert!(signed.get("dialog_open").is_none(), "{signed:?}");
    assert_absent(&signed, PASSWORD, "a session sign-in");
    assert!(matches!(closed.get("state").and_then(Value::as_str), Some("closed" | "terminated" | "killed" | "already-gone")), "{closed:?}");
}

#[test]
fn a_session_whose_login_failed_says_so_and_the_reason_holds_no_credential() {
    let site = app();
    let me = world("session-login-bad", &site);
    let _g = serial();
    let (signed, _) = in_session(&me, &site, "/app", "wrong");
    assert_eq!(signed.get("state").and_then(Value::as_str), Some("failed"), "{signed:?}");
    assert_absent(&signed, "wrong-pw-1234", "a session login with a wrong password");
}
