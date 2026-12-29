//! `iris prove (--url URL | --repo REPO [--route R] [--state NAME])` (P8-41): a port of `cmd_prove` in the frozen `iris/cli.py` over [`iris_ritual::prove`].
//!
//! Break the page on purpose and check that iris notices. `prove` loads the clean page in ONE browser (the baseline), arms each applicable fault at the BROWSER level, runs
//! the ordinary ritual untouched and removes the fault; a fault is `proven`, `outranked`, `NOT-PROVEN`, `blind`, `inert`, `did-not-bite` or `could-not-inject`, and
//! `unreachable` and `fail:status` are `blind`, never `outranked` (the rule and its measurement are in `iris_ritual::prove`). Every fault is client-side, so a remote
//! profile is as safe to prove as a local one, and a run reports `proven` (exit 0) only when no fault went unnoticed or unrun.
//!
//! **A profile answers more than a url does.** `--repo` brings the profile's settle budget (`settle`: the flag is NOT read for a profile, as the Python's second assignment
//! overwrites it), its sign-in, its `optional_requests`, its `stay`, the readiness condition for the route (the BASELINE alone: a fault is meant to break the page,
//! and a broken page loses its ready element) and its canvas routes (which decide whether `dead-canvas` runs). `--state NAME` takes a state the profile declares: the state
//! supplies the route (a `--route` that contradicts it is `refused:no-state`) and the flow that opens it (`after`). `--state` beside `--url` is refused, never ignored: a run
//! that dropped it would prove the arms against a bare url and report `proven` under a command line that asked about a state.
//!
//! **A sandbox is pinned here (P8-48c stage 3, D-14, D-21a).** `--repo <remote>@<name>` and a `--url` on the remote host's name that `sandboxes.json` claims are resolved first, as `cli.run_verb`'s
//! `resolve_once` does (a name that cannot resolve, and a url that is not exactly the sandbox's origin, are `refused:sandbox` before anything is dialled), and the run then takes the private
//! certificate store and the leaf check of `iris_ritual::sandbox_pin` at its one launch: the baseline's document, the sign-in page, every fault's reload and every hop of a `--bounce` are each
//! read as they commit. A certificate the pin did not sign ends the WHOLE run as `refused:sandbox` (the rows of the faults already run are kept and nothing after them is run), and an allow-host
//! the pin would vouch for is refused before a browser exists. The frozen Python passes both (it reads no certificate: the hole D-14 closed), so these answers are Rust tests and not goldens.
//! A target is read by TRUTHINESS, as `cmd_prove` reads it (P8-48c stage 4): an empty `--repo` is no repo, so `--url` is the target; an empty `--url` is a url the policy refuses (`refused:scheme`,
//! the url printed `""`); and a run that names NEITHER (none given, or `--repo ""` alone) has a `url` of `None` in the frozen verb, which skips the target policy, passes the browser check and is
//! judged `unreachable` (`no host in url None`) by the baseline, so the answer is `refused:not-passing` (or, with no browser, `unverified` over a `null` url). The Rust carries no `None` url: the run is
//! the empty one with `Request::no_target`, and [`none_url`] prints it as the Python does, `null` and `None`. `--dpr` is a whole number from 1 to 4 (`_dpr_arg`), so the parse refuses a longer one
//! before this module sees it.

use std::time::Instant;

use iris_browser::discover::Mode;
use iris_ritual::oneshot::{self, OpenError, Request};
use iris_ritual::prove::{self, Asked};
use iris_ritual::ready;
use iris_script::sandboxes::Sandbox;
use iris_session::localprofiles::{self, Table};
use iris_state::dirs::{self, Platform, ProcessEnv};
use iris_verdict::Value;

use crate::argparse::Parsed;
use crate::profile_run;
use crate::route::Answer;
use crate::verify_cli::{lookup, Lookup, Prof};

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

/// Decide who answers `iris prove`: Rust, for every argv the parse accepts.
#[must_use]
pub fn decide(parsed: &Parsed, discovery: Mode) -> Answer {
    let as_json = parsed.flags.contains(&"--json");
    // `if args.repo:` is truthiness: an empty repo is no repo, and the url (if any) is the target
    let (repo, url) = (parsed.truthy("--repo"), parsed.value("--url"));
    let env = ProcessEnv;
    let config = dirs::config_dir(Platform::current(), &env).unwrap_or_default();
    // `run_verb`'s `resolve_once`: a sandbox name or a remote-host url is resolved from `sandboxes.json` before anything else. A name that does not resolve is refused here; one that does is
    // the run's pin (D-14): the launch takes the private certificate store and the leaf check from the plan, and the allow-list is judged against it before a browser exists
    let pin = match crate::sandbox_run::resolve_once(repo, url, &iris_os::path::separated(&config, "sandboxes.json")) {
        Ok(pin) => pin,
        Err(message) => {
            crate::verbs::reap();
            return crate::serve::sandbox_refusal(&message, as_json);
        }
    };
    // `cli.main` reaps expired sessions on the way past, after the parse and before the verb
    crate::verbs::reap();
    answer(parsed, discovery, &config, pin)
}

/// A run with no target prints its `url` as the Python's `None`: `null`, and `None` in the sentence `no host in url None` (the Rust run carried the empty url, whose reason says `''`).
fn none_url(value: &mut Value) {
    match value {
        Value::Dict(items) => {
            for (key, v) in items.iter_mut() {
                if key == "url" && matches!(v, Value::Str(t) if t.is_empty()) {
                    *v = Value::Null;
                } else {
                    none_url(v);
                }
            }
        }
        Value::List(list) => list.iter_mut().for_each(none_url),
        Value::Str(text) if text.contains("no host in url ''") => *text = text.replace("no host in url ''", "no host in url None"),
        _ => {}
    }
}

/// What a run is told when it ends, before the print boundary stamps the profile and the state on it.
struct Ended {
    result: Value,
}

/// `cli._emit(obj, as_json)` for a result of `prove`: `proved_state` on EVERY path that has a state, `profile_source` for a `--repo` run, a `proven` over a profile iris did not
/// honour demoted, and the exit code (0 only for `proven`, and only when nothing was demoted).
fn emit(ended: Ended, proved: Option<&str>, repo: Option<&str>, table: &Table, as_json: bool, no_target: bool) -> Answer {
    let mut res = ended.result;
    if no_target {
        none_url(&mut res);
    }
    if let Some(name) = proved {
        iris_ritual::result::set(&mut res, "proved_state", s(name));
    }
    let mut demoted = false;
    if let Some(r) = repo {
        profile_run::stamp(&mut res, r, table);
        demoted = profile_run::demote_fallback(&mut res, r, table);
    }
    let proven = res.get("state").and_then(Value::as_str) == Some("proven");
    Answer { stdout: crate::doctor::render_flat(res, as_json), stderr: String::new(), code: i32::from(!proven || demoted) }
}

fn refused(state: &str, url: &str, reason: &str) -> Ended {
    Ended { result: prove::result(state, url, reason, None, Vec::new(), Vec::new(), None) }
}

/// What a `--repo` run (or a `--url` one) asks of the one browser.
struct Plan {
    url: String,
    /// The route the run proves (the state's, else `--route`, else `/`): the key of the profile's readiness condition.
    route: String,
    bounce: bool,
    settle: Option<f64>,
    prof: Option<Prof>,
    state: Option<(String, String)>,
}

/// The profile branch of `cmd_prove`: the profile, a state if one was named, and the route. `Err` is the finished refusal (with the state it names, if any).
fn plan_for_repo(parsed: &Parsed, repo: &str, table: &Table, config: &str) -> Result<Plan, (Ended, Option<String>)> {
    let prof = match lookup(repo, table, &iris_os::path::separated(config, "sandboxes.json")) {
        Lookup::Found(p) => *p,
        Lookup::SandboxRefused(_) | Lookup::Unknown => return Err((refused("refused:no-profile", "", &crate::verbs::unknown_reason(repo, table)), None)),
    };
    // A STATE, if one was named. It supplies the route as well as the flow, so `--state cart-open` needs no `--route` and cannot disagree with one
    let route_flag = parsed.value("--route").filter(|r| !r.is_empty());
    let mut state: Option<(String, String)> = None;
    if let Some(name) = parsed.value("--state").filter(|n| !n.is_empty()) {
        let Some((n, route, flow)) = prof.decl.states.iter().find(|(n, _, _)| n == name) else {
            let known = if prof.decl.states.is_empty() { "none".to_string() } else { prof.decl.states.iter().map(|(n, _, _)| n.as_str()).collect::<Vec<_>>().join(", ") };
            let reason = format!("profile {} declares no state {}; known: {known}", iris_verdict::pystr::str_repr(repo), iris_verdict::pystr::str_repr(name));
            return Err((refused("refused:no-state", "", &reason), None));
        };
        if let Some(r) = route_flag.filter(|r| *r != route) {
            let reason = format!(
                "state {} is on route {} and --route says {}; a state is a route plus a flow, so naming both is asking iris to prove two different things at once",
                iris_verdict::pystr::str_repr(n),
                iris_verdict::pystr::str_repr(route),
                iris_verdict::pystr::str_repr(r)
            );
            return Err((refused("refused:no-state", "", &reason), Some(n.clone())));
        }
        state = Some((n.clone(), flow.clone()));
        let url = prof.url_for(route);
        let bounce = prof.decl.canvas_routes.iter().any(|c| c == route);
        return Ok(Plan { url, route: route.clone(), bounce, settle: Some(prof.decl.settle), prof: Some(prof), state });
    }
    let route = route_flag.unwrap_or("/");
    let url = prof.url_for(route);
    let bounce = prof.decl.canvas_routes.iter().any(|c| c == route);
    // THE PROFILE'S OWN MEASURED BUDGET, for the sign-in only: the second assignment of `cmd_prove` overwrites `--settle`, so the flag is never read for a profile
    Ok(Plan { url, route: route.to_string(), bounce, settle: Some(prof.decl.settle), prof: Some(prof), state })
}

/// Answer `iris prove` from this process's own environment.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn answer(parsed: &Parsed, discovery: Mode, config: &str, pin: Option<Sandbox>) -> Answer {
    let as_json = parsed.flags.contains(&"--json");
    let env = ProcessEnv;
    let table = localprofiles::read(&iris_os::path::separated(config, "profiles"));
    let flag = |f: &str| parsed.flags.contains(&f);
    let repo: Option<&str> = parsed.truthy("--repo");
    let no_target = repo.is_none() && parsed.value("--url").is_none();
    let state_flag = parsed.value("--state").filter(|n| !n.is_empty());

    let plan = match repo {
        Some(repo) => match plan_for_repo(parsed, repo, &table, config) {
            Ok(p) => p,
            Err((ended, proved)) => return emit(ended, proved.as_deref(), Some(repo), &table, as_json, false),
        },
        None => {
            let url = parsed.value("--url").unwrap_or("").to_string();
            // `--state` IS A PROFILE CONCEPT and there is no profile here, so it is REFUSED rather than ignored
            if state_flag.is_some() {
                let reason = "--state names a state a PROFILE declares, and --url has no profile to look it up in. Use --repo with --state, or drop --state and prove the url as it loads.";
                // `args.url or ""`: this refusal prints `""`, never `None`
                return emit(refused("refused:no-state", &url, reason), None, None, &table, as_json, false);
            }
            Plan { url, route: "/".to_string(), bounce: flag("--bounce"), settle: parsed.value("--settle").and_then(iris_verdict::pystr::float_from_str), prof: None, state: None }
        }
    };
    let proved = plan.state.as_ref().map(|(n, _)| n.clone());
    let url = plan.url.clone();
    let end = |ended: Ended| emit(ended, proved.as_deref(), repo, &table, as_json, no_target);

    let dpr = parsed.value("--dpr").and_then(crate::types::py_int).map_or(1, |n| u32::try_from(n).unwrap_or(1));
    let prof = plan.prof.as_ref();
    let request = Request {
        url: url.clone(),
        no_target,
        allow_schemes: parsed.all("--allow-scheme"),
        allow_hosts: flag("--allow-host").then(|| parsed.all("--allow-host")),
        allow_internal_hosts: flag("--allow-internal-hosts"),
        // a prove run never takes `--allow-all-hosts`: the blackhole is the policy every fault is judged under
        allow_all_hosts: false,
        dpr,
        settle: plan.settle,
        bounce: plan.bounce,
        // the profile's own strictness, so the baseline is judged as `verify` judges it; nothing opt-in (`recur`, `contrast`, `a11y`) is asked of a prove run
        judge: Some(crate::side_cli::judge_for(false, false)),
        stay: prof.is_some_and(|p| p.decl.stay),
        optional_requests: prof.map(|p| p.decl.optional_requests.clone()).unwrap_or_default(),
        // `run_verb`'s `resolve_once(repo)` names the profile for the whole run (`profiles._NAMED_RUN`): a lookup by origin answers with THAT profile before it walks the shipped table, so a
        // local profile on a port another profile file serves (`localhost:3000`) is judged under its own `allow_hosts`, as `verify` does it
        named_profile: repo.filter(|r| !r.contains('@')).map(str::to_string),
        login: prof.and_then(Prof::login_ask),
        after: plan.state.as_ref().map(|(_, flow)| flow.clone()).filter(|f| !f.is_empty()),
        flow_roots: Some(crate::verify_cli::flow_roots(&env)),
        ..Request::default()
    };
    // THE PROFILE'S READINESS CONDITION for this route (P6-25): a baseline that is `unverified:not-ready` is not passing, so the run is `refused:not-passing`
    let declared = prof.and_then(|p| p.decl.ready_for(&plan.route).and_then(|spec| ready::spec_of_declared(&spec)).map(|spec| (spec, Some(p.decl.ready_timeout))));
    let world = crate::observe_cli::world_of(&env, discovery);
    // THE REFUSALS THAT COME BEFORE A BROWSER, in `cmd_prove`'s order (the target policy, the per-call allowlist, the browser)
    let prepared = match oneshot::prepare_prove(&request, &world, pin, declared) {
        Ok(p) => p,
        // D-14: an allow-host the pin would vouch for is `cli.sandbox_refusal`'s payload, printed outside the run (the shape of every nothing-dialled refusal of a pinned run)
        Err(refusal) if refusal.state == "refused:sandbox" => return crate::serve::sandbox_refusal(&refusal.reason, as_json),
        Err(refusal) => return end(refused(&refusal.state, &refusal.url, &refusal.reason)),
    };
    // THE OPERATOR'S INTERRUPT while the browser runs: the frozen Python's `finally` removes the profile directory, and the process ends by the signal
    let scope = iris_proc::interrupt::Scope::install().ok();
    let began = Instant::now();
    let result = match oneshot::open_for_prove(&request, &world, &prepared) {
        Ok(mut proving) => {
            let asked = Asked { bounce: plan.bounce, state: plan.state.is_some(), began, budget: prove::call_budget() };
            let result = prove::run(&mut proving, &world, &asked);
            drop(proving);
            result
        }
        Err(OpenError::Refused { state, reason }) => prove::result(&state, &url, &reason, None, Vec::new(), Vec::new(), None),
        Err(OpenError::Failed(why)) => prove::result("unverified", &url, &format!("the browser failed after 0 fault(s): {why}"), None, Vec::new(), Vec::new(), None),
    };
    drop(scope);
    end(Ended { result })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::route::Decision;

    #[test]
    fn a_run_with_no_target_prints_its_url_as_the_pythons_none() {
        // the frozen run's url is `None`: `null` where a key is `url`, and `None` in the sentence the preflight words (the empty-url run says `''`). A page's own text is never touched
        let mut res = Value::Dict(vec![
            ("url".to_string(), s("")),
            ("reason".to_string(), s("the baseline verdict is unreachable (no host in url ''), so a deliberate fault cannot be told apart")),
            ("baseline".to_string(), Value::Dict(vec![("url".to_string(), s("")), ("title".to_string(), s("no host in url")), ("faults".to_string(), Value::List(vec![s("")]))])),
        ]);
        none_url(&mut res);
        let Value::Dict(items) = &res else { panic!("dict") };
        assert_eq!(items[0].1, Value::Null);
        assert_eq!(items[1].1, s("the baseline verdict is unreachable (no host in url None), so a deliberate fault cannot be told apart"));
        let Value::Dict(base) = &items[2].1 else { panic!("dict") };
        assert_eq!(base[0].1, Value::Null);
        assert_eq!(base[1].1, s("no host in url"));
        assert_eq!(base[2].1, Value::List(vec![s("")]), "only a key named url is null");
    }

    #[test]
    fn prove_is_a_whole_native_entry_of_the_shipped_table() {
        let t = crate::route::Table::shipped();
        assert!(t.get("prove").is_some_and(crate::route::Route::is_whole), "no flag of prove is left to the Python");
        // the parser's own usage errors are the front's: a url and a repo are options, never positionals, and `--dpr` has a range
        for argv in [&["prove", "http://x/"][..], &["prove", "--url", "http://x/", "--dpr", "0"], &["prove", "--url", "http://x/", "--allow-all-hosts"]] {
            let os: Vec<std::ffi::OsString> = argv.iter().map(std::ffi::OsString::from).collect();
            assert!(matches!(crate::route::decide(&os, &t), Decision::Native(Answer { code: 2, .. })), "{argv:?}");
        }
    }

    #[test]
    fn the_refusals_have_the_pythons_words() {
        let one = refused("refused:no-state", "", "x");
        let Value::Dict(items) = &one.result else { panic!("dict") };
        assert_eq!(items.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(), ["state", "arm", "url", "reason", "baseline", "faults", "unproven", "proved_state", "profile_source"]);
    }
}
