//! `iris sweep REPO` (P8-42): a port of `cmd_sweep` in the frozen `iris/cli.py` over [`iris_ritual::sweep`]: every route of a profile in ONE browser (C-11), then every state, and the
//! one arm no single route can reach (two routes iris cannot tell apart).
//!
//! **One browser for every route on purpose.** It is not only cheaper than N invocations: it is the ONLY way iris can hold two routes at once, which is what the cross-route arm needs.
//! `verify` takes one url and returns one verdict, and no flag on it could ever answer a question about a pair. The browser is the one [`iris_ritual::oneshot::Proving`] opens for `prove`,
//! asked for a look per route (`Proving::look`), and the tab is NOT sent away between looks (only `prove` does that).
//!
//! **A profile answers more than a url does.** The routes (`/` when it declares none), its `settle` budget (`--settle` overrides it, and `--settle 0` is a real request), its sign-in
//! (a profile that signs in: established ONCE and checked after that, because one browser is one session), its `optional_requests`, its `stay`, the readiness condition of each route, its canvas routes
//! (bounced), its `aliases` (pairs declared to be the same page) and its states (a route plus a recorded flow, run AFTER every plain route so a state's residue can never reach a route).
//!
//! **A sandbox copy is pinned here (P8-48c stage 3, D-14, D-21a).** `<remote>@<name>` resolves from `sandboxes.json` first, as `cli.run_verb`'s `resolve_once` does (an undeclared or hostile name is
//! `refused:sandbox` before anything is dialled, as `cli.main` prints it), and the run takes the private certificate store and the leaf check of `iris_ritual::sandbox_pin` at its one launch:
//! the first route's document, the sign-in page, the reload after the sign-in, every route and state after it, and every hop of a canvas route's bounce are each read as they commit. A certificate
//! the pin did not sign ends the WHOLE sweep as `refused:sandbox` (the rows already taken are kept and the routes after it are never looked at), and an `--allow-host` the pin would vouch for is
//! refused before a dev server or a browser exists. The frozen Python passes both, so these answers are Rust tests and not goldens. `--device` is native: it is applied once before the first
//! navigation and read back, and a device that did not take is `unverified:device` with the block, because every row would be about another page.
//!
//! **The call's budget.** One call has a wall-clock budget (`cli.CALL_BUDGET_SECONDS`, 600 s, the same constant `prove` reads): it is checked between rows, the first row always runs, and a
//! call it ends is `unverified:budget` with the rows taken kept and the rest named, never a pass.

use std::time::Instant;

use iris_browser::discover::Mode;
use iris_ritual::emulation;
use iris_ritual::oneshot::{self, OpenError, Request};
use iris_ritual::ready;
use iris_ritual::servers::{self, Ctx, DevProfile, RealClock, START_TIMEOUT};
use iris_ritual::sweep::{self, Item, Out, Plan};
use iris_session::localprofiles::{self, Table};
use iris_state::dirs::{self, Platform, ProcessEnv};
use iris_state::outpath::Door;
use iris_verdict::Value;

use crate::argparse::Parsed;
use crate::profile_run;
use crate::route::Answer;
use crate::verify_cli::{lookup, server_leak, Lookup, Prof, StartedServer};

/// Decide who answers `iris sweep REPO`: Rust, for every argv the parse accepts.
#[must_use]
pub fn decide(parsed: &Parsed, discovery: Mode) -> Answer {
    let as_json = parsed.flags.contains(&"--json");
    let Some(repo) = parsed.value("repo") else { return crate::route::parse_left_none(parsed.path, "repo") };
    let env = ProcessEnv;
    let config = match dirs::config_dir(Platform::current(), &env) {
        Ok(c) => c,
        Err(e) => return crate::route::no_config_location(&e),
    };
    // `run_verb`'s `resolve_once`: a sandbox name is resolved from `sandboxes.json` before anything else. A name that does not resolve is refused here; one that does is the run's pin (D-14),
    // which `answer` reads off the profile copy `lookup` builds from the same file
    if let Err(message) = crate::sandbox_run::resolve_once(Some(repo), None, &iris_os::path::separated(&config, "sandboxes.json")) {
        crate::verbs::reap();
        return crate::serve::sandbox_refusal(&message, as_json);
    }
    // `cli.main` reaps expired sessions on the way past, after the parse and before the verb
    crate::verbs::reap();
    answer(parsed, discovery, &config, repo)
}

/// `cli._emit(obj, as_json)` for a result of `sweep`: `profile_source` for the name the run resolved, a `swept` over a profile iris did not honour demoted, and the exit code (0 only
/// for `swept`, and only when nothing was demoted).
fn emit(mut res: Value, repo: &str, table: &Table, as_json: bool) -> Answer {
    profile_run::stamp(&mut res, repo, table);
    let demoted = profile_run::demote_fallback(&mut res, repo, table);
    let swept = res.get("state").and_then(Value::as_str) == Some("swept");
    Answer { stdout: crate::doctor::render_flat(res, as_json), stderr: String::new(), code: i32::from(!swept || demoted) }
}

fn declared_states(prof: &Prof) -> Vec<(String, String, String)> {
    prof.decl.states.clone()
}

/// The plan: the routes (`/` when the profile declares none), then the states, each with the url, the canvas bounce and the readiness condition `cmd_sweep` gives its look.
fn plan_of(prof: &Prof, settle: f64, began: Instant) -> Plan {
    let declared = |route: &str| prof.decl.ready_for(route).and_then(|spec| ready::spec_of_declared(&spec)).map(|spec| (spec, Some(prof.decl.ready_timeout)));
    let routes: Vec<String> = if prof.decl.routes.is_empty() { vec!["/".to_string()] } else { prof.decl.routes.clone() };
    let mut items: Vec<Item> = routes
        .iter()
        .map(|route| Item {
            label: route.clone(),
            route: route.clone(),
            url: prof.url_for(route),
            bounce: prof.decl.canvas_routes.iter().any(|c| c == route),
            ready: declared(route),
            state: None,
        })
        .collect();
    items.extend(prof.decl.states.iter().map(|(name, route, flow)| Item {
        label: sweep::state_label(route, name),
        route: route.clone(),
        url: prof.url_for(route),
        bounce: prof.decl.canvas_routes.iter().any(|c| c == route),
        ready: declared(route),
        state: Some((name.clone(), flow.clone())),
    }));
    Plan { items, settle, aliases: prof.decl.aliases.clone(), budget: iris_ritual::prove::call_budget(), began }
}

/// Answer `iris sweep REPO` from this process's own environment.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn answer(parsed: &Parsed, discovery: Mode, config: &str, repo: &str) -> Answer {
    let as_json = parsed.flags.contains(&"--json");
    let env = ProcessEnv;
    let table = localprofiles::read(&iris_os::path::separated(config, "profiles"));
    let flag = |f: &str| parsed.flags.contains(&f);
    let end = |res: Value| emit(res, repo, &table, as_json);

    let prof = match lookup(repo, &table, &iris_os::path::separated(config, "sandboxes.json")) {
        Lookup::Found(p) => *p,
        Lookup::SandboxRefused(message) => return crate::serve::sandbox_refusal(&message, as_json),
        Lookup::Unknown => return end(sweep::result("refused:no-profile", repo, &crate::verbs::unknown_reason(repo, &table), vec![])),
    };
    let states = declared_states(&prof);
    let settle = parsed.value("--settle").and_then(iris_verdict::pystr::float_from_str).unwrap_or(prof.decl.settle);
    let first_route = prof.decl.routes.first().map_or("/", String::as_str);
    let first_url = prof.url_for(first_route);
    let dpr_raw = parsed.value("--dpr").and_then(crate::types::py_int);
    let request = Request {
        url: first_url.clone(),
        allow_hosts: flag("--allow-host").then(|| parsed.all("--allow-host")),
        allow_internal_hosts: flag("--allow-internal-hosts"),
        // a sweep never takes `--allow-all-hosts`: the blackhole is the policy every route is judged under
        allow_all_hosts: false,
        dpr: dpr_raw.map_or(1, |n| u32::try_from(n).unwrap_or(1)),
        dpr_raw: Some(dpr_raw.unwrap_or(1)),
        settle: Some(settle),
        // the profile's own strictness; nothing opt-in (`recur`, `contrast`, `a11y`, `wide_by_design`) is asked of a sweep row
        judge: Some(crate::side_cli::judge_for(false, false)),
        stay: prof.decl.stay,
        optional_requests: prof.decl.optional_requests.clone(),
        // `run_verb`'s `resolve_once(repo)` names the profile for the whole run: a lookup by origin answers with THAT profile before it walks the shipped table
        named_profile: (!repo.contains('@')).then(|| repo.to_string()),
        login: prof.login_ask(),
        flow_roots: Some(crate::verify_cli::flow_roots(&env)),
        ..Request::default()
    };
    let world = crate::observe_cli::world_of(&env, discovery);
    // THE REFUSALS THAT COME BEFORE A DEV SERVER OR A BROWSER, in `cmd_sweep`'s order (the browser, the target policy, the per-call allowlist, the device)
    let prepared = match oneshot::prepare_sweep(&request, &world, prof.pin.clone(), parsed.value("--device")) {
        Ok(p) => p,
        // D-14: an allow-host the pin would vouch for is `cli.sandbox_refusal`'s payload, printed outside the run (the shape of every nothing-dialled refusal of a pinned run)
        Err(refusal) if refusal.state == "refused:sandbox" => return crate::serve::sandbox_refusal(&refusal.reason, as_json),
        Err(refusal) => return end(sweep::failed(&refusal.state, repo, &refusal.reason, Vec::new(), refusal.with_states.then_some(states.as_slice()))),
    };
    // Auto-start ONLY if the profile is LOCAL, AND says how, AND nothing is already listening; and tear down ONLY what iris itself started
    let scope = iris_proc::interrupt::Scope::install().ok();
    let mut server = StartedServer::new(repo);
    let mut serve_res: Option<Value> = None;
    if !prof.is_remote() && prof.start.is_some() && !iris_ritual::preflight::check(&first_url, iris_ritual::preflight::TIMEOUT).is_ok_and(|p| p.ok) {
        let dev = DevProfile { name: prof.decl.name.clone(), port: prof.decl.port, host: prof.decl.host.clone(), scheme: prof.scheme.clone(), start: prof.start.clone() };
        let ctx = Ctx { env: &env, clock: &RealClock };
        let res = servers::start(&ctx, &dev, START_TIMEOUT);
        if res.get("state").and_then(Value::as_str) == Some("started") {
            server.started();
        }
        serve_res = Some(res);
    }
    // THE ONE BROWSER. The clock of the call's budget starts here (the launch is inside it)
    let plan = plan_of(&prof, settle, Instant::now());
    let mut device_block: Option<Value> = None;
    let outcome: Result<sweep::Ran, Value> = match oneshot::open_for_prove(&request, &world, &prepared) {
        Err(OpenError::Refused { state, reason }) => Err(sweep::failed(&state, repo, &reason, Vec::new(), Some(&states))),
        Err(OpenError::Failed(why)) => Err(sweep::failed("unverified", repo, &format!("browser failed during the sweep after 0 route(s): {why}"), Vec::new(), Some(&states))),
        Ok(mut proving) => {
            // ONE DEVICE FOR THE WHOLE SWEEP, applied once before the first navigation and read back: a device that did not take is no sweep at all
            let mut applied = Ok(());
            if let Some(d) = prepared.device() {
                let mut block = emulation::apply_device(proving.browser(), proving.page(), d, None);
                emulation::read_back_device(proving.browser(), proving.page(), &mut block, None);
                if block.get("read_back") != Some(&Value::Bool(true)) {
                    let why = block.get("reason").map_or_else(|| "None".to_string(), iris_script::pyrepr::str_of);
                    let reason = format!("the device {} was asked and NOT read back ({why}), so no route was captured", d.name);
                    applied = Err(sweep::result("unverified:device", repo, &reason, vec![("routes", Value::List(Vec::new())), ("device", block), ("states", sweep::declared(&states))]));
                } else {
                    device_block = Some(block);
                }
            }
            match applied {
                Err(res) => Err(res),
                Ok(()) => {
                    let ran = sweep::run(&mut proving, &world, &plan);
                    // the block the browser kept: a reader that refused under the device wrote its `checks_skipped` into it
                    if let Some(kept) = proving.browser().emulated().device_record.clone() {
                        device_block = Some(kept);
                    }
                    match (ran.refused.clone(), ran.failed.clone()) {
                        // D-14: a document came under a certificate the pin did not sign: the whole sweep is refused by name, the rows taken before it are kept
                        (Some(why), _) => Err(sweep::failed("refused:sandbox", repo, &format!("sandbox profile refused: {why}"), ran.rows, Some(&states))),
                        (None, Some(why)) => Err(sweep::failed("unverified", repo, &format!("browser failed during the sweep after {} route(s): {why}", ran.rows.len()), ran.rows, Some(&states))),
                        (None, None) => Ok(ran),
                    }
                }
            }
        }
    };
    // `finally: rmtree(ud); if started_here: stop`: the browser is gone (the `Proving` was dropped with its arm), then the server this sweep started
    let stop_res: Option<Value> = server.stop();
    drop(server);
    drop(scope);
    let ran = match outcome {
        Ok(ran) => ran,
        Err(res) => return end(res),
    };
    let leak = server_leak(&[serve_res.as_ref().unwrap_or(&Value::Null), stop_res.as_ref().unwrap_or(&Value::Null)]);
    let door = Door::new(&env);
    let out_dir = parsed.value("--out").filter(|p| !p.is_empty());
    let out = out_dir.map(|dir| Out { dir, outside_root: flag("--outside-root"), door: &door });
    end(sweep::finish(ran, repo, &plan, &states, out.as_ref(), leak, device_block))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::route::Decision;

    fn parse(argv: &[&str]) -> Parsed {
        let mut v = vec!["sweep".to_string()];
        v.extend(argv.iter().map(|a| (*a).to_string()));
        crate::argparse::parse(&v)
    }

    #[test]
    fn sweep_is_a_whole_native_entry_of_the_shipped_table() {
        let t = crate::route::Table::shipped();
        assert!(t.get("sweep").is_some_and(crate::route::Route::is_whole), "no flag of sweep is left to the Python");
        // the parser's own usage errors are the front's: the repo is a positional, `--dpr` has a range and a sweep takes no `--allow-all-hosts`
        for argv in [&["sweep"][..], &["sweep", "x", "--dpr", "0"], &["sweep", "x", "--allow-all-hosts"]] {
            let os: Vec<std::ffi::OsString> = argv.iter().map(std::ffi::OsString::from).collect();
            assert!(matches!(crate::route::decide(&os, &t), Decision::Native(Answer { code: 2, .. })), "{argv:?}");
        }
    }

    #[test]
    fn the_plan_is_every_route_then_every_state_and_a_profile_with_no_route_sweeps_the_root() {
        let file = iris_session::localprofiles::Profile {
            name: "demo".into(),
            port: 5173,
            host: "localhost".into(),
            routes: vec!["/".into(), "/a".into(), "/b".into()],
            states: vec![("filled".into(), "/b".into(), "demo-filled.json".into())],
            ..Default::default()
        };
        let mut prof = Prof::local(&file);
        let plan = plan_of(&prof, 3.0, Instant::now());
        assert_eq!(plan.items.len(), prof.decl.routes.len() + prof.decl.states.len());
        assert!(plan.items.iter().take(prof.decl.routes.len()).all(|i| i.state.is_none()));
        // the states of a profile come last and carry their label, route and flow
        let last = plan.items.last().unwrap();
        let (name, route, flow) = prof.decl.states.last().unwrap();
        assert_eq!((last.label.clone(), last.route.clone(), last.state.clone()), (sweep::state_label(route, name), route.clone(), Some((name.clone(), flow.clone()))));
        prof.decl.routes.clear();
        prof.decl.states.clear();
        let plan = plan_of(&prof, 3.0, Instant::now());
        assert_eq!(plan.items.iter().map(|i| (i.label.as_str(), i.url.as_str())).collect::<Vec<_>>(), [("/", "http://localhost:5173/")]);
    }

    #[test]
    fn a_result_that_is_not_swept_is_exit_1_and_a_swept_one_is_exit_0() {
        let table = Table { dir: String::new(), state: "absent", note: None, profiles: Default::default(), apps: Default::default(), invalid: Vec::new(), powered: Vec::new(), listing_cut: false };
        let swept = sweep::result("swept", "demo", "0 route(s), 0 indistinguishable pair(s)", vec![]);
        assert_eq!(emit(swept, "demo", &table, true).code, 0);
        let refused = sweep::result("refused:no-profile", "nope", "unknown", vec![]);
        assert_eq!(emit(refused, "nope", &table, true).code, 1);
    }

    #[test]
    fn a_target_the_python_keeps_is_not_decided_here() {
        // a repo is a positional: a parse with none is the parser's refusal, never a decision
        assert!(parse(&[]).value("repo").is_none());
    }
}
