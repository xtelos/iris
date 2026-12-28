//! `iris record SCREENPLAY` (P8-44): a port of `cmd_record` in the frozen `iris/cli.py` over [`iris_ritual::recorder`]. Film a screenplay, or (`--rehearse`) replay it with no camera.
//!
//! **Who answers, by stage of the row.** The answers that come BEFORE a take exist are native: `--keep-tabs` (a take films one page), `--route` with no `--repo`, `--repo` with `--url`, an
//! unknown `--repo`, and every refusal [`iris_ritual::recorder::plan`] makes of the screenplay and the flags (an unreadable or invalid document, a placeholder, a variant beside a rehearsal, a
//! host list, a target the policy refuses, an `--out` the artifact root refuses). A run that gets past them FILMS here, every screenplay key and every header card
//! (P8-45 stage 4 emptied `film_take::not_plain` and `record` became a whole entry of the table). Nothing goes to the frozen Python (P8-48c stage 4): a configuration location that cannot be named
//! is refused by name (D-21b, here and in the router's guard), and a flow NAME that needs the frozen checkout's `flows/` when none lies above this binary is `refused:screenplay` in the sentence
//! `after` already gives (the Python's own launcher is found by the same layout, so it was a dead end). **The dev server (P8-44 stage 4b):** a LOCAL profile that says how to start (a profile FILE with a `start`) with nothing
//! listening has its server started BEFORE the screenplay is judged, as `cmd_record` does, and stopped after the take, whatever it came to; a server iris started and cannot account for is
//! `leaked-server` and outranks the take's own state ([`with_server_leak`]). The same [`StartedServer`] and [`server_leak`] `verify` and `sweep` use, never a second copy.

use iris_browser::discover::Mode;
use iris_ritual::oneshot::{self, OpenError};
use iris_ritual::servers::{self, Ctx, DevProfile, RealClock, START_TIMEOUT};
use iris_ritual::signin;
use iris_ritual::take_login::{Profiled, TakeLogin};
use iris_ritual::recorder::{self, Ask, Stop};
use iris_session::{localprofiles, policy};
use iris_state::dirs::{self, Platform, ProcessEnv};
use iris_state::outpath::Door;
use iris_verdict::{pystr, Value};

use crate::argparse::Parsed;
use crate::route::Answer;
use crate::verify_cli::{flow_roots, lookup, server_leak, Lookup, Prof, StartedServer};

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

/// `cli._emit(res, args.json)` of a record result, and the exit code `cmd_record` gives it: 1 for every refusal.
fn emit(res: Value, as_json: bool) -> Answer {
    Answer { stdout: crate::doctor::render_flat(res, as_json), stderr: String::new(), code: 1 }
}

fn flag(parsed: &Parsed, name: &str) -> bool {
    parsed.flags.contains(&name)
}

thread_local! {
    /// The raw `bitrate` an MCP `iris_record` call carries (P8-44 stage 7). The frozen server does not put it in the argv: it sets it on the parsed namespace after the parse, as the JSON value
    /// the caller sent, so `recorder.record` alone decides what a bool, a text or a number too big for a float comes to. `None` for every other caller (the CLI reads `--bitrate`).
    static BITRATE_ASK: std::cell::RefCell<Option<Value>> = const { std::cell::RefCell::new(None) };
}

/// A scope in which [`ask_of`] reads `bitrate` as the caller's own JSON value instead of from `--bitrate` (the MCP face of `record`). Dropped, it restores the CLI's reading, so a value never
/// outlives the call that carried it.
pub struct BitrateAsk(());

impl BitrateAsk {
    /// Hold `value` (when the call named one) for the length of one `route::decide`.
    #[must_use]
    pub fn hold(value: Option<Value>) -> BitrateAsk {
        BITRATE_ASK.with(|b| *b.borrow_mut() = value);
        BitrateAsk(())
    }
}

impl Drop for BitrateAsk {
    fn drop(&mut self) {
        BITRATE_ASK.with(|b| *b.borrow_mut() = None);
    }
}

/// What a run that goes to the frozen Python as a CHILD is handed for an MCP `bitrate` (P8-44 review F2), and the note to put back.
///
/// The frozen server sets the RAW JSON value on the namespace, so `recorder.record` decides and says `bitrate '6000000' is not a finite number` for a text. A child has only its argv, whose
/// `--bitrate` is a `float`: a text `"6000000"` would be read as a NUMBER (filmed at 6 Mbps, no note), so a value that is not a finite number is handed as `nan` (a value `record()` refuses with
/// a note and never films at, the header's own `bitrate` ignored as the frozen server ignores it) and a finite number as the exact float it is (an integer too: `float(6000000)`). What differs
/// is only the TEXT the child's note prints for it (`nan` for `'6000000'`, `999999999.0` for `999999999`), so the second item is `(that note, the note the frozen server prints)`, which the caller
/// puts back in the child's answer; `None` where the two notes are the same or there is none. The child's SIDECAR keeps the child's own text (a file the child wrote, never rewritten here).
#[must_use]
pub fn child_bitrate(raw: &Value) -> (String, Option<(String, String)>) {
    // an integer goes as the float it is, a float as it is (`inf` and `-inf` read back through `float()`), and everything that is not a number as `nan`
    let sent = Value::Float(match raw {
        Value::Int(i) => *i as f64,
        // an integer past `i64` is a finite number to `math.isfinite` until it is past a float's range (400 digits is `inf` here, which both sides refuse as not finite)
        Value::BigInt(text) => text.parse::<f64>().unwrap_or(f64::NAN),
        Value::Float(f) => *f,
        _ => f64::NAN,
    });
    let notes = |v: &Value| {
        let mut adjusted = Vec::new();
        let _ = iris_ritual::recorder::pick_bitrate(Some(v), &mut adjusted);
        adjusted.into_iter().next()
    };
    let arg = match &sent {
        Value::Float(f) => pystr::float_repr(*f),
        _ => unreachable!("a float by construction"),
    };
    let put_back = match (notes(&sent), notes(raw)) {
        (Some(child), Some(frozen)) if child != frozen => Some((child, frozen)),
        _ => None,
    };
    (arg, put_back)
}

/// Replace the note the child printed with the one the frozen server prints, in the answer's `adjusted` (the one place the value is named). Anything else in the answer is left as the child wrote it.
pub fn put_back_note(answer: &mut Value, child: &str, frozen: &str) {
    if let Value::Dict(items) = answer {
        if let Some((_, Value::List(rows))) = items.iter_mut().find(|(k, _)| k == "adjusted") {
            if let Some(slot) = rows.iter_mut().find(|r| r.as_str() == Some(child)) {
                *slot = Value::Str(frozen.to_string());
            }
        }
    }
}

/// The `record()` ask a parsed command line makes (`cli._record_once`).
fn ask_of(parsed: &Parsed, path: &str, url: Option<String>, settle: Option<f64>) -> Ask {
    let num = |name: &str, int: bool| -> Option<Value> {
        let text = parsed.value(name)?;
        if int {
            crate::types::py_int(text).map(Value::Int)
        } else {
            pystr::float_from_str(text).map(Value::Float)
        }
    };
    let scheme_env = std::env::var_os(policy::ENV).map(|v| v.to_string_lossy().into_owned());
    Ask {
        path: path.to_string(),
        out: parsed.value("--out").map(str::to_string),
        url,
        width: num("--width", true),
        height: num("--height", true),
        fps: num("--fps", false),
        seed: num("--seed", false),
        chunked: flag(parsed, "--chunked"),
        stop_on_fail: flag(parsed, "--stop-on-fail"),
        // NONE, NOT TRUE, WHEN THE FLAG IS ABSENT: `record()` only consults the screenplay's own `allow_all_hosts` when it is handed None
        allow_all_hosts: flag(parsed, "--no-allow-all-hosts").then_some(false),
        cursor: parsed.value("--cursor").map(str::to_string),
        direct: !flag(parsed, "--no-direction"),
        allow_schemes: policy::allowed_for(&parsed.all("--allow-scheme"), scheme_env.as_deref()),
        outside_root: flag(parsed, "--outside-root"),
        bitrate: BITRATE_ASK.with(|b| b.borrow().clone()).or_else(|| num("--bitrate", false)),
        high_profile: flag(parsed, "--high-profile").then_some(true),
        rehearse: flag(parsed, "--rehearse"),
        color_scheme: parsed.value("--color-scheme").map(str::to_string),
        reduced_motion: flag(parsed, "--reduced-motion").then_some(true),
        allow_hosts: flag(parsed, "--allow-host").then(|| parsed.all("--allow-host")),
        allow_internal_hosts: flag(parsed, "--allow-internal-hosts"),
        deadline_seconds: None,
        settle,
        film: None,
    }
}

/// `cli._emit` of a refusal: `profile_source` is stamped when the run named a profile (`cli.run_verb` sets the provenance for ANY `--repo`, a refusal included), then the print.
fn refusal(mut res: Value, repo: Option<&str>, table: &localprofiles::Table, as_json: bool) -> Answer {
    crate::verbs::reap();
    if let Some(repo) = repo.filter(|r| !r.is_empty()) {
        crate::profile_run::stamp(&mut res, repo, table);
        crate::profile_run::demote_fallback(&mut res, repo, table);
    }
    emit(res, as_json)
}

/// What a profiled run adds to a take: the profile's declaration and the sandbox this run is pinned to (D-14).
struct Run<'a> {
    prof: Option<&'a Prof>,
    pin: Option<iris_script::sandboxes::Sandbox>,
}

/// Decide who answers `iris record`: Rust, for every argv the parse accepts.
#[must_use]
pub fn decide(parsed: &Parsed, discovery: Mode) -> Answer {
    let as_json = flag(parsed, "--json");
    let Some(path) = parsed.value("path") else { return crate::route::parse_left_none(parsed.path, "path") };
    let screenplay = || vec![("screenplay", s(path))];
    let env = ProcessEnv;
    // `cli.run_verb` resolves a sandbox before the verb runs: a `<remote>@name` copy, or a url on the remote host's name, is a PINNED run (D-14: the take launches with the private certificate store and
    // the leaf check), and a sandbox that is not declared is refused here, before anything else, as the Python refuses it
    let config = match dirs::config_dir(Platform::current(), &env) {
        Ok(c) => c,
        Err(e) => return crate::route::no_config_location(&e),
    };
    let (repo, url, route) = (parsed.value("--repo").filter(|r| !r.is_empty()), parsed.value("--url"), parsed.value("--route"));
    let pin = match crate::sandbox_run::resolve_once(repo, url, &iris_os::path::separated(&config, "sandboxes.json")) {
        Ok(pin) => pin,
        Err(message) => {
            crate::verbs::reap();
            return crate::serve::sandbox_refusal(&message, as_json);
        }
    };
    let table = localprofiles::read(&iris_os::path::separated(&config, "profiles"));
    if flag(parsed, "--keep-tabs") {
        // P7-29. The compositor and the take assume ONE page: a second tab would be a page the film does not show and the ledger does not cover. Named, before anything is opened
        return refusal(
            recorder::result(
                "refused:keep-tabs",
                "--keep-tabs is for a live session (`iris session open --keep-tabs`): a take films ONE page, and a tab it did not film would be a page the film does not show. Nothing was recorded",
                screenplay(),
            ),
            repo,
            &table,
            as_json,
        );
    }
    if route.is_some_and(|r| !r.is_empty()) && repo.is_none() {
        // A DECLARATION NOTHING CAN ACT ON IS WORSE THAN A LOUD REFUSAL: `--route` is resolved against a PROFILE, so without one it was silently dropped
        return refusal(
            recorder::result(
                "refused:screenplay",
                "--route names a route on a PROFILE and there is no --repo to resolve it against; pass --repo, or put the address in --url",
                screenplay(),
            ),
            repo,
            &table,
            as_json,
        );
    }
    let mut target = url.filter(|u| !u.is_empty()).map(str::to_string);
    let mut found: Option<Prof> = None;
    if let Some(repo) = repo {
        if target.is_some() {
            // NAMING BOTH IS ASKING FOR TWO DIFFERENT THINGS: `--repo` resolves a route, a host and a login; `--url` is a bare address with none of those
            return refusal(recorder::result("refused:screenplay", "--repo and --url name two different things to film; pass one", screenplay()), Some(repo), &table, as_json);
        }
        match lookup(repo, &table, &iris_os::path::separated(&config, "sandboxes.json")) {
            Lookup::Unknown | Lookup::SandboxRefused(_) => {
                return refusal(recorder::result("refused:screenplay", &crate::verbs::unknown_reason(repo, &table), screenplay()), Some(repo), &table, as_json);
            }
            Lookup::Found(prof) => {
                // `profiles.url_for(prof, route or "/")`
                target = Some(prof.url_for(route.filter(|r| !r.is_empty()).unwrap_or("/")));
                found = Some(*prof);
            }
        }
    }
    let door = Door::new(&env);
    // THE PROFILE'S OWN MEASURED BUDGET, for the sign-in only: a slow remote app's routes mount in 9.7 to 12.4 seconds and its profile says so (`getattr(prof, "settle", None) or 0.0`)
    let settle = found.as_ref().map(|p| p.decl.settle);
    let ask = ask_of(parsed, path, target, settle);
    let run = Run { prof: found.as_ref(), pin };
    let planned = recorder::plan(&ask, &flow_roots(&env), &door);
    // A rehearsal runs here, and so does every take with a camera, over a profile's sign-in behind the shield (stage 5) and a `--chunked` spool (stage 4b)
    // `cmd_record`: a LOCAL profile that says how to start has its dev server brought up when nothing answers at the url, BEFORE `record()` judges the screenplay, and the server it started is stopped
    // after, whatever the take came to (`finally`). A refusal of the screenplay is judged after the start too, and a leak outranks it
    let mut served = repo.zip(run.prof).and_then(|(repo, prof)| serve_if_needed(repo, prof, ask.url.as_deref().unwrap_or("")));
    let (res, code) = match planned {
        Err(Stop::Refused(res)) => {
            // `cli.main` reaps expired sessions on the way past; a refusal that comes before any browser has nothing else to do first
            crate::verbs::reap();
            (res, 1)
        }
        Ok(plan) => rehearsal(discovery, &config, &plan, &run),
    };
    let leak = served.as_mut().and_then(Served::finish);
    finish(res, code, leak, repo, &table, as_json)
}

/// What `cmd_record` holds while a dev server it started is up: the interrupt scope, the server's stop and what `servers.start` answered.
struct Served {
    server: Option<StartedServer>,
    serve_res: Option<Value>,
    scope: Option<iris_proc::interrupt::Scope>,
}

/// `cmd_record`'s `if not profiles.is_remote(prof) and prof.start is not None and not preflight.check(url)["ok"]: serve_res = servers.start(prof)`. `None` when no server is to be started: a remote
/// profile never reaches `servers` (a pid names a process on THIS box), a profile that does not say how is owned by something else, and a server already answering is left alone.
fn serve_if_needed(repo: &str, prof: &Prof, url: &str) -> Option<Served> {
    if prof.is_remote() || prof.start.is_none() {
        return None;
    }
    // `cli.main` reaps expired sessions on the way past, after the parse and before the verb (and so before a server is started)
    crate::verbs::reap();
    let env = ProcessEnv;
    // registered BEFORE the start, so the server's stop is the last cleanup an interrupt runs and the browser it was started for is gone first
    let scope = iris_proc::interrupt::Scope::install().ok();
    let mut server = StartedServer::new(repo);
    let mut serve_res: Option<Value> = None;
    if !iris_ritual::preflight::check(url, iris_ritual::preflight::TIMEOUT).is_ok_and(|p| p.ok) {
        let dev = DevProfile { name: prof.decl.name.clone(), port: prof.decl.port, host: prof.decl.host.clone(), scheme: prof.scheme.clone(), start: prof.start.clone() };
        let ctx = Ctx { env: &env, clock: &RealClock };
        let res = servers::start(&ctx, &dev, START_TIMEOUT);
        // `started_here = serve_res["state"] == "started"`, the derivation `cmd_verify` and `cmd_sweep` use
        if res.get("state").and_then(Value::as_str) == Some("started") {
            server.started();
        }
        serve_res = Some(res);
    }
    Some(Served { server: Some(server), serve_res, scope })
}

impl Served {
    /// `finally: if started_here: stop_res = servers.stop(repo)`, then `_server_leak(serve_res, stop_res)`: the server this run started is stopped (and the scope that would have stopped it on an
    /// interrupt is dropped after it), and a server iris cannot account for is the leak.
    fn finish(&mut self) -> Option<(&'static str, String)> {
        let stop_res: Option<Value> = self.server.as_mut().and_then(StartedServer::stop);
        self.server = None;
        self.scope = None;
        server_leak(&[self.serve_res.as_ref().unwrap_or(&Value::Null), stop_res.as_ref().unwrap_or(&Value::Null)])
    }
}

/// `cmd_record`'s leak arm: a server iris started and could not account for is its own axis and outranks the take's state (`judged` keeps the take's own), because nobody knows which server
/// answered the film. The state is `leaked-server` and so is never `recorded` or `rehearsed`: the exit is 1.
fn with_server_leak(mut res: Value, leak: (&'static str, String)) -> Value {
    let (state, reason) = leak;
    let judged = res.get("state").and_then(Value::as_str).unwrap_or("").to_string();
    let was = res.get("reason").map(iris_script::pyrepr::str_of).unwrap_or_default();
    iris_ritual::result::set(&mut res, "server_teardown", Value::Str(state.to_string()));
    iris_ritual::result::set(&mut res, "judged", Value::Str(judged.clone()));
    iris_ritual::result::set(&mut res, "state", Value::Str(state.to_string()));
    iris_ritual::result::set(&mut res, "reason", Value::Str(format!("{reason}. The take itself was {}: {was}", iris_verdict::pystr::str_repr(&judged))));
    iris_verdict::arms::stamp(&mut res);
    res
}

/// `cli._emit(res, args.json)` of a take's end: the leak (if any) first, then `profile_source` stamped when the run named a profile and a `pass` over a profile iris did not honour demoted, the exit
/// code following. `code` is the take's own (0 only for `recorded`, or a rehearsal that resolved every step).
fn finish(mut res: Value, mut code: i32, leak: Option<(&'static str, String)>, repo: Option<&str>, table: &localprofiles::Table, as_json: bool) -> Answer {
    if let Some(leak) = leak {
        res = with_server_leak(res, leak);
        code = 1;
    }
    if let Some(repo) = repo.filter(|r| !r.is_empty()) {
        crate::profile_run::stamp(&mut res, repo, table);
        if crate::profile_run::demote_fallback(&mut res, repo, table) && code == 0 {
            code = 1;
        }
    }
    Answer { stdout: crate::doctor::render_flat(res, as_json), stderr: String::new(), code }
}

/// The take's own failure, as `record()` words it when the browser goes away: `unverified:record`.
fn browser_went_away(why: &str, plan: &recorder::Plan) -> Value {
    recorder::result("unverified:record", &format!("the browser went away during the take: {why}"), vec![("screenplay", s(&plan.resolved)), ("adjusted", strings(&plan.adjusted))])
}

fn strings(items: &[String]) -> Value {
    Value::List(items.iter().map(|x| s(x)).collect())
}

/// `cmd_record` for `--rehearse` and for a plain take: everything `record()` does after `plan`, in the Python's order (the target's preflight, the browser binary, the resolver rule, the browser, the take) and the
/// exit status `cmd_record` gives a rehearsal (0 only when every step resolved). A browser that is refused, or goes away, is the named state the Python words, never a traceback.
#[allow(clippy::too_many_lines)]
fn rehearsal(discovery: Mode, config: &str, plan: &recorder::Plan, ctx: &Run<'_>) -> (Value, i32) {
    // `cli.main` reaps expired sessions on the way past, after the parse and before the verb
    crate::verbs::reap();
    let env = ProcessEnv;
    let world = crate::observe_cli::world_of(&env, discovery);
    // an answer that comes before a browser exists carries no `teardown`: only the one that closed a browser stamps it
    // THE TARGET IS PREFLIGHTED, because `unreachable` was a documented state nothing could produce: pointed at a dead port, iris filmed chrome's own ERR_CONNECTION_REFUSED page
    if plan.target != "about:blank" {
        // a sandbox's origin is dialled at the loopback address it is pinned to, trusting only its own certificate file, and the real remote host is never dialled (`preflight.check` of a run that resolved one)
        let pf = iris_ritual::sandbox::preflight(&plan.target, iris_ritual::preflight::TIMEOUT, ctx.pin.as_ref(), &iris_os::path::separated(config, "sandboxes.json"));
        let (ok, why, host, port) = match &pf {
            Ok(p) => (p.ok, p.reason.clone(), p.host.clone(), p.port),
            Err(e) => (false, Some(e.0.clone()), None, None),
        };
        if !ok {
            let shown = why.unwrap_or_else(|| format!("no answer from {}:{}", host.as_deref().unwrap_or("None"), port.map_or_else(|| "None".to_string(), |p| p.to_string())));
            return (recorder::result("unreachable", &format!("the target did not answer, so there was nothing to film: {shown}"), vec![("screenplay", s(&plan.resolved)), ("adjusted", strings(&plan.adjusted))]), 1);
        }
    }
    let exe = match oneshot::chrome_shell(&world) {
        Ok(exe) => exe,
        Err(why) => {
            // the Python's words for a box with no browser; an installed tree iris will not run is named by the sentence `chrome_shell` gives (`doctor` and `shoot` say the same, P8-48c review F2)
            let reason = if why == "chrome-headless-shell not installed" { "chrome-headless-shell is not installed; iris cannot film".to_string() } else { format!("{why}; iris cannot film") };
            return (recorder::result("refused:no-browser", &reason, vec![("screenplay", s(&plan.resolved)), ("adjusted", strings(&plan.adjusted))]), 1);
        }
    };
    // `--allow-all-hosts` DEFAULTS ON FOR A RECORDING, the opposite of `shoot`, and it is the same switch `_run_browser` uses so the two cannot drift
    let sandboxes = iris_os::path::separated(config, "sandboxes.json");
    let entries = iris_ritual::plan::entries_for(&localprofiles::read(&iris_os::path::separated(config, "profiles")), None);
    let run = match iris_ritual::sandbox::plan_run(&plan.target, !plan.allow_all_hosts, &plan.allow_hosts, plan.allow_internal_opt_in, &entries, ctx.pin.as_ref(), &sandboxes) {
        Ok(p) => p,
        // D-14: a pinned run keeps the blackhole on, so the take's DEFAULT (`--allow-all-hosts`) is refused for a sandbox. A named refusal, never "the browser went away"
        Err(why) if why.starts_with("SandboxError: ") => {
            let said = why.trim_start_matches("SandboxError: ");
            return (
                recorder::result(
                    "refused:sandbox",
                    &format!("sandbox profile refused: {said}; nothing was filmed (a take defaults to --allow-all-hosts, so a sandbox needs --no-allow-all-hosts)"),
                    vec![("screenplay", s(&plan.resolved)), ("adjusted", strings(&plan.adjusted))],
                ),
                1,
            );
        }
        Err(why) => return (browser_went_away(&why, plan), 1),
    };
    let scope = iris_proc::interrupt::Scope::install().ok();
    let recording = match oneshot::open_for_record_planned(&world, &exe, (plan.width, plan.height), &run) {
        Ok(r) => r,
        Err(OpenError::Refused { state, reason }) => return (recorder::result(&state, &reason, vec![("screenplay", s(&plan.resolved)), ("adjusted", strings(&plan.adjusted))]), 1),
        Err(OpenError::Failed(why)) => return (browser_went_away(&why, plan), 1),
    };
    let mut act = iris_ritual::act::real::ActState::default();
    let hosts = iris_ritual::film_take::HostFacts {
        resolver_rule: run.rule.clone(),
        effective_hosts: run.effective.clone(),
        file_hosts: iris_ritual::plan::local_allow_hosts_for_url(&plan.target, &entries),
    };
    let door = Door::new(&env);
    // THE PROFILE'S SIGN-IN, and the pin's leaf check (D-14): a profile that signs in (and every `<remote>@<sandbox>` copy) is signed in inside the take, behind the shield
    let login_ask = ctx.prof.and_then(Prof::login_ask);
    let roots = flow_roots(&env);
    let take_login = login_ask.as_ref().map(|ask| TakeLogin {
        login: &ask.login,
        url: ask.url.as_deref(),
        settle: plan.settle,
        ctx: signin::Ctx { platform: Platform::current(), env: &env, roots: &roots },
    });
    let profiled = Profiled { login: take_login, check: recording.check() };
    let mut res = {
        let mut drive = iris_ritual::act::real::RealDrive::new(recording.browser(), recording.page(), &mut act);
        // THE CLOCK STARTS WHEN THE BROWSER DOES (P7-19): the slot wait is not the take's time
        let began = iris_ritual::act::Drive::monotonic(&mut drive);
        if plan.rehearse {
            match iris_ritual::take::rehearse_with(&mut drive, plan, began + plan.deadline_seconds, &profiled) {
                Ok(iris_ritual::take::Ended::Result(r)) => r,
                Err(raise) => browser_went_away(&raise.message(), plan),
            }
        } else {
            match iris_ritual::film_take::film_profiled(recording.browser(), recording.page(), &mut drive, &door, plan, began, &hosts, &profiled) {
                Ok(r) => r,
                Err(raise) => browser_went_away(&raise.message(), plan),
            }
        }
    };
    // THE TEARDOWN RIDES ON ITS OWN AXIS: the close is READ, never dropped on the floor
    let closed = recording.close();
    drop(scope);
    if let Value::Dict(_) = &res {
        res.insert("teardown", s(closed));
    }
    // `cmd_record`: a rehearsal exits 0 only over a fully resolved ledger; a take exits 0 only when it is `recorded`
    let code = if plan.rehearse { i32::from(!(iris_ritual::take::resolved(&res))) } else { i32::from(res.get("state").and_then(Value::as_str) != Some("recorded")) };
    (res, code)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The frozen `cmd_record` with only the world around it replaced: the profile is a local one that starts a dev server (`demo-1-site`), `servers.start` and `servers.stop` answer what the case hands them (as JSON), the
    /// preflight says nothing listens, and `_record_once` hands back the take's own result. What it prints, and the exit code it returns, are what `finish` must print and return.
    /// The script the recording was made with (provenance: it needs the retired frozen tree and is never run).
    #[allow(dead_code)]
    const PY: &str = r#"
import io, json, sys, contextlib
from iris import cli, recorder, servers, preflight
spec = json.loads(sys.argv[1])
class A:
    path = "sp.json"; repo = "demo-1-site"; url = None; route = None; json = True; keep_tabs = False; out = None
servers.start = lambda prof: spec["start"]
servers.stop = lambda repo: spec["stop"]
preflight.check = lambda url, **k: {"ok": False}
cli._record_once = lambda *a, **k: recorder.result(spec["state"], spec["reason"], screenplay="sp.json")
buf = io.StringIO()
with contextlib.redirect_stdout(buf):
    code = cli.cmd_record(A())
sys.stdout.write(json.dumps({"stdout": buf.getvalue(), "code": code}))
"#;

    /// What the frozen Python printed for this call, RECORDED from the frozen tree at the cutover (`tests/data/frozen/record_cli_finish.json`, keyed by the call's own arguments): no Python runs here, and a call with no
    /// recorded answer fails the test.
    fn recorded_finish(key: &str) -> String {
        let doc = iris_state::json::loads(include_bytes!("../tests/data/frozen/record_cli_finish.json")).expect("the recording parses");
        doc.get("answers").and_then(|a| a.get(key)).and_then(Value::as_str).unwrap_or_else(|| panic!("the frozen Python's recording has no answer for {key:?}")).to_string()
    }

    /// The same for the bitrate shapes (`tests/data/frozen/record_cli_pick.json`, keyed `<json text>\n<the child's argument>`).
    fn recorded_pick(key: &str) -> String {
        let doc = iris_state::json::loads(include_bytes!("../tests/data/frozen/record_cli_pick.json")).expect("the recording parses");
        doc.get("answers").and_then(|a| a.get(key)).and_then(Value::as_str).unwrap_or_else(|| panic!("the frozen Python's recording has no answer for {key:?}")).to_string()
    }

    fn python(spec: &str) -> (String, i64) {
        let out = recorded_finish(spec);
        let doc = iris_state::json::loads(out.trim().as_bytes()).expect("JSON");
        let stdout = doc.get("stdout").and_then(Value::as_str).expect("stdout").to_string();
        let code = match doc.get("code") {
            Some(Value::Int(c)) => *c,
            other => panic!("{other:?}"),
        };
        (stdout, code)
    }

    fn parsed(text: &str) -> Value {
        iris_state::json::loads(text.as_bytes()).expect("JSON")
    }

    /// One state of the start and one of the stop, through the frozen `cmd_record` and through [`finish`], byte for byte.
    fn same(start: &str, stop: &str, state: &str, reason: &str, code: i32) {
        let spec = format!(r#"{{"start": {start}, "stop": {stop}, "state": {state:?}, "reason": {reason:?}}}"#);
        let (py_out, py_code) = python(&spec);
        let (start_v, stop_v) = (parsed(start), parsed(stop));
        let started = start_v.get("state").and_then(Value::as_str) == Some("started");
        let leak = server_leak(&[&start_v, if started { &stop_v } else { &Value::Null }]);
        let table = localprofiles::read("/nonexistent/iris-profiles");
        let res = recorder::result(state, reason, vec![("screenplay", s("sp.json"))]);
        // `cli.run_verb` stamps `profile_source` around `cmd_record`, which this harness bypasses (the conformance cases hold the stamp), so the repo is not passed here
        let ours = finish(res, code, leak, None, &table, true);
        assert_eq!(ours.stdout, py_out, "the printed result");
        assert_eq!(i64::from(ours.code), py_code, "the exit code");
    }

    #[test]
    fn a_server_iris_started_and_could_not_account_for_outranks_a_recorded_take_exactly_as_cmd_record_says() {
        let start = r#"{"state": "started", "repo": "demo-1-site", "port": 4399, "reason": "up", "pid": 7}"#;
        let stop = r#"{"state": "port-still-held", "repo": "demo-1-site", "port": 4399, "reason": "something still holds :4399 after the stop", "survivors": [4242]}"#;
        same(start, stop, "recorded", "2 frame(s) relayed over 0.05s into film.mp4", 0);
        same(start, stop, "rehearsed", "rehearsal, NOT a take", 0);
        same(start, stop, "unreachable", "the target did not answer", 1);
    }

    #[test]
    fn a_clean_stop_and_a_start_that_failed_leave_the_take_as_it_was() {
        let start = r#"{"state": "started", "repo": "demo-1-site", "port": 4399, "reason": "up", "pid": 7}"#;
        let stop = r#"{"state": "terminated", "repo": "demo-1-site", "port": 4399, "reason": "stopped"}"#;
        same(start, stop, "recorded", "2 frame(s) relayed over 0.05s into film.mp4", 0);
        let failed = r#"{"state": "start-failed", "repo": "demo-1-site", "port": 4399, "reason": "npm: not found"}"#;
        same(failed, stop, "unreachable", "the target did not answer", 1);
    }

    /// The frozen `recorder._pick_bitrate` over the caller's raw JSON value and over the float a child's `--bitrate` makes of what [`child_bitrate`] handed it.
    /// The script the recording was made with (provenance: it needs the retired frozen tree and is never run).
    #[allow(dead_code)]
    const PICK: &str = r#"
import json, sys
from iris import recorder
raw = json.loads(sys.argv[1])
child = float(sys.argv[2])
def pick(v):
    adjusted = []
    value = recorder._pick_bitrate(v, adjusted)
    return {"value": value, "notes": adjusted}
sys.stdout.write(json.dumps({"frozen": pick(raw), "child": pick(child)}))
"#;

    #[test]
    fn a_child_is_handed_the_bitrate_the_frozen_server_would_film_at_and_the_note_it_prints_is_put_back() {
        let big = "9".repeat(400);
        let shapes: Vec<String> = [
            r#""6000000""#, r#""6e6""#, r#""fast""#, "true", "false", "[1, 2]", r#"{"a": 1}"#, "NaN", "Infinity", "-Infinity", "1e999", "-1e999", "3000000", "999999999", "3000000.5", "1", "-5", "0", "2500000",
            "16000000", "16000001", "100000",
        ]
        .iter()
        .map(|s| (*s).to_string())
        .chain([big.clone(), format!("-{big}"), "9007199254740993".to_string(), "123456789012345678901".to_string()])
        .collect();
        for text in &shapes {
            let raw = iris_state::json::loads(text.as_bytes()).unwrap_or_else(|e| panic!("{text}: {e:?}"));
            let (arg, put_back) = child_bitrate(&raw);
            let out = recorded_pick(&format!("{text}\n{arg}"));
            let doc = iris_state::json::loads(out.trim().as_bytes()).expect("JSON");
            let notes_of = |who: &str| -> Vec<String> {
                match doc.get(who).and_then(|d| d.get("notes")) {
                    Some(Value::List(v)) => v.iter().filter_map(|n| n.as_str().map(str::to_string)).collect(),
                    other => panic!("{text}: no notes for {who}: {other:?}"),
                }
            };
            let (frozen, child) = (notes_of("frozen"), notes_of("child"));
            // the take is filmed at the bitrate the frozen server films at: the same value, or none
            assert_eq!(doc.get("frozen").and_then(|d| d.get("value")), doc.get("child").and_then(|d| d.get("value")), "the bitrate a child films at, for {text}");
            // and the note is the frozen server's after the put-back
            let expect = match (child.first(), frozen.first()) {
                (Some(c), Some(f)) if c != f => Some((c.clone(), f.clone())),
                _ => None,
            };
            assert_eq!(put_back, expect, "the note put back for {text}");
            assert_eq!(child.is_empty(), frozen.is_empty(), "a note on one side only for {text}");
            // what the Rust says the frozen server prints is what the frozen server prints
            if let Some((_, said)) = &put_back {
                assert_eq!(Some(said), frozen.first(), "{text}");
            }
        }
    }

    #[test]
    fn a_text_bitrate_is_never_a_number_to_a_child_and_only_its_note_is_put_back() {
        let (arg, put_back) = child_bitrate(&Value::Str("6000000".to_string()));
        assert_eq!(arg, "nan", "a numeric text must not reach a float parser as a number");
        assert_eq!(put_back, Some(("bitrate nan is not a finite number, using the recorder's default".to_string(), "bitrate '6000000' is not a finite number, using the recorder's default".to_string())));
        let mut answer = Value::dict(vec![("adjusted".into(), Value::List(vec![Value::Str("a note of the caller's header".into()), Value::Str(put_back.as_ref().unwrap().0.clone())])), ("state".into(), s("recorded"))]);
        let (child, frozen) = put_back.unwrap();
        put_back_note(&mut answer, &child, &frozen);
        assert_eq!(answer.get("adjusted"), Some(&Value::List(vec![Value::Str("a note of the caller's header".into()), Value::Str(frozen)])));
        assert_eq!(answer.get("state").and_then(Value::as_str), Some("recorded"));
    }
}
