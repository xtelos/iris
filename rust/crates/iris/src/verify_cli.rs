//! `iris verify REPO ROUTE` (P8-32, slice C): a port of `cmd_verify` in the frozen `iris/cli.py` over the one-shot driver `shoot` already uses
//! ([`crate::shoot::execute`]), so the browser, the settle watch, the checks and the judge are the same code and a profile only changes what the run is
//! ASKED: its `settle` budget, its readiness condition, which routes are bounced, which requests may be absent (`optional_requests`), whether the app is wide
//! by design, whether a moved path refuses the verdict (`stay`), and which opt-in arms it declares (`recur`, `contrast`, `a11y`).
//!
//! **The profile.** A valid `profiles/<name>.json` replaces the shipped profile of its name WHOLE; a refused file is skipped and the shipped profile answers
//! with `profile_source: local-invalid-fell-back` (a `pass` in such a run is never a pass: [`crate::profile_run`]); `<remote>@<sandbox>` is a sandbox copy of
//! a shipped REMOTE profile, resolved from `sandboxes.json` or refused `refused:sandbox` and NEVER degraded to the shipped profile it was derived from.
//!
//! **The order is the Python's, and it is a security property:** the profile, then the browser, then the target policy, then the per-call allowlist, all
//! before a dev server is started or a browser is built, so a refusal costs nothing and leaves nothing behind.
//!
//! **The dev server.** A LOCAL profile that says how to start (`start`) and has nothing listening is started through [`iris_ritual::servers::start`] and torn down
//! through `stop` when the run ends, whatever the verdict; a server that was already up is left alone (a systemd unit, or one a human raised with
//! `iris serve`). A remote profile never reaches `servers`: iris can look at a remote app and will not manage one (I-13). A server iris started and cannot account
//! for afterwards (`survivors`, `port-still-held`) is `leaked-server` and outranks the verdict, because nobody knows which server answered the capture.
//!
//! **The sign-in (P8-39).** A profile that signs in (and every `<remote>@<sandbox>` copy of it) carries its login (the recorded flow's NAME, the credential KEY and the route the
//! form is on, `profiles.py`'s `Login`), and the run replays it before anything is judged ([`iris_ritual::oneshot::LoginAsk`]). A guarded format 2 profile FILE may carry a `login` of the
//! same shape (names only, `localprofiles`) and signs in through the same door; a format 1 file has none. `--after FLOW` replays a recorded flow to open a state before the capture. Every refusal of a name keeps the
//! Python's state and exit (the wording differs only in how it names the remote host): the hostile and undeclared sandbox names are answered by [`crate::serve::sandbox_refusal`] before any browser.

use iris_browser::discover::Mode;
use iris_ritual::oneshot::{self, Request, World};
use iris_ritual::ready;
use iris_ritual::servers::{self, Ctx, DevProfile, RealClock, START_TIMEOUT};
use iris_script::sandboxes::{self, Resolved, Sandbox};
use iris_session::listing::shipped_row;
use iris_session::localprofiles::{self, Profile, Table};
use iris_session::policy;
use iris_session::shipped;
use iris_state::dirs::{self, Platform, ProcessEnv};
use iris_verdict::Value;

use crate::argparse::Parsed;
use crate::profile_run;
use crate::route::Answer;

/// A profile as a verify reads it, from whichever declaration answered.
pub(crate) struct Prof {
    pub(crate) decl: Profile,
    pub(crate) scheme: String,
    /// The shell command that brings the dev server up (`profile.start`): a shipped profile's, or a guarded format 2 profile file's.
    pub(crate) start: Option<String>,
    /// The sandbox this profile is a copy for.
    pub(crate) pin: Option<Sandbox>,
    /// How to sign in (`profile.login`): a shipped profile's declaration or a guarded format 2 profile file's, inherited by a sandbox copy. `None` for every other profile.
    login: Option<ProfLogin>,
}

/// `profiles.Login(flow=, cred=, route=)`: the NAME of the recorded flow, the credential KEY (never a value) and the route the sign-in form is on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProfLogin {
    flow: String,
    cred: String,
    route: String,
}

impl Prof {
    /// A shipped profile, from the ONE table (`iris_session::listing::SHIPPED_ROWS`, empty: iris ships none): every field the frozen Python's `Profile` carries that is not the constructor's default, so
    /// a reader cannot drop one (`states` once was: a `prove --state` of a declared state said `known: none`). `tests/shipped_table.rs` compares the whole row, and this
    /// conversion, with `profiles._PROFILES` field by field.
    pub(crate) fn shipped(name: &str) -> Option<Prof> {
        let row = shipped_row(name)?;
        let decl = Profile {
            name: row.name.to_string(),
            port: i64::from(row.port),
            host: row.host.to_string(),
            allow_hosts: row.allow_hosts.iter().map(|h| (*h).to_string()).collect(),
            routes: row.routes.iter().map(|r| (*r).to_string()).collect(),
            canvas_routes: row.canvas_routes.iter().map(|r| (*r).to_string()).collect(),
            settle: row.settle,
            ready_timeout: row.ready_timeout,
            optional_requests: row.optional_requests.iter().map(|p| (*p).to_string()).collect(),
            states: row.states.iter().map(|st| (st.name.to_string(), st.route.to_string(), st.flow.to_string())).collect(),
            ..Profile::default()
        };
        let login = row.login.map(|l| ProfLogin { flow: l.flow.to_string(), cred: l.cred.to_string(), route: l.route.to_string() });
        Some(Prof { decl, scheme: row.scheme.to_string(), start: row.start.map(str::to_string), pin: None, login })
    }

    /// A profile FILE: `http` on `localhost` with no `start` and no login unless the file is format 2 and says otherwise (its powers, which the guard let through).
    pub(crate) fn local(p: &Profile) -> Prof {
        Prof { decl: p.clone(), scheme: p.scheme_or_http().to_string(), start: p.start.clone(), pin: None, login: p.login.as_ref().map(|l| ProfLogin { flow: l.flow.clone(), cred: l.cred.clone(), route: l.route.clone() }) }
    }

    /// The profile a name resolves to as a BASE: a valid profile file of that name, else the shipped profile (`profiles.get`'s order).
    fn named(name: &str, table: &Table) -> Option<Prof> {
        table.profiles.get(name).map(Prof::local).or_else(|| Prof::shipped(name))
    }

    /// A sandbox copy of the remote profile `sbx.base` (shipped, or a guarded profile file) served from the sandbox's port (`Profile._for_sandbox`): the hostname is KEPT
    /// (the app and its data expect it, and the certificate names it), every other field is the base's.
    fn sandbox(sbx: Sandbox, table: &Table) -> Option<Prof> {
        let mut base = Prof::named(&sbx.base, table)?;
        base.decl.name = format!("{}@{}", sbx.base, sbx.name);
        base.decl.port = sbx.port;
        base.pin = Some(sbx);
        Some(base)
    }

    /// `profiles.url_for(profile, route)`: the port is always emitted, including the scheme's default.
    pub(crate) fn url_for(&self, route: &str) -> String {
        let path = if route.starts_with('/') { route.to_string() } else { format!("/{route}") };
        format!("{}://{}:{}{path}", self.scheme, self.decl.host, self.decl.port)
    }

    /// The run's sign-in: the login's flow and credential key, and `profiles.url_for(prof, login.route)` (this profile's own port, so a sandbox copy signs in at the sandbox).
    pub(crate) fn login_ask(&self) -> Option<iris_ritual::oneshot::LoginAsk> {
        self.login.as_ref().map(|l| iris_ritual::oneshot::LoginAsk { login: iris_ritual::signin::Login { flow: l.flow.clone(), cred: l.cred.clone() }, url: Some(self.url_for(&l.route)) })
    }

    /// `profiles.is_remote(profile)`: served from somewhere iris cannot signal a process on.
    pub(crate) fn is_remote(&self) -> bool {
        shipped::is_remote_host(&self.decl.host)
    }
}

/// `profiles.get(repo)` as `session open --login` reads it: the profile's login and its measured settle budget, or `None` when the name is unknown or declares no login.
pub(crate) fn login_plan(repo: &str, table: &Table, sandboxes_file: &str) -> Option<(iris_ritual::oneshot::LoginAsk, f64)> {
    match lookup(repo, table, sandboxes_file) {
        Lookup::Found(p) => p.login_ask().map(|ask| (ask, p.decl.settle)),
        _ => None,
    }
}

/// What resolving the repo comes to, from files only (nothing dialled, started or written).
pub(crate) enum Lookup {
    Found(Box<Prof>),
    /// `cli.main` printed it outside the run: the payload with no `profile_source`.
    SandboxRefused(String),
    Unknown,
}

pub(crate) fn lookup(repo: &str, table: &Table, sandboxes_file: &str) -> Lookup {
    if repo.contains('@') {
        return match sandboxes::resolve(repo, sandboxes_file) {
            Err(e) => Lookup::SandboxRefused(e.0),
            Ok(Resolved::NotASandbox) => Lookup::Unknown,
            Ok(Resolved::Found(sbx)) => Prof::sandbox(sbx, table).map_or(Lookup::Unknown, |p| Lookup::Found(Box::new(p))),
        };
    }
    if let Some(local) = table.profiles.get(repo) {
        return Lookup::Found(Box::new(Prof::local(local)));
    }
    Prof::shipped(repo).map_or(Lookup::Unknown, |p| Lookup::Found(Box::new(p)))
}

/// Decide who answers `iris verify REPO ROUTE`: Rust, for every name and every flag (P8-39 made the sign-in and `--after` native, P8-48c the last two flags).
#[must_use]
pub fn decide(parsed: &Parsed, discovery: Mode) -> Answer {
    decide_with(parsed, discovery, &|| dirs::config_dir(Platform::current(), &ProcessEnv).map_err(|_| ()))
}

/// [`decide`] with the configuration location as a parameter: every file a verify reads (`profiles/`, `sandboxes.json`) lies under it, so a test that hands a
/// location which panics proves that a decision for the Python opens none.
fn decide_with(parsed: &Parsed, discovery: Mode, config_dir: &dyn Fn() -> Result<String, ()>) -> Answer {
    let (Some(repo), Some(route)) = (parsed.value("repo"), parsed.value("route")) else { return crate::route::parse_left_none(parsed.path, "repo or route") };
    let Ok(config) = config_dir() else { return no_config() };
    let table = localprofiles::read(&iris_os::path::separated(&config, "profiles"));
    let found = lookup(repo, &table, &iris_os::path::separated(&config, "sandboxes.json"));
    // `cli.main` reaps expired sessions on the way past, after the parse and before the verb
    crate::verbs::reap();
    run(parsed, repo, route, found, &table, discovery)
}

/// Where a flow's NAME resolves (`paths.flow_path`): the config directory's `flows/`, then the checkout's. `None` for the checkout when this binary found none above itself.
pub(crate) fn flow_roots(env: &ProcessEnv) -> iris_script::flow::FlowRoots {
    let config = dirs::config_dir(Platform::current(), env).unwrap_or_default();
    iris_script::flow::FlowRoots { config: iris_os::path::separated(&config, "flows"), checkout: crate::doctor::checkout().map(|c| c.join("flows").to_string_lossy().into_owned()) }
}

fn no_config() -> Answer {
    Answer { stdout: String::new(), stderr: "iris: no configuration location\n".to_string(), code: 1 }
}

/// `cli._emit(obj)` for a verb that resolved a profile: `profile_source` is stamped and a `pass` over a profile iris did not honour is demoted, at the print boundary.
/// Returns the text and whether it was demoted (the exit code follows).
fn emit(mut result: Value, repo: &str, table: &Table, as_json: bool, keyboard: bool) -> Answer {
    profile_run::stamp(&mut result, repo, table);
    let demoted = profile_run::demote_fallback(&mut result, repo, table);
    // `_keyboard_floor` follows `_provenance` at the print boundary: a verdict of a run that asked for `--keyboard` and took no walk still carries the key
    let result = iris_ritual::keyboard::keyboard_floor(result, keyboard);
    let is_pass = result.get("verdict").and_then(Value::as_str) == Some("pass");
    Answer { stdout: crate::doctor::render_flat(result, as_json), stderr: String::new(), code: i32::from(!is_pass || demoted) }
}

/// The dev server a verify started, and what stops it (`cmd_verify`'s `finally: if started_here: stop_res = servers.stop(args.repo)`).
///
/// [`StartedServer::stop`] is the normal end. The same stop is the interrupt's job (registered BEFORE the start, so it is the last to run and the browser it
/// was started for is gone first), and the drop's, for a panic that unwinds out of the capture. The job and the stop never run at the same time: both take
/// `gate`, so an interrupt that lands while the stop is running WAITS for it. The stop is the one that holds the pin on the leader and sends the SIGKILL to a
/// server that ignored its SIGTERM; a second stop beside it finds the record already dropped, answers `not-recorded` and lets the process end with the
/// server still running (measured: the leader dies on SIGTERM, its stubborn child keeps the group alive, and only the first stop's pin reaches it).
pub(crate) struct StartedServer {
    repo: String,
    /// Set once `servers::start` answered `started`; the interrupt's job reads it and never clears it.
    started: std::sync::Arc<std::sync::atomic::AtomicBool>,
    gate: std::sync::Arc<std::sync::Mutex<()>>,
    /// The normal path has run the stop (a drop must not run it again).
    done: bool,
    _cleanup: iris_proc::interrupt::Cleanup,
}

fn stop_now(repo: &str) -> Value {
    let ctx = Ctx { env: &iris_state::dirs::ProcessEnv, clock: &RealClock };
    servers::stop(&ctx, repo, false)
}

impl StartedServer {
    pub(crate) fn new(repo: &str) -> StartedServer {
        let started = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let gate = std::sync::Arc::new(std::sync::Mutex::new(()));
        let (job_started, job_gate, job_repo) = (started.clone(), gate.clone(), repo.to_string());
        let cleanup = iris_proc::interrupt::register(move || {
            let _held = job_gate.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if job_started.load(std::sync::atomic::Ordering::SeqCst) {
                let _ = stop_now(&job_repo);
            }
        });
        StartedServer { repo: repo.to_string(), started, gate, done: false, _cleanup: cleanup }
    }

    pub(crate) fn started(&mut self) {
        self.started.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Stop the server this verify started, once. `None` when it started none.
    pub(crate) fn stop(&mut self) -> Option<Value> {
        if self.done || !self.started.load(std::sync::atomic::Ordering::SeqCst) {
            return None;
        }
        self.done = true;
        let _held = self.gate.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        Some(stop_now(&self.repo))
    }
}

impl Drop for StartedServer {
    fn drop(&mut self) {
        // a panic unwinding out of the capture: the server this run started is still stopped, as the Python's `finally` stops it
        let _ = self.stop();
    }
}

/// `cmd_verify`'s `_server_leak(serve_res, stop_res)`: the worst server outcome among these (a server iris started and could not account for), or `None`.
///
/// `still-running` and `signal-unavailable` are stop states only the Rust names (the process outlived the SIGKILL wait, or could not be signalled), and each
/// keeps its record: they are checked BEFORE the listener check, so no `survivors` is read. The Python's stop answers `killed` for the same server and then
/// reads the port, and says `leaked-server` when the port is held; it cannot see a process that is not holding it. A server iris started and could not end is
/// a leak whichever way it is found, so these two never pass (P8-32 round 2, review 6).
const NOT_STOPPED: &[&str] = &["still-running", "signal-unavailable"];

pub(crate) fn server_leak(results: &[&Value]) -> Option<(&'static str, String)> {
    for res in results {
        if !matches!(res, Value::Dict(_)) {
            continue;
        }
        let survivors = matches!(res.get("survivors"), Some(Value::List(l)) if !l.is_empty());
        let state = res.get("state").and_then(Value::as_str);
        if survivors || state == Some("port-still-held") || state.is_some_and(|s| NOT_STOPPED.contains(&s)) {
            let why = res.get("reason").filter(|r| matches!(r, Value::Str(s) if !s.is_empty())).or_else(|| res.get("state")).map(iris_script::pyrepr::str_of).unwrap_or_default();
            return Some(("leaked-server", format!("iris started this repo's dev server and could not account for it afterwards: {why}")));
        }
    }
    None
}

/// `_with_server_leak(res, leak)`: put a server leak on its own axis and let it outrank the verdict. The verdict's own answer is kept (`judged`): two independent
/// things happened and both get said. A capture judged against a server iris cannot account for is not a pass.
fn with_server_leak(mut res: Value, leak: Option<(&'static str, String)>) -> Value {
    let Some((state, reason)) = leak else { return res };
    let judged = res.get("verdict").and_then(Value::as_str).unwrap_or("").to_string();
    let was = res.get("reason").map(iris_script::pyrepr::str_of).unwrap_or_default();
    iris_ritual::result::set(&mut res, "server_teardown", Value::Str(state.to_string()));
    iris_ritual::result::set(&mut res, "judged", Value::Str(judged.clone()));
    iris_ritual::result::set(&mut res, "verdict", Value::Str(state.to_string()));
    iris_ritual::result::set(&mut res, "arm", iris_verdict::arms::Arm::of_word(state).to_value());
    iris_ritual::result::set(&mut res, "reason", Value::Str(format!("{reason}. The capture itself was {}: {was}", iris_verdict::pystr::str_repr(&judged))));
    res
}

/// The server axis of a verify's result: a leak outranks the verdict ([`with_server_leak`], unchanged), and otherwise a teardown whose port check could not run is
/// SAID beside the verdict and never moves it. The owner ruled (2026-12-18) that a verify whose own server could not be checked afterwards keeps the capture's verdict:
/// `server_teardown: "unchecked"` and `server_teardown_reason` are the whole of what it adds (a `leaked-server` there would be a verdict change the owner did not ask for).
fn with_server_axis(res: Value, results: &[&Value]) -> Value {
    if let Some(leak) = server_leak(results) {
        return with_server_leak(res, Some(leak));
    }
    with_server_unchecked(res, results)
}

/// `port_check` is on a stop (or start) answer only when the listener check could not say the port was clear: `unavailable` (`lsof` could not be read) or
/// `held-unseen` (it named nobody and the kernel lists a listener it may not look at). Either way "the server is gone and the port is clear" is not something iris read.
fn with_server_unchecked(mut res: Value, results: &[&Value]) -> Value {
    let Some(unchecked) = results.iter().find(|r| matches!(r, Value::Dict(_)) && r.get("port_check").is_some_and(|c| matches!(c, Value::Str(s) if !s.is_empty()))) else { return res };
    let why = unchecked.get("reason").map(iris_script::pyrepr::str_of).unwrap_or_default();
    iris_ritual::result::set(&mut res, "server_teardown", Value::Str("unchecked".to_string()));
    iris_ritual::result::set(&mut res, "server_teardown_reason", Value::Str(format!("iris started this repo's dev server and stopped it, but could not check the port afterwards, so the capture was judged without knowing that nothing still holds it: {why}")));
    res
}

/// The height every width of a `verify --widths` runs at (`_across_widths(..., widths, 800)`).
const VERIFY_HEIGHT: i64 = 800;

fn run(parsed: &Parsed, repo: &str, route: &str, found: Lookup, table: &Table, discovery: Mode) -> Answer {
    let as_json = parsed.flags.contains(&"--json");
    if let Some(app) = table.apps.get(repo) {
        return run_app(parsed, repo, route, app, table, discovery);
    }
    let prof = match found {
        Lookup::SandboxRefused(message) => return crate::serve::sandbox_refusal(&message, as_json),
        Lookup::Unknown => {
            let reason = crate::verbs::unknown_reason(repo, table);
            let v = iris_ritual::result::unverified(&iris_ritual::result::Unverified { arm: Some("refused:no-profile"), ..iris_ritual::result::Unverified::new("", &reason, true) });
            return emit(v, repo, table, as_json, parsed.flags.contains(&"--keyboard"));
        }
        Lookup::Found(p) => *p,
    };
    let env = ProcessEnv;
    let url = prof.url_for(route);
    // `settle = prof.settle if args.settle is None else args.settle`: `--settle 0` is a real request ("do not watch"), so the test is `is None`, never truthiness
    let flag_settle = parsed.value("--settle").and_then(iris_verdict::pystr::float_from_str);
    let flag = |f: &str| parsed.flags.contains(&f);
    let request = Request {
        url: url.clone(),
        allow_hosts: flag("--allow-host").then(|| parsed.all("--allow-host")),
        allow_internal_hosts: flag("--allow-internal-hosts"),
        // a verify never takes `--allow-all-hosts`, and no profile field can set it: a profiled app can never have its isolation turned off one app at a time
        allow_all_hosts: false,
        dpr: parsed.value("--dpr").and_then(crate::types::py_int).map_or(1, |n| u32::try_from(n).unwrap_or(1)),
        // `_device_of` refuses a device beside a ratio other than 1, whatever the launch could use (`getattr(args, "dpr", 1) != 1`)
        dpr_raw: Some(parsed.value("--dpr").and_then(crate::types::py_int).unwrap_or(1)),
        // P8-48c: the two size flags. A verify has no `--window`, so a device and the widths are the only things that move the window
        device: parsed.value("--device").map(str::to_string),
        widths: parsed.value("--widths").map(str::to_string),
        settle: Some(flag_settle.unwrap_or(prof.decl.settle)),
        bounce: prof.decl.canvas_routes.iter().any(|r| r == route),
        film_seconds: parsed.value("--film").filter(|p| !p.is_empty()).map(|_| parsed.value("--film-seconds").and_then(iris_verdict::pystr::float_from_str).unwrap_or(iris_ritual::filmstrip::DEFAULT_SECONDS)),
        // the profile's own declaration, unless this run says otherwise: a MEASURED claim about an app belongs in a reviewed field, and the flag is there for measuring
        recurrence: prof.decl.recur || flag("--recurrence"),
        judge: Some(crate::side_cli::judge_for(prof.decl.contrast || flag("--contrast"), prof.decl.a11y || flag("--a11y"))),
        stay: prof.decl.stay || flag("--stay"),
        optional_requests: prof.decl.optional_requests.clone(),
        wide_by_design: prof.decl.scrolls_horizontally,
        named_profile: (!repo.contains('@')).then(|| repo.to_string()),
        keyboard: flag("--keyboard"),
        login: prof.login_ask(),
        after: parsed.value("--after").filter(|f| !f.is_empty()).map(str::to_string),
        flow_roots: Some(flow_roots(&env)),
        ..Request::default()
    };
    // THE PROFILE'S READINESS CONDITION for this route, declared and never a per-run flag on `verify`
    let declared = prof.decl.ready_for(route).and_then(|spec| ready::spec_of_declared(&spec)).map(|spec| (spec, Some(prof.decl.ready_timeout)));
    let world = World {
        env: &env,
        chrome_override: std::env::var_os(iris_browser::discover::IRIS_CHROME_ENV),
        platform: Platform::current(),
        target: iris_browser::pin::Target::current(),
        discovery,
        scheme_env: std::env::var_os(policy::ENV).map(|v| v.to_string_lossy().into_owned()),
    };
    // EVERY REFUSAL THAT COMES BEFORE A BROWSER, and before a dev server is started: the refusal is the answer, once
    let prepared = match oneshot::prepare_verify(&request, &world, prof.pin.clone(), declared) {
        Ok(p) => p,
        Err(refusal) => return emit(refusal, repo, table, as_json, flag("--keyboard")),
    };
    // Auto-start ONLY if the profile is LOCAL, AND says how, AND nothing is already listening; and tear down ONLY what iris itself started. An already-up server is
    // left alone. The remote test is first and is not redundant with `servers::start`'s own: this expression is what sets `started_here`, and `started_here` is the
    // only thing that reaches `stop` from a verify, so a remote profile's route to the pid teardown path is cut here rather than merely refused one frame deeper.
    //
    // THE OPERATOR'S INTERRUPT (P8-32 round 2, review 1): the Python stops the server in a `finally` around the capture, so a ctrl-C mid-capture ends the
    // browser, removes its profile directory, stops the server, forgets its record and ends the process by the signal. `scope` and `server` are that
    // `finally`: the cleanups run latest first (browser, profile directory, server), and a panic out of the capture stops the server through `server`'s drop.
    let scope = iris_proc::interrupt::Scope::install().ok();
    let mut server = StartedServer::new(repo);
    let mut serve_res: Option<Value> = None;
    if !prof.is_remote() && prof.start.is_some() && !iris_ritual::preflight::check(&url, iris_ritual::preflight::TIMEOUT).is_ok_and(|p| p.ok) {
        let dev = DevProfile { name: prof.decl.name.clone(), port: prof.decl.port, host: prof.decl.host.clone(), scheme: prof.scheme.clone(), start: prof.start.clone() };
        let ctx = Ctx { env: &env, clock: &RealClock };
        let res = servers::start(&ctx, &dev, START_TIMEOUT);
        if res.get("state").and_then(Value::as_str) == Some("started") {
            server.started();
        }
        serve_res = Some(res);
    }
    // `--widths`: the server above is started ONCE and stopped ONCE, whatever the widths (`cmd_verify`'s one `try/finally`), and each width is one whole `_repeat` at (width, 800): a verify has no
    // `--window`, so the height is always 800 (a shoot's is its window's). One width behaves exactly as no flag (`--widths 1280` is byte-identical to none but for the breakdown it adds).
    let won = match &prepared.widths {
        Some(widths) => crate::shoot::across_widths(widths, VERIFY_HEIGHT, &mut |w| crate::shoot::execute(parsed, &request, &prepared.at_window((w, VERIFY_HEIGHT)), discovery, &env, "")),
        None => crate::shoot::execute(parsed, &request, &prepared, discovery, &env, ""),
    };
    // `servers.stop(args.repo)` of the frozen Python signals the recorded group and sweeps nothing: a worker that left it is REPORTED (`survivors`), not collected
    let stop_res: Option<Value> = server.stop();
    drop(server);
    drop(scope);
    // `_finish(profiles.stamp(_with_server_leak(res, leak), repo), ...)`: the source is stamped BEFORE the capture is written, so its key comes before `out`
    let mut won = won;
    won.result = with_server_axis(won.result, &[serve_res.as_ref().unwrap_or(&Value::Null), stop_res.as_ref().unwrap_or(&Value::Null)]);
    profile_run::stamp(&mut won.result, repo, table);
    let result = crate::shoot::finish_run(won, parsed, &env);
    emit(result, repo, table, as_json, flag("--keyboard"))
}

/// The flags an app's one look takes. Every other flag of `verify` is refused by name: each needs a second load, a tab iris makes, a press in the app (a debug
/// press counts as the person's own) or a size nobody measured an app at.
const APP_FLAGS: &[&str] = &["--settle", "--out", "--outside-root", "--stay", "--allow-host", "--allow-internal-hosts", "--json"];
const VERIFY_FLAGS: &[&str] = &[
    "--dpr", "--device", "--out", "--outside-root", "--settle", "--repeat", "--film", "--film-seconds", "--recurrence", "--widths", "--contrast", "--a11y", "--keyboard", "--stay",
    "--after", "--allow-host", "--allow-internal-hosts", "--json",
];

/// `verify NAME ROUTE` of an APP profile: the refusals, then one launch.
fn run_app(parsed: &Parsed, repo: &str, route: &str, app: &Profile, table: &Table, discovery: Mode) -> Answer {
    let as_json = parsed.flags.contains(&"--json");
    let spec = app.app.clone().expect("the apps of a table have the power");
    let url = oneshot::url_in(&spec.origin, route);
    let refuse = |arm: &str, reason: String| {
        let v = iris_ritual::result::unverified(&iris_ritual::result::Unverified { arm: Some(arm), ..iris_ritual::result::Unverified::new(&url, &reason, true) });
        emit(v, repo, table, as_json, false)
    };
    let asked: Vec<&str> = VERIFY_FLAGS.iter().copied().filter(|f| !APP_FLAGS.contains(f) && (parsed.value(f).is_some() || parsed.flags.contains(f))).collect();
    if !asked.is_empty() {
        return refuse("refused:use", format!("refused:use: {} is not available for an app profile yet, so nothing was launched (it takes {})", asked.join(", "), APP_FLAGS.join(", ")));
    }
    let Some(ready) = app.ready_for(route).and_then(|spec| ready::spec_of_declared(&spec)) else {
        return refuse("refused:use", format!("refused:use: {repo} declares no readiness condition for the route {route}, and without one the app's start-up screen would be judged as the app"));
    };
    let env = ProcessEnv;
    let leftover: iris_ritual::instance::Leftover = Default::default();
    let request = Request {
        url: url.clone(),
        allow_hosts: parsed.flags.contains(&"--allow-host").then(|| parsed.all("--allow-host")),
        allow_internal_hosts: parsed.flags.contains(&"--allow-internal-hosts"),
        dpr: 1,
        settle: Some(parsed.value("--settle").and_then(iris_verdict::pystr::float_from_str).unwrap_or(app.settle)),
        judge: Some(crate::side_cli::judge_for(false, false)),
        stay: app.stay || parsed.flags.contains(&"--stay"),
        optional_requests: app.optional_requests.clone(),
        wide_by_design: app.scrolls_horizontally,
        named_profile: Some(repo.to_string()),
        ..Request::default()
    };
    let run = oneshot::AppRun { spec, budget: app.ready_timeout, leftover: leftover.clone() };
    let prepared = match oneshot::prepare_app(&request, run, (ready, Some(app.ready_timeout))) {
        Ok(p) => p,
        Err(refusal) => return emit(refusal, repo, table, as_json, false),
    };
    let scope = iris_proc::interrupt::Scope::install_with_termination().ok();
    let mut won = crate::shoot::execute(parsed, &request, &prepared, discovery, &env, &url);
    drop(scope);
    if won.result.get("arm").and_then(Value::as_str) == Some("refused:target") {
        won.png = None;
    }
    let leak = leftover.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take();
    won.result = with_server_leak(won.result, leak.map(|why| ("leaked-server", why)));
    profile_run::stamp(&mut won.result, repo, table);
    let result = crate::shoot::finish_run(won, parsed, &env);
    emit(result, repo, table, as_json, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_url_a_profile_builds_always_carries_its_port_and_a_hash_route_its_slash() {
        let t = files();
        let p = found("demo", &t);
        assert_eq!(p.url_for("#diagram/overview"), "http://localhost:5173/#diagram/overview");
        assert_eq!(p.url_for("/a?b=1"), "http://localhost:5173/a?b=1");
        let remote = found("remote-demo", &t);
        assert_eq!(remote.url_for("/app/"), "https://remote-demo.example.test:443/app/", "the default port is never suppressed");
    }

    /// A table of profile FILES as `localprofiles::read` hands them over: a local one that starts a server and a remote one that signs in.
    fn files() -> Table {
        let demo = Profile { name: "demo".into(), port: 5173, host: "localhost".into(), scheme: "http".into(), routes: vec!["/".into()], start: Some("npx vite --port 5173 --strictPort".into()), powers: vec!["start"], ..Profile::default() };
        let remote = Profile {
            name: "remote-demo".into(),
            port: 443,
            host: "remote-demo.example.test".into(),
            scheme: "https".into(),
            routes: vec!["/app/".into()],
            remote: true,
            login: Some(iris_session::localprofiles::Login { route: "/app/".into(), flow: "remote-demo-login.json".into(), cred: "remote-demo-dev".into() }),
            powers: vec!["host", "login"],
            ..Profile::default()
        };
        Table { dir: String::new(), state: "ok", note: None, profiles: [demo, remote].into_iter().map(|p| (p.name.clone(), p)).collect(), apps: Default::default(), invalid: Vec::new(), powered: Vec::new(), listing_cut: false }
    }

    fn no_files() -> Table {
        Table { dir: String::new(), state: "absent", note: None, profiles: Default::default(), apps: Default::default(), invalid: Vec::new(), powered: Vec::new(), listing_cut: false }
    }

    fn found(repo: &str, table: &Table) -> Prof {
        match lookup(repo, table, "/nonexistent/sandboxes.json") {
            Lookup::Found(p) => *p,
            _ => panic!("{repo} did not resolve"),
        }
    }

    #[test]
    fn a_file_profile_starts_a_server_by_its_start_and_one_with_none_starts_nothing() {
        let t = files();
        let p = found("demo", &t);
        assert_eq!((p.start.as_deref(), p.is_remote(), p.login_ask().is_none(), p.scheme.as_str()), (Some("npx vite --port 5173 --strictPort"), false, true, "http"));
        // and a file that names no `start` starts nothing
        assert_eq!(found("plain", &{
            let mut t = files();
            t.profiles.insert("plain".into(), Profile { name: "plain".into(), port: 3999, host: "localhost".into(), ..Profile::default() });
            t
        })
        .start, None);
    }

    #[test]
    fn a_remote_file_profile_is_remote_never_starts_and_signs_in_through_the_same_door_a_login_does() {
        let t = files();
        let p = found("remote-demo", &t);
        assert_eq!((p.is_remote(), p.start.is_none(), p.scheme.as_str()), (true, true, "https"));
        let ask = p.login_ask().expect("the file declares a login");
        assert_eq!((ask.login.flow.as_str(), ask.login.cred.as_str()), ("remote-demo-login.json", "remote-demo-dev"));
        assert_eq!(ask.url.as_deref(), Some("https://remote-demo.example.test:443/app/"), "the route is the file's, at the file's own port, as a shipped one's was");
        // `session open --login` asks the same lookup
        let (planned, settle) = login_plan("remote-demo", &t, "/nonexistent/sandboxes.json").expect("a login plan");
        assert_eq!((planned.login.flow.as_str(), planned.login.cred.as_str(), settle), ("remote-demo-login.json", "remote-demo-dev", 0.0));
        assert!(login_plan("demo", &t, "/nonexistent/sandboxes.json").is_none(), "a file with no login plans none");
    }

    #[test]
    fn a_sandbox_copy_of_a_remote_file_profile_signs_in_at_the_sandbox() {
        let t = files();
        let sbx = Sandbox {
            name: "p5".into(),
            base: "remote-demo".into(),
            base_host: "remote-demo.example.test".into(),
            base_scheme: "https".into(),
            port: 18443,
            connect: "127.0.0.1".into(),
            ca_file: "/x".into(),
            spki: "A".repeat(43) + "=",
        };
        let p = Prof::sandbox(sbx, &t).expect("the base resolves from the files");
        assert_eq!((p.decl.name.as_str(), p.is_remote(), p.start.is_none(), p.pin.is_some()), ("remote-demo@p5", true, true, true));
        assert_eq!(p.login_ask().unwrap().url.as_deref(), Some("https://remote-demo.example.test:18443/app/"), "a sandbox copy signs in at the sandbox, not at the real host");
    }

    #[test]
    fn iris_ships_no_profile_so_no_name_resolves_without_a_file() {
        for name in ["demo", "remote-demo", "no-such"] {
            assert!(Prof::shipped(name).is_none(), "{name}");
        }
        assert!(matches!(lookup("demo", &no_files(), "/nonexistent/sandboxes.json"), Lookup::Unknown));
    }

    fn parsed_verify(repo: &str) -> Parsed {
        crate::argparse::parse(&["verify".to_string(), repo.to_string(), "/app/".to_string(), "--json".to_string()])
    }

    #[test]
    fn a_name_that_signs_in_is_answered_here_and_a_local_file_never_signs_in() {
        // P8-39: the sign-in is native, so no spelling is the Python's. The decision still reads the configuration location (the run is native): here it is refused, so the front says so
        let refuse = || -> Result<String, ()> { Err(()) };
        for repo in ["remote-demo", "remote-demo@p5", "remote-demo@", "remote-demo@@", "remote-demo@../escape", "remote-demo@p5\u{1b}[31m\u{202e}evil\u{7}\nFORGED"] {
            let parsed = parsed_verify(repo);
            assert!(matches!(decide_with(&parsed, Mode::PythonParity, &refuse), Answer { code: 1, .. }), "{repo:?}");
        }
        // a local file with no `login` has no login of its own (a format 1 file cannot declare one)
        let local = Prof::local(&Profile { name: "demo".to_string(), ..Profile::default() });
        assert!(local.login.is_none() && local.login_ask().is_none());
    }

    #[test]
    fn a_server_iris_cannot_account_for_is_a_leak_that_outranks_the_verdict_and_keeps_it() {
        let started = Value::Dict(vec![("state".into(), Value::Str("start-timeout".into())), ("survivors".into(), Value::List(vec![Value::Int(7)])), ("reason".into(), Value::Str("it never answered".into()))]);
        let leak = server_leak(&[&started, &Value::Null]).expect("survivors are a leak");
        assert_eq!(leak.0, "leaked-server");
        assert!(leak.1.ends_with("could not account for it afterwards: it never answered"), "{}", leak.1);
        let res = Value::Dict(vec![("verdict".into(), Value::Str("pass".into())), ("arm".into(), Value::Null), ("reason".into(), Value::Str("rendered".into()))]);
        let out = with_server_leak(res, Some(leak));
        assert_eq!(out.get("verdict").and_then(Value::as_str), Some("leaked-server"));
        assert_eq!(out.get("judged").and_then(Value::as_str), Some("pass"));
        assert_eq!(out.get("server_teardown").and_then(Value::as_str), Some("leaked-server"));
        assert!(out.get("reason").and_then(Value::as_str).unwrap().ends_with(". The capture itself was 'pass': rendered"));
        let clean = Value::Dict(vec![("state".into(), Value::Str("started".into())), ("survivors".into(), Value::List(vec![]))]);
        assert!(server_leak(&[&clean, &Value::Dict(vec![("state".into(), Value::Str("terminated".into()))])]).is_none());
        assert!(server_leak(&[&Value::Dict(vec![("state".into(), Value::Str("port-still-held".into()))])]).is_some());
    }

    #[test]
    fn a_stop_that_left_the_server_running_or_could_not_signal_it_is_a_leak_and_never_a_pass() {
        // review 6: both are checked before the listener read, so no `survivors` comes with them
        for state in ["still-running", "signal-unavailable"] {
            let stop = Value::Dict(vec![("state".into(), Value::Str(state.into())), ("reason".into(), Value::Str(format!("teardown reported {state}")))]);
            let leak = server_leak(&[&Value::Null, &stop]).unwrap_or_else(|| panic!("{state} passed"));
            assert_eq!(leak.0, "leaked-server", "{state}");
            assert!(leak.1.ends_with(&format!("teardown reported {state}")), "{}", leak.1);
        }
        // the states that ARE a stop stay clean
        for state in ["terminated", "killed", "already-gone", "not-recorded"] {
            assert!(server_leak(&[&Value::Dict(vec![("state".into(), Value::Str(state.into()))])]).is_none(), "{state}");
        }
    }

    fn passing() -> Value {
        Value::Dict(vec![("verdict".into(), Value::Str("pass".into())), ("arm".into(), Value::Null), ("reason".into(), Value::Str("rendered".into()))])
    }

    fn stop_that(check: &str) -> Value {
        Value::Dict(vec![
            ("state".into(), Value::Str("terminated".into())),
            ("port_check".into(), Value::Str(check.into())),
            ("reason".into(), Value::Str("teardown reported terminated (port-check-unavailable: `lsof` could not be read, so whether anything still holds :43001 is not known)".into())),
        ])
    }

    #[test]
    fn a_teardown_whose_port_check_could_not_run_is_said_beside_the_verdict_and_never_moves_it() {
        // The owner's ruling (2026-12-18): `server_teardown: "unchecked"` and a sentence, the capture's verdict untouched (a leak would be a verdict change the owner did not ask for)
        for check in ["unavailable", "held-unseen"] {
            let stop = stop_that(check);
            let out = with_server_axis(passing(), &[&Value::Null, &stop]);
            assert_eq!(out.get("server_teardown").and_then(Value::as_str), Some("unchecked"), "{check}");
            assert_eq!(out.get("verdict").and_then(Value::as_str), Some("pass"), "{check}: the capture's own verdict moved");
            assert!(out.get("arm").is_some_and(|a| matches!(a, Value::Null)), "{check}: the arm moved");
            assert!(out.get("judged").is_none(), "{check}: `judged` belongs to an outranked verdict");
            assert_eq!(out.get("reason").and_then(Value::as_str), Some("rendered"), "{check}: the capture's own reason is not rewritten");
            let note = out.get("server_teardown_reason").and_then(Value::as_str).unwrap_or_default();
            assert!(note.contains("could not check the port") && note.contains("port-check-"), "{check}: {note}");
        }
        // a failing capture stays failing
        let failing = Value::Dict(vec![("verdict".into(), Value::Str("fail".into())), ("arm".into(), Value::Str("fail:blank".into())), ("reason".into(), Value::Str("blank".into()))]);
        let out = with_server_axis(failing, &[&Value::Null, &stop_that("unavailable")]);
        assert_eq!((out.get("verdict").and_then(Value::as_str), out.get("arm").and_then(Value::as_str)), (Some("fail"), Some("fail:blank")));
        assert_eq!(out.get("server_teardown").and_then(Value::as_str), Some("unchecked"));
        // THE CONTROLS: a stop whose port WAS read says nothing of a check, and a server never started has no axis
        let read = Value::Dict(vec![("state".into(), Value::Str("terminated".into())), ("reason".into(), Value::Str("teardown reported terminated".into()))]);
        let out = with_server_axis(passing(), &[&Value::Null, &read]);
        assert!(out.get("server_teardown").is_none() && out.get("server_teardown_reason").is_none(), "{out:?}");
        assert!(with_server_axis(passing(), &[&Value::Null, &Value::Null]).get("server_teardown").is_none());
    }

    #[test]
    fn a_real_leak_still_outranks_the_verdict_exactly_as_before_even_with_an_unchecked_port() {
        // survivors named beside a port that could not be read for another recorded port: the leak is the answer, and `unchecked` does not replace it
        let stop = Value::Dict(vec![
            ("state".into(), Value::Str("port-still-held".into())),
            ("survivors".into(), Value::List(vec![Value::Int(7)])),
            ("port_check".into(), Value::Str("unavailable".into())),
            ("reason".into(), Value::Str("still held".into())),
        ]);
        let out = with_server_axis(passing(), &[&Value::Null, &stop]);
        assert_eq!(out.get("verdict").and_then(Value::as_str), Some("leaked-server"));
        assert_eq!(out.get("server_teardown").and_then(Value::as_str), Some("leaked-server"));
        assert_eq!(out.get("judged").and_then(Value::as_str), Some("pass"));
        assert!(out.get("server_teardown_reason").is_none(), "{out:?}");
    }
}
