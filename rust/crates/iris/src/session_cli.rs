//! `iris session open|close|list` and the group usage of `session`, `media` and `tab` (P8-34): ports of `cmd_session_open`, `cmd_session_close` and
//! `cmd_session_list` in the frozen `iris/cli.py` over [`iris_ritual::sessions::Host`], the process's side of the registry.
//!
//! **What a session is from the CLI, and what that makes this row (T-25).** A session is real only inside the process that holds its browser's pipe, and each
//! CLI invocation is its own process. So `session open` PROBES (opens, reports `probed`, closes) unless `--hold` keeps the process in the foreground around a
//! real session, and no other CLI process can drive one: `observe`, `act`, `check`, `snap` and the rest answer `refused:not-live-here` for a session another
//! process holds, whoever wrote the record. What another process CAN do is list it (`session list`, `sessions`, `doctor`) and close it by record (`session close`,
//! `down --sessions`), by identity. So a Rust `session open --hold` beside Python verbs, or a Python one beside Rust verbs, loses nothing: the held session is
//! visible and closable to both, and drivable by neither (the MCP server holds the drivable ones, and it is the frozen Python until P8-40).
//!
//! **What stays on the Python, decided from argv alone (C-6).** (`--login` was here until P8-39.) A `--repo` that names a sandbox copy (`<remote>@<name>`), a
//! `--url` on the shared remote host's name. `--keep-tabs` and `--allow-downloads` (P8-37) and `--allow-uploads` (P8-38: the root is judged before any browser exists, so a bad one is a refusal here) are native: the opener turns on Chrome's target
//! discovery and the tab tracker, or makes the session's private `downloads/` directory and tells Chrome to save into it, BEFORE the first navigation, and a close discards what
//! Chrome was still writing.

use iris_browser::discover::{self, Mode};
use iris_browser::pin::Target;
use iris_ritual::oneshot::{self, World};
use iris_ritual::sessions::{self, Host, OpenRequest, SKIPPED_MAX};
use iris_session::localprofiles::{self, Table};
use iris_session::policy;
use iris_state::dirs::{self, Platform, ProcessEnv};
use iris_verdict::{pystr, Value};

use crate::argparse::Parsed;
use crate::profile_run;
use crate::route::Answer;

/// The flags the native `session open` honours end to end. `--login` joined at P8-39 (the sign-in is native); `--settle` only means something with it, and the Python reads it nowhere else.
pub const OPEN_FLAGS: &[&str] = &[
    "--json", "--url", "--repo", "--route", "--allow-scheme", "--ttl", "--dpr", "--window", "--device", "--allow-all-hosts", "--allow-host", "--allow-internal-hosts", "--hold", "--keep-open", "--settle",
    "--keep-tabs", "--allow-downloads", "--max-download-mb", "--allow-uploads", "--max-upload-mb", "--owner", "--login",
];

/// `cli._GONE`: teardown states that mean "nothing of it is running any more".
const GONE: [&str; 4] = ["terminated", "killed", "already-gone", "closed"];

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

fn pair(k: &str, v: Value) -> (String, Value) {
    (k.to_string(), v)
}

fn gone(state: &str) -> bool {
    GONE.contains(&state)
}

fn failure(message: String) -> Answer {
    Answer { stdout: String::new(), stderr: format!("{message}\n"), code: 1 }
}

fn emit(payload: Value, as_json: bool) -> String {
    crate::doctor::render_flat(payload, as_json)
}

/// Decide who answers `iris session open`: Rust, for every argv the parse accepts. An empty `--url` or `--repo` is read by truthiness, as the Python reads it (P8-48c stage 4): neither is a
/// target, and the answer is `unknown-repo` over `None` (or over `''`).
#[must_use]
pub fn decide_open(parsed: &Parsed, discovery: Mode) -> Answer {
    open(parsed, discovery)
}

/// `cli._session_url`: the URL a session opens, or the error result `{state: unknown-repo, ...}`.
fn session_url(parsed: &Parsed, table: &Table, pin: Option<&iris_script::sandboxes::Sandbox>) -> Result<String, Value> {
    if let Some(url) = parsed.truthy("--url") {
        return Ok(url.to_string());
    }
    // an app profile's route is a path of the app's own origin
    if let Some(app) = parsed.truthy("--repo").and_then(|r| table.apps.get(r)).and_then(|p| p.app.as_ref()) {
        return Ok(oneshot::url_in(&app.origin, parsed.value("--route").unwrap_or("/")));
    }
    if let Some(sbx) = pin.filter(|_| parsed.value("--repo").is_some_and(|r| r.contains('@'))) {
        return Ok(crate::sandbox_run::url_for(sbx, parsed.value("--route").unwrap_or("/")));
    }
    match parsed.truthy("--repo").and_then(|r| crate::verbs::profile_url(r, parsed.value("--route").unwrap_or("/"), table)) {
        Some(url) => Ok(url),
        None => Err(Value::Dict(vec![
            pair("state", s("unknown-repo")),
            pair("session", Value::Null),
            pair("url", Value::Null),
            pair("reason", Value::Str(crate::verbs::unknown_reason_of(parsed.value("--repo"), table))),
        ])),
    }
}

/// The world a session host reads from outside itself.
pub(crate) fn world_of<'a>(env: &'a ProcessEnv, discovery: Mode) -> World<'a> {
    World {
        env,
        chrome_override: std::env::var_os(discover::IRIS_CHROME_ENV),
        platform: Platform::current(),
        target: Target::current(),
        discovery,
        scheme_env: std::env::var_os(policy::ENV).map(|v| v.to_string_lossy().into_owned()),
    }
}

/// `cli._device_of`: `(device, problem)`. A device is a whole look (size, pixel ratio, user agent, touch), so it is refused, rather than merged, beside a flag
/// that also sets the size.
fn device_of(parsed: &Parsed) -> (Option<String>, Option<String>) {
    let Some(name) = parsed.value("--device") else { return (None, None) };
    if let Err(why) = iris_ritual::emulation::check_device(name) {
        return (None, Some(format!("invalid --device: {why}")));
    }
    let mut clash = Vec::new();
    if parsed.value("--window").is_some() {
        clash.push("--window");
    }
    if parsed.value("--dpr").and_then(crate::types::py_int).is_some_and(|n| n != 1) {
        clash.push("--dpr");
    }
    if !clash.is_empty() {
        return (None, Some(format!("invalid --device: {name} sets the size, the pixel ratio, the user agent and touch together, so it cannot be combined with {}", clash.join(", "))));
    }
    (Some(name.to_string()), None)
}

/// `iris session open ...`, from this process's own environment.
#[must_use]
pub fn open(parsed: &Parsed, discovery: Mode) -> Answer {
    // `cli.main` reaps expired sessions on the way past, after the parse and before the verb
    crate::verbs::reap();
    let as_json = parsed.flags.contains(&"--json");
    let env = ProcessEnv;
    let config = dirs::config_dir(Platform::current(), &env).unwrap_or_default();
    let table = localprofiles::read(&iris_os::path::separated(&config, "profiles"));
    // `run_verb`'s `resolve_once` (P8-39): the sandbox this run names, resolved before anything else
    let pin = match crate::sandbox_run::resolve_once(parsed.value("--repo"), parsed.value("--url"), &iris_os::path::separated(&config, "sandboxes.json")) {
        Ok(p) => p,
        Err(message) => return crate::serve::sandbox_refusal(&message, as_json),
    };
    let repo = parsed.value("--repo");
    // `cli._emit` at the print boundary: `profile_source` on the result of a verb that resolved a profile by name
    let stamped = |mut res: Value| {
        if let Some(r) = repo {
            profile_run::stamp(&mut res, r, &table);
        }
        res
    };
    let refusal = |res: Value, code: i32| Answer { stdout: emit(stamped(res), as_json), stderr: String::new(), code };
    let url = match session_url(parsed, &table, pin.as_ref()) {
        Ok(u) => u,
        Err(err) => return refusal(err, 1),
    };
    let blackhole = !parsed.flags.contains(&"--allow-all-hosts");
    let refused = |state: &str, reason: &str, code: i32| {
        refusal(sessions::res(state, None, Some(&crate::types::typed(&url)), reason, vec![("blackhole", Value::Bool(blackhole))]), code)
    };
    // PARSED BEFORE ANY BROWSER EXISTS, and refused rather than defaulted: a request for a size answered at a different size is this flag's whole failure mode
    let mut window = None;
    if let Some(text) = parsed.value("--window") {
        match oneshot::parse_window(text) {
            Ok(w) => window = Some(w),
            Err(why) => return refused("refused:window", &why, 2),
        }
    }
    let (device, bad_device) = device_of(parsed);
    if let Some(why) = bad_device {
        return refused("refused:device", &why, 2);
    }
    let mut launch_dpr = parsed.value("--dpr").and_then(crate::types::py_int).map_or(1, |n| u32::try_from(n).unwrap_or(1));
    if let Some(d) = device.as_deref().and_then(iris_ritual::emulation::device) {
        window = Some(iris_ritual::emulation::device_window(d));
        launch_dpr = iris_ritual::emulation::device_launch_dpr(d);
    }
    // the caller's cooperation tag, refused here for the same reason as the window: before any browser exists
    let owner = parsed.value("--owner").map(str::to_string);
    if let Some(bad) = sessions::validate_owner(owner.as_deref()) {
        return refused("refused:owner", &bad, 2);
    }
    let held = parsed.flags.contains(&"--hold") || parsed.flags.contains(&"--keep-open");
    // `--login`: ALL THREE REFUSALS HAPPEN BEFORE THE BROWSER STARTS, built through `session.result` so they carry every result key
    let mut login_plan: Option<(iris_ritual::oneshot::LoginAsk, f64)> = None;
    if parsed.flags.contains(&"--login") {
        let bare = |state: &str, reason: &str| refusal(sessions::res(state, None, Some(&crate::types::typed(&url)), reason, vec![]), 2);
        let Some(name) = repo else {
            return bare("refused:no-profile", "--login needs --repo: the flow and the credential key come from a profile, and a bare --url names no profile");
        };
        if !held {
            return bare(
                "refused:no-holder",
                "--login without --hold or --keep-open would sign in for real and then close the session, spending a credential against a live app for nothing. Pass --hold to keep this process around the session, or use iris_open over MCP",
            );
        }
        login_plan = crate::verify_cli::login_plan(name, &table, &iris_os::path::separated(&config, "sandboxes.json"));
        if login_plan.is_none() {
            return bare("refused:no-login", &format!("profile {} declares no login, so iris has no flow to replay and no credential key to resolve", pystr::str_repr(name)));
        }
    }
    // an app profile named (and no `--url`): the open launches the app, and needs the route's readiness condition
    let mut app_open = None;
    if let (None, Some(name)) = (parsed.truthy("--url"), repo)
        && let Some((profile, spec)) = table.apps.get(name).and_then(|p| Some((p, p.app.clone()?)))
    {
        let route = parsed.value("--route").unwrap_or("/");
        let Some(ready) = profile.ready_for(route).and_then(|d| iris_ritual::ready::spec_of_declared(&d)) else {
            return refused("refused:use", &format!("refused:use: {name} declares no readiness condition for the route {route}, and without one the app's start-up screen would be driven as the app"), 2);
        };
        app_open = Some(Box::new(sessions::AppOpen { spec, ready, budget: profile.ready_timeout, hosts: profile.allow_hosts.clone() }));
    }
    let server = crate::mcp::shared::get();
    // an app's background service outlives a signal that only kills this process: a terminated or hung-up shell takes the instance down first
    let _scope = (app_open.is_some() && server.is_none()).then(|| iris_proc::interrupt::Scope::install_with_termination().ok()).flatten();
    let world = world_of(&env, discovery);
    // inside the MCP server this is the server's one host (holder `iris mcp`); in a CLI process a fresh one, as it always was
    let host = match crate::mcp::shared::host(world) {
        Ok(h) => h,
        Err(message) => return failure(message),
    };
    let host: &Host<'_> = &host;
    let request = OpenRequest {
        url: url.clone(),
        dpr_text: None,
        // `type=float`: argparse already refused what `float()` refuses, so a value that is here reads
        ttl: parsed.value("--ttl").and_then(pystr::float_from_str).map(Value::Float).or(Some(Value::Float(sessions::DEFAULT_TTL))),
        dpr: i64::from(launch_dpr),
        window,
        allow_all_hosts: !blackhole,
        owner,
        // `held` is the cap's question: a `--hold` or `--keep-open` open is kept past this call and counts against `IRIS_SESSION_CAP`; the bare probe opens
        // and closes inside it
        held,
        allow_schemes: parsed.all("--allow-scheme"),
        allow_hosts: parsed.flags.contains(&"--allow-host").then(|| parsed.all("--allow-host")),
        allow_internal_hosts: parsed.flags.contains(&"--allow-internal-hosts"),
        device,
        keep_tabs: parsed.flags.contains(&"--keep-tabs"),
        allow_downloads: parsed.flags.contains(&"--allow-downloads"),
        max_download_mb: parsed.value("--max-download-mb").and_then(pystr::float_from_str),
        allow_uploads: parsed.value("--allow-uploads").map(str::to_string),
        // the MCP face's lever: a human at a shell names a root with the flag, and the server honours only a root the human listed in its own environment
        upload_roots: server.map(|s| s.upload_roots.clone()),
        max_upload_mb: parsed.value("--max-upload-mb").and_then(pystr::float_from_str),
        // INSIDE THE SERVER A SIGN-IN IS PART OF THE OPEN: the frozen server runs the open and its sign-in as one serial call, so no other call can see the id before the open answers.
        // Here the handle exists as soon as the browser is up, so it is not drivable by any other call until the sign-in is over and the open answers (or the failed one is closed)
        unrevealed: server.is_some() && login_plan.is_some(),
        app: app_open,
    };
    let mut res = host.open(&request);
    if res.get("state").and_then(Value::as_str) != Some("opened") {
        return refusal(res, 1);
    }
    let sid = res.get("session").and_then(Value::as_str).unwrap_or("").to_string();
    if let Some((ask, prof_settle)) = &login_plan {
        // THE PROFILE'S measured budget by default, like every other `--settle` in the parser: a remote app's form can mount seconds after the rest of the page is actionable
        let settle = parsed.value("--settle").and_then(pystr::float_from_str).unwrap_or(*prof_settle);
        let roots = iris_script::flow::FlowRoots { config: iris_os::path::separated(&config, "flows"), checkout: crate::doctor::checkout().map(|c| c.join("flows").to_string_lossy().into_owned()) };
        let signed = host
            .with_session(&sid, |sess| {
                let mut state = iris_ritual::act::real::ActState::default();
                let cfg = iris_ritual::signin::SessionLogin {
                    ctx: iris_ritual::signin::Ctx { platform: Platform::current(), env: &env, roots: &roots },
                    login: &ask.login,
                    login_url: ask.url.as_deref(),
                    url: &url,
                    settle,
                };
                let out = iris_ritual::signin::sign_in_session(sess, &mut state, &cfg);
                // The credential is NOT in this step: `perform` already redacted its own reason. `cli._open` logs `login` with the url and the sign-in's `state`: the ledger ranks a step by that
                // state, so a step without it moves `session_worst_step` (measured on `sec-signin-echoed-by-the-page-it-signed-into`)
                let signed_state = out.get("state").cloned().unwrap_or(Value::Null);
                sess.log_step_with("login", vec![("url", Value::Str(url.clone())), ("state", signed_state)]);
                // WHAT WAS TYPED STAYS WITH THE SESSION (the browser's own `_iris_typed_secrets`): inside the server every later read of it is scrubbed of it, so the
                // state the sign-in used becomes the session's (a CLI process closes the session on the way out and keeps nothing)
                if crate::mcp::shared::is_server() {
                    let kept = crate::mcp::shared::state_of(&sid);
                    kept.lock().unwrap_or_else(std::sync::PoisonError::into_inner).act = state;
                }
                out
            })
            .unwrap_or_else(|| Value::Dict(vec![pair("state", s("failed")), pair("reason", s("iris could not complete the sign-in (the session is not held by this process)"))]));
        res.insert("login", signed.clone());
        let state_of = signed.get("state").and_then(Value::as_str).unwrap_or("").to_string();
        if state_of != "signed-in" {
            // CLOSED, and this is the safety half of the feature: a refused login leaves the browser on the sign-in page, and handing that back as an open session is the false
            // green this capability exists to avoid
            let closed = host.close(&sid, "close");
            let closed_state = closed.get("state").and_then(Value::as_str).unwrap_or("").to_string();
            let why = signed.get("reason").filter(|r| matches!(r, Value::Str(t) if !t.is_empty())).map_or(state_of.clone(), iris_script::pyrepr::str_of);
            if gone(&closed_state) {
                res.insert("state", s("refused:login"));
                res.insert("session", Value::Str(sid.clone()));
                res.insert("reason", Value::Str(format!("{why}; iris closed the session rather than hand back a browser sitting on the sign-in page")));
            } else {
                // THE LEAK OUTRANKS IT: iris refused to signal that browser, so it is still running
                res.insert("state", s("leaked-browser"));
                res.insert("session", Value::Str(sid.clone()));
                res.insert("login_state", s("refused:login"));
                res.insert("reason", Value::Str(format!("the login did not complete ({why}) AND iris could not close the browser it opened: {}", closed.get("reason").map_or_else(String::new, iris_script::pyrepr::str_of))));
            }
            iris_verdict::arms::stamp(&mut res);
            return refusal(res, 1);
        }
        if let Some(open_dialog) = signed.get("dialog_open") {
            // SIGNED IN, AND THE TARGET RAISED A DIALOG ON LOAD: the open result carries it where a session with no profile does, and says it
            let (kind, message) = (open_dialog.get("type").map_or_else(String::new, iris_script::pyrepr::str_of), open_dialog.get("message").map_or_else(String::new, iris_script::pyrepr::str_of));
            let was = res.get("reason").map_or_else(String::new, iris_script::pyrepr::str_of);
            res.insert("dialog_open", open_dialog.clone());
            res.insert(
                "reason",
                Value::Str(format!("{was}; signed in, then the page raised a {kind} dialog ({}) while it loaded and it is OPEN: nothing else can run until you answer it with the `dialog` verb (accept or dismiss)", pystr::str_repr(&message))),
            );
        }
    }
    if server.is_some() {
        // the open answers now: from here the session is every other call's to drive (a no-op for an open with no sign-in)
        host.reveal(&sid);
        // the MCP server IS the holder: the session has to outlive this call, so it is neither closed nor probed (`_open` passes --keep-open for exactly this)
        return Answer { stdout: emit(stamped(res), as_json), stderr: String::new(), code: 0 };
    }
    if parsed.flags.contains(&"--keep-open") && !parsed.flags.contains(&"--hold") {
        // for a caller whose process OUTLIVES this call (the MCP server). From a shell it is a footgun: the session dies with this command, which is the
        // browser's pipe closing with its holder. Nothing is left running; the record is taken out with the handle, where the Python leaves it for the next
        // reaper, which would drop it as unconfirmable (a dead browser) all the same.
        let answer = Answer { stdout: emit(stamped(res), as_json), stderr: String::new(), code: 0 };
        let _ = host.close(&sid, "eof");
        return answer;
    }
    if !parsed.flags.contains(&"--hold") {
        let closed = host.close(&sid, "close");
        let closed_state = closed.get("state").and_then(Value::as_str).unwrap_or("").to_string();
        let mut probed = res;
        let said = format!(
            "opened a session on {} and closed it again ({closed_state}). A session dies with the process holding its CDP pipe, so a one-shot CLI process cannot leave you one: pass --hold to keep this process alive around it, or use iris_open over MCP, where the server process is the holder.",
            crate::types::typed(&iris_verdict::userinfo::mask_url(&url))
        );
        probed.insert("state", s("probed"));
        probed.insert("session", Value::Str(sid));
        probed.insert("reason", Value::Str(said.clone()));
        iris_verdict::arms::stamp(&mut probed);
        let blackhole_on = probed.get("blackhole") != Some(&Value::Bool(false));
        probed.insert("reason", Value::Str(iris_ritual::result::say_blackhole(&said, blackhole_on)));
        return Answer { stdout: emit(stamped(probed), as_json), stderr: String::new(), code: 0 };
    }
    // `--hold`: the one command that emits TWICE under --json (the open, then the close), because it is a foreground process whose whole job is the time in
    // between. The open is written and flushed NOW, so a script learns the session id while it is held (`cli._hold_session`)
    {
        use std::io::Write;
        let mut out = std::io::stdout().lock();
        let sent = out.write_all(emit(stamped(res), as_json).as_bytes()).and_then(|()| out.flush());
        if let Err(e) = sent {
            // THE READER LEFT BEFORE IT WAS TOLD THE SESSION ID: the Python's `_emit` raises at its flush, the process dies of it (exit 120, the interpreter's own code for
            // a stdout it cannot flush) and the browser dies with the process. A hold that went on for the idle TTL would keep a browser up for nobody. The session is
            // closed here (the Python leaves a dead record for the next reaper) and the exit code is the Python's
            drop(out);
            let _ = host.close(&sid, "close");
            return Answer { stdout: String::new(), stderr: format!("iris: stdout is closed ({e}); the held session {sid} was closed\n"), code: 120 };
        }
    }
    hold(host, &sid, as_json, &stamped)
}

/// `cli._hold_session`: block until the session's deadline or an interrupt, then close it, on EVERY exit path. Sleeps in short steps so Ctrl-C lands promptly.
/// An interrupt ENDS THE HOLD, not the process by the signal: the session is closed, the close result printed, and the exit code is the close verdict.
fn hold(host: &Host<'_>, sid: &str, as_json: bool, stamped: &dyn Fn(Value) -> Value) -> Answer {
    let flag = iris_proc::interrupt::Flag::install().ok();
    loop {
        if flag.as_ref().is_some_and(iris_proc::interrupt::Flag::taken) {
            break;
        }
        // `seconds_left`, not a bare registry read: a missing or unreadable state file read as "reaped by someone else" and ended the hold early
        match host.seconds_left(sid) {
            None => break,
            Some(left) if left <= 0.0 => break,
            Some(left) => std::thread::sleep(std::time::Duration::from_secs_f64(left.min(1.0))),
        }
    }
    let closed = host.close(sid, "close");
    drop(flag);
    let state = closed.get("state").and_then(Value::as_str).unwrap_or("").to_string();
    Answer { stdout: emit(stamped(closed), as_json), stderr: String::new(), code: i32::from(!gone(&state)) }
}

fn left_clause(skipped: &[Value]) -> String {
    if skipped.is_empty() {
        return String::new();
    }
    let mut owners: Vec<String> = skipped
        .iter()
        .map(|r| match r.get("owner") {
            Some(Value::Str(o)) => format!("'{o}'"),
            _ => "untagged".to_string(),
        })
        .collect();
    owners.sort();
    owners.dedup();
    let shown = owners.iter().take(5).cloned().collect::<Vec<_>>().join(", ") + if owners.len() > 5 { ", ..." } else { "" };
    format!("; left {} session(s) this server holds for other owners ({shown})", skipped.len())
}

/// `iris session close [SID] [--all] [--owner TAG] [--everyone] [--json]`.
#[must_use]
pub fn close(parsed: &Parsed, discovery: Mode) -> Answer {
    crate::verbs::reap();
    let as_json = parsed.flags.contains(&"--json");
    let env = ProcessEnv;
    let host = match crate::mcp::shared::host(world_of(&env, discovery)) {
        Ok(h) => h,
        Err(message) => return failure(message),
    };
    let owner = parsed.value("--owner").map(str::to_string);
    // the caller's cooperation tag, validated even when a named sid makes it moot: a value that is not a tag is a mistake worth naming, and one that looks like a
    // flag must never be allowed to read as one
    if let Some(bad) = sessions::validate_owner(owner.as_deref()) {
        return Answer { stdout: emit(sessions::res("refused:owner", None, None, &bad, vec![]), as_json), stderr: String::new(), code: 2 };
    }
    // THE SHAPE IS CHECKED BEFORE THE REGISTRY IS TOUCHED, and even beside --all or --everyone (which ignore a named id)
    let named = parsed.value("session").filter(|x| !x.is_empty());
    if let Some(sid) = named {
        if let Some(bad) = sessions::validate_sid(&crate::types::typed(sid)) {
            return Answer { stdout: emit(sessions::res("refused:session-id", None, None, &bad, vec![]), as_json), stderr: String::new(), code: 2 };
        }
    }
    let (all, everyone) = (parsed.flags.contains(&"--all"), parsed.flags.contains(&"--everyone"));
    if all || everyone {
        // --all means MINE. Estate-wide is still one flag, but it has to be asked for by a name that says what it does. And MINE is the process: within it
        // `--all` takes only the sessions carrying the caller's own tag, untagged for untagged, and names the ones it left
        let scoped = if everyone { None } else { owner };
        let (results, skipped) = host.close_scoped(everyone, scoped.as_deref());
        let state_of = |r: &Value| r.get("state").and_then(Value::as_str).unwrap_or("").to_string();
        let bad: Vec<String> = results.iter().map(state_of).filter(|st| !gone(st)).collect();
        let scope = if everyone {
            "every recorded session".to_string()
        } else if let Some(o) = &scoped {
            format!("this process's sessions tagged '{o}'")
        } else {
            "this process's untagged sessions".to_string()
        };
        // Whose, in the aggregate reason, so a caller who did reach estate-wide can see whether it took anything that was not theirs without reading the rows
        let mut whose: Vec<String> = results.iter().filter_map(|r| r.get("holder").and_then(Value::as_str).filter(|h| !h.is_empty()).map(str::to_string)).collect();
        whose.sort();
        whose.dedup();
        let closed_n = results.len() - bad.len();
        let took = if whose.is_empty() { format!("closed {closed_n} session(s)") } else { format!("closed {closed_n} session(s) held by {}", whose.join(", ")) };
        let reason = if bad.is_empty() {
            took
        } else {
            let mut distinct = bad.clone();
            distinct.sort();
            distinct.dedup();
            format!("{} of {} session(s) did not go down: {}", bad.len(), results.len(), distinct.join(", "))
        } + &left_clause(&skipped);
        let payload = Value::Dict(vec![
            pair("state", Value::Str(bad.first().cloned().unwrap_or_else(|| "closed".to_string()))),
            pair("session", Value::Null),
            pair("url", Value::Null),
            pair("reason", Value::Str(reason)),
            pair("scope", Value::Str(scope)),
            pair("owner", scoped.as_deref().map_or(Value::Null, s)),
            pair("holders", Value::List(whose.iter().map(|h| s(h)).collect())),
            pair("sessions_closed", Value::Int(closed_n as i64)),
            pair("sessions", Value::List(results)),
            // the count is complete; the list is cut at SKIPPED_MAX
            pair("skipped_count", Value::Int(skipped.len() as i64)),
            pair("skipped", Value::List(skipped.into_iter().take(SKIPPED_MAX).collect())),
        ]);
        return Answer { stdout: crate::doctor::render_rows(payload, "sessions", as_json), stderr: String::new(), code: i32::from(!bad.is_empty()) };
    }
    let Some(sid) = named else {
        let payload = Value::Dict(vec![
            pair("state", s("nothing-asked-for")),
            pair("session", Value::Null),
            pair("url", Value::Null),
            pair("reason", s("name a session id, or pass --all (this process's sessions) or --everyone (every session on the box)")),
        ]);
        return Answer { stdout: emit(payload, as_json), stderr: String::new(), code: 2 };
    };
    let row = host.close(sid, "close");
    let state = row.get("state").and_then(Value::as_str).unwrap_or("").to_string();
    Answer { stdout: emit(row, as_json), stderr: String::new(), code: i32::from(!gone(&state)) }
}

/// `iris session list` and `iris sessions`: the one function, `cmd_session_list`.
#[must_use]
pub fn list(parsed: &Parsed) -> Answer {
    crate::verbs::sessions(parsed.flags.contains(&"--json"))
}
