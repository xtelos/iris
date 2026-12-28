//! `iris learn URL` (P8-43): a port of `cmd_learn` in the frozen `iris/cli.py` over [`iris_ritual::learn`]. Measure a running app and PRINT a profile stanza; with `--write`, also save it
//! as a profile FILE through the same door `localprofiles.write` is (`crate::profile_file`).
//!
//! **Every bound is a real one**: routes, depth, and a wall clock the whole crawl shares. A page that never settles is REPORTED rather than timed, because a number invented there
//! becomes a settle budget and a settle budget is the one field that changes what `pass` means. Every numeric the caller chose is validated and clamped, non-finite first: a
//! non-finite value is the DEFAULT, never a bound.
//!
//! **The order is the Python's**: the target policy, the `--write` gate (a name, a host or a file that can never be written is refused BEFORE a few minutes of filming), the browser,
//! the preflight (`learn` starts no server, ever), then the crawl, the samples, and the budget check in a SECOND browser. The wildcard host (C-32) is a Rust-only refusal in the
//! policy's slot.
//!
//! **A remote-host url is pinned here (P8-48c stage 3, D-14, D-21a).** The url resolves from `sandboxes.json` first, as `cli.run_verb`'s `resolve_once` does (a remote-host url no entry claims is
//! `refused:sandbox` before anything is dialled), the preflight dials the sandbox's own address, and the run takes the private certificate store and the leaf check of
//! `iris_ritual::sandbox_pin` at its one launch. **Every document is read as it commits and before anything of it is read:** each crawled route, each sample's FILM (which sends its navigation
//! from inside the camera, so its commit is read there and the tab must still be on that document when the film ends) and the budget check's page. A certificate the pin did not sign, one
//! that could not be read, a commit that is Chrome's own error page and a document a script loaded during the film are each `refused:sandbox`, the film is dropped and no row is built. The frozen
//! Python passes all of them, so these answers are Rust tests and not goldens. A url the Python's own `urlsplit` raises on ends the frozen verb in a traceback (at the `--write` gate, or at the
//! preflight once a browser exists); here it is a named refusal in learn's own shape at the same two places (P8-48c stage 4: `refused:profile-invalid` naming the parse (the `--write` gate's own state, `localprofiles::STATE`), or `unreachable` naming it), and an
//! intended difference. There is no `iris_learn` MCP tool, so there is no MCP face to route.

use std::time::{Duration, Instant};

use iris_browser::discover::Mode;
use iris_ritual::learn::{self, Row};
use iris_ritual::oneshot::{self, OpenError};
use iris_ritual::pyurl;
use iris_script::sandboxes::Sandbox;
use iris_session::{localprofiles, policy, shipped};
use iris_state::dirs::{self, Platform, ProcessEnv};
use iris_state::outpath::Door;
use iris_verdict::{pystr, Value};

use crate::argparse::Parsed;
use crate::route::Answer;

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

/// Decide who answers `iris learn URL`: Rust, for every argv the parse accepts.
#[must_use]
pub fn decide(parsed: &Parsed, discovery: Mode) -> Answer {
    let as_json = parsed.flags.contains(&"--json");
    let Some(url) = parsed.value("url") else { return crate::route::parse_left_none(parsed.path, "url") };
    let env = ProcessEnv;
    // A configuration location that cannot be named as text (a non-UTF-8 `XDG_CONFIG_HOME`) is refused by name (D-21b; `route::config_guard` decides it first, and this is the same answer if
    // `decide` is called without it): never the empty string, which made the profiles directory `/profiles`
    let config = match dirs::config_dir(Platform::current(), &env) {
        Ok(c) => c,
        Err(e) => return crate::route::no_config_location(&e),
    };
    // `run_verb`'s `resolve_once`: a remote-host url is resolved from `sandboxes.json` before anything else. A url that does not resolve is refused here; one that does is the run's pin (D-14)
    let pin = match crate::sandbox_run::resolve_once(None, Some(url), &iris_os::path::separated(&config, "sandboxes.json")) {
        Ok(pin) => pin,
        Err(message) => {
            crate::verbs::reap();
            return crate::serve::sandbox_refusal(&message, as_json);
        }
    };
    // `cli.main` reaps expired sessions on the way past, after the parse and before the verb
    crate::verbs::reap();
    answer(parsed, discovery, &config, url, pin)
}

/// `cli._emit(obj, as_json)` for a refusal or a failure: the flat form, or the JSON.
fn emit(out: Value, as_json: bool) -> Answer {
    Answer { stdout: crate::doctor::render_flat(out, as_json), stderr: String::new(), code: 1 }
}

/// `learn.result(state, url, reason)` printed, exit 1.
fn refuse(state: &str, url: &str, reason: &str, as_json: bool) -> Answer {
    emit(learn::result(state, url, reason, Vec::new()), as_json)
}

/// D-14: the answer of a pinned run one of whose documents came under a certificate the pin did not sign (or could not be read, or is Chrome's own error page): `refused:sandbox`, exit 1, no
/// route, no row, no stanza and no budget (nothing the run held is kept).
fn sandbox_refused(url: &str, why: &learn::Refused, as_json: bool) -> Answer {
    refuse("refused:sandbox", url, &format!("sandbox profile refused: {}", why.0), as_json)
}

/// `bounded(value, default, low, high)` for a float: a non-finite value is the default, never a bound.
fn bounded_f(value: Option<&str>, default: f64, low: f64, high: f64) -> f64 {
    match value.and_then(pystr::float_from_str) {
        Some(x) if x.is_finite() => x.max(low).min(high),
        _ => default,
    }
}

/// `bounded(value, default, low, high, cast=int)`: an integer the parser accepted, clamped. Past the `i64` bounds `py_int` saturates, which a range this small cannot tell apart.
fn bounded_i(value: Option<&str>, default: i64, low: i64, high: i64) -> i64 {
    value.and_then(crate::types::py_int).map_or(default, |n| n.clamp(low, high))
}

/// `_learn_skeleton(args)`: the smallest document `--write` would write for this url (format, name, port), or the reason the url can never be a profile FILE.
fn skeleton(parsed: &Parsed, url: &str) -> Result<Value, String> {
    let name = parsed.value("--name").filter(|n| !n.is_empty());
    let Some(name) = name else {
        return Err("--write needs --name: a file is named for its profile, and a name guessed from a hostname is not one to write to disk".to_string());
    };
    let parts = pyurl::urlsplit(url).map_err(|e| e.0)?;
    let host = parts.hostname().map(|h| pystr::lower(h.as_str())).unwrap_or_default();
    if parts.scheme != "http" || !shipped::LOCAL_HOSTS.contains(&host.as_str()) {
        let shown_scheme = iris_verdict::text::printable(&parts.scheme, Some(10)).into_string();
        let shown_host = iris_verdict::text::printable(&parts.hostname().unwrap_or_default(), Some(60)).into_string();
        return Err(format!(
            "a format 1 profile file is always local and http (localhost, 127.0.0.1 or ::1): it cannot name a host or a scheme, so an app served from {shown_scheme}://{shown_host} is declared by hand, in a format 2 profile file with `host`, `scheme` and `remote: true` in the guarded profiles directory"
        ));
    }
    let Ok(port) = parts.port() else { return Err("the url's port is not a number".to_string()) };
    // `parts.port or 80`: a port of 0 is falsy
    let port = port.filter(|p| *p != 0).unwrap_or(80);
    Ok(Value::Dict(vec![
        ("format".to_string(), Value::Int(localprofiles::FORMAT)),
        ("name".to_string(), s(name)),
        ("port".to_string(), Value::Int(i64::from(port))),
    ]))
}

fn gate_refusal(state: &str, reason: &str) -> Value {
    Value::Dict(vec![("state".to_string(), s(state)), ("path".to_string(), Value::Null), ("shadows".to_string(), Value::Null), ("reason".to_string(), s(reason))])
}

/// `_learn_write_gate(args)`: `None` when `--write` is not asked or may proceed; else the refusal dict, before any browser.
fn write_gate(parsed: &Parsed, url: &str, directory: &str) -> Option<Value> {
    let force = parsed.flags.contains(&"--force");
    if !parsed.flags.contains(&"--write") {
        return force.then(|| gate_refusal(localprofiles::STATE, "--force only means something with --write"));
    }
    match skeleton(parsed, url) {
        Err(why) => Some(gate_refusal(localprofiles::STATE, &why)),
        Ok(doc) => crate::profile_file::check_write(&doc, force, directory),
    }
}

/// Run `f` with the operator's interrupt watched (P8-48 review, MED-1): the crawl's own scope is gone by the time the profile file is written, and the writer registers its temp with
/// whatever scope is installed, so a ctrl-C during the write removes `.iris-<hex>.tmp` as the frozen Python's `finally` does, then ends this process BY the signal. Inert where a caller
/// ignored SIGINT.
fn under_interrupt_scope<T>(f: impl FnOnce() -> T) -> T {
    let scope = iris_proc::interrupt::Scope::install().ok();
    let out = f();
    drop(scope);
    out
}

/// `_learn_write(args, parts, routes, canvas_routes, budget)`: write the learned profile as a file and say what happened. Never raises.
fn learn_write(parsed: &Parsed, url: &str, routes: &[String], canvas_routes: &[String], budget: f64, directory: &str, door: &Door<'_>) -> Value {
    let doc = match skeleton(parsed, url) {
        Err(why) => return gate_refusal(localprofiles::STATE, &why),
        Ok(d) => d,
    };
    if routes.is_empty() {
        return gate_refusal(localprofiles::STATE, "no route was sampled, so there is nothing to write");
    }
    let Value::Dict(mut items) = doc else { return Value::Null };
    items.push(("routes".to_string(), Value::List(routes.iter().map(|r| s(r)).collect())));
    if !canvas_routes.is_empty() {
        items.push(("canvas_routes".to_string(), Value::List(canvas_routes.iter().map(|r| s(r)).collect())));
    }
    if budget != 0.0 {
        // `round(float(budget), 1)`
        items.push(("settle".to_string(), Value::Float((budget * 10.0).round() / 10.0)));
    }
    crate::profile_file::write(&Value::Dict(items), parsed.flags.contains(&"--force"), directory, door)
}

fn pad(text: &str, width: usize) -> String {
    format!("{text:<width$}")
}

fn str_of(v: Option<&Value>) -> String {
    v.map_or_else(|| "None".to_string(), iris_script::pyrepr::str_of)
}

fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Int(n)) => *n != 0,
        Some(Value::Float(f)) => *f != 0.0,
        Some(Value::Str(x)) => !x.is_empty(),
        Some(Value::List(l)) => !l.is_empty(),
        Some(Value::Dict(d)) => !d.is_empty(),
        Some(Value::BigInt(_)) => true,
    }
}

/// `_emit_learn(out)`: the stanza, and the evidence a reviewer needs to check it.
fn render_learn(out: &Value) -> String {
    let out = &iris_verdict::userinfo::seal_value(out);
    let mut lines: Vec<String> = Vec::new();
    lines.push(format!("{}  {}", str_of(out.get("state")), str_of(out.get("reason"))));
    lines.push(String::new());
    lines.push(str_of(out.get("stanza")));
    lines.push(String::new());
    let check = out.get("budget_check");
    if truthy(check) && !truthy(check.and_then(|c| c.get("settled"))) {
        lines.push(format!("NO settle= WAS EMITTED. {}", str_of(check.and_then(|c| c.get("reason")))));
        lines.push(String::new());
    }
    lines.push("EVIDENCE (check these rather than trusting the stanza)".to_string());
    if let Some(Value::List(rows)) = out.get("evidence") {
        for row in rows {
            let worst = row.get("worst_mount");
            let worst_text = if truthy(worst) {
                match worst {
                    Some(Value::Float(f)) => format!("{f:.2}s"),
                    other => format!("{}s", str_of(other)),
                }
            } else {
                "-".to_string()
            };
            let canvases = match row.get("canvases") {
                None | Some(Value::Null) => "-".to_string(),
                other => str_of(other),
            };
            lines.push(format!("  {} samples={} worst_mount={} canvases={}", pad(&str_of(row.get("route")), 34), pad(&str_of(row.get("samples")), 3), pad(&worst_text, 9), canvases));
            if let Some(Value::List(notes)) = row.get("notes") {
                for note in notes {
                    lines.push(format!("      note: {}", str_of(Some(note))));
                }
            }
        }
    }
    if let Some(Value::List(bad)) = out.get("unreachable") {
        for b in bad {
            lines.push(format!("  UNREACHABLE {}: {}", str_of(b.get("route")), str_of(b.get("reason"))));
        }
    }
    let wrote = out.get("profile_file");
    if truthy(wrote) {
        lines.push(String::new());
        lines.push(format!("PROFILE FILE  {}  {}", str_of(wrote.and_then(|w| w.get("state"))), str_of(wrote.and_then(|w| w.get("reason")))));
    }
    if let Some(Value::List(amb)) = out.get("ambiguous") {
        if !amb.is_empty() {
            lines.push(String::new());
            lines.push("NOT MEASURED, because iris cannot tell a route from a scroll target: these".to_string());
            lines.push("carry a fragment and share a path with a route already listed. If any of".to_string());
            lines.push("them really is a route, re-run with --route.".to_string());
            for r in amb {
                lines.push(format!("  {}", str_of(Some(r))));
            }
        }
    }
    let mut text = lines.join("\n");
    text.push('\n');
    iris_script::pyrepr::for_stdout(&text)
}

/// The first row with the greatest `worst_mount` (`max(..., key=)` keeps the first of a tie).
fn worst_row(rows: &[Row]) -> Option<&Row> {
    let mut best: Option<&Row> = None;
    for r in rows.iter().filter(|r| r.worst_mount.is_some_and(|m| m != 0.0)) {
        if best.is_none_or(|b| r.worst_mount > b.worst_mount) {
            best = Some(r);
        }
    }
    best
}

/// Answer `iris learn URL` from this process's own environment.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn answer(parsed: &Parsed, discovery: Mode, config: &str, url: &str, pin: Option<Sandbox>) -> Answer {
    let as_json = parsed.flags.contains(&"--json");
    let env = ProcessEnv;
    let directory = iris_os::path::separated(config, "profiles");
    let world = crate::observe_cli::world_of(&env, discovery);
    // P6-11: the start url is a caller-supplied target. Links the crawl finds are not: it follows only same-origin links, rebuilt on the start url's own scheme and host
    let allowed = policy::allowed_for(&parsed.all("--allow-scheme"), world.scheme_env.as_deref());
    if let Some(refusal) = policy::check_target(url, &allowed) {
        return refuse(policy::STATE, &refusal.url, &refusal.reason, as_json);
    }
    // C-32 (Rust only): a wildcard host, in the policy's slot
    if let Some(why) = iris_ritual::plan::unsafe_host(url, true) {
        let reason = format!("{}: {why}. iris opens http and https urls by default", policy::STATE);
        return refuse(policy::STATE, &policy::redact(&iris_session::pyprint::encode_real(url), 200), &reason, as_json);
    }
    if let Some(gate) = write_gate(parsed, url, &directory) {
        // `--write` is refused BEFORE the crawl, so a name, a host or a file that can never be written costs nobody a few minutes of filming first
        let state = gate.get("state").and_then(Value::as_str).unwrap_or("").to_string();
        let reason = gate.get("reason").and_then(Value::as_str).unwrap_or("").to_string();
        return emit(learn::result(&state, url, &reason, vec![("profile_file", gate)]), as_json);
    }
    let exe = match oneshot::chrome_shell(&world) {
        Ok(exe) => exe,
        Err(why) => return refuse("unverified", url, &why, as_json),
    };
    // the preflight of a pinned run dials the sandbox's own loopback address and trusts only its `ca_file`: the plain probe would dial the real remote host's name
    let pf = iris_ritual::sandbox::preflight(url, iris_ritual::preflight::TIMEOUT, pin.as_ref(), &iris_os::path::separated(config, "sandboxes.json"));
    let (ok, why) = match &pf {
        Ok(p) => (p.ok, p.reason.clone()),
        Err(e) => (false, Some(e.0.clone())),
    };
    if !ok {
        // NOTHING IS STARTED HERE, EVER, and that is what makes a remote url safe to point this at
        let reason = format!("nothing answered at {} ({}); iris learn starts no server, so bring the app up first", iris_verdict::userinfo::mask_url(url), why.unwrap_or_else(|| "no reason given".to_string()));
        return refuse("unreachable", url, &reason, as_json);
    }
    let film_seconds = bounded_f(parsed.value("--film-seconds"), learn::DEFAULT_FILM_SECONDS, 0.5, 60.0);
    let samples = bounded_i(parsed.value("--samples"), learn::DEFAULT_SAMPLES, 1, 10);
    let depth = bounded_i(parsed.value("--depth"), learn::DEFAULT_DEPTH, 0, 6);
    let max_routes = bounded_i(parsed.value("--max-routes"), learn::DEFAULT_MAX_ROUTES, 1, 200);
    let max_seconds = bounded_f(parsed.value("--max-seconds"), learn::DEFAULT_MAX_SECONDS, 1.0, 3600.0);
    let deadline = Instant::now() + Duration::from_secs_f64(max_seconds);
    let seeds: Vec<String> = parsed.all("--route");
    // THE OPERATOR'S INTERRUPT while the browser runs
    let scope = iris_proc::interrupt::Scope::install().ok();

    let crawled = {
        let learning = match oneshot::open_for_learn(url, &world, &exe, pin.as_ref()) {
            Ok(l) => l,
            Err(OpenError::Refused { state, reason }) => return refuse(&state, url, &reason, as_json),
            Err(OpenError::Failed(why)) => return refuse("unverified", url, &format!("the browser failed during the crawl: {why}"), as_json),
        };
        let (b, page, check) = (learning.browser(), learning.page(), learning.check());
        let (routes, unreachable) = match learn::crawl(b, page, url, depth, usize::try_from(max_routes).unwrap_or(25), Some(deadline), learn::NAVIGATE_TIMEOUT, learn::DEFAULT_LINK_SETTLE, &seeds, check) {
            Ok(found) => found,
            Err(why) => return sandbox_refused(url, &why, as_json),
        };
        let start_path = learn::path_of(url);
        if let Some(file) = unreachable.iter().find(|u| u.no_document && u.route == start_path) {
            // THE START URL IS A FILE, so there is no app to measure: every route below would hang off a document that was never loaded
            let reason = format!("the start url produced no document, so there is no app to learn: {}", file.reason);
            let extra = vec![("unreachable", Value::List(unreachable.iter().map(learn::Unreachable::to_value).collect()))];
            return emit(learn::result("refused:no-document", url, &reason, extra), as_json);
        }
        // A FRAGMENT LINK IS EITHER A ROUTE OR A SCROLL TARGET and nothing says which, so the ambiguous ones are reported rather than measured and emitted. A SEEDED route is
        // never reclassified: the caller already told iris it is a route
        let crawled_only: Vec<String> = routes.iter().filter(|r| !seeds.contains(r)).cloned().collect();
        let (kept, ambiguous) = learn::split_anchors(&crawled_only);
        let routes: Vec<String> = routes.into_iter().filter(|r| seeds.contains(r) || kept.contains(r)).collect();
        let evidence = match learn::measure(b, page, url, &routes, samples, film_seconds, Some(deadline), learn::NAVIGATE_TIMEOUT, check) {
            Ok(rows) => rows,
            // D-14: the film that was being taken is dropped with the browser, and no row of the run is kept
            Err(why) => return sandbox_refused(url, &why, as_json),
        };
        (evidence, unreachable, ambiguous)
        // the first browser is gone here, before the second is asked for: one slot at a time
    };
    let (evidence, unreachable, ambiguous) = crawled;
    let mounts: Vec<f64> = evidence.iter().filter_map(|r| r.worst_mount).filter(|m| *m != 0.0).collect();
    let worst = mounts.iter().copied().fold(None, |best: Option<f64>, m| Some(best.map_or(m, |x| if m > x { m } else { x })));
    let mut budget = learn::settle_budget(worst);
    let unreachable_values = || Value::List(unreachable.iter().map(learn::Unreachable::to_value).collect());
    let evidence_values = || Value::List(evidence.iter().map(Row::to_value).collect());
    // THE BUDGET IS VERIFIED AGAINST THE QUANTITY `settle` CONSUMES BEFORE IT IS PRINTED
    let mut budget_check = Value::Null;
    if budget != 0.0 {
        if let Some(row) = worst_row(&evidence) {
            let check_url = learn::join(url, &row.route);
            let (ok, watched, why) = match oneshot::open_for_learn(url, &world, &exe, pin.as_ref()) {
                Ok(second) => match learn::verify_budget(second.browser(), second.page(), &check_url, budget, learn::NAVIGATE_TIMEOUT, second.check()) {
                    Ok(checked) => checked,
                    Err(why) => return sandbox_refused(url, &why, as_json),
                },
                // a store that could not be built for the check browser is the sandbox's refusal by name, not a slot pool's
                Err(OpenError::Refused { state, reason }) if state == "refused:sandbox" => return refuse(&state, url, &reason, as_json),
                Err(OpenError::Refused { state, reason }) => {
                    // THE BUDGET WAS NEVER CHECKED (P7-19): the check browser was refused by the slot pool, which is contention (or an unusable pool), not a property of the app
                    let msg = format!(
                        "the crawl measured {} route(s) (worst mount {:.2}s) but the settle budget check browser was refused, so no budget was verified and NO stanza was emitted: {reason}",
                        evidence.len(),
                        worst.unwrap_or(0.0)
                    );
                    let check = Value::Dict(vec![
                        ("route".to_string(), s(&row.route)),
                        ("budget".to_string(), Value::Float(budget)),
                        ("settled".to_string(), Value::Null),
                        ("watched".to_string(), Value::Null),
                        ("reason".to_string(), s(&reason)),
                    ]);
                    let extra = vec![("evidence", evidence_values()), ("unreachable", unreachable_values()), ("budget_check", check)];
                    return emit(learn::result(&state, url, &msg, extra), as_json);
                }
                Err(OpenError::Failed(why)) => (false, None, Some(format!("the browser failed: {why}"))),
            };
            budget_check = Value::Dict(vec![
                ("route".to_string(), s(&row.route)),
                ("budget".to_string(), Value::Float(budget)),
                ("settled".to_string(), Value::Bool(ok)),
                ("watched".to_string(), watched.map_or(Value::Null, Value::Float)),
                ("reason".to_string(), why.as_deref().map_or(Value::Null, s)),
            ]);
            if !ok {
                budget = 0.0;
            }
        }
    }
    drop(scope);
    let canvas_routes: Vec<String> = evidence.iter().filter(|r| r.samples != 0 && r.has_canvas()).map(|r| r.route.clone()).collect();
    let parts = pyurl::urlsplit(url).ok();
    let (scheme, host) = parts.as_ref().map_or((String::new(), None), |p| (p.scheme.clone(), p.hostname()));
    let port = parts.as_ref().and_then(|p| p.port().ok().flatten()).filter(|p| *p != 0).unwrap_or(if scheme == "https" { 443 } else { 80 });
    // ONLY ROUTES IRIS ACTUALLY SAMPLED REACH THE STANZA
    let sampled: Vec<String> = evidence.iter().filter(|r| r.samples != 0).map(|r| r.route.clone()).collect();
    let unsampled: Vec<String> = evidence.iter().filter(|r| r.samples == 0).map(|r| r.route.clone()).collect();
    let name = parsed.value("--name").filter(|n| !n.is_empty()).map_or_else(|| host.as_deref().unwrap_or("app").split('.').next().unwrap_or("app").to_string(), str::to_string);
    let host_arg = host.as_deref();
    let text = learn::stanza(&name, port, &sampled, &canvas_routes, budget, host_arg, Some(&scheme));
    // A ROUTE WITH NO MOUNT IS NAMED, never quietly folded into the budget
    let mut unsettled: Vec<String> = evidence.iter().filter(|r| r.samples != 0 && r.mounts.is_empty()).map(|r| r.route.clone()).collect();
    unsettled.extend(unsampled);
    let reason = format!(
        "{} route(s) measured, worst mount {}, settle {}{}",
        evidence.len(),
        worst.map_or_else(|| "NOT MEASURABLE".to_string(), |w| format!("{w:.2}s")),
        if budget != 0.0 { format!("{budget:.1}") } else { "0.0 (none to declare)".to_string() },
        if unsettled.is_empty() { String::new() } else { format!("; {} route(s) never settled", unsettled.len()) }
    );
    let extra = vec![
        ("routes", Value::List(sampled.iter().map(|r| s(r)).collect())),
        ("stanza", s(&text)),
        ("evidence", evidence_values()),
        ("unreachable", unreachable_values()),
        ("skipped", Value::List(unsettled.iter().map(|r| s(r)).collect())),
        ("ambiguous", Value::List(ambiguous.iter().map(|r| s(r)).collect())),
        ("budget_check", budget_check),
    ];
    let mut out = learn::result("learned", url, &reason, extra);
    let mut code = 0;
    if parsed.flags.contains(&"--write") {
        let door = Door::new(&env);
        let wrote = under_interrupt_scope(|| learn_write(parsed, url, &sampled, &canvas_routes, budget, &directory, &door));
        if wrote.get("state").and_then(Value::as_str) != Some("written") {
            code = 1;
        }
        if let Value::Dict(items) = &mut out {
            items.push(("profile_file".to_string(), wrote));
        }
    }
    let stdout = if as_json { crate::doctor::render_flat(out, true) } else { render_learn(&out) };
    Answer { stdout, stderr: String::new(), code }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(argv: &[&str]) -> Parsed {
        let mut v = vec!["learn".to_string()];
        v.extend(argv.iter().map(|a| (*a).to_string()));
        crate::argparse::parse(&v)
    }

    #[test]
    fn the_profile_file_is_written_with_the_interrupt_watched() {
        assert!(under_interrupt_scope(iris_proc::interrupt::installed), "a scope is installed while the writer runs");
    }

    #[test]
    fn a_numeric_that_is_not_finite_is_the_default_and_the_rest_are_clamped() {
        assert_eq!(bounded_f(Some("nan"), 14.0, 0.5, 60.0), 14.0);
        assert_eq!(bounded_f(Some("inf"), 14.0, 0.5, 60.0), 14.0);
        assert_eq!(bounded_f(Some("-inf"), 14.0, 0.5, 60.0), 14.0);
        assert_eq!(bounded_f(Some("0"), 14.0, 0.5, 60.0), 0.5);
        assert_eq!(bounded_f(Some("1e9"), 14.0, 0.5, 60.0), 60.0);
        assert_eq!(bounded_f(None, 14.0, 0.5, 60.0), 14.0);
        assert_eq!(bounded_i(Some("-3"), 2, 0, 6), 0);
        assert_eq!(bounded_i(Some("99999999999999999999999"), 25, 1, 200), 200);
        assert_eq!(bounded_i(None, 2, 1, 10), 2);
    }

    #[test]
    fn a_write_that_can_never_be_written_is_refused_by_the_gate_before_any_browser() {
        let dir = "/nowhere/profiles";
        let force_alone = write_gate(&parse(&["http://localhost:1/", "--force"]), "http://localhost:1/", dir).unwrap();
        assert_eq!(force_alone.get("reason").and_then(Value::as_str), Some("--force only means something with --write"));
        let no_name = write_gate(&parse(&["http://localhost:1/", "--write"]), "http://localhost:1/", dir).unwrap();
        assert!(no_name.get("reason").and_then(Value::as_str).unwrap().starts_with("--write needs --name"));
        let remote = write_gate(&parse(&["http://example.com/", "--write", "--name", "x"]), "http://example.com/", dir).unwrap();
        assert!(remote.get("reason").and_then(Value::as_str).unwrap().contains("always local and http"));
        let https = write_gate(&parse(&["https://localhost/", "--write", "--name", "x"]), "https://localhost/", dir).unwrap();
        assert!(https.get("reason").and_then(Value::as_str).unwrap().contains("https://localhost"));
        assert!(write_gate(&parse(&["http://localhost:1/"]), "http://localhost:1/", dir).is_none());
    }

    #[test]
    fn the_worst_row_is_the_first_of_a_tie_and_a_zero_mount_is_none() {
        let row = |route: &str, m: Option<f64>| Row { route: route.to_string(), samples: 1, mounts: Vec::new(), worst_mount: m, canvases: None, census: None, notes: Vec::new() };
        let rows = vec![row("/a", Some(0.0)), row("/b", Some(1.5)), row("/c", Some(1.5)), row("/d", None)];
        assert_eq!(worst_row(&rows).map(|r| r.route.as_str()), Some("/b"));
        assert!(worst_row(&[row("/a", None), row("/b", Some(0.0))]).is_none());
    }

    #[test]
    fn the_human_form_is_the_pythons_columns() {
        let out = learn::result(
            "learned",
            "http://localhost:1/",
            "1 route(s) measured, worst mount 0.50s, settle 1.0",
            vec![
                ("stanza", s("STANZA")),
                ("evidence", Value::List(vec![Row { route: "/".to_string(), samples: 2, mounts: vec![0.5], worst_mount: Some(0.5), canvases: Some(Value::Int(0)), census: None, notes: vec!["n".to_string()] }.to_value()])),
                ("unreachable", Value::List(vec![learn::Unreachable { route: "/x".to_string(), reason: "404".to_string(), no_document: false }.to_value()])),
            ],
        );
        let text = render_learn(&out);
        assert_eq!(
            text,
            "learned  1 route(s) measured, worst mount 0.50s, settle 1.0\n\nSTANZA\n\nEVIDENCE (check these rather than trusting the stanza)\n  /                                  samples=2   worst_mount=0.50s     canvases=0\n      note: n\n  UNREACHABLE /x: 404\n"
        );
    }
}
