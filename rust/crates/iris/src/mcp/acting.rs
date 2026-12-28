//! The acting tools over a session THIS process holds (P8-40, stage 5): `iris_act` (one verb, or `--steps`, with the `dialog` verb), `iris_upload` and `iris_flow save|run`, each the
//! `session.live(...)` half of the frozen `cmd_act`, `cmd_upload` and `cmd_flow`, which a CLI process can never reach (T-25) and the MCP server is the one process that does.
//!
//! The shape of every one is the Python's, in the Python's order: what the caller chose is judged where the Python judges it (`--hold`, the target count, the batch's shape), then
//! `session.require_live` (`dialog_ok` only for the verb or the flow whose first step ANSWERS the dialog), then the verb over the session's browser, its OWN ref table, its pointer and
//! its typed credentials (`SessionState`), a step logged where the Python logs one, and the session's verdict laid on the answer.
//!
//! **ONE LEDGER.** The library's step log is [`batch::Ledger`] (rows of values) and the session's is `Session.steps`. A call lends the library the session's own rows
//! ([`Lent`]) and gives back whatever it logged, in a `Drop`, so a step logged before a panic is still in the session and `flow save` reads one list. The ledger the verdict, `session_steps`
//! and `flow.save` read is the session's.
//!
//! **A HUMANISED ACT IS A HAND OVER THE SESSION'S POINTER** (P8-44, stage 6): `humanize` and `speed` ride on the single act exactly as `cli._act_once` reads them, and the glide runs over the
//! pointer `SessionState` holds (`Session.pointer`, seeded 0, so one session is one sequence of paths, reset by a tab switch). A batch step never has a hand (`humanize=False` in `_steps_plan`).

use iris_browser::discover;
use iris_ritual::baseline::Page;
use iris_ritual::act::gate::DEFAULT_DEADLINE;
use iris_ritual::act::hold::hold_refusal;
use iris_ritual::act::hooks::RealHooks;
use iris_ritual::act::pointer::PointerModel;
use iris_ritual::act::real::RealDrive;
use iris_ritual::act::steps::step_result;
use iris_ritual::act::vocab::{DIALOG_VERB, PIXEL_HOLD_REFUSAL};
use iris_ritual::batch::{self, Ledger, OnceArgs, PlanStep, SessionView};
use iris_ritual::flow as ritual_flow;
use iris_ritual::sessions::{Host, Step};
use iris_ritual::uploads;
use iris_script::flow as script_flow;
use iris_state::dirs::{self, Platform, ProcessEnv};
use iris_state::outpath::Door;
use iris_verdict::numeric;
use iris_verdict::{pystr, Value};

use crate::argparse::Parsed;
use crate::mcp::held::{gate, vanished, Raised};
use crate::mcp::shared::{self, SessionState};

type Out = Result<Value, Raised>;

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

/// Does this call hold a session's act, upload or flow? (`flow validate` needs no session and never lands here.)
#[must_use]
pub fn handles(parsed: &Parsed) -> bool {
    match parsed.path {
        "act" | "upload" => true,
        "flow" => matches!(parsed.value("action"), Some("save" | "run")),
        _ => false,
    }
}

/// Answer one acting verb over the held session `sid`.
///
/// # Errors
/// The exception a verb raises where the Python's would, or the named refusal of a call with no native path (an empty `exc`).
pub fn answer(host: &Host<'_>, parsed: &Parsed, sid: &str) -> Out {
    match parsed.path {
        "act" => act_held(host, parsed, sid),
        "upload" => upload_held(host, parsed, sid),
        _ => flow_held(host, parsed, sid),
    }
}

fn raised(r: &iris_ritual::act::Raise) -> Raised {
    Raised { exc: r.class(), detail: r.message() }
}

// ---------------------------------------------------------------------------------------------------------------------
// the one ledger
// ---------------------------------------------------------------------------------------------------------------------

/// The session's own steps, lent to the library as a [`Ledger`] and given back, whatever happens, with what the library logged.
struct Lent<'a> {
    steps: &'a mut Vec<Step>,
    ledger: Ledger,
    from: usize,
}

impl<'a> Lent<'a> {
    fn new(steps: &'a mut Vec<Step>) -> Lent<'a> {
        let ledger = Ledger { steps: steps.iter().map(Step::to_value).collect() };
        let from = ledger.steps.len();
        Lent { steps, ledger, from }
    }
}

impl Drop for Lent<'_> {
    fn drop(&mut self) {
        for row in self.ledger.steps.iter().skip(self.from) {
            if let Some(step) = Step::from_value(row) {
                self.steps.push(step);
            }
        }
    }
}

/// `dict(res, session_verdict=, session_worst_step=, session_steps=)`.
fn with_session_keys(mut res: Value, ledger: &Ledger) -> Value {
    let (verdict, worst, steps) = ledger.verdict_keys();
    res.insert("session_verdict", Value::Str(verdict));
    res.insert("session_worst_step", worst);
    res.insert("session_steps", steps);
    res
}

// ---------------------------------------------------------------------------------------------------------------------
// iris_act
// ---------------------------------------------------------------------------------------------------------------------

/// `cli._hold_of(raw)`: `(seconds, None)` for a usable `--hold`, `(None, None)` for none, or `(None, why)`. The option is TEXT (a number, or a marked JSON value that is not one).
fn hold_of(raw: Option<&str>) -> (Option<f64>, Option<String>) {
    let Some(raw) = raw else { return (None, None) };
    if let Some(marked) = raw.strip_prefix('\0') {
        let got: String = marked.split_once(':').map_or(String::new(), |(_, rest)| rest.chars().take(20).collect());
        return (None, Some(format!("hold must be a number of seconds, got {got}; nothing was dispatched")));
    }
    let value = match pystr::float_from_str(raw) {
        Some(f) => Value::Float(f),
        None => return (None, numeric::hold_problem(&s(raw)).map(|why| format!("{why}; nothing was dispatched"))),
    };
    match numeric::hold_problem(&value) {
        Some(why) => (None, Some(format!("{why}; nothing was dispatched"))),
        None => (pystr::float_from_str(raw), None),
    }
}

/// The single-act arguments that must be at their defaults beside `--steps`, in the order the refusal names them (`cli._STEP_EXCLUSIVE`).
fn exclusive_extras(parsed: &Parsed) -> Vec<&'static str> {
    let mut extra = Vec::new();
    for (key, flag) in [
        ("verb", "--verb"),
        ("ref", "--ref"),
        ("offtree", "--offtree"),
        ("offtree_text", "--offtree-text"),
        ("offtree_nth", "--offtree-nth"),
        ("at", "--at"),
        ("role", "--role"),
        ("name", "--name"),
        ("name_mode", "--name-mode"),
        ("nth", "--nth"),
        ("value", "--value"),
        ("text", "--text"),
        ("to", "--to"),
    ] {
        if parsed.value(flag).is_some() {
            extra.push(key);
        }
    }
    for (key, flag) in [("effect", "--effect"), ("humanize", "--humanize"), ("fast", "--fast")] {
        if parsed.flags.contains(&flag) {
            extra.push(key);
        }
    }
    // `cadence` and `speed` are numbers: a value equal to the default is no argument (`"0"` is `0.0`), and `nan` is not equal to anything
    if parsed.value("--cadence").and_then(pystr::float_from_str).is_some_and(|c| c.is_nan() || c != 0.0) {
        extra.push("cadence");
    }
    if parsed.value("--speed").and_then(pystr::float_from_str).is_some_and(|c| c.is_nan() || c != iris_ritual::act::pacing::DEFAULT_SPEED) {
        extra.push("speed");
    }
    if parsed.value("--hold").is_some() {
        extra.push("hold");
    }
    extra
}

/// `cli._steps_plan(args)`: the batch checked whole BEFORE the session is touched.
fn steps_plan_of(parsed: &Parsed) -> Result<Vec<PlanStep>, Value> {
    let extra = exclusive_extras(parsed);
    if !extra.is_empty() {
        let named: Vec<String> = extra.iter().map(|k| format!("--{}", k.replace('_', "-"))).collect();
        return Err(batch::refusal(
            batch::REFUSED_STATE,
            &[format!("steps cannot be combined with {}: a batch is the whole act, and each step carries its own verb, target and value", named.join(", "))],
            None,
        ));
    }
    batch::steps_plan(parsed.value("--steps").unwrap_or(""))
}

fn float_of(parsed: &Parsed, flag: &str, default: f64) -> f64 {
    parsed.value(flag).and_then(pystr::float_from_str).unwrap_or(default)
}

fn int_value(parsed: &Parsed, flag: &str) -> Option<Value> {
    parsed.value(flag).and_then(crate::types::py_int).map(Value::Int)
}

/// `cmd_act`'s `session.live` half.
#[allow(clippy::too_many_lines)]
fn act_held(host: &Host<'_>, parsed: &Parsed, sid: &str) -> Out {
    let steps_given = parsed.value("--steps").is_some();
    let verb = parsed.value("--verb");
    let mut plan: Option<Vec<PlanStep>> = None;
    let is_dialog;
    let (offtree, at, ref_) = (parsed.value("--offtree").filter(|v| !v.is_empty()), parsed.value("--at").filter(|v| !v.is_empty()), parsed.value("--ref").filter(|v| !v.is_empty()));
    let located = ["--role", "--name", "--nth", "--name-mode"].iter().any(|f| parsed.value(f).is_some());
    let humanize = parsed.flags.contains(&"--humanize");
    if steps_given {
        match steps_plan_of(parsed) {
            Err(refusal) => return Ok(refusal),
            Ok(p) => {
                is_dialog = p.first().is_some_and(|step| step.verb == DIALOG_VERB);
                plan = Some(p);
            }
        }
    } else {
        if let Some(refused) = crate::act_cli::placeholder_refusal(parsed) {
            return Ok(refused);
        }
        let Some(verb) = verb else {
            return Ok(step_result("unverified:no-target", None, "act needs a verb (--verb), or --steps for a list of them. Nothing was sent.", vec![]));
        };
        if offtree.is_some() && humanize {
            // REFUSED RATHER THAN IGNORED: `act_offtree` takes no pointer and cannot glide
            return Ok(step_result(
                "unverified:no-hand-offtree",
                Some(verb),
                "--humanize needs a ref, and --offtree drives a node that has none. iris will not pretend to have moved a cursor it cannot move: re-run without --humanize, or target the node by ref if it has one.",
                vec![],
            ));
        }
        is_dialog = verb == DIALOG_VERB;
        let targets = [ref_.is_some(), offtree.is_some(), at.is_some(), located].iter().filter(|t| **t).count();
        if !is_dialog && targets != 1 {
            return Ok(step_result(
                "unverified:no-target",
                Some(verb),
                &format!(
                    "act needs exactly one target and got {targets}. Pass --ref for a node from observe's listing, --role and --name (and --nth when several match) to act on a control by what it is called, with no observe first, --offtree for a clickable node with no addressable role (which observe reports separately and gives no ref), or --at x,y for a POINT, which names nothing and marks the session unverified."
                ),
                vec![],
            ));
        }
        // `--hold` IS CHECKED BEFORE THE SESSION IS TOUCHED: a hold that is not a number, is out of range or is on a verb that cannot hold dispatches nothing and reads nothing
        let (held, why) = hold_of(parsed.value("--hold"));
        let mut why = why.or_else(|| hold_refusal(verb, held.map(Value::Float).as_ref()));
        if why.is_none() && held.is_some() && at.is_some() {
            why = Some(PIXEL_HOLD_REFUSAL.to_string());
        }
        if let Some(why) = why {
            return Ok(step_result("unverified:bad-value", Some(verb), &why, vec![]));
        }
    }
    // `dialog_ok` ONLY FOR THE VERB THAT ANSWERS IT: every other verb is refused while a dialog is open. A batch is ONE touch: it asks once, for its first step.
    if let Some((state, reason)) = gate(host, sid, is_dialog) {
        return Ok(match &plan {
            Some(p) => batch::refusal(&state, &[reason], Some(p.len())),
            None => step_result(&state, verb, &reason, vec![]),
        });
    }
    // what the single act reads off the command line
    let verb = verb.unwrap_or("");
    if plan.is_none() && !is_dialog {
        if let Some(point) = at {
            if let Err(why) = batch::parse_point(point) {
                // BEFORE ANY READING OF THE PAGE: a bad point touches no browser
                return Ok(step_result("unverified:no-target", Some(verb), &format!("invalid --at: {why}"), vec![]));
            }
        }
    }
    let default_deadline = float_of(parsed, "--deadline", DEFAULT_DEADLINE);
    let env = ProcessEnv;
    let state = shared::state_of(sid);
    let mut guard = state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let st: &mut SessionState = &mut guard;
    // A LIVE TAKE'S CAMERA draws the pointer's glide and opens a click's ripple where it lands (P8-46): its watchers are bound to the session's pointer for this verb, and taken off when no take
    // films this session. A tab switch gives the session a new pointer, so this is a bind per verb.
    let watchers = host.token_of(sid).and_then(|token| host.takes().pointer_watchers(sid, token));
    st.pointer.set_watch(watchers.as_ref().map(|w| std::sync::Arc::clone(&w.cursor)));
    st.pointer.set_landing_watch(watchers.as_ref().map(|w| std::sync::Arc::clone(&w.landing)));
    let done = host.with_session(sid, |sess| -> Out {
        let (browser, page, _url, steps) = sess.parts_mut();
        let page: &Page = page;
        let mut lent = Lent::new(steps);
        let mut hooks = RealHooks::new(&env);
        let mut drive = RealDrive::new(browser, page, &mut st.act);
        let nodes: Option<&[Value]> = match &st.last_nodes {
            Value::List(l) => Some(l.as_slice()),
            _ => None,
        };
        let pointer: &mut dyn PointerModel = &mut st.pointer;
        let mut view = SessionView { refs: &mut st.refs, nodes, ledger: &mut lent.ledger, pointer: Some(pointer) };
        if let Some(plan) = &plan {
            let res = batch::act_steps(&mut drive, &mut view, &mut hooks, plan, default_deadline).map_err(|r| raised(&r))?;
            return Ok(res);
        }
        if is_dialog {
            if ref_.is_some() || offtree.is_some() || at.is_some() || located {
                return Ok(step_result(
                    "unverified:no-target",
                    Some(verb),
                    "the dialog verb answers the dialog that is open and takes no ref, locator, offtree or point; pass `value` accept or dismiss (and `text` for a prompt). Nothing was sent.",
                    vec![],
                ));
            }
            let (res, logged) = batch::dialog_once(&mut drive, view.ledger, &mut hooks, verb, parsed.value("--value"), parsed.value("--text"));
            return Ok(if logged { with_session_keys(res, view.ledger) } else { res });
        }
        let mut a = OnceArgs::new(verb, default_deadline);
        a.ref_ = parsed.value("--ref").map(str::to_string);
        a.offtree = parsed.value("--offtree").map(s);
        a.offtree_text = parsed.value("--offtree-text").map(s);
        a.offtree_nth = int_value(parsed, "--offtree-nth");
        a.at = parsed.value("--at").map(str::to_string);
        a.role = parsed.value("--role").map(s);
        a.name = parsed.value("--name").map(s);
        a.name_mode = parsed.value("--name-mode").map(s);
        a.nth = int_value(parsed, "--nth");
        a.value = parsed.value("--value").map_or(Value::Null, s);
        a.fast = parsed.flags.contains(&"--fast");
        a.cadence = Value::Float(float_of(parsed, "--cadence", 0.0));
        a.to = parsed.value("--to").map(s);
        a.hold = hold_of(parsed.value("--hold")).0;
        a.effect = parsed.flags.contains(&"--effect");
        a.humanize = humanize;
        a.speed = float_of(parsed, "--speed", iris_ritual::act::pacing::DEFAULT_SPEED);
        let res = batch::act_once(&mut drive, &mut view, &mut hooks, &a, false).map_err(|r| raised(&r))?;
        // The SESSION verdict, not this step's: a fail on step 3 is still the answer after a clean step 7
        Ok(with_session_keys(res, view.ledger))
    });
    done.unwrap_or_else(|| {
        let (state, reason) = vanished(sid);
        Ok(match &plan {
            Some(p) => batch::refusal(&state, &[reason], Some(p.len())),
            None => step_result(&state, Some(verb), &reason, vec![]),
        })
    })
}

// ---------------------------------------------------------------------------------------------------------------------
// iris_upload
// ---------------------------------------------------------------------------------------------------------------------

fn upload_block(extra: Vec<(&str, Value)>) -> Vec<(&str, Value)> {
    let mut out = vec![("upload", uploads::block(vec![]))];
    out.extend(extra);
    out
}

/// `cmd_upload`'s `session.live` half: files into an `<input type=file>` of a session opened with `--allow-uploads DIR`. Off unless the session named a root at open.
fn upload_held(host: &Host<'_>, parsed: &Parsed, sid: &str) -> Out {
    if let Some((state, reason)) = gate(host, sid, false) {
        return Ok(step_result(&state, Some("upload"), &reason, upload_block(vec![])));
    }
    let ref_ = parsed.value("--ref").unwrap_or("");
    let paths = parsed.all("--path");
    let raws = if paths.is_empty() { None } else { Some(Value::List(paths.iter().map(|p| s(p)).collect())) };
    let env = ProcessEnv;
    let judge = uploads::Judge::new(&env, Platform::current(), crate::doctor::checkout().map(|c| c.to_string_lossy().into_owned()));
    let state = shared::state_of(sid);
    let mut guard = state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let st: &mut SessionState = &mut guard;
    host.with_session(sid, |sess| -> Out {
        let config = sess.uploads.clone();
        let isolation = sess.isolation();
        let artifact = sess.artifact_dir.clone();
        let res = match &config {
            None => uploads::off_result(),
            Some(cfg) => {
                let mut hooks = RealHooks::new(&env);
                let mut drive = RealDrive::new(sess.browser(), sess.page(), &mut st.act);
                match judge.upload(&mut drive, &st.refs, ref_, raws.as_ref(), &cfg.root, cfg.max_bytes, Some(isolation), None, uploads::CALL_TIMEOUT, &artifact, &mut hooks) {
                    Ok(r) => r,
                    // AN ESCAPING RAISE IS NOT A STEP: `cmd_upload` catches nothing, so the exception reaches `mcp_server._call`, which answers a tool error (the type and a
                    // message scrubbed of every configured password, escaped and bounded) or, for a class it does not list, the -32603 that names only the type. Nothing is logged.
                    Err(raise) => return Err(raised(&raise)),
                }
            }
        };
        let block = res.get("upload").cloned().unwrap_or(Value::Null);
        let field = |k: &str| block.get(k).cloned().unwrap_or(Value::Null);
        // NAMES AND SIZES ONLY: the paths the caller gave are not kept anywhere, so `flow.save` has none to write
        sess.log_step_with("upload", vec![("ref", s(ref_)), ("state", res.get("state").cloned().unwrap_or(Value::Null)), ("files", field("files")), ("cause", field("cause"))]);
        Ok(with_session_keys(res, &Ledger { steps: sess.ledger() }))
    })
    .unwrap_or_else(|| {
        let (state, reason) = vanished(sid);
        Ok(step_result(&state, Some("upload"), &reason, upload_block(vec![])))
    })
}

// ---------------------------------------------------------------------------------------------------------------------
// iris_flow
// ---------------------------------------------------------------------------------------------------------------------

fn flow_roots() -> Result<script_flow::FlowRoots, Raised> {
    let config = dirs::config_dir(Platform::current(), &ProcessEnv).map_err(|e| Raised { exc: "OSError", detail: format!("iris: no configuration location ({e:?})") })?;
    Ok(script_flow::FlowRoots { config: iris_os::path::separated(&config, "flows"), checkout: crate::doctor::checkout().map(|c| c.join("flows").to_string_lossy().into_owned()) })
}

/// `cli._leads_with_a_dialog_step(path)`: is the first step of the flow at `path` (a pause aside) a `dialog` step? False on ANY trouble.
fn leads_with_a_dialog_step(path: &str, roots: &script_flow::FlowRoots) -> bool {
    let Ok(resolved) = script_flow::flow_path(path, roots) else { return false };
    let Ok(doc) = script_flow::load(&resolved) else { return false };
    let steps: Vec<&Value> = match doc.get("steps") {
        Some(Value::List(l)) => l.iter().filter(|st| matches!(st, Value::Dict(_)) && st.get("kind").and_then(Value::as_str) != Some("pause")).collect(),
        _ => Vec::new(),
    };
    steps.first().is_some_and(|st| st.get("kind").and_then(Value::as_str) == Some("dialog"))
}

fn number(n: f64) -> Value {
    if n.is_finite() && n == n.trunc() && n.abs() < 9e15 { Value::Int(n as i64) } else { Value::Float(n) }
}

fn window_value(w: Option<(i64, i64)>) -> Value {
    w.map_or(Value::Null, |(a, b)| Value::List(vec![Value::Int(a), Value::Int(b)]))
}

/// `cmd_flow`'s `session.live` half for `save` and `run`.
#[allow(clippy::too_many_lines)]
fn flow_held(host: &Host<'_>, parsed: &Parsed, sid: &str) -> Out {
    let action = parsed.value("action").unwrap_or("");
    let path_arg = parsed.value("path").unwrap_or("");
    let roots = match flow_roots() {
        Ok(r) => r,
        Err(r) => return Ok(ritual_flow::result("unverified:flow", &r.detail)),
    };
    // A FLOW WHOSE FIRST STEP ANSWERS A DIALOG may run on a session that is holding one: any other first step is refused while a dialog is open, with no CDP call
    if let Some((state, reason)) = gate(host, sid, action == "run" && leads_with_a_dialog_step(path_arg, &roots)) {
        return Ok(ritual_flow::result(&state, &reason));
    }
    let path = match script_flow::flow_path(path_arg, &roots) {
        Ok(p) => p,
        Err(script_flow::PathError::Refused(why)) => return Ok(ritual_flow::result("unverified:flow", &why)),
    };
    let env = ProcessEnv;
    let outside = parsed.flags.contains(&"--outside-root");
    let route = parsed.value("--route").map_or(Value::Null, s);
    let discovery = shared::get().map_or(discover::Mode::PythonParity, |sh| sh.discovery);
    let browser_build = discover::discover_with(discovery, std::env::var_os(discover::IRIS_CHROME_ENV).as_deref(), &env, iris_browser::pin::Target::current()).path().map_or(Value::Null, s);
    let state = shared::state_of(sid);
    let mut guard = state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let st: &mut SessionState = &mut guard;
    host.with_session(sid, |sess| -> Out {
        let (device, dpr, window, opening) = {
            let emu = sess.browser().emulated();
            (emu.device.clone(), emu.dpr, emu.window, emu.opening_window)
        };
        let head = ritual_flow::Head {
            browser_build: browser_build.clone(),
            route: route.clone(),
            dpr: dpr.map_or(Value::Null, number),
            device: device.map_or(Value::Null, Value::Str),
            ..ritual_flow::Head::default()
        };
        if action == "save" {
            // THE WINDOW A SAVED FLOW'S STEPS RAN IN: the opening page's after a tab switch, else the browser's window
            let head = ritual_flow::Head { viewport: window_value(opening.or(window)), ..head };
            let mut steps = sess.ledger();
            // a password this session typed is known now, so no step that holds it is copied, whenever it was taken
            ritual_flow::mark_known(&mut steps, &st.act.secrets);
            let flows_dirs: Vec<String> = std::iter::once(roots.config.clone()).chain(roots.checkout.clone()).collect();
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64());
            let doc = match ritual_flow::save(&Door::new(&env), &steps, &path, outside, &flows_dirs, &head, now) {
                Ok(d) => d,
                Err(e) => return Ok(ritual_flow::result("refused:out", &format!("iris did not write the flow: {}", e.0))),
            };
            // dialog answers written WITHOUT the text they were given (it reached no page): said, never dropped silently
            let unsaved = steps.iter().filter(|st| st.get("text_withheld").is_some_and(iris_ritual::act::truthy) && !st.get("text_answered").is_some_and(iris_ritual::act::truthy)).count();
            let mut answer = saved_answer(&doc, &path, outside, &flows_dirs, &env);
            if unsaved > 0 {
                let reason = answer.get("reason").and_then(Value::as_str).unwrap_or("").to_string();
                answer.insert("reason", Value::Str(format!("{reason}; the text given to {unsaved} dialog answer(s) is not saved (iris never writes one)")));
            }
            return Ok(answer);
        }
        let doc = match script_flow::load(&path) {
            Ok(d) => d,
            Err(why) => return Ok(ritual_flow::result("unverified:flow", &why)),
        };
        let current = ritual_flow::header(&ritual_flow::Head { viewport: window_value(window), ..head });
        let url = sess.url.clone();
        let artifact = sess.artifact_dir.clone();
        let mut hooks = RealHooks::new(&env);
        let mut drive = RealDrive::new(sess.browser(), sess.page(), &mut st.act);
        let opts = ritual_flow::RunOpts {
            artifact_dir: (!artifact.is_empty()).then_some(artifact.as_str()),
            current_header: Some(&current),
            target_url: Some(&url),
            // The session's own table: a `near` token out of it is one the caller can act through
            addressable: true,
            ..ritual_flow::RunOpts::default()
        };
        // AN ESCAPING RAISE IS NOT A `failed` ANSWER: `cmd_flow` catches nothing around `flow.run`, so the exception reaches `mcp_server._call` (a tool error with the type and a scrubbed,
        // escaped and bounded message, or the -32603 that names only the type)
        ritual_flow::run(&mut drive, &mut st.refs, &mut hooks, &doc, &opts).map_err(|raise| raised(&raise))
    })
    .unwrap_or_else(|| {
        let (state, reason) = vanished(sid);
        Ok(ritual_flow::result(&state, &reason))
    })
}

/// The answer of `flow save`: what was written, what was skipped and why.
fn saved_answer(doc: &Value, path: &str, outside: bool, flows_dirs: &[String], env: &ProcessEnv) -> Value {
    let list = |k: &str| match doc.get(k) {
        Some(Value::List(l)) => l.clone(),
        _ => Vec::new(),
    };
    let (steps, skipped) = (list("steps"), list("skipped"));
    let named = Door::new(env).named_out(path, outside, false, flows_dirs);
    // the steps refused because they carried a credential are named apart from the ones that merely had no locator, because the remedy differs
    let refused = skipped.iter().filter(|sk| sk.get("state").and_then(Value::as_str) == Some(ritual_flow::CREDENTIAL_STATE)).count();
    let truncated = doc.get("truncated_at").filter(|v| iris_ritual::act::truthy(v)).cloned();
    let mut reason = format!("wrote {} step(s) to {path}", steps.len());
    if !skipped.is_empty() {
        reason.push_str(&format!("; {} step(s) could not be written", skipped.len()));
    }
    if refused > 0 {
        reason.push_str(&format!(" ({refused} of them carried a credential and were refused on purpose; see `skipped`)"));
    }
    if let Some(at) = &truncated {
        let not_saved = doc.get("not_saved").map_or_else(String::new, iris_script::pyrepr::str_of);
        reason.push_str(&format!("; the flow ENDS at the {}: {not_saved} step(s) after it ran in another tab and are NOT saved", iris_script::pyrepr::str_of(at)));
    }
    let mut out = vec![("state".to_string(), s("saved")), ("reason".to_string(), Value::Str(reason)), ("path".to_string(), Value::Str(named.out.clone())), ("steps".to_string(), Value::Int(steps.len() as i64))];
    if named.outside_root {
        out.push(("outside_root".to_string(), Value::Bool(true)));
    }
    if truncated.is_some() {
        out.push(("truncated_at".to_string(), doc.get("truncated_at").cloned().unwrap_or(Value::Null)));
        out.push(("not_saved".to_string(), doc.get("not_saved").cloned().unwrap_or(Value::Null)));
    }
    out.push(("skipped".to_string(), Value::List(skipped)));
    out.push(("header".to_string(), doc.get("header").cloned().unwrap_or(Value::Null)));
    Value::Dict(out)
}
