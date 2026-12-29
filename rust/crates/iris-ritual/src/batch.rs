//! THE BATCH RUNNER (`iris/batch.py` and `cli._act_once`, `_dialog_once`, `_act_steps`; P8-37): a list of acts run against a live session, stopping at the first one that is not `acted`.
//!
//! An agent that knows its next five moves used to pay five tool calls. A batch is those five acts in one call, and it is held to the two rules that make batching safe:
//!
//! - **IT IS VALIDATED WHOLE BEFORE ANYTHING RUNS** ([`validate`]). A bad step anywhere (an unknown verb, two targets, a credential placeholder, a twenty-first step) refuses the batch by name, with
//!   the step's number, and the page is exactly as it was.
//! - **IT STOPS AT THE FIRST STEP THAT IS NOT `acted`** ([`run`]), and says what did not run: the rest are rows with state `not-attempted`. A batch is `acted` only when EVERY step is, never `pass`.
//!
//! A batch holds `act` steps (the thirteen verbs, one target each, by `ref` or by `role` and `name`) and `dialog` steps. It holds no `check`, `wait` or `navigate` step: those are flow steps
//! (`flow.run`, P8-39), and `STEP_KEYS` has no key for them. A CREDENTIAL IS NEVER IN A BATCH: a `{{user}}` or `{{pass}}` placeholder in any step is `refused:credential-step` before anything runs, and
//! a step that turns out to aim a text verb at a credential field is refused AT THAT STEP with nothing dispatched (`ActArgs::refuse_credential`), and what was typed never reaches a reason, a row or
//! the ledger (`act_once` seals a step's `value` when the result says `sensitive`).
//!
//! [`act_steps`] is `cli._act_steps`: each step is [`act_once`] (the one body a single act and every batch step run through, over the `act`, `act_locator`, `act_offtree` and `act_at` doors) and then
//! the step's [`Ledger::log_step`]. A CLI process holds no session (T-25), so the front answers `act --steps` as the registry's refusal; the caller that holds one is the MCP server (P8-40), and
//! the tests here.

use iris_script::flow as script_flow;
use iris_script::locators as script_locators;
use iris_script::pyrepr;
use iris_script::screenplay;
use iris_verdict::{arms, pystr, text, Value};

use crate::act::acts::{act, locator_of, ActArgs, StepHooks};
use crate::act::at::act_at_with;
use crate::act::dialogs::answer_dialog;
use crate::act::doors::{act_locator, attach_refs, locator_problem, refs_before};
use crate::act::gate::MAX_DEADLINE;
use crate::act::hold::hold_refusal;
use crate::act::offtree::act_offtree;
use crate::act::pacing::MAX_CADENCE;
use crate::act::pointer::PointerModel;
use crate::act::steps::{ledger_verdict, step_result};
use crate::act::vocab::{ACT_VERBS, DIALOG_NOT_HELD_STATE, DIALOG_VERB};
use crate::act::{truthy, vs, Drive, R};
use crate::locators::locator;
use crate::observe::RefTable;
use crate::pydict;

/// The most steps one batch may hold. Each is a gated act with a settle and a before and after listing, so the cost is real.
pub const MAX_STEPS: usize = 20;
/// The longest a batch starts new steps for, in seconds, checked BETWEEN steps.
pub const MAX_BATCH_SECONDS: f64 = 120.0;
/// What a step may carry. Anything else is refused by name rather than ignored.
pub const STEP_KEYS: [&str; 13] = ["verb", "ref", "role", "name", "name_mode", "nth", "value", "text", "fast", "cadence", "to", "deadline", "hold"];
/// Single-act arguments a batch will not take, named in the refusal so the caller knows they exist.
pub const SINGLE_ONLY: [&str; 7] = ["offtree", "offtree_text", "offtree_nth", "at", "effect", "humanize", "speed"];
/// The state of a batch that refused to start: a step or the shape is wrong. `nothing ran`.
pub const REFUSED_STATE: &str = "refused:steps";
pub const TOO_MANY_STATE: &str = "refused:too-many-steps";
pub const BUDGET_STATE: &str = "unverified:batch-budget";
pub const NOT_ATTEMPTED: &str = "not-attempted";
/// The step-result keys a batch row leaves out.
pub const DROPPED_FROM_ROWS: [&str; 8] = ["actionable", "dom_before", "dom_after", "url_before", "artifact", "effect", "glide_seconds", "glide_adjusted"];
/// A row's reason is cut here.
pub const ROW_REASON_LIMIT: usize = 300;
/// The ids a row lists each way.
pub const ROW_REFS_LIMIT: usize = 10;
/// What a whole batch answer may spend on its rows (JSON characters).
pub const ROWS_BUDGET: usize = 28_000;
const DETAIL_DROPPED: [&str; 3] = ["receipt", "point", "events"];

fn shown(v: &Value) -> String {
    text::printable(&pyrepr::str_of(v), Some(40)).into_string()
}

fn given<'a>(step: &'a Value, key: &str) -> Option<&'a Value> {
    step.get(key).filter(|v| !matches!(v, Value::Null))
}

fn num(v: &Value) -> Option<f64> {
    match v {
        Value::Int(n) => Some(*n as f64),
        Value::Float(f) => Some(*f),
        _ => None,
    }
}

/// One validated step, normalised (`n` from 1, every key present).
#[derive(Clone, Debug, PartialEq)]
pub struct PlanStep {
    pub n: usize,
    pub verb: String,
    pub ref_: Option<String>,
    pub role: Option<String>,
    pub name: Option<String>,
    pub nth: Option<i64>,
    pub name_mode: Option<String>,
    pub value: Option<String>,
    pub text: Option<String>,
    pub fast: bool,
    /// `step.get("cadence") or 0.0`.
    pub cadence: Value,
    pub to: Option<String>,
    pub deadline: Option<Value>,
    pub hold: Option<Value>,
}

/// `batch._flow_step(step)`: one batch step in the FLOW-STEP shape, so the screenplay validator and `flow.unsubstituted` read it.
fn flow_step(step: &Value) -> Value {
    let dict_str = |k: &str| step.get(k).cloned().unwrap_or(Value::Null);
    if matches!(step.get("verb"), Some(Value::Str(v)) if v == DIALOG_VERB) {
        let mut out = pydict! {"kind" => vs("dialog"), "answer" => dict_str("value")};
        if let Some(t) = given(step, "text") {
            out.insert("text", t.clone());
        }
        return out;
    }
    let mut out = pydict! {"kind" => vs("act"), "verb" => dict_str("verb"), "value" => dict_str("value"), "fast" => Value::Bool(step.get("fast").is_some_and(truthy))};
    if given(step, "role").is_some() || given(step, "name").is_some() {
        let role = script_locators::canonical_role(&dict_str("role"));
        let nth = match step.get("nth") {
            Some(Value::Int(n)) => Some(*n),
            _ => None,
        };
        out.insert("locator", locator(&role, &dict_str("name"), nth, given(step, "name_mode")));
    }
    if step.get("cadence").is_some_and(truthy) {
        out.insert("cadence", dict_str("cadence"));
    }
    if let Some(to) = given(step, "to") {
        out.insert("to", to.clone());
    }
    if let Some(hold) = given(step, "hold") {
        out.insert("hold", hold.clone());
    }
    out
}

/// `batch._step_problems(n, step)`: the problems with one step's own fields, each starting `step N:`.
fn step_problems(n: usize, step: &Value) -> Vec<String> {
    let at = format!("step {n}");
    let Value::Dict(items) = step else { return vec![format!("{at} is not an object")] };
    let mut out = Vec::new();
    for (key, _) in items {
        if !STEP_KEYS.contains(&key.as_str()) {
            let extra = if SINGLE_ONLY.contains(&key.as_str()) { format!(" ({key} is an argument of a single act, not of a batch)") } else { String::new() };
            out.push(format!("{at}: unknown key {}; a step takes {}{extra}", text::printable(key, Some(40)).as_str(), STEP_KEYS.join(", ")));
        }
    }
    let verb = step.get("verb").cloned().unwrap_or(Value::Null);
    let Value::Str(verb_s) = &verb else {
        out.push(format!("{at}: verb {} is not one iris has; known: {}", shown(&verb), ACT_VERBS.join(", ")));
        return out;
    };
    if !ACT_VERBS.contains(&verb_s.as_str()) {
        out.push(format!("{at}: verb {} is not one iris has; known: {}", shown(&verb), ACT_VERBS.join(", ")));
        return out;
    }
    for key in ["ref", "role", "name", "name_mode", "value", "text", "to"] {
        if given(step, key).is_some_and(|v| !matches!(v, Value::Str(_))) {
            out.push(format!("{at}: {key} must be text"));
        }
    }
    if let Some(nth) = given(step, "nth") {
        if !matches!(nth, Value::Int(i) if (0..=9999).contains(i)) {
            out.push(format!("{at}: nth must be a whole number from 0 to 9999"));
        }
    }
    if given(step, "fast").is_some_and(|v| !matches!(v, Value::Bool(_))) {
        out.push(format!("{at}: fast must be true or false"));
    }
    for (key, high) in [("cadence", MAX_CADENCE), ("deadline", MAX_DEADLINE)] {
        if let Some(v) = given(step, key) {
            let ok = iris_verdict::numeric::is_finite_number(v) && num(v).is_some_and(|x| (0.0..=high).contains(&x));
            if !ok {
                out.push(format!("{at}: {key} must be a finite number from 0 to {}", pystr::float_repr(high)));
            }
        }
    }
    if let Some(hold) = given(step, "hold") {
        // THE ACT'S OWN RULE, asked once (P6-27): a finite number from above 0 to the ceiling, on a press or a click.
        if let Some(why) = hold_refusal(verb_s, Some(hold)) {
            out.push(format!("{at}: {why}"));
        }
    }
    let has_locator = given(step, "role").is_some() || given(step, "name").is_some();
    if verb_s == DIALOG_VERB {
        if given(step, "ref").is_some() || has_locator || given(step, "nth").is_some() || given(step, "name_mode").is_some() || given(step, "to").is_some() {
            out.push(format!("{at}: the dialog verb answers the dialog that is open and takes no target (pass `value` accept or dismiss, and `text` for a prompt)"));
        }
        return out;
    }
    if given(step, "ref").is_some() && has_locator {
        out.push(format!("{at}: name the target by `ref` OR by `role` and `name`, not both"));
    } else if given(step, "ref").is_some() {
        if given(step, "nth").is_some() {
            out.push(format!("{at}: nth belongs to a role and name, not to a ref"));
        }
        if given(step, "name_mode").is_some() {
            out.push(format!("{at}: name_mode belongs to a role and name, not to a ref"));
        }
    } else if given(step, "role").is_none() || given(step, "name").is_none() {
        out.push(format!("{at}: a step needs a target: a `ref`, or a `role` AND a `name` (and `nth` when several match)"));
    } else if let Some(why) = locator_problem(given(step, "role").unwrap_or(&Value::Null), given(step, "name").unwrap_or(&Value::Null), given(step, "nth"), given(step, "name_mode")) {
        out.push(format!("{at}: {why}"));
    }
    if given(step, "text").is_some() {
        out.push(format!("{at}: text is for the dialog verb only"));
    }
    out
}

/// What [`validate`] answers: `state` is `None` when the batch may run, else the refusal's state; `plan` is the normalised steps when it may run.
#[derive(Clone, Debug, PartialEq)]
pub struct Validated {
    pub state: Option<&'static str>,
    pub problems: Vec<String>,
    pub plan: Option<Vec<PlanStep>>,
}

fn refused(state: &'static str, problems: Vec<String>) -> Validated {
    Validated { state: Some(state), problems, plan: None }
}

/// `batch.validate(steps)`: pure (no browser, no session, no clock) and it never panics. The checks run in this order, and the first group that finds anything decides the state: the shape and the
/// COUNT (nothing else is read of a list that is not a list or holds a twenty-first step), then every step's own fields, then a credential placeholder, then the screenplay validator's reading of the whole.
#[must_use]
pub fn validate(steps: &Value) -> Validated {
    let Value::List(list) = steps else { return refused(REFUSED_STATE, vec!["steps must be a list of step objects".to_string()]) };
    if list.is_empty() {
        return refused(REFUSED_STATE, vec!["steps is empty: there is nothing to run".to_string()]);
    }
    if list.len() > MAX_STEPS {
        return refused(
            TOO_MANY_STATE,
            vec![format!("a batch holds at most {MAX_STEPS} steps and this one holds {}; split it into batches that each stop at the first step that is not acted", list.len())],
        );
    }
    let problems: Vec<String> = list.iter().enumerate().flat_map(|(i, s)| step_problems(i + 1, s)).collect();
    if !problems.is_empty() {
        return refused(REFUSED_STATE, problems);
    }
    let doc = pydict! {"steps" => Value::List(list.iter().map(flow_step).collect())};
    let secret = script_flow::unsubstituted(&doc);
    if !secret.is_empty() {
        // THE PLACEHOLDER IS NAMED, THE VALUE NEVER IS (there is none: it is the token itself), and the step numbers are the caller's own.
        let said = secret
            .iter()
            .take(5)
            .map(|(n, _verb, token)| format!("step {n} carries the sign-in placeholder {token}, and a batch never carries a credential: a login belongs to a profile's `login` flow, run by `iris verify`"))
            .collect();
        return Validated { state: Some(script_flow::CREDENTIAL_STATE), problems: said, plan: None };
    }
    let checked = screenplay::validate(&doc);
    if !checked.valid {
        return refused(REFUSED_STATE, checked.problems.into_iter().take(10).collect());
    }
    let text_of = |s: &Value, k: &str| given(s, k).and_then(Value::as_str).map(str::to_string);
    let plan = list
        .iter()
        .enumerate()
        .map(|(i, s)| PlanStep {
            n: i + 1,
            verb: text_of(s, "verb").unwrap_or_default(),
            ref_: text_of(s, "ref"),
            role: text_of(s, "role"),
            name: text_of(s, "name"),
            nth: match given(s, "nth") {
                Some(Value::Int(n)) => Some(*n),
                _ => None,
            },
            name_mode: text_of(s, "name_mode"),
            value: text_of(s, "value"),
            text: text_of(s, "text"),
            fast: s.get("fast").is_some_and(truthy),
            cadence: match s.get("cadence") {
                Some(v) if truthy(v) => v.clone(),
                _ => Value::Float(0.0),
            },
            to: text_of(s, "to"),
            deadline: given(s, "deadline").cloned(),
            hold: given(s, "hold").cloned(),
        })
        .collect();
    Validated { state: None, problems: vec![], plan: Some(plan) }
}

/// `cli._steps_plan(args)` without the single-act arguments (those are the CLI's): `Ok(plan)` for a batch that may run, or `Err(refusal)`, the whole list checked BEFORE the session is touched or
/// anything is sent.
///
/// # Errors
/// The refusal result ([`refusal`]).
pub fn steps_plan(raw: &str) -> Result<Vec<PlanStep>, Value> {
    // `json.loads(args.steps)`, a `str`. The text is the CALLER's (argv, or the MCP `steps` argument), already stand-in encoded by whoever read it (an argv byte that is not UTF-8, a lone surrogate the
    // MCP decoder read), so a lone surrogate ESCAPE in it is stood in as the Python's `str` holds it and a literal character is left as it is: the reader of text that is already encoded
    // (`loads_probe`), never the strict one (which refused a batch the Python runs) and never `loads_standin` (which would double a real U+10FFFF the text already carries doubled).
    // NaN, the infinities, a repeated key, a huge integer, trailing data and a BOM are the same in every mode, and `tests/batch_differential.rs` holds them equal to the Python.
    let Ok(parsed) = iris_state::json::loads_probe(raw.as_bytes()) else {
        return Err(refusal(REFUSED_STATE, &["steps must be a JSON list of step objects, and this is not valid JSON".to_string()], None));
    };
    let checked = validate(&parsed);
    match (checked.state, checked.plan) {
        (None, Some(plan)) => Ok(plan),
        (state, _) => Err(refusal(state.unwrap_or(REFUSED_STATE), &checked.problems, if let Value::List(l) = &parsed { Some(l.len()) } else { None })),
    }
}

/// `batch.refusal(state, problems, total)`: the result of a batch that did not start. Nothing ran, and every field says so.
#[must_use]
pub fn refusal(state: &str, problems: &[String], total: Option<usize>) -> Value {
    let lead = problems.first().map_or("the batch is not valid", String::as_str);
    let mut out = pydict! {
        "state" => vs(state), "verb" => vs("steps"), "steps" => Value::List(vec![]), "stopped_at" => Value::Null,
        "steps_total" => total.map_or(Value::Null, |t| Value::Int(t as i64)), "steps_run" => Value::Int(0),
        "problems" => Value::List(problems.iter().take(10).map(|p| Value::Str(text::cut_text(text::printable(p, None).as_str(), 300))).collect()),
        "reason" => Value::Str(format!("{}; nothing was run, so the page is as it was", text::cut_text(text::printable(lead, None).as_str(), 300)))
    };
    arms::stamp(&mut out);
    out
}

/// `batch.not_attempted(step, stopper)`: the row for a step that did not run because `stopper` (a step number) stopped the batch, or because the budget ran out (`None`).
#[must_use]
pub fn not_attempted(step: &PlanStep, stopper: Option<usize>) -> Value {
    let reason = match stopper {
        Some(n) => format!("step {n} stopped the batch before this step ran; nothing was sent for it"),
        None => "the batch's time budget ran out before this step started; nothing was sent for it".to_string(),
    };
    let loc = match (&step.role, &step.name) {
        (Some(role), name) => locator(&vs(role), &name.as_deref().map_or(Value::Null, vs), step.nth, step.name_mode.as_deref().map(vs).as_ref()),
        _ => Value::Null,
    };
    pydict! {
        "n" => Value::Int(step.n as i64), "state" => vs(NOT_ATTEMPTED), "verb" => vs(&step.verb), "reason" => Value::Str(reason),
        "ref" => step.ref_.as_deref().map_or(Value::Null, vs), "locator" => loc
    }
}

/// `len(json.dumps(value))`: the default separators and `ensure_ascii`.
fn json_len(v: &Value) -> usize {
    match v {
        Value::Null => 4,
        Value::Bool(true) => 4,
        Value::Bool(false) => 5,
        Value::Int(n) => n.to_string().len(),
        Value::BigInt(d) => d.len(),
        Value::Float(f) => {
            if f.is_nan() {
                3
            } else if f.is_infinite() {
                if *f > 0.0 { 8 } else { 9 }
            } else {
                pystr::float_repr(*f).len()
            }
        }
        Value::Str(s) => 2 + pystr::json_inner(s, true).len(),
        Value::List(l) => 2 + l.iter().map(json_len).sum::<usize>() + 2 * l.len().saturating_sub(1),
        Value::Dict(d) => 2 + d.iter().map(|(k, v)| 2 + pystr::json_inner(k, true).len() + 2 + json_len(v)).sum::<usize>() + 2 * d.len().saturating_sub(1),
    }
}

fn truncated(v: &Value, keep: usize) -> Value {
    match v {
        Value::List(l) => Value::List(l.iter().take(keep).cloned().collect()),
        other => other.clone(),
    }
}

/// `batch.row(n, res)`: one executed step's result as a batch row: the single act's keys, compacted and bounded.
#[must_use]
pub fn row(n: usize, res: &Value) -> Value {
    let Value::Dict(items) = res else { return pydict! {"n" => Value::Int(n as i64)} };
    let mut out = Value::Dict(items.iter().filter(|(k, _)| !DROPPED_FROM_ROWS.contains(&k.as_str())).cloned().collect());
    out.insert("n", Value::Int(n as i64));
    if let Some(Value::Str(r)) = out.get("reason").cloned() {
        out.insert("reason", Value::Str(text::cut_text(&r, ROW_REASON_LIMIT)));
    }
    if let Some(Value::Dict(r)) = out.get("ref").cloned() {
        out.insert("ref", Value::Dict(["ref", "role", "name", "frame"].iter().filter_map(|k| r.iter().find(|(key, _)| key == k).cloned()).collect()));
    }
    if let Some(Value::Dict(d)) = out.get("detail").cloned() {
        out.insert("detail", Value::Dict(d.into_iter().filter(|(k, _)| !DETAIL_DROPPED.contains(&k.as_str())).collect()));
    }
    for key in ["refs_added", "refs_removed"] {
        if let Some(l @ Value::List(_)) = out.get(key).cloned() {
            out.insert(key, truncated(&l, ROW_REFS_LIMIT));
        }
    }
    for key in ["near", "console_errors", "dialogs", "opened_pages"] {
        if let Some(l @ Value::List(_)) = out.get(key).cloned() {
            out.insert(key, truncated(&l, 3));
        }
    }
    out
}

/// The tightenings `fit_rows` applies, gentlest first, each to EVERY row: (key, how many entries to keep; `None` drops `detail`).
const TIGHTEN: [(&str, Option<usize>); 13] = [
    ("refs_added", Some(5)),
    ("refs_removed", Some(5)),
    ("near", Some(1)),
    ("console_errors", Some(1)),
    ("refs_added", Some(2)),
    ("refs_removed", Some(2)),
    ("near", Some(0)),
    ("console_errors", Some(0)),
    ("opened_pages", Some(1)),
    ("refs_added", Some(0)),
    ("refs_removed", Some(0)),
    ("opened_pages", Some(0)),
    ("detail", None),
];

/// `batch.fit_rows(rows, budget)`: `rows` made to fit `budget` JSON characters by trimming lists, never by dropping a row or a count.
pub fn fit_rows(rows: &mut [Value], budget: usize) {
    for (key, keep) in TIGHTEN {
        if json_len(&Value::List(rows.to_vec())) <= budget {
            break;
        }
        for r in rows.iter_mut() {
            match keep {
                None => {
                    if r.get("detail").is_some_and(|d| !matches!(d, Value::Null)) {
                        r.insert("detail", Value::Null);
                    }
                }
                Some(k) => {
                    if let Some(l @ Value::List(_)) = r.get(key).cloned() {
                        r.insert(key, truncated(&l, k));
                    }
                }
            }
        }
    }
}

/// `batch.run(plan, do_step, budget, clock)`: run a validated plan in order. `do_step(step)` is a step result; the batch stops at the first one that is not `acted`.
///
/// A step whose result is anything but the exact state `acted` stops the batch: every later step is a `not-attempted` row. The batch is `acted` only when every step ran and every one was `acted`;
/// otherwise its state is the first stopping step's own (a `fail:` stays a fail, blindness stays blindness), or `unverified:batch-budget` when the time ran out between two steps.
///
/// # Errors
/// What `do_step` raises (a `KeyboardInterrupt`, or an exception no layer under it catches): the Python lets it out of `run` too.
pub fn run(plan: &[PlanStep], do_step: &mut dyn FnMut(&PlanStep) -> R<Value>, budget: f64, clock: &mut dyn FnMut() -> f64) -> R<Value> {
    let began = clock();
    let mut rows: Vec<Value> = Vec::new();
    let mut stopper: Option<usize> = None;
    let mut state: Option<String> = None;
    let mut out_of_time = false;
    for step in plan {
        if stopper.is_none() && !out_of_time && clock() - began > budget {
            out_of_time = true;
            state = Some(BUDGET_STATE.to_string());
        }
        if stopper.is_some() || out_of_time {
            rows.push(not_attempted(step, stopper));
            continue;
        }
        let res = do_step(step)?;
        rows.push(row(step.n, &res));
        let said = res.get("state").and_then(Value::as_str).map(str::to_string);
        if said.as_deref() != Some("acted") {
            stopper = Some(step.n);
            state = Some(said.unwrap_or_default());
        }
    }
    fit_rows(&mut rows, ROWS_BUDGET);
    let run_count = rows.iter().filter(|r| r.get("state").and_then(Value::as_str) != Some(NOT_ATTEMPTED)).count();
    let reason = match (&state, stopper) {
        (None, _) => format!("{run_count} step(s) run and every one was acted"),
        (Some(st), Some(n)) => format!(
            "step {n} ({}) ended the batch with {}; {} step(s) were not attempted",
            rows.get(n - 1).and_then(|r| r.get("verb")).map_or_else(|| "None".to_string(), pyrepr::str_of),
            text::printable(st, Some(40)).as_str(),
            plan.len() - run_count
        ),
        (Some(_), None) => format!("the {}s time budget ran out after {run_count} step(s); {} step(s) were not attempted", budget as i64, plan.len() - run_count),
    };
    let elapsed = ((clock() - began) * 100.0).round() / 100.0;
    let mut out = pydict! {
        "state" => vs(state.as_deref().unwrap_or("acted")), "verb" => vs("steps"), "reason" => Value::Str(reason), "steps" => Value::List(rows),
        "stopped_at" => stopper.map_or(Value::Null, |n| Value::Int(n as i64)), "steps_total" => Value::Int(plan.len() as i64), "steps_run" => Value::Int(run_count as i64),
        "elapsed" => Value::Float(elapsed), "problems" => Value::List(vec![])
    };
    arms::stamp(&mut out);
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// The step: `cli._act_once`, `_dialog_once` and the session's ledger.
// ---------------------------------------------------------------------------------------------

/// The session's step log (`Session.steps`, `Session.log_step`): what `actions.ledger_verdict` reads, and what `flow.save` writes a flow from.
#[derive(Clone, Debug, Default)]
pub struct Ledger {
    pub steps: Vec<Value>,
}

impl Ledger {
    /// `Session.log_step(action, **fields)`: `{n, action, at, **fields}`.
    pub fn log_step(&mut self, d: &mut dyn Drive, action: &str, fields: Vec<(&str, Value)>) {
        let mut step = pydict! {"n" => Value::Int(self.steps.len() as i64 + 1), "action" => vs(action), "at" => Value::Float(d.time())};
        for (k, v) in fields {
            step.insert(k, v);
        }
        self.steps.push(step);
    }

    /// `actions.ledger_verdict(sess.steps)` as the three keys `cmd_act` adds to what it prints: `session_verdict`, `session_worst_step`, `session_steps`.
    #[must_use]
    pub fn verdict_keys(&self) -> (String, Value, Value) {
        let (verdict, worst) = ledger_verdict(&self.steps);
        (verdict, worst.and_then(|w| w.get("n").cloned()).unwrap_or(Value::Null), Value::Int(self.steps.len() as i64))
    }
}

/// What a step reads of the session besides the browser: its ref table, the listing that issued the refs (`sess.last_nodes`), and the pointer a humanised act would use.
pub struct SessionView<'a> {
    pub refs: &'a mut RefTable,
    pub nodes: Option<&'a [Value]>,
    pub ledger: &'a mut Ledger,
    pub pointer: Option<&'a mut dyn PointerModel>,
}

/// The arguments of one act, as `cli._act_once` reads them off its namespace. `humanize` and `speed` are the hand's (P8-44): a batch step never has one (`_steps_plan` builds its steps
/// with `humanize=False`), only a single `iris act` and `iris_act` do.
#[derive(Clone, Debug)]
pub struct OnceArgs {
    pub verb: String,
    pub ref_: Option<String>,
    /// `--offtree`: the selector.
    pub offtree: Option<Value>,
    pub offtree_text: Option<Value>,
    pub offtree_nth: Option<Value>,
    /// `--at x,y`.
    pub at: Option<String>,
    pub role: Option<Value>,
    pub name: Option<Value>,
    pub name_mode: Option<Value>,
    pub nth: Option<Value>,
    pub value: Value,
    pub fast: bool,
    pub deadline: f64,
    pub cadence: Value,
    pub to: Option<Value>,
    /// `_hold_of(args.hold)[0]`.
    pub hold: Option<f64>,
    /// `--effect`: measure the viewport before and after a ref or locator act, on its own key (`effect`). A point or an off-tree act has its own reading, or none.
    pub effect: bool,
    /// `--humanize`: the hand glides to the target first. A ref, a locator or a point; an off-tree act is refused before it gets here.
    pub humanize: bool,
    /// `--speed`: how fast the humanised cursor travels. A point reads `args.speed or DEFAULT_SPEED` (so `0` is the default), a ref or a locator the number as it is.
    pub speed: f64,
}

/// The refusal of an act that holds a sign-in placeholder in a field the caller gave, naming the first such field and never its value; `None` when no field does.
#[must_use]
pub fn placeholder_refusal(verb: Option<&str>, fields: &[(&str, Option<&Value>)]) -> Option<Value> {
    let (field, token) = fields.iter().find_map(|(field, v)| v.and_then(script_flow::placeholder_anywhere).map(|token| (field, token)))?;
    Some(step_result(
        script_flow::CREDENTIAL_STATE,
        verb,
        &format!("`{field}` carries the sign-in placeholder {token}, and an act never carries a credential: a login belongs to a profile's `login` flow, run by `iris verify`. Nothing was sent."),
        vec![],
    ))
}

impl OnceArgs {
    #[must_use]
    pub fn new(verb: &str, deadline: f64) -> OnceArgs {
        OnceArgs {
            verb: verb.to_string(),
            ref_: None,
            offtree: None,
            offtree_text: None,
            offtree_nth: None,
            at: None,
            role: None,
            name: None,
            name_mode: None,
            nth: None,
            value: Value::Null,
            fast: false,
            deadline,
            cadence: Value::Float(0.0),
            to: None,
            hold: None,
            effect: false,
            humanize: false,
            speed: crate::act::pacing::DEFAULT_SPEED,
        }
    }

    /// [`placeholder_refusal`] over every text the caller gave this act.
    fn placeholder_refusal(&self) -> Option<Value> {
        let text = |s: &Option<String>| s.clone().map(Value::Str);
        let (ref_, at) = (text(&self.ref_), text(&self.at));
        placeholder_refusal(
            Some(&self.verb),
            &[
                ("value", Some(&self.value)),
                ("to", self.to.as_ref()),
                ("ref", ref_.as_ref()),
                ("role", self.role.as_ref()),
                ("name", self.name.as_ref()),
                ("name_mode", self.name_mode.as_ref()),
                ("offtree", self.offtree.as_ref()),
                ("offtree_text", self.offtree_text.as_ref()),
                ("at", at.as_ref()),
            ],
        )
    }

    /// `cli._locator_asked(args)`: whether the caller named a LOCATOR (`--role`, `--name`, `--nth`): any of the three means they did.
    fn located(&self) -> bool {
        [&self.role, &self.name, &self.nth, &self.name_mode].iter().any(|v| v.as_ref().is_some_and(|v| !matches!(v, Value::Null)))
    }
}

/// `cli._parse_point(text)`: `"640,320"` to `(640, 320)`, or the sentence for what is wrong.
///
/// # Errors
/// The `ValueError` message.
pub fn parse_point(raw: &str) -> Result<(i64, i64), String> {
    let parts: Vec<&str> = raw.split(',').map(|p| p.trim_matches(pystr::is_space)).collect();
    if parts.len() != 2 {
        return Err(format!("--at takes x,y in CSS pixels, e.g. 640,320; got {}", pystr::str_repr(raw)));
    }
    let mut out = Vec::new();
    for part in parts {
        match crate::act::pacing_int(part) {
            Some(n) => out.push(n),
            None => return Err(format!("--at takes whole numbers of CSS pixels, got {}", pystr::str_repr(part))),
        }
    }
    Ok((out[0], out[1]))
}

/// `actions._effect.capture(sess.browser)` when `--effect` asked for it: a PNG of the viewport, or `None`.
fn effect_shot(d: &mut dyn Drive, on: bool) -> Option<Vec<u8>> {
    if !on {
        return None;
    }
    d.real().and_then(|(b, page)| crate::act::effect::capture(b, page, 20.0))
}

/// `res["effect"] = effect.compare(b, shot, after_shot, dpr=effect.scale_of(b, after_shot or shot))`.
fn effect_read(d: &mut dyn Drive, before: Option<Vec<u8>>) -> Option<Value> {
    let (b, page) = d.real()?;
    let after = crate::act::effect::capture(b, page, 20.0);
    let shown = after.as_deref().filter(|p| !p.is_empty()).or_else(|| before.as_deref().filter(|p| !p.is_empty()));
    let dpr = crate::emulation::scale_of(b, page, shown);
    Some(crate::act::effect::compare(b, before.as_deref(), after.as_deref(), 30.0, dpr))
}

/// The session's pointer lent to one door: the shorter trait-object lifetime is a coercion, so it is written out where `as_deref_mut` cannot make it.
fn reborrow<'x>(p: &'x mut Option<&mut dyn PointerModel>) -> Option<&'x mut dyn PointerModel> {
    match p {
        Some(r) => Some(&mut **r),
        None => None,
    }
}

fn hold_value(h: Option<f64>) -> Option<Value> {
    h.map(Value::Float)
}

/// The verbs that put no text into a field: what `value` they take is a distance, not a word.
const TEXTLESS: [&str; 9] = ["click", "dblclick", "hover", "clear", "check", "scroll", "contextmenu", "wheel", "drag"];

/// Is `value` text a caller could have meant for a field? Not nothing, not `""`, not for a verb that types nothing ([`TEXTLESS`]), and for `press` not a named key (`Enter`, `Control+a`): a single
/// character is a typed one. A verb iris does not know is taken to type.
#[must_use]
pub fn holds_text(verb: &str, value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Str(s) if s.is_empty() => false,
        Value::Str(s) if verb == "press" => s.chars().count() == 1 || crate::act::input::parse_key(value).is_none(),
        _ => !TEXTLESS.contains(&verb),
    }
}

/// `cli._act_once(args, sess, refuse_credential)`: run ONE act (a ref, a locator, `--offtree` or `--at`) on the session, log it, and return its result.
///
/// The one body both a single `iris act` and every step of a batch run through, so a batch step is not a weaker act than a single one: same gate, same receipt, same log entry, same refs diff.
/// The target has been checked by the caller (exactly one). The result carries `refs_added` and `refs_removed` (the page is listed just before and just after, so an agent learns what the act
/// made reachable without an `observe`). A locator act reuses the listing its own resolution took.
///
/// A VALUE TYPED INTO A CREDENTIAL FIELD IS NEVER LOGGED: `res["sensitive"]` is set by `act` for a type, clear or single-character press into a password field, and the step is then logged with
/// no value and `sensitive` set, so nothing a later `flow.save` or a dump of the session log can read holds the password.
///
/// NOR IS A VALUE WHOSE FIELD IRIS NEVER READ (a locator that missed or was ambiguous, a stale ref, an unknown verb, a gate that could not measure): iris cannot say it was no credential, so it
/// is kept only where the gate read the target and found it is not one ([`holds_text`]). The step says `value_withheld`, and `flow.save` names it.
///
/// # Errors
/// What a door raises that nothing under it catches (`KeyboardInterrupt`).
pub fn act_once(d: &mut dyn Drive, sess: &mut SessionView<'_>, hooks: &mut dyn StepHooks, args: &OnceArgs, refuse_credential: bool) -> R<Value> {
    // BEFORE ANYTHING IS READ, TYPED OR LOGGED: a logged step is what `flow.save` writes a flow from
    if let Some(refused) = args.placeholder_refusal() {
        return Ok(refused);
    }
    let located = args.located();
    let generation = sess.refs.generation;
    let before = if located { None } else { Some(refs_before(d)) };
    let mut raw_locator: Option<Value> = None;
    let mut base = ActArgs::new(&args.verb);
    base.value = args.value.clone();
    base.fast = args.fast;
    base.deadline = args.deadline;
    base.cadence = args.cadence.clone();
    base.to = args.to.clone();
    base.refuse_credential = refuse_credential;
    base.hold = hold_value(args.hold);
    base.humanize = args.humanize;
    base.speed = args.speed;
    let mut res = if let Some(at) = args.at.as_deref().filter(|a| !a.is_empty()) {
        match parse_point(at) {
            // `speed=getattr(args, "speed", None) or _pointer.DEFAULT_SPEED`: a point reads a zero as the default (`nan` is truthy, and `0.0 == -0.0`)
            Ok((x, y)) => {
                let speed = if args.speed == 0.0 { crate::act::pacing::DEFAULT_SPEED } else { args.speed };
                act_at_with(d, sess.refs, &Value::Int(x), &Value::Int(y), &args.verb, 15.0, reborrow(&mut sess.pointer), base.hold.as_ref(), hooks, args.humanize, speed)?
            }
            Err(why) => return Ok(step_result("unverified:no-target", Some(&args.verb), &format!("invalid --at: {why}"), vec![])),
        }
    } else if let Some(selector) = args.offtree.as_ref().filter(|s| truthy(s)) {
        act_offtree(d, sess.refs, selector, args.offtree_text.as_ref(), args.offtree_nth.as_ref(), &base, hooks)?
    } else if located {
        // NO OBSERVE FIRST. The locator is resolved here, against the page as it is, through the same gated path a ref act takes; it already carries its refs diff.
        let shot = effect_shot(d, args.effect);
        let mut res = act_locator(
            d,
            sess.refs,
            args.role.as_ref().unwrap_or(&Value::Null),
            args.name.as_ref().unwrap_or(&Value::Null),
            args.nth.as_ref(),
            args.name_mode.as_ref(),
            &base,
            reborrow(&mut sess.pointer),
            hooks,
        )?;
        if args.effect {
            if let Some(effect) = effect_read(d, shot) {
                res.insert("effect", effect);
            }
        }
        res
    } else {
        let token = args.ref_.clone().unwrap_or_default();
        let shot = effect_shot(d, args.effect);
        // The locator this ref act will be logged with is DERIVED from the listing, so it is the page's name of the node. Kept raw here to learn whether the result's copy (swept of a typed credential) differs.
        let raw = locator_of(sess.refs, &token, None, sess.nodes);
        raw_locator = if matches!(raw, Value::Null) { None } else { Some(raw) };
        base.nodes = sess.nodes.map(<[Value]>::to_vec);
        let mut res = act(d, sess.refs, &token, &base, reborrow(&mut sess.pointer), hooks)?;
        // ON ITS OWN KEY, and it never touches `state`: a step that changed no pixels is not a failed step
        if args.effect {
            if let Some(effect) = effect_read(d, shot) {
                res.insert("effect", effect);
            }
        }
        res
    };
    if !located && res.get("state").and_then(Value::as_str) != Some("unverified:no-target") {
        if let Some(before) = &before {
            res = attach_refs(d, sess.refs, res, before, generation);
        }
    }
    let sealed = res.get("sensitive").is_some_and(truthy) && !matches!(args.value, Value::Null);
    let read_plain = res.get("actionable").and_then(|g| g.get("checked")).and_then(|c| c.get("credential_field")) == Some(&Value::Bool(false));
    let unread = !sealed && !read_plain && holds_text(&args.verb, &args.value);
    let res_locator = res.get("locator").cloned().unwrap_or(Value::Null);
    let withheld = raw_locator.as_ref().is_some_and(|raw| !matches!(res_locator, Value::Null) && res_locator != *raw);
    let resolved_ref = res.get("resolved").and_then(|r| r.get("ref")).cloned().filter(truthy).unwrap_or(Value::Null);
    let log_ref = match &args.ref_ {
        Some(r) if !r.is_empty() => vs(r),
        _ => resolved_ref,
    };
    let mut fields: Vec<(&str, Value)> = vec![("ref", log_ref), ("locator", res_locator)];
    if withheld {
        fields.push(("locator_withheld", Value::Bool(true)));
    }
    let console = res.get("console_errors").map_or(0, |c| match c {
        Value::List(l) => l.len(),
        _ => 0,
    });
    fields.extend([
        ("state", res.get("state").cloned().unwrap_or(Value::Null)),
        ("value", if sealed || unread { Value::Null } else { args.value.clone() }),
        ("sensitive", Value::Bool(sealed)),
        ("fast", Value::Bool(args.fast)),
        ("cadence", if truthy(&args.cadence) { args.cadence.clone() } else { Value::Float(0.0) }),
        ("to", args.to.clone().unwrap_or(Value::Null)),
        ("hold", hold_value(args.hold).unwrap_or(Value::Null)),
        ("offtree", res.get("drove_offtree").cloned().unwrap_or(Value::Null)),
        ("pixel", res.get("drove_pixel").cloned().unwrap_or(Value::Null)),
        ("url_changed", res.get("url_changed").cloned().unwrap_or(Value::Null)),
        ("dom_changed", res.get("dom_changed").cloned().unwrap_or(Value::Null)),
        ("console_errors", Value::Int(console as i64)),
    ]);
    if unread {
        fields.push(("value_withheld", Value::Bool(true)));
    }
    sess.ledger.log_step(d, &args.verb, fields);
    Ok(res)
}

/// `cli._dialog_once(args, sess)`: answer the open dialog (the `dialog` verb) and log it when it took. `(res, logged)`.
///
/// LOGGED ONLY WHEN THE ANSWER WAS TAKEN (or the browser failed to take it). A `dialog` with nothing open, or a bad value, dispatched nothing and is refused before logging like every other
/// pre-dispatch refusal: a sticky `unverified` for a mistaken call would poison a session for a thing that never happened.
///
/// A PROMPT'S TEXT IS NEVER LOGGED, so `flow.save` has none to write: a prompt has no field type to read, and `window.prompt("password")` is a password. The row says `text_withheld`, and
/// `text_answered` when the page received it (an accepted prompt), which is the step a saved flow cannot carry.
pub fn dialog_once(d: &mut dyn Drive, ledger: &mut Ledger, hooks: &mut dyn StepHooks, verb: &str, value: Option<&str>, text_in: Option<&str>) -> (Value, bool) {
    let (held_value, held_text) = (value.map(vs), text_in.map(vs));
    if let Some(refused) = placeholder_refusal(Some(verb), &[("value", held_value.as_ref()), ("text", held_text.as_ref())]) {
        return (refused, false);
    }
    let res = answer_dialog(d, hooks, value.unwrap_or(""), text_in, 5.0);
    let state = res.get("state").and_then(Value::as_str).unwrap_or("").to_string();
    if state == "unverified:no-dialog" || state == "unverified:bad-value" || state == DIALOG_NOT_HELD_STATE {
        return (res, false);
    }
    let mut fields = vec![
        ("ref", Value::Null),
        ("locator", Value::Null),
        ("state", vs(&state)),
        ("value", value.map_or(Value::Null, vs)),
        ("text", Value::Null),
        ("url_changed", Value::Bool(false)),
        ("dom_changed", Value::Bool(false)),
        ("console_errors", Value::Int(0)),
    ];
    if text_in.is_some() {
        fields.push(("text_withheld", Value::Bool(true)));
        let kind = ["detail", "dialog_open"].iter().find_map(|k| res.get(k).and_then(|v| v.get("type")).and_then(Value::as_str));
        if value == Some("accept") && kind == Some("prompt") {
            fields.push(("text_answered", Value::Bool(true)));
        }
    }
    ledger.log_step(d, verb, fields);
    (res, true)
}

/// `cli._act_steps(args, sess, plan)`: a validated list of acts run IN ORDER against the session, stopping at the first that is not `acted`. `plan` has been validated whole ([`validate`]) and the
/// session touched ONCE. Each step is [`act_once`] with the credential refusal on, so it logs to the session like a single act and a recorded batch saves as the flow its steps are. The result is
/// [`run`]'s with the session's own verdict beside it (`session_verdict`, `session_worst_step`, `session_steps`); the caller's exit code is `0` only when both are `acted`.
///
/// # Errors
/// What a step raises that nothing under it catches.
pub fn act_steps(d: &mut dyn Drive, sess: &mut SessionView<'_>, hooks: &mut dyn StepHooks, plan: &[PlanStep], default_deadline: f64) -> R<Value> {
    let began = std::time::Instant::now();
    let mut clock = move || began.elapsed().as_secs_f64();
    let mut do_step = |step: &PlanStep| -> R<Value> {
        let deadline = match &step.deadline {
            Some(v) => num(v).unwrap_or(default_deadline),
            None => default_deadline,
        };
        if step.verb == DIALOG_VERB {
            let (res, _logged) = dialog_once(d, sess.ledger, hooks, &step.verb, step.value.as_deref(), step.text.as_deref());
            return Ok(res);
        }
        let mut a = OnceArgs::new(&step.verb, deadline);
        a.ref_ = step.ref_.clone();
        a.role = step.role.as_deref().map(vs);
        a.name = step.name.as_deref().map(vs);
        a.name_mode = step.name_mode.as_deref().map(vs);
        a.nth = step.nth.map(Value::Int);
        a.value = step.value.as_deref().map_or(Value::Null, vs);
        a.fast = step.fast;
        a.cadence = step.cadence.clone();
        a.to = step.to.as_deref().map(vs);
        a.hold = step.hold.as_ref().and_then(num);
        act_once(d, sess, hooks, &a, true)
    };
    // a conformance build is handed the frozen `batch.MAX_BATCH_SECONDS` swap (`st-mcp-seam-batch-budget-runs-out`); a release build reads the constant
    let budget = crate::seam::constant("batch", "MAX_BATCH_SECONDS").and_then(|v| v.parse::<f64>().ok()).unwrap_or(MAX_BATCH_SECONDS);
    let mut res = run(plan, &mut do_step, budget, &mut clock)?;
    let (verdict, worst, steps) = sess.ledger.verdict_keys();
    res.insert("session_verdict", vs(&verdict));
    res.insert("session_worst_step", worst);
    res.insert("session_steps", steps);
    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::act::vocab::VERBS;

    fn step(items: Vec<(&str, Value)>) -> Value {
        Value::Dict(items.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
    }

    fn click(role: &str, name: &str) -> Value {
        step(vec![("verb", vs("click")), ("role", vs(role)), ("name", vs(name))])
    }

    #[test]
    fn a_batch_is_refused_whole_by_the_first_group_that_finds_anything() {
        let not_list = validate(&vs("x"));
        assert_eq!((not_list.state, not_list.problems), (Some(REFUSED_STATE), vec!["steps must be a list of step objects".to_string()]));
        assert_eq!(validate(&Value::List(vec![])).problems, vec!["steps is empty: there is nothing to run".to_string()]);
        let many = validate(&Value::List((0..21).map(|_| click("button", "Go")).collect()));
        assert_eq!(many.state, Some(TOO_MANY_STATE));
        assert!(many.problems[0].starts_with("a batch holds at most 20 steps and this one holds 21; split it"));
        let bad = validate(&Value::List(vec![click("button", "Go"), step(vec![("verb", vs("fly"))]), step(vec![("verb", vs("click")), ("ref", vs("e1")), ("at", vs("1,2"))])]));
        assert_eq!(bad.state, Some(REFUSED_STATE));
        assert!(bad.problems[0].starts_with("step 2: verb fly is not one iris has; known: click, dblclick"), "{:?}", bad.problems);
        assert_eq!(bad.problems[1], "step 3: unknown key at; a step takes verb, ref, role, name, name_mode, nth, value, text, fast, cadence, to, deadline, hold (at is an argument of a single act, not of a batch)");
        assert_eq!(bad.problems.len(), 2, "step 3 has a ref, which is a target");
    }

    #[test]
    fn a_step_names_exactly_one_target_and_the_dialog_verb_none() {
        let two = validate(&Value::List(vec![step(vec![("verb", vs("click")), ("ref", vs("e1")), ("role", vs("button")), ("name", vs("Go"))])]));
        assert_eq!(two.problems, vec!["step 1: name the target by `ref` OR by `role` and `name`, not both".to_string()]);
        let none = validate(&Value::List(vec![step(vec![("verb", vs("click"))])]));
        assert_eq!(none.problems, vec!["step 1: a step needs a target: a `ref`, or a `role` AND a `name` (and `nth` when several match)".to_string()]);
        let nth = validate(&Value::List(vec![step(vec![("verb", vs("click")), ("ref", vs("e1")), ("nth", Value::Int(1)), ("name_mode", vs("contains"))])]));
        assert_eq!(nth.problems, vec!["step 1: nth belongs to a role and name, not to a ref".to_string(), "step 1: name_mode belongs to a role and name, not to a ref".to_string()]);
        let dialog = validate(&Value::List(vec![step(vec![("verb", vs("dialog")), ("value", vs("accept")), ("ref", vs("e1"))])]));
        assert!(dialog.problems[0].contains("the dialog verb answers the dialog that is open and takes no target"), "{:?}", dialog.problems);
        let text = validate(&Value::List(vec![step(vec![("verb", vs("click")), ("ref", vs("e1")), ("text", vs("t"))])]));
        assert_eq!(text.problems, vec!["step 1: text is for the dialog verb only".to_string()]);
        let numbers = validate(&Value::List(vec![step(vec![("verb", vs("click")), ("ref", vs("e1")), ("cadence", Value::Int(3)), ("deadline", Value::Bool(true)), ("nth", Value::Int(1))])]));
        assert!(numbers.problems.contains(&"step 1: cadence must be a finite number from 0 to 2.0".to_string()), "{:?}", numbers.problems);
        assert!(numbers.problems.contains(&"step 1: deadline must be a finite number from 0 to 60.0".to_string()), "{:?}", numbers.problems);
    }

    #[test]
    fn a_credential_placeholder_refuses_the_batch_naming_the_step_and_never_a_value() {
        let v = validate(&Value::List(vec![click("button", "Go"), step(vec![("verb", vs("type")), ("role", vs("textbox")), ("name", vs("User")), ("value", vs("{{user}}"))])]));
        assert_eq!(v.state, Some("refused:credential-step"));
        assert_eq!(
            v.problems,
            vec!["step 2 carries the sign-in placeholder {{user}}, and a batch never carries a credential: a login belongs to a profile's `login` flow, run by `iris verify`".to_string()]
        );
        assert!(v.plan.is_none());
    }

    #[test]
    fn a_valid_batch_normalises_every_step() {
        let v = validate(&Value::List(vec![
            click("button", "Go"),
            step(vec![("verb", vs("dialog")), ("value", vs("accept")), ("text", vs("hi"))]),
            step(vec![("verb", vs("type")), ("ref", vs("e4")), ("value", vs("hello")), ("cadence", Value::Float(0.5)), ("deadline", Value::Int(3)), ("fast", Value::Bool(true))]),
        ]));
        assert_eq!(v.state, None, "{:?}", v.problems);
        let plan = v.plan.unwrap();
        assert_eq!(plan.len(), 3);
        assert_eq!((plan[0].n, plan[0].role.as_deref(), plan[0].cadence.clone()), (1, Some("button"), Value::Float(0.0)));
        assert_eq!((plan[1].verb.as_str(), plan[1].value.as_deref(), plan[1].text.as_deref()), ("dialog", Some("accept"), Some("hi")));
        assert_eq!((plan[2].ref_.as_deref(), plan[2].fast, plan[2].deadline.clone(), plan[2].cadence.clone()), (Some("e4"), true, Some(Value::Int(3)), Value::Float(0.5)));
    }

    #[test]
    fn a_refusal_says_nothing_ran_and_carries_every_key() {
        let r = refusal(REFUSED_STATE, &["step 1: x".to_string()], Some(3));
        let keys: Vec<&str> = match &r {
            Value::Dict(d) => d.iter().map(|(k, _)| k.as_str()).collect(),
            _ => vec![],
        };
        assert_eq!(keys, ["state", "verb", "steps", "stopped_at", "steps_total", "steps_run", "problems", "reason", "arm"]);
        assert_eq!(r.get("reason").and_then(Value::as_str), Some("step 1: x; nothing was run, so the page is as it was"));
        assert_eq!(r.get("steps_total"), Some(&Value::Int(3)));
        assert_eq!(refusal(REFUSED_STATE, &[], None).get("reason").and_then(Value::as_str), Some("the batch is not valid; nothing was run, so the page is as it was"));
    }

    fn plan(n: usize) -> Vec<PlanStep> {
        let steps: Vec<Value> = (0..n).map(|_| click("button", "Go")).collect();
        validate(&Value::List(steps)).plan.unwrap()
    }

    fn acted() -> Value {
        step(vec![("state", vs("acted")), ("verb", vs("click")), ("reason", vs("clicked"))])
    }

    #[test]
    fn a_batch_stops_at_the_first_step_that_is_not_acted_and_lists_the_rest_as_not_attempted() {
        let p = plan(4);
        let mut seen = 0;
        let mut clock = || 0.0;
        let mut do_step = |_: &PlanStep| -> R<Value> {
            seen += 1;
            Ok(if seen == 2 { step(vec![("state", vs("fail:locator")), ("verb", vs("click")), ("reason", vs("no such button"))]) } else { acted() })
        };
        let res = run(&p, &mut do_step, 120.0, &mut clock).unwrap();
        assert_eq!(res.get("state").and_then(Value::as_str), Some("fail:locator"));
        assert_eq!((res.get("stopped_at"), res.get("steps_run"), res.get("steps_total")), (Some(&Value::Int(2)), Some(&Value::Int(2)), Some(&Value::Int(4))));
        assert_eq!(res.get("reason").and_then(Value::as_str), Some("step 2 (click) ended the batch with fail:locator; 2 step(s) were not attempted"));
        let Some(Value::List(rows)) = res.get("steps") else { panic!("{res:?}") };
        assert_eq!(rows.iter().map(|r| r.get("state").and_then(Value::as_str).unwrap()).collect::<Vec<_>>(), ["acted", "fail:locator", "not-attempted", "not-attempted"]);
        assert_eq!(rows[2].get("reason").and_then(Value::as_str), Some("step 2 stopped the batch before this step ran; nothing was sent for it"));
        assert_eq!(seen, 2, "nothing after the stopper ran");
    }

    #[test]
    fn a_batch_is_acted_only_when_every_step_is_and_the_budget_is_checked_between_steps() {
        let p = plan(3);
        let mut clock = || 0.0;
        let mut do_step = |_: &PlanStep| -> R<Value> { Ok(acted()) };
        let res = run(&p, &mut do_step, 120.0, &mut clock).unwrap();
        assert_eq!(res.get("state").and_then(Value::as_str), Some("acted"));
        assert_eq!(res.get("reason").and_then(Value::as_str), Some("3 step(s) run and every one was acted"));
        let mut t = 0.0;
        let mut ticking = move || {
            t += 70.0;
            t
        };
        let mut ran = 0;
        let mut one = |_: &PlanStep| -> R<Value> {
            ran += 1;
            Ok(acted())
        };
        let res = run(&p, &mut one, 120.0, &mut ticking).unwrap();
        assert_eq!(res.get("state").and_then(Value::as_str), Some(BUDGET_STATE));
        assert_eq!(res.get("stopped_at"), Some(&Value::Null));
        assert_eq!(res.get("reason").and_then(Value::as_str), Some("the 120s time budget ran out after 1 step(s); 2 step(s) were not attempted"));
        assert_eq!(ran, 1);
    }

    #[test]
    fn a_row_is_the_acts_keys_compacted_and_a_wide_batch_is_fitted_never_dropped() {
        let big: Vec<Value> = (0..30).map(|i| vs(&format!("e{i}"))).collect();
        let res = step(vec![
            ("state", vs("acted")),
            ("verb", vs("click")),
            ("actionable", step(vec![("state", vs("actionable"))])),
            ("dom_before", Value::Int(1)),
            ("ref", step(vec![("ref", vs("e1")), ("role", vs("button")), ("name", vs("Go")), ("backend_node_id", Value::Int(9))])),
            ("detail", step(vec![("receipt", Value::Int(1)), ("received_by", vs("button")), ("point", Value::Int(2))])),
            ("refs_added", Value::List(big.clone())),
            ("near", Value::List(big.clone())),
            ("reason", vs(&"x".repeat(400))),
        ]);
        let r = row(7, &res);
        assert_eq!(r.get("n"), Some(&Value::Int(7)));
        assert!(r.get("actionable").is_none() && r.get("dom_before").is_none());
        assert_eq!(r.get("ref"), Some(&step(vec![("ref", vs("e1")), ("role", vs("button")), ("name", vs("Go"))])));
        assert_eq!(r.get("detail"), Some(&step(vec![("received_by", vs("button"))])));
        assert!(matches!(r.get("refs_added"), Some(Value::List(l)) if l.len() == ROW_REFS_LIMIT));
        assert!(matches!(r.get("near"), Some(Value::List(l)) if l.len() == 3));
        assert!(r.get("reason").and_then(Value::as_str).unwrap().ends_with("...(+100 chars)"));
        let mut rows: Vec<Value> = (0..20).map(|n| row(n + 1, &res)).collect();
        let before = json_len(&Value::List(rows.clone()));
        fit_rows(&mut rows, 10_000);
        let after = json_len(&Value::List(rows.clone()));
        assert!(before > 10_000 && after <= 10_000, "{before} -> {after}");
        assert_eq!(rows.len(), 20, "a row is never dropped");
        assert!(rows.iter().all(|r| r.get("refs_added_total").is_none()), "the totals are the act's and never invented here");
    }

    #[test]
    fn the_rows_budget_is_the_pythons_twenty_eight_thousand() {
        // `batch.ROWS_BUDGET`; a looser number lets twenty rows of ten ids past the 30,000 the answer must stay under (P8-40: bt-sp2-twenty-step-batch-over-mcp)
        assert_eq!(ROWS_BUDGET, 28_000);
    }

    #[test]
    fn the_json_length_is_the_pythons_default_dumps() {
        let v = step(vec![("a", Value::List(vec![Value::Int(1), vs("é"), Value::Null])), ("b", Value::Float(1.5)), ("c", Value::Bool(false))]);
        // {"a": [1, "\u00e9", null], "b": 1.5, "c": false}
        assert_eq!(json_len(&v), "{\"a\": [1, \"\\u00e9\", null], \"b\": 1.5, \"c\": false}".len());
    }

    #[test]
    fn a_point_is_two_whole_numbers() {
        assert_eq!(parse_point("640, 320"), Ok((640, 320)));
        assert_eq!(parse_point("1,2,3").unwrap_err(), "--at takes x,y in CSS pixels, e.g. 640,320; got '1,2,3'");
        assert_eq!(parse_point("a,2").unwrap_err(), "--at takes whole numbers of CSS pixels, got 'a'");
    }

    /// A page that must not be reached: every read, dispatch and clock reading panics.
    struct Untouched;

    impl Drive for Untouched {
        fn call(&mut self, _m: &str, _p: Option<Value>, _t: Option<f64>, _kw: &[(&str, Value)]) -> R<Value> {
            panic!("a command was sent")
        }
        fn probe(&mut self, _e: &str, _t: f64, _main: bool) -> R<Value> {
            panic!("the page was read")
        }
        fn resolve_node(&mut self, _b: i64, _t: f64, _main: bool) -> R<Value> {
            panic!("the page was read")
        }
        fn pump(&mut self, _s: f64, _stop: bool, _buffer: bool) -> R<()> {
            panic!("the pipe was read")
        }
        fn binding_calls(&mut self, _n: &str) -> Vec<String> {
            panic!("the page was read")
        }
        fn held_input(&self) -> Option<Value> {
            panic!("input was looked at")
        }
        fn set_held_input(&mut self, _r: Option<Value>) {
            panic!("input was changed")
        }
        fn target_id(&self) -> Option<String> {
            panic!("the target was read")
        }
        fn pending_dialog(&self) -> Option<Value> {
            panic!("the dialog was read")
        }
        fn monotonic(&mut self) -> f64 {
            panic!("the clock was read")
        }
        fn time(&mut self) -> f64 {
            panic!("a step was stamped")
        }
        fn sleep(&mut self, _s: f64) {
            panic!("iris waited")
        }
        fn urandom(&mut self, _n: usize) -> Vec<u8> {
            panic!("randomness was read")
        }
        fn dialog_mark(&self) -> i64 {
            panic!("the dialog log was read")
        }
        fn dialogs_since(&self, _mark: i64) -> Vec<Value> {
            panic!("the dialog log was read")
        }
    }

    #[test]
    fn a_single_act_refuses_a_sign_in_placeholder_before_anything_is_typed_or_logged() {
        type Set = fn(&mut OnceArgs, &str);
        let fields: [(&str, Set); 9] = [
            ("value", |a, t| a.value = vs(t)),
            ("to", |a, t| a.to = Some(vs(t))),
            ("ref", |a, t| a.ref_ = Some(t.to_string())),
            ("role", |a, t| a.role = Some(Value::List(vec![vs("button"), vs(t)]))),
            ("name", |a, t| a.name = Some(vs(t))),
            ("name_mode", |a, t| a.name_mode = Some(vs(t))),
            ("offtree", |a, t| a.offtree = Some(vs(t))),
            ("offtree_text", |a, t| a.offtree_text = Some(vs(t))),
            ("at", |a, t| a.at = Some(t.to_string())),
        ];
        for verb in VERBS {
            for (field, set) in fields {
                for token in ["{{user}}", "{{pass}}"] {
                    let mut args = OnceArgs::new(verb, 1.0);
                    set(&mut args, &format!("x {token}"));
                    let mut refs = RefTable::new(crate::observe::KEEP_GENERATIONS, false);
                    let mut ledger = Ledger::default();
                    let mut view = SessionView { refs: &mut refs, nodes: None, ledger: &mut ledger, pointer: None };
                    let res = act_once(&mut Untouched, &mut view, &mut crate::act::acts::NoHooks, &args, false).expect("a result");
                    assert_eq!(res.get("state"), Some(&vs("refused:credential-step")), "{verb} {field}");
                    let said = res.get("reason").and_then(Value::as_str).unwrap_or("");
                    assert!(said.contains(&format!("`{field}` carries the sign-in placeholder {token}")), "{said}");
                    assert!(!said.contains("x {{"), "the value is never echoed: {said}");
                    assert!(ledger.steps.is_empty(), "{verb} {field}: nothing is logged");
                }
            }
        }
    }

    #[test]
    fn a_dialog_answer_holding_a_sign_in_placeholder_is_never_sent() {
        for (value, text) in [(Some("accept"), Some("{{pass}}")), (Some("{{user}}"), None)] {
            let mut ledger = Ledger::default();
            let (res, logged) = dialog_once(&mut Untouched, &mut ledger, &mut crate::act::acts::NoHooks, "dialog", value, text);
            assert_eq!(res.get("state"), Some(&vs("refused:credential-step")));
            assert!(!logged && ledger.steps.is_empty());
        }
    }
}
