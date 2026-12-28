//! THE FLOW ENGINE (`iris/flow.py`; P8-39): a session's step log becomes a file that runs again, and a file runs again on a live page.
//!
//! A flow is what a session leaves behind. It carries LOCATORS, not refs (a ref dies with its generation), and it replays weeks later against a page that has moved on, or refuses.
//! [`save`] writes it, through the one out-path door, from a step log (the [`crate::batch::Ledger`]'s `steps`); [`run`] replays it over the [`Drive`] trait, as [`crate::batch`] runs a list
//! of acts.
//!
//! * THE HEADER IS PROVENANCE, NOT DECORATION: an unknown value is `null` and reported as unknown, never filled in with a plausible default ([`header`], [`compare_environment`]).
//! * THE FLOW VERDICT IS STICKY (the ledger of IR-06 applied to a whole file): a step that fails does not stop the replay and does not stop the report naming which step and why. A flow that
//!   broke at step 3 and recovered by step 7 is a broken flow.
//! * `stop_on_failure` is for LOGINS: continuing is right for a report and wrong for a CREDENTIAL (a username step that failed to find its field must not go on to type the password).
//! * A flow that still carries a `{{user}}` or `{{pass}}` placeholder is REFUSED before anything is dispatched ([`run`], `refused:unsubstituted`): typing a placeholder is a successful type.
//! * `secrets` makes the replay a SIGN-IN: every act withholds its detail and every string the replay reports has every form of every secret removed ([`scrub_rows`], SPEC I-5).
//!
//! The caller of the CLI face (`iris::flow_cli`) is a process that holds no session, so `iris flow save|run` is the registry's refusal there. The callers of these functions are
//! [`crate::signin::perform`], [`crate::after::perform`], the profile states and `prove --state` (P8-45), and the MCP server's `iris_flow` (P8-40).

use iris_script::flow as script_flow;
use iris_script::pyrepr;
use iris_state::outpath::Door;
use iris_verdict::numeric::{self, Cast, Number};
use iris_verdict::withhold;
use iris_verdict::{arms, pystr, Value};

use crate::act::acts::{act, ActArgs, StepHooks};
use crate::act::dialogs::answer_dialog;
use crate::act::steps::{ledger_verdict, popup_keys, scrub_only, scrub_popup_keys, NOTHING_ASKED_STATES};
use crate::act::vocab::{DIALOG_VERB, VERBS};
use crate::act::{truthy, vs, Drive, R};
use crate::check::{check, Ask};
use crate::observe::{self, RefTable};
use crate::pydict;
use crate::wait::{self, Budget};

pub use script_flow::{format_problem, needs_format, unsubstituted, CREDENTIAL_STATE, ENVIRONMENT_KEYS, FORMAT_VERSION, HOLD_FORMAT, LOOSE_FORMAT, READABLE_VERSIONS, STEP_KINDS};

/// `flow.UNSHAPED_VERIFICATIONS`: logged actions that VERIFIED something and have no step kind yet. They are reported into `skipped` rather than dropped.
pub const UNSHAPED_VERIFICATIONS: [&str; 1] = ["baseline"];
/// `flow.TAB_ACTIONS`: the logged actions of a session that keeps tabs, which change the page later steps run against (P7-29).
pub const TAB_ACTIONS: [&str; 2] = ["tab-switch", "tab-close"];
/// `flow.UPLOAD_STATE`: the skip state of an UPLOAD step (P7-30). A flow never records one, so a replay is never quietly shorter than the session.
pub const UPLOAD_STATE: &str = "refused:upload-step";
/// `flow.DEFAULT_PAUSE`, `flow.MAX_PAUSE` and the bound on the whole document's pauses.
pub const DEFAULT_PAUSE: f64 = 1.0;
pub const MAX_PAUSE: f64 = 60.0;
pub const MAX_TOTAL_PAUSE: f64 = 300.0;

/// Every key a replay result carries, on EVERY path (`flow.RESULT_KEYS`).
pub const RESULT_KEYS: [&str; 9] = ["state", "arm", "reason", "verdict", "steps", "failed_step", "header", "environment", "artifacts"];

/// `flow.result(state, reason, **extra)`: `dict.fromkeys(RESULT_KEYS)` (all null), then `state`, `reason` and the three empty lists, then `extra`, then the arm stamp.
#[must_use]
pub fn result_with(state: &str, reason: &str, extra: Vec<(&str, Value)>) -> Value {
    let mut out = Value::Dict(RESULT_KEYS.iter().map(|k| ((*k).to_string(), Value::Null)).collect());
    out.insert("state", Value::Str(state.to_string()));
    out.insert("reason", Value::Str(reason.to_string()));
    out.insert("steps", Value::List(vec![]));
    out.insert("environment", Value::List(vec![]));
    out.insert("artifacts", Value::List(vec![]));
    for (k, v) in extra {
        out.insert(k, v);
    }
    arms::stamp(&mut out);
    out
}

/// `flow.result(state, reason)`.
#[must_use]
pub fn result(state: &str, reason: &str) -> Value {
    result_with(state, reason, vec![])
}

// ---------------------------------------------------------------------------------------------
// The header.
// ---------------------------------------------------------------------------------------------

/// What `flow.header(**head)` is given: the provenance of a recording. Every field is a [`Value`] because the Python's are untyped, and `null` means "nobody measured it".
#[derive(Clone, Debug)]
pub struct Head {
    pub browser_build: Value,
    pub profile: Value,
    pub route: Value,
    /// `list(viewport) if viewport else None`.
    pub viewport: Value,
    pub dpr: Value,
    pub network_policy: Value,
    pub swiftshader: Value,
    /// The NAME of the emulated device, or `null` for "no device" (the key is ALWAYS written).
    pub device: Value,
}

impl Default for Head {
    fn default() -> Head {
        Head {
            browser_build: Value::Null,
            profile: Value::Null,
            route: Value::Null,
            viewport: Value::Null,
            dpr: Value::Null,
            network_policy: vs(crate::consts::NETWORK_DEFAULT_POLICY),
            swiftshader: Value::Null,
            device: Value::Null,
        }
    }
}

/// `flow.header(...)`: provenance for a recording. Unknown stays null; nothing is invented. `iris_version` is this build's own (C-19: the value names the build that answered).
#[must_use]
pub fn header(h: &Head) -> Value {
    pydict! {
        "iris_version" => vs(env!("CARGO_PKG_VERSION")), "browser_build" => h.browser_build.clone(), "profile" => h.profile.clone(), "route" => h.route.clone(),
        "viewport" => if truthy(&h.viewport) { h.viewport.clone() } else { Value::Null }, "dpr" => h.dpr.clone(), "network_policy" => h.network_policy.clone(),
        "swiftshader" => h.swiftshader.clone(), "device" => h.device.clone()
    }
}

/// `flow.compare_environment(recorded, current)`: every header field that disagrees, by name. Unknown is not a disagreement: a null on either side means nobody measured it.
/// `device` is a tri-state that null does not fit (`null` is "no device", a real answer; absent is "recorded before devices existed").
#[must_use]
pub fn compare_environment(recorded: Option<&Value>, current: Option<&Value>) -> Vec<Value> {
    let mut out = Vec::new();
    for key in ENVIRONMENT_KEYS {
        if *key == "device" {
            let (Some(r @ Value::Dict(_)), Some(c @ Value::Dict(_))) = (recorded, current) else { continue };
            let (Some(was), Some(now)) = (r.get("device"), c.get("device")) else { continue };
            if !crate::act::py_eq(was, now) {
                out.push(pydict! {"field" => vs(key), "recorded" => was.clone(), "now" => now.clone()});
            }
            continue;
        }
        let was = recorded.and_then(|r| r.get(key)).filter(|v| !matches!(v, Value::Null));
        let now = current.and_then(|r| r.get(key)).filter(|v| !matches!(v, Value::Null));
        let (Some(was), Some(now)) = (was, now) else { continue };
        if !crate::act::py_eq(was, now) {
            out.push(pydict! {"field" => vs(key), "recorded" => was.clone(), "now" => now.clone()});
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// save.
// ---------------------------------------------------------------------------------------------

/// `flow.SaveError`: the flow could not be written (P6-12): outside the allowed places, or the filesystem said no. `cmd_flow` names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SaveError(pub String);

fn is_text(v: Option<&Value>, want: &str) -> bool {
    matches!(v, Some(Value::Str(s)) if s == want)
}

/// `a or b or c`, as Python reads it: the first truthy value, else the last one.
fn first_truthy(candidates: &[Option<&Value>]) -> Value {
    let mut last = Value::Null;
    for c in candidates {
        last = c.cloned().unwrap_or(Value::Null);
        if truthy(&last) {
            return last;
        }
    }
    last
}

fn is_finite_at(step: &Value) -> bool {
    step.get("at").is_some_and(numeric::is_finite_number)
}

fn in_verbs(v: &Value) -> bool {
    matches!(v, Value::Str(s) if VERBS.contains(&s.as_str()))
}

/// `flow._why_no_locator(step)`: why a step could not be carried into a flow. Three different causes: OFF-TREE (the fix is the markup), PIXEL (nothing about a point could EVER become a
/// locator) and the step really did lose its locator (a gap).
fn why_no_locator(step: &Value) -> String {
    if let Some(spot) = step.get("pixel").filter(|v| truthy(v)) {
        let part = |k: &str| pyrepr::str_of(spot.get(k).unwrap_or(&Value::Null));
        return format!(
            "this step drove the POINT ({}, {}), and a flow carries locators, which cannot name a coordinate. Re-recording will not help: a replayed point aims at whatever is there next time. Name the control with a locator instead.",
            part("x"),
            part("y")
        );
    }
    if step.get("offtree").is_some_and(truthy) {
        return "this step drove a clickable node with no addressable role, and a flow carries locators, which cannot name one. Fix the markup and re-record.".to_string();
    }
    "no locator was recorded for this step, so it cannot be replayed against anything".to_string()
}

/// `flow._why_credential(step)`: why a step typed into a credential field was not written into the flow (P6-05).
fn why_credential(step: &Value) -> String {
    let what = if is_text(step.get("action"), "wait") {
        "waited for text or a url that holds a credential value"
    } else if step.get("check").is_some_and(truthy) {
        "asserted the value of a password field, and the expectation is a credential"
    } else {
        "typed into a password field"
    };
    format!(
        "this step {what}. iris never writes a credential into a flow: not the value, and not the sign-in placeholder for it either. `flow.run` refuses any document that still carries a sign-in placeholder, so a saved flow holding one could never replay through `iris flow run`, `--after` or a profile state, and replayed through a profile's login it would type the PROFILE's credential rather than yours. The step is NOT in this flow, so a replay does less than the session did: a login belongs in a profile's `login` flow, written with the placeholders by hand and resolved by credential key."
    )
}

/// Why a step whose value iris kept back because it never read the field is not written.
const WHY_UNREAD: &str = "iris never read the field this step's value was meant for (the target was not found, was ambiguous or could not be measured), so it cannot know the value was not a password: the value was not kept and the step is NOT in this flow. Act on the field again once it resolves.";

/// Why an accepted prompt is not written.
const WHY_PROMPT: &str = "this step answered a prompt with text, and iris never writes a prompt's answer into a flow: a prompt has no field type to read, so it cannot know the answer was not a password. The step is NOT in this flow (without its text the replay would answer something else), so a replay dismisses that prompt. Add the step to the file by hand, with its `text`, if the answer is no secret.";

/// Why a step holding a password the session is known to have typed is not written.
const WHY_KNOWN: &str = "this step's recorded text (a value, an expectation, a name or an address) holds a value this session typed into a password field, so it is not written: iris never writes a credential into a flow. The step is NOT in this flow, so a replay does less than the session did.";

/// Why a step holding a sign-in placeholder is not written.
const WHY_PLACEHOLDER: &str = "this step's recorded text holds a sign-in placeholder, so it is not written: iris writes a sign-in placeholder into no step of a flow, because a sign-in fills a real credential in wherever one stands. The step is NOT in this flow, so a replay does less than the session did.";

/// The fields of a step that a flow copies as text (`to` is a drag's destination).
const COPIED_TEXT: [&str; 5] = ["value", "expected", "url", "text", "to"];
/// A known password this long or longer is matched wherever it stands. A shorter one is matched only as a whole word, or `admin` and `test` would take out `administrator` and `Latest orders`;
/// under [`withhold::SHORT_PASSWORD`] only as the whole value, or a single key pressed into a password field would take out every step that holds that letter as a word.
const KNOWN_ANYWHERE: usize = 8;

/// Mark each step whose copied text holds one of `secrets` (what the session typed into a field iris read as a credential), in any form [`withhold`] knows: the step's `holds_known` names the
/// fields that do. Read when the flow is SAVED, so a step taken before the password was known to be one (typed into the wrong field first) is caught too. [`document`] leaves out a marked step it
/// would have written.
pub fn mark_known(steps: &mut [Value], secrets: &[String]) {
    let secrets: Vec<&str> = secrets.iter().map(String::as_str).filter(|s| !s.is_empty()).collect();
    if secrets.is_empty() {
        return;
    }
    let holds = |v: Option<&Value>| {
        v.and_then(Value::as_str).is_some_and(|text| {
            secrets.iter().any(|secret| {
                if pystr::len(secret) < withhold::SHORT_PASSWORD {
                    pystr::lower(text) == pystr::lower(secret)
                } else {
                    withhold::scrub(text, &[secret], false, KNOWN_ANYWHERE) != text
                }
            })
        })
    };
    for step in steps {
        let mut held: Vec<Value> = COPIED_TEXT.iter().filter(|k| holds(step.get(k))).map(|k| vs(k)).collect();
        if holds(step.get("locator").and_then(|l| l.get("name"))) {
            held.push(vs("locator"));
        }
        if !held.is_empty() {
            step.insert("holds_known", Value::List(held));
        }
    }
}

/// Write `entry`, the flow's copy of `step`, unless a field it copies holds a known password, or any field of it holds a sign-in placeholder: then the step is named in `skipped`.
fn write_unless_credential(step: &Value, entry: Value, written: &mut Vec<Value>, skipped: &mut Vec<Value>) {
    let held = matches!(step.get("holds_known"), Some(Value::List(keys)) if keys.iter().filter_map(Value::as_str).any(|k| entry.get(k).is_some_and(|v| !matches!(v, Value::Null))));
    let why = if script_flow::placeholder_anywhere(&entry).is_some() {
        Some(WHY_PLACEHOLDER)
    } else {
        held.then_some(WHY_KNOWN)
    };
    if let Some(why) = why {
        let verb = first_truthy(&[step.get("check"), step.get("verb"), step.get("action")]);
        skipped.push(skipped_row(step, verb, vec![("state", vs(CREDENTIAL_STATE)), ("why", vs(why))]));
    } else {
        written.push(entry);
    }
}

/// `flow._acts_or_checks(step)`: is `step` one a replay would have run (an act, a check, a pause, a wait, a dialog answer)? Not a look.
fn acts_or_checks(step: &Value) -> bool {
    if step.get("check").is_some_and(truthy) {
        return true;
    }
    if matches!(step.get("kind"), Some(Value::Str(k)) if matches!(k.as_str(), "pause" | "wait" | "dialog")) {
        return true;
    }
    let verb = first_truthy(&[step.get("verb"), step.get("action")]);
    in_verbs(&verb) || matches!(&verb, Value::Str(s) if matches!(s.as_str(), "pause" | "wait" | "upload" | "dialog"))
}

fn skipped_row(step: &Value, verb: Value, rest: Vec<(&str, Value)>) -> Value {
    let mut out = pydict! {"n" => step.get("n").cloned().unwrap_or(Value::Null), "verb" => verb};
    for (k, v) in rest {
        out.insert(k, v);
    }
    out
}

/// `flow.save` without its write: the document a session's step log makes, and what was written and skipped. `now` is `time.time()` (`recorded_at`). Only steps that CARRY A LOCATOR
/// become act steps, and that is a refusal rather than a filter: writing a step with a guessed `nth` would replay confidently against the wrong element.
#[must_use]
pub fn document(steps: &[Value], head: &Head, now: f64) -> Value {
    let mut written: Vec<Value> = Vec::new();
    let mut skipped: Vec<Value> = Vec::new();
    // A TAB SWITCH OR CLOSE CHANGES WHICH PAGE THE LATER STEPS RAN AGAINST (P7-29), and a flow replays on ONE page: the log is CUT at the first one.
    let cut = steps.iter().position(|st| matches!(st.get("action"), Some(Value::Str(a)) if TAB_ACTIONS.contains(&a.as_str())));
    let (steps, later): (&[Value], &[Value]) = match cut {
        Some(i) => (&steps[..i], &steps[i..]),
        None => (steps, &[]),
    };
    for step in steps {
        if is_text(step.get("action"), "pause") || is_text(step.get("kind"), "pause") {
            // A PAUSE HAS NO LOCATOR AND MUST NOT BE DROPPED FOR IT: this branch is FIRST for exactly that reason.
            let seconds = match step.get("seconds") {
                Some(s) => s.clone(),
                None => step.get("value").cloned().unwrap_or(Value::Null),
            };
            let mut entry = pydict! {"kind" => vs("pause"), "seconds" => seconds};
            if is_finite_at(step) {
                entry.insert("at", step.get("at").cloned().unwrap_or(Value::Null));
            }
            write_unless_credential(step, entry, &mut written, &mut skipped);
            continue;
        }
        if is_text(Some(&first_truthy(&[step.get("verb"), step.get("action")])), DIALOG_VERB) {
            // A DIALOG ANSWER HAS NO LOCATOR AND MUST NOT BE FILED UNDER "NO LOCATOR WAS RECORDED" (P7-20): it names no element, it answers the dialog the step before it raised.
            // A PROMPT'S ANSWER IS NEVER WRITTEN. Where the page received it, the step without it would answer something else, so it is not written at all, and says so; where the text
            // reached nothing (a dismissal, a dialog that takes none) the step is written without it (the MCP answer names that).
            if step.get("text_answered").is_some_and(truthy) {
                skipped.push(skipped_row(step, vs(DIALOG_VERB), vec![("state", vs(CREDENTIAL_STATE)), ("why", vs(WHY_PROMPT))]));
                continue;
            }
            let mut entry = pydict! {"kind" => vs("dialog"), "answer" => step.get("value").cloned().unwrap_or(Value::Null)};
            if is_finite_at(step) {
                entry.insert("at", step.get("at").cloned().unwrap_or(Value::Null));
            }
            write_unless_credential(step, entry, &mut written, &mut skipped);
            continue;
        }
        if is_text(step.get("action"), "upload") {
            // A LOCAL PATH NEVER REACHES A FLOW FILE (P7-30): the replay says it did less.
            skipped.push(pydict! {
                "n" => step.get("n").cloned().unwrap_or(Value::Null), "verb" => vs("upload"), "state" => vs(UPLOAD_STATE),
                "why" => vs("an upload step puts a file from the recording box into a page, and a flow is a document that is shared and replayed elsewhere: it never records one, so the replay does NOT upload")
            });
            continue;
        }
        if step.get("sensitive").is_some_and(truthy) {
            // A STEP THAT CARRIED A CREDENTIAL IS REFUSED, WITH ITS OWN REASON (P6-05): neither the value nor `{{pass}}` may be written.
            skipped.push(skipped_row(
                step,
                first_truthy(&[step.get("verb"), step.get("action"), step.get("check")]),
                vec![("state", vs(CREDENTIAL_STATE)), ("why", Value::Str(why_credential(step)))],
            ));
            continue;
        }
        if is_text(step.get("action"), "wait") {
            // A WAIT HAS NO LOCATOR TO REFUSE FOR AND IS NOT AN ACT (P7-25): it names a condition, so it is written as the step the session ran, timeouts included.
            let mut entry = pydict! {"kind" => vs("wait"), "until" => step.get("until").cloned().unwrap_or(Value::Null)};
            for key in ["locator", "text", "url", "idle_ms", "timeout"] {
                if let Some(v) = step.get(key).filter(|v| !matches!(v, Value::Null)) {
                    entry.insert(key, v.clone());
                }
            }
            if is_finite_at(step) {
                entry.insert("at", step.get("at").cloned().unwrap_or(Value::Null));
            }
            write_unless_credential(step, entry, &mut written, &mut skipped);
            continue;
        }
        if !step.get("check").is_some_and(truthy) {
            // `action` FIRST, because that is the key a real session writes (`Session.log_step(verb, ...)` stores the verb under `action`).
            let verb = first_truthy(&[step.get("verb"), step.get("action")]);
            if !in_verbs(&verb) {
                if matches!(step.get("action"), Some(Value::Str(a)) if UNSHAPED_VERIFICATIONS.contains(&a.as_str())) {
                    // A step that VERIFIED something and has no flow shape yet must be named, not dropped.
                    let action = pyrepr::str_of(step.get("action").unwrap_or(&Value::Null));
                    skipped.push(pydict! {
                        "n" => step.get("n").cloned().unwrap_or(Value::Null), "verb" => step.get("action").cloned().unwrap_or(Value::Null),
                        "why" => Value::Str(format!("a {} step verified something this format cannot express, so the replay verifies less than the session did", pystr::str_repr(&action)))
                    });
                }
                continue;
            }
            if step.get("locator_withheld").is_some_and(truthy) {
                // THE LOCATOR WAS DERIVED FROM THE PAGE'S NAME OF THE REF, AND THE NAME HELD A TYPED CREDENTIAL (the page echoed it into the button). Named, never silent.
                skipped.push(skipped_row(
                    step,
                    verb,
                    vec![
                        ("state", vs(CREDENTIAL_STATE)),
                        (
                            "why",
                            vs("this step acted on a ref whose accessible name held a credential value typed earlier in the session (the page echoed it into the control), so the locator derived from that name cannot be written without it. Name the control by a role and name of your own (`--role`, `--name`, `--name-mode prefix`) and act again."),
                        ),
                    ],
                ));
                continue;
            }
            if !step.get("locator").is_some_and(truthy) {
                skipped.push(skipped_row(step, verb, vec![("why", Value::Str(why_no_locator(step)))]));
                continue;
            }
            if step.get("value_withheld").is_some_and(truthy) {
                skipped.push(skipped_row(step, verb, vec![("state", vs(CREDENTIAL_STATE)), ("why", vs(WHY_UNREAD))]));
                continue;
            }
            let mut entry = pydict! {
                "kind" => vs("act"), "verb" => verb, "locator" => step.get("locator").cloned().unwrap_or(Value::Null),
                "value" => step.get("value").cloned().unwrap_or(Value::Null), "fast" => Value::Bool(step.get("fast").is_some_and(truthy))
            };
            // `at` IS CARRIED: a screenplay's pacing default is the recorded inter-step interval.
            if is_finite_at(step) {
                entry.insert("at", step.get("at").cloned().unwrap_or(Value::Null));
            }
            // WRITTEN ONLY WHEN PRESENT, so a flow recorded without them is byte-comparable to one recorded before this existed.
            if step.get("cadence").is_some_and(truthy) {
                entry.insert("cadence", step.get("cadence").cloned().unwrap_or(Value::Null));
            }
            if let Some(to) = step.get("to").filter(|v| !matches!(v, Value::Null)) {
                entry.insert("to", to.clone());
            }
            // `hold` IS WRITTEN ONLY WHEN PRESENT (P6-27), and a document that holds one is format 5.
            if let Some(hold) = step.get("hold").filter(|v| !matches!(v, Value::Null)) {
                entry.insert("hold", hold.clone());
            }
            write_unless_credential(step, entry, &mut written, &mut skipped);
        } else {
            if step.get("value_withheld").is_some_and(truthy) {
                skipped.push(skipped_row(step, step.get("check").cloned().unwrap_or(Value::Null), vec![("state", vs(CREDENTIAL_STATE)), ("why", vs(WHY_UNREAD))]));
                continue;
            }
            let mut entry = pydict! {
                "kind" => vs("check"), "check" => step.get("check").cloned().unwrap_or(Value::Null),
                "locator" => step.get("locator").cloned().unwrap_or(Value::Null), "expected" => step.get("expected").cloned().unwrap_or(Value::Null)
            };
            if is_finite_at(step) {
                entry.insert("at", step.get("at").cloned().unwrap_or(Value::Null));
            }
            write_unless_credential(step, entry, &mut written, &mut skipped);
        }
    }
    let mut not_saved: i64 = 0;
    for step in later {
        let verb = step.get("action");
        if matches!(verb, Some(Value::Str(a)) if TAB_ACTIONS.contains(&a.as_str())) {
            let a = pyrepr::str_of(verb.unwrap_or(&Value::Null));
            skipped.push(pydict! {
                "n" => step.get("n").cloned().unwrap_or(Value::Null), "verb" => verb.cloned().unwrap_or(Value::Null),
                "why" => Value::Str(format!("a {a} changes which tab the later steps ran in, and a flow replays on one page: the flow ENDS here, and nothing after it is saved"))
            });
        } else if acts_or_checks(step) {
            not_saved += 1;
            skipped.push(pydict! {
                "n" => step.get("n").cloned().unwrap_or(Value::Null),
                "verb" => first_truthy(&[step.get("verb"), verb, step.get("check")]),
                "why" => vs("this step ran after a tab switch, in another page than the one the flow opens on, so it is not saved: a replay would run it against the wrong page. Record the part in the other tab as its own session")
            });
        }
    }
    let written_list = Value::List(written);
    let mut doc = pydict! {
        "format" => Value::Int(needs_format(Some(&written_list))), "recorded_at" => Value::Float(now), "header" => header(head), "steps" => written_list, "skipped" => Value::List(skipped)
    };
    if let Some(first) = later.first() {
        // Said in the RESULT, not in the file: the file is a flow, and its format has no key for this.
        doc.insert("truncated_at", first.get("action").cloned().unwrap_or(Value::Null));
        doc.insert("not_saved", Value::Int(not_saved));
    }
    doc
}

/// `flow.save(steps, path, outside_root=, **head)`: write a flow from a session's step log. Returns what it wrote.
///
/// The write goes through the one out-path door (P6-12): a flow is saved under a flows directory (a bare name always resolves into one) or inside the artifact root, and anywhere else
/// only with `outside_root`, which still will not replace a file that is not a flow. `flows_dirs` is `paths.flows_dirs()`: the config directory's and the checkout's.
///
/// A file already there that carries a sign-in placeholder is a sign-in flow, and it is never replaced.
///
/// # Errors
/// [`SaveError`] names the refusal; nothing is written.
pub fn save(door: &Door<'_>, steps: &[Value], path: &str, outside_root: bool, flows_dirs: &[String], head: &Head, now: f64) -> Result<Value, SaveError> {
    let doc = document(steps, head, now);
    // `json.dumps(doc, indent=2)` of what the file holds: the keys that say what was cut are the RESULT's and are not written.
    let mut on_disk = doc.clone();
    if let Value::Dict(items) = &mut on_disk {
        items.retain(|(k, _)| k != "truncated_at" && k != "not_saved");
    }
    let body = pyrepr::dumps_indent2(&on_disk);
    let (refused, target, _) = door.prepared_out(path, false, outside_root, flows_dirs);
    if let Some(err) = refused {
        return Err(SaveError(err));
    }
    let target = target.unwrap_or_default();
    match script_flow::carries_placeholder(&target) {
        Ok(false) => {}
        Ok(true) => return Err(SaveError(format!("{target} carries a sign-in placeholder, so iris will not replace it (a flow that carries one is a sign-in flow): save under another name"))),
        Err(why) => return Err(SaveError(format!("{target} exists and could not be checked for a sign-in placeholder ({why}), so iris will not replace it: save under another name"))),
    }
    if let Some(err) = door.write_out(path, body.as_bytes(), outside_root, flows_dirs) {
        return Err(SaveError(err));
    }
    Ok(doc)
}

// ---------------------------------------------------------------------------------------------
// run.
// ---------------------------------------------------------------------------------------------

/// What [`run`] takes beside the page, the table and the document.
#[derive(Clone, Debug, Default)]
pub struct RunOpts<'a> {
    /// Where a screenshot per act step is written (`step-NN.png`), or `None`.
    pub artifact_dir: Option<&'a str>,
    /// The environment this replay runs in, compared with the document's header.
    pub current_header: Option<&'a Value>,
    /// The ceiling on how long any one check or act step polls (`0` or `None` leaves each at its own default: the Python reads a falsy deadline as absent).
    pub deadline: Option<f64>,
    /// The url `network_ok` scopes itself to.
    pub target_url: Option<&'a str>,
    /// Stop at the first step that is not what it should be: a CREDENTIAL must not push on past a step that did not work.
    pub stop_on_failure: bool,
    /// The credential values this replay types. `Some` (even empty) makes the replay a SIGN-IN: every act withholds its detail and every string it reports is scrubbed of every form of
    /// every secret. The replay does not know a flow's secrets on its own and must not guess.
    pub secrets: Option<&'a [String]>,
    /// `refs` is the table the CALLER acts through afterwards: only `iris flow run --session` and `iris_flow` pass it.
    pub addressable: bool,
}

fn clamped_pause(want: &Value) -> (f64, Option<String>) {
    match numeric::clamped("pause", want, Number::Float(DEFAULT_PAUSE), Number::Float(0.0), Number::Float(MAX_PAUSE), Cast::Float, true) {
        Ok(c) => (
            match c.value {
                Number::Float(f) => f,
                Number::Int(n) => n as f64,
            },
            c.note,
        ),
        Err(_) => (DEFAULT_PAUSE, None),
    }
}

/// `flow.wait_row(index, out)`: a wait's result as the flow's ledger row: the same keys whoever ran it, so the recorder's take and a one-shot replay produce one ledger (P7-25).
#[must_use]
pub fn wait_row(index: usize, out: &Value) -> Value {
    let g = |k: &str| out.get(k).cloned().unwrap_or(Value::Null);
    pydict! {
        "n" => Value::Int(index as i64), "kind" => vs("wait"), "until" => g("until"), "asked" => g("asked"), "state" => g("state"), "reason" => g("reason"),
        "elapsed" => g("elapsed"), "polls" => g("polls"), "timeout_s" => g("timeout_s")
    }
}

/// `flow.navigate_row(index, out)`: a navigate's result as the flow's ledger row.
#[must_use]
pub fn navigate_row(index: usize, out: &Value) -> Value {
    let g = |k: &str| out.get(k).cloned().unwrap_or(Value::Null);
    pydict! {
        "n" => Value::Int(index as i64), "kind" => vs("navigate"), "url" => g("url"), "final_url" => g("final_url"), "moved" => g("moved"), "state" => g("state"), "reason" => g("reason"),
        "elapsed" => g("elapsed")
    }
}

fn state_of(row: &Value) -> String {
    row.get("state").and_then(Value::as_str).unwrap_or("").to_string()
}

/// `flow._as_ledger_state(state)`: `assert-ok` and `located` mean the step did what it was asked, which the ledger spells `acted`. `paused`, `waited` and `navigated` pass through as
/// themselves, so a flow of nothing else asked nothing of the page (P6-09, T-15; P7-25).
fn as_ledger_state(state: &str) -> &str {
    if state == "acted" || state == "assert-ok" { "acted" } else { state }
}

/// `flow._verdict(steps)`: the flow's verdict, sticky, from IR-06's ledger over replayed steps.
fn verdict_of(steps: &[Value]) -> (String, Option<Value>) {
    let ledger: Vec<Value> = steps.iter().map(|s| pydict! {"n" => s.get("n").cloned().unwrap_or(Value::Null), "state" => vs(as_ledger_state(&state_of(s)))}).collect();
    let (verdict, worst) = ledger_verdict(&ledger);
    let worst = worst.map(|w| steps.iter().find(|s| s.get("n") == w.get("n")).cloned().unwrap_or(w));
    (verdict, worst)
}

/// `flow._dismiss_unanswered(b, steps_out, following)`: dismiss a dialog the last step left open, and make that step say so (P7-20). Never raises.
///
/// A flow that meets a dialog with no answering `dialog` step next uses DISMISS, which is what every verdict path does, and the step that raised it reads `unverified:dialog` (sticky, so the
/// flow's verdict says so too). A held `confirm` is never ACCEPTED here: accepting is an action the recording never recorded. Returns `true` when a dialog was found open. `following` says
/// whether a step will run after this answer.
fn dismiss_unanswered(d: &mut dyn Drive, steps_out: &mut [Value], following: bool) -> bool {
    let Some(last) = steps_out.last() else { return false };
    if !matches!(last.get("kind"), Some(Value::Str(k)) if matches!(k.as_str(), "act" | "check" | "wait" | "navigate")) {
        // A pause, a dialog answer or an unknown kind reads nothing from the page, so none of them can have raised one, and a pause-only flow must not touch the browser at all.
        return false;
    }
    let Some(held) = d.pending_dialog() else { return false };
    let said = match d.answer_dialog(false, None, 5.0) {
        Ok(()) => "iris dismissed it".to_string(),
        Err(exc) => format!("iris could not dismiss it ({})", exc.message()),
    };
    let idx = steps_out.len() - 1;
    let last = &mut steps_out[idx];
    let st = state_of(last);
    if matches!(st.as_str(), "acted" | "assert-ok" | "paused" | wait::WAITED | wait::NAVIGATED) {
        last.insert("state", vs("unverified:dialog"));
        arms::stamp(last);
    }
    let reason = format!(
        "{}; this step raised a {} dialog ({}) and the flow has no `dialog` step next to answer it, so {}{}",
        pyrepr::str_of(last.get("reason").unwrap_or(&Value::Null)),
        pyrepr::str_of(held.get("type").unwrap_or(&Value::Null)),
        pyrepr::repr_or_big(held.get("message").unwrap_or(&Value::Null)),
        said,
        if following { ", and every step after it ran against the page after that answer" } else { "" }
    );
    // P6-05: the message is the PAGE's, and a page can build it from a password typed earlier. SCRUBBED AND NOT BOUNDED: the clause is what says why the step is `unverified:dialog`.
    let scrubbed = scrub_only(d, &pydict! {"reason" => Value::Str(reason)}, &[]);
    steps_out[idx].insert("reason", scrubbed.get("reason").cloned().unwrap_or(Value::Null));
    true
}

/// `flow.scrub_rows(b, rows, secrets)`: scrub the ledger rows of a replay (a flow's, a take's) of a typed credential, IN PLACE, and return them.
///
/// THE ONE PLACE EVERY ROW BUILDER SCRUBS, so a fourth copy of the row logic cannot skip it: [`run`] and the recorder's take loop both end here, and what a row carries that the PAGE wrote is
/// removed whatever built the row. The row's `locator` is the document's own and is never touched: it is what a replay judges, and the caller wrote it.
///
/// A SIGN-IN scrubs by the `secrets` it was handed (and by the prefix rule); EVERY OTHER replay scrubs by what the browser remembers was typed into a credential field (or signed in with),
/// whole values only. A ledger of pauses reads nothing from the page and must not touch the browser: no look at its memory.
pub fn scrub_rows(d: &dyn Drive, rows: &mut [Value], secrets: Option<&[String]>) {
    let touches_page = rows.iter().any(|r| matches!(r.get("kind"), Some(Value::Str(k)) if matches!(k.as_str(), "act" | "check" | "wait" | "navigate")));
    let held_owned: Vec<String> = match secrets {
        Some(s) => s.to_vec(),
        None if touches_page => d.typed_secrets(),
        None => vec![],
    };
    if held_owned.is_empty() {
        return;
    }
    let held: Vec<&str> = held_owned.iter().map(String::as_str).collect();
    let prefix_rule = secrets.is_some();
    let floor = if prefix_rule { 0 } else { withhold::SHORT_PASSWORD };
    let scrub = |s: &str| withhold::scrub(s, &held, prefix_rule, floor);
    for row in rows.iter_mut() {
        // EVERY STRING THE REPLAY REPORTS, after the last one is built: the dialog sentences `_dismiss_unanswered` appends, a check's `%r` of page text, a locator's own reason.
        if let Some(Value::Str(r)) = row.get("reason").cloned() {
            row.insert("reason", Value::Str(scrub(&r)));
        }
        // A navigate's url keys (P7-25): a redirect can carry a typed value in the query string, and the row prints the url the page ended on.
        for key in ["url", "final_url", "asked"] {
            if let Some(Value::Str(s)) = row.get(key).cloned() {
                row.insert(key, Value::Str(scrub(&s)));
            }
        }
        // P7-28: a popup's address and title are the page's text, like a download's name.
        scrub_popup_keys(row, &scrub);
        if let Some(Value::Dict(moved)) = row.get("moved").cloned() {
            row.insert("moved", Value::Dict(moved.into_iter().map(|(k, v)| (k, if let Value::Str(s) = &v { Value::Str(scrub(s)) } else { v })).collect()));
        }
        if let Some(matched @ Value::Dict(_)) = row.get("matched").cloned() {
            // P7-31: the name a loose locator matched is page text, scrubbed like a reason (the name only: `role` and `mode` are iris's vocabulary).
            if let Some(Value::Str(name)) = matched.get("name") {
                let mut m = matched.clone();
                m.insert("name", Value::Str(scrub(name)));
                row.insert("matched", m);
            }
        }
        if row.get("near").is_some_and(truthy) {
            // P7-22: a `near` NAME is page text like the reason is. ONLY the name: the keys and the other fields are fixed vocabulary. The name's digest and length are computed from the RAW
            // name, so an entry whose name the scrub altered does not keep them.
            if let Some(Value::List(near)) = row.get("near").cloned() {
                let cleaned: Vec<Value> = near
                    .iter()
                    .map(|e| match e.get("name") {
                        Some(Value::Str(name)) if matches!(e, Value::Dict(_)) => {
                            let mut after = e.clone();
                            after.insert("name", Value::Str(scrub(name)));
                            withhold::drop_name_derivatives(e, &mut after);
                            after
                        }
                        _ => e.clone(),
                    })
                    .collect();
                row.insert("near", Value::List(cleaned));
            }
        }
    }
}

/// `flow.scrub_dialogs(b, dialogs)`: copies of the browser's dialog log with a typed credential removed from the page's `message` and `url`, or `dialogs` itself when nothing was typed.
///
/// A page builds the message of an `alert` or `confirm` from what it holds, and a take answers it the instant it opens, so the log is where the text survives. The rest of an entry (`type`,
/// `answer`, the flags) is iris's own vocabulary and is left alone.
#[must_use]
pub fn scrub_dialogs(d: &dyn Drive, dialogs: &Value) -> Value {
    let Value::List(list) = dialogs else { return dialogs.clone() };
    let held_owned = d.typed_secrets();
    if held_owned.is_empty() {
        return dialogs.clone();
    }
    let held: Vec<&str> = held_owned.iter().map(String::as_str).collect();
    Value::List(
        list.iter()
            .map(|entry| {
                if !matches!(entry, Value::Dict(_)) {
                    return entry.clone();
                }
                let mut out = entry.clone();
                for key in ["message", "url"] {
                    if let Some(Value::Str(s)) = entry.get(key) {
                        out.insert(key, Value::Str(withhold::scrub(s, &held, false, withhold::SHORT_PASSWORD)));
                    }
                }
                out
            })
            .collect(),
    )
}

fn capture(d: &mut dyn Drive, artifact_dir: &str, index: usize) -> Option<String> {
    // Evidence is not lifecycle: a capture iris could not write must not cost the caller the replay.
    let (b, page) = d.real()?;
    let png = crate::visual::screenshot(b, page, 30.0).ok()?;
    std::fs::create_dir_all(artifact_dir).ok()?;
    let path = iris_os::path::child_of(artifact_dir, &format!("step-{index:02}.png"));
    std::fs::write(&path, png).ok()?;
    Some(path)
}

pub(crate) fn unknown_step_row(index: usize, kind: &Value) -> Value {
    let shown = match kind {
        Value::Null => "None".to_string(),
        Value::Str(s) => pystr::str_repr(s),
        other => pyrepr::repr_or_big(other),
    };
    pydict! {
        "n" => Value::Int(index as i64), "kind" => kind.clone(), "state" => vs("unverified:unknown-step"),
        "reason" => Value::Str(format!("iris has no step kind {shown}; known: {}", STEP_KINDS.join(", ")))
    }
}

/// `flow.run(b, refs, doc, ...)`: replay a flow. Every step runs; the verdict is sticky.
///
/// A failing step does NOT stop the replay (a report that stops at the first failure cannot say whether the rest still works). `stop_on_failure` is the exception, and it exists for logins.
/// `secrets` makes the replay a sign-in. `addressable` says `refs` is the table the CALLER acts through afterwards: left false, a `near` entry carries no token.
///
/// # Errors
/// What a door raises that nothing under it catches (the Python lets it out of `run` too).
#[allow(clippy::too_many_lines)]
pub fn run(d: &mut dyn Drive, refs: &mut RefTable, hooks: &mut dyn StepHooks, doc: &Value, o: &RunOpts<'_>) -> R<Value> {
    if let Some(stale) = format_problem(doc) {
        // NOTHING DISPATCHED: the same refusal `screenplay.validate` makes, for a document that reached the runner without it.
        return Ok(result("unverified:flow", &format!("iris will not replay this flow: {stale}; nothing ran")));
    }
    let left = unsubstituted(doc);
    if !left.is_empty() {
        // NOTHING DISPATCHED. Typing `{{user}}` is a successful type, so every step before the trailing assert reports `acted` truthfully. A REFUSAL rather than a substitution here:
        // this function does not know which credential a flow wants and must not guess. The caller that HAS the credential is signin, and it substitutes before calling this.
        let named: Vec<String> = left.iter().take(4).map(|(n, verb, token)| format!("step {n} {} {token}", pyrepr::str_of(verb))).collect();
        return Ok(result(
            "refused:unsubstituted",
            &format!(
                "this flow still carries credential placeholder(s) that only the login path fills in ({}), and typing one is a SUCCESSFUL type, so replaying it would report `acted` while entering literal text. Replay a login through `iris verify`, which resolves the credential named by the profile. Note `{{{{pass}}}}` is never substituted into an `expected`, because an assertion reports what it compared against and that would print the credential.",
                named.join(", ")
            ),
        ));
    }
    let mut steps_out: Vec<Value> = Vec::new();
    let mut artifacts: Vec<Value> = Vec::new();
    let mut paused_total = 0.0_f64;
    // What the document's waits and navigations may spend in all (P7-25): a cap on each step is not a cap on the document.
    let mut held_budget = Budget::default();
    let drift = compare_environment(doc.get("header"), o.current_header);
    let doc_steps: Vec<Value> = match doc.get("steps") {
        Some(Value::List(l)) => l.clone(),
        _ => vec![],
    };
    let deadline = o.deadline.filter(|dl| *dl != 0.0);
    let withhold_detail = o.secrets.is_some();
    for (i, step) in doc_steps.iter().enumerate() {
        let index = i + 1;
        let kind = step.get("kind").cloned().unwrap_or(Value::Null);
        let kind_s = kind.as_str().unwrap_or("").to_string();
        let is_kind = |k: &str| matches!(&kind, Value::Str(s) if s == k);
        if !is_kind("dialog") {
            // A DIALOG THE LAST STEP RAISED AND NO STEP ANSWERS (P7-20): dismissed here, before anything else reads the page, and the step that raised it says so. AND THE STEP IT DEMOTES IS A
            // FAILURE FOR `stop_on_failure`: the demotion happens HERE, after the step returned `acted`, so the flow stops before anything later is dispatched.
            if dismiss_unanswered(d, &mut steps_out, !o.stop_on_failure) && o.stop_on_failure {
                let at = steps_out.len() - 1;
                let reason = format!("{}; the flow stopped there (stop_on_failure), so no later step was dispatched", pyrepr::str_of(steps_out[at].get("reason").unwrap_or(&Value::Null)));
                steps_out[at].insert("reason", Value::Str(reason));
                break;
            }
        }
        if !STEP_KINDS.contains(&kind_s.as_str()) || !matches!(kind, Value::Str(_)) {
            steps_out.push(unknown_step_row(index, &kind));
            if o.stop_on_failure {
                break;
            }
            continue;
        }
        if is_kind("pause") {
            // DISPATCHES NOTHING, AND THAT IS THE WHOLE POINT: a pause is a caller saying "hold here", and it holds for exactly as long as it was told to.
            let (mut seconds, mut note) = clamped_pause(&step.get("seconds").cloned().unwrap_or(Value::Null));
            let left = MAX_TOTAL_PAUSE - paused_total;
            if seconds > left {
                let lead = note.map_or(String::new(), |n| format!("{n}; "));
                note = Some(format!(
                    "{lead}the document's pauses have reached the {}s budget, so this one held {:.3}s instead of {:.3}s",
                    pystr::float_repr(MAX_TOTAL_PAUSE),
                    left.max(0.0),
                    seconds
                ));
                seconds = left.max(0.0);
            }
            paused_total += seconds;
            d.sleep(seconds);
            let tail = note.map_or(String::new(), |n| format!("; {n}"));
            steps_out.push(pydict! {
                "n" => Value::Int(index as i64), "kind" => vs("pause"), "seconds" => Value::Float(seconds), "state" => vs("paused"),
                "reason" => Value::Str(format!("held for {seconds:.3}s{tail}"))
            });
            continue;
        }
        if is_kind("dialog") {
            let answer = step.get("answer").cloned().unwrap_or(Value::Null);
            // `text.printable` of a value that is not text is `""`, and no such value is `accept` or `dismiss`: it reaches `answer_dialog` as the bad value it is
            let answer_text = match &answer {
                Value::Str(s) => s.clone(),
                _ => String::new(),
            };
            let text_in = step.get("text").and_then(Value::as_str);
            let out = answer_dialog(d, hooks, &answer_text, text_in, 5.0);
            steps_out.push(pydict! {
                "n" => Value::Int(index as i64), "kind" => vs("dialog"), "answer" => answer, "state" => out.get("state").cloned().unwrap_or(Value::Null),
                "reason" => out.get("reason").cloned().unwrap_or(Value::Null)
            });
            if o.stop_on_failure && state_of(&out) != "acted" {
                break;
            }
            continue;
        }
        if is_kind("wait") {
            // THE STEP'S OWN DEADLINE (P7-25), never the flow's: a wait that borrowed it would be one flow-wide number again.
            let out = wait::run_step(d, step, Some(&mut held_budget), None);
            steps_out.push(wait_row(index, &out));
            if o.stop_on_failure && state_of(&out) != wait::WAITED {
                break;
            }
            continue;
        }
        if is_kind("navigate") {
            let out = wait::navigate_step(d, Some(refs), step, Some(&mut held_budget), None, None);
            steps_out.push(navigate_row(index, &out));
            if o.stop_on_failure && state_of(&out) != wait::NAVIGATED {
                break;
            }
            continue;
        }
        if is_kind("check") {
            let dl = Value::Float(deadline.unwrap_or(crate::check::DEFAULT_DEADLINE));
            let name = match step.get("check") {
                Some(Value::Str(s)) => s.clone(),
                other => pyrepr::str_of(other.unwrap_or(&Value::Null)),
            };
            let mut ask = Ask::new(&name, &dl);
            ask.locator = step.get("locator").filter(|v| !matches!(v, Value::Null));
            ask.expected = step.get("expected").filter(|v| !matches!(v, Value::Null));
            ask.target_url = o.target_url;
            let out = check(d, Some(refs), &ask);
            let mut row = pydict! {
                "n" => Value::Int(index as i64), "kind" => vs("check"), "check" => step.get("check").cloned().unwrap_or(Value::Null), "state" => out.get("state").cloned().unwrap_or(Value::Null),
                "reason" => out.get("reason").cloned().unwrap_or(Value::Null), "locator" => step.get("locator").cloned().unwrap_or(Value::Null)
            };
            // No token, ever: a check reads through a scratch table.
            if out.get("near").is_some_and(truthy) {
                row.insert("near", out.get("near").cloned().unwrap_or(Value::Null));
            }
            steps_out.push(row);
            if o.stop_on_failure && state_of(&out) != "assert-ok" {
                break;
            }
            continue;
        }
        let loc = step.get("locator").filter(|v| truthy(v)).cloned().unwrap_or_else(|| Value::Dict(vec![]));
        let found = match d.real() {
            Some((b, page)) => crate::locators::resolve(b, page, refs, &loc, observe::DEFAULT_BUDGET, observe::DEFAULT_SETTLE, false, o.addressable, None, None),
            None => pydict! {"state" => vs("unverified:locator"), "reason" => vs("there is no browser to read the page with"), "locator" => loc.clone()},
        };
        if state_of(&found) != "located" {
            // The locator's own refusal, verbatim: fail:locator when the app changed, unverified:ambiguous when iris cannot tell which was meant. Re-badging either would lose which side of the line it is.
            let mut row = pydict! {
                "n" => Value::Int(index as i64), "kind" => vs("act"), "verb" => step.get("verb").cloned().unwrap_or(Value::Null), "state" => found.get("state").cloned().unwrap_or(Value::Null),
                "reason" => found.get("reason").cloned().unwrap_or(Value::Null), "locator" => step.get("locator").cloned().unwrap_or(Value::Null)
            };
            if state_of(&found) == "fail:locator" {
                row.insert("near", found.get("near").cloned().unwrap_or(Value::Null));
            }
            steps_out.push(row);
            if o.stop_on_failure {
                break;
            }
            continue;
        }
        let token = found.get("ref").and_then(|r| r.get("ref")).and_then(Value::as_str).unwrap_or("").to_string();
        let verb_text = match step.get("verb") {
            Some(Value::Str(s)) => s.clone(),
            other => pyrepr::str_of(other.unwrap_or(&Value::Null)),
        };
        let mut args = ActArgs::new(&verb_text);
        args.value = step.get("value").cloned().unwrap_or(Value::Null);
        args.fast = step.get("fast").is_some_and(truthy);
        args.cadence = match step.get("cadence") {
            Some(c) if truthy(c) => c.clone(),
            _ => Value::Float(0.0),
        };
        args.to = step.get("to").filter(|v| !matches!(v, Value::Null)).cloned();
        args.withhold = withhold_detail;
        args.hold = step.get("hold").filter(|v| !matches!(v, Value::Null)).cloned();
        if let Some(dl) = deadline {
            args.deadline = dl;
        }
        let out = act(d, refs, &token, &args, None, hooks)?;
        let mut record = pydict! {
            "n" => Value::Int(index as i64), "kind" => vs("act"), "verb" => step.get("verb").cloned().unwrap_or(Value::Null), "state" => out.get("state").cloned().unwrap_or(Value::Null),
            "reason" => out.get("reason").cloned().unwrap_or(Value::Null), "locator" => step.get("locator").cloned().unwrap_or(Value::Null),
            // P6-32 S3 review: WHETHER THE STEP TYPED INTO A CREDENTIAL FIELD, as an `iris_act` step says it. A bool and nothing else: the value is never in a row.
            "sensitive" => Value::Bool(out.get("sensitive").is_some_and(truthy))
        };
        // P7-31: what a LOOSE locator matched (name and mode), only when it was loose.
        if state_of(&found) == "located" && found.get("matched").is_some_and(truthy) && crate::locators::is_loose(found.get("locator").filter(|v| truthy(v)).unwrap_or(&Value::Dict(vec![]))) {
            record.insert("matched", found.get("matched").cloned().unwrap_or(Value::Null));
        }
        // P7-28: the pages the step opened and the download it caused, only when there were any.
        for (k, v) in popup_keys(&out) {
            record.insert(k, v);
        }
        if let Some(dir) = o.artifact_dir.filter(|dir| !dir.is_empty()) {
            if let Some(shot) = capture(d, dir, index) {
                record.insert("artifact", Value::Str(shot.clone()));
                artifacts.push(Value::Str(shot));
            }
        }
        steps_out.push(record);
        if o.stop_on_failure && state_of(&out) != "acted" {
            break;
        }
    }
    dismiss_unanswered(d, &mut steps_out, false);
    scrub_rows(d, &mut steps_out, o.secrets);
    let (verdict, worst) = verdict_of(&steps_out);
    // ledger_verdict hands back the last step as the one the verdict came from, which is right for it and wrong under this name: a field called failed_step names a failure or names nothing.
    let worst = if verdict == "acted" { None } else { worst };
    let mut reason = format!("{} step(s) replayed; verdict {verdict}", steps_out.len());
    if steps_out.is_empty() {
        reason.push_str(": no step ran, so nothing was asked of the page");
    } else if steps_out.iter().all(|s| NOTHING_ASKED_STATES.contains(&state_of(s).as_str())) {
        // SAID, not left to be inferred from a verdict word (P6-09, T-15; P7-25 adds the met wait).
        let which = if steps_out.iter().all(|s| state_of(s) == "paused") { "pause" } else { "pause or wait" };
        reason.push_str(&format!(": nothing was asked of the page, {} {which} step(s) and nothing else, so this replay is no evidence about the app", steps_out.len()));
    }
    if !drift.is_empty() {
        let names: Vec<String> = drift.iter().map(|f| pyrepr::str_of(f.get("field").unwrap_or(&Value::Null))).collect();
        reason.push_str(&format!("; the environment disagrees with the recording in {} field(s): {}", drift.len(), names.join(", ")));
    }
    // A BARE `unverified` NAMES THE ARM OF THE STEP THAT MADE IT (P7-25): a flow whose worst step is `refused:scheme` or `unverified:elsewhere` reads that arm.
    let arm = if verdict == "unverified" { worst.as_ref().and_then(|w| w.get("state").cloned()) } else { None };
    let mut extra: Vec<(&str, Value)> = vec![
        ("verdict", Value::Str(verdict.clone())),
        ("steps", Value::List(steps_out)),
        ("failed_step", worst.as_ref().and_then(|w| w.get("n").cloned()).unwrap_or(Value::Null)),
        ("header", doc.get("header").cloned().unwrap_or(Value::Null)),
        ("environment", Value::List(drift)),
        ("artifacts", Value::List(artifacts)),
    ];
    if let Some(a) = arm {
        extra.push(("arm", a));
    }
    Ok(result_with("replayed", &reason, extra))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(pairs: Vec<(&str, Value)>) -> Value {
        Value::Dict(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
    }

    #[test]
    fn a_result_carries_every_key_in_the_pythons_order() {
        let r = result("unverified:no-session", "why");
        let Value::Dict(items) = &r else { panic!("not a dict") };
        let keys: Vec<&str> = items.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(&keys[..9], &RESULT_KEYS[..]);
    }

    #[test]
    fn a_log_with_a_tab_switch_is_cut_there_and_the_rest_named() {
        let log = vec![
            d(vec![("n", Value::Int(1)), ("action", vs("click")), ("locator", d(vec![("role", vs("button")), ("name", vs("Go"))]))]),
            d(vec![("n", Value::Int(2)), ("action", vs("tab-switch"))]),
            d(vec![("n", Value::Int(3)), ("action", vs("click")), ("locator", d(vec![("role", vs("button")), ("name", vs("Go"))]))]),
        ];
        let doc = document(&log, &Head::default(), 1.5);
        assert_eq!(doc.get("truncated_at"), Some(&vs("tab-switch")));
        assert_eq!(doc.get("not_saved"), Some(&Value::Int(1)));
        let Some(Value::List(steps)) = doc.get("steps") else { panic!() };
        assert_eq!(steps.len(), 1);
    }

    #[test]
    fn a_credential_step_is_refused_by_name_and_never_written() {
        let log = vec![d(vec![("n", Value::Int(1)), ("action", vs("type")), ("sensitive", Value::Bool(true)), ("locator", d(vec![("role", vs("textbox")), ("name", vs("Password"))]))])];
        let doc = document(&log, &Head::default(), 1.0);
        let Some(Value::List(skipped)) = doc.get("skipped") else { panic!() };
        assert_eq!(skipped[0].get("state"), Some(&vs("refused:credential-step")));
        assert_eq!(doc.get("steps"), Some(&Value::List(vec![])));
    }

    fn logged(n: i64, fields: Vec<(&str, Value)>) -> Value {
        let mut step = d(vec![("n", Value::Int(n))]);
        for (k, v) in fields {
            step.insert(k, v);
        }
        step
    }

    fn button(name: &str) -> Value {
        d(vec![("role", vs("button")), ("name", vs(name))])
    }

    fn filled(doc: &Value) -> String {
        let secret = iris_script::credentials::Secret::new("not-a-real-password".to_string());
        format!("{:?}", iris_script::signin::substitute(doc, "not-a-real-user", &secret).get("steps"))
    }

    #[test]
    fn a_logged_step_holding_a_sign_in_placeholder_is_never_written() {
        let held = [
            logged(1, vec![("action", vs("type")), ("locator", button("Go")), ("value", vs("{{pass}}"))]),
            logged(2, vec![("action", vs("type")), ("locator", button("Go")), ("value", vs("x {{user}} y"))]),
            logged(3, vec![("check", vs("text")), ("locator", button("Go")), ("expected", vs("{{user}}"))]),
            logged(4, vec![("action", vs("click")), ("locator", button("{{pass}}"))]),
            logged(5, vec![("action", vs("drag")), ("locator", button("Go")), ("to", vs("{{pass}}"))]),
            logged(6, vec![("action", vs("wait")), ("until", vs("present")), ("locator", button("{{user}}"))]),
            logged(7, vec![("action", vs("dialog")), ("value", vs("{{pass}}"))]),
            logged(8, vec![("action", vs("pause")), ("seconds", vs("{{pass}}"))]),
        ];
        for step in held {
            let doc = document(std::slice::from_ref(&step), &Head::default(), 1.0);
            assert!(!filled(&doc).contains("not-a-real-"), "sign-in would fill a value into {step:?}");
            assert_eq!(doc.get("steps"), Some(&Value::List(vec![])), "{step:?}");
            let Some(Value::List(skipped)) = doc.get("skipped") else { panic!() };
            assert_eq!(skipped[0].get("state"), Some(&vs("refused:credential-step")), "{step:?}");
            assert!(!format!("{skipped:?}").contains("{{"), "the reason names no token: {skipped:?}");
        }
    }

    #[test]
    fn braces_that_are_not_a_sign_in_placeholder_are_written() {
        for value in ["{{name}}", "{user}", "{pass}", "{{ pass }}", "{{PASS}}", "{{password}}"] {
            let doc = document(&[logged(1, vec![("action", vs("type")), ("locator", button("Go")), ("value", vs(value))])], &Head::default(), 1.0);
            let Some(Value::List(steps)) = doc.get("steps") else { panic!() };
            assert_eq!(steps.len(), 1, "{value}");
        }
    }

    struct Scratch(std::path::PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Scratch {
            let dir = std::env::temp_dir().join(format!("iris-flow-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("flows")).unwrap();
            Scratch(dir)
        }

        /// `flow save` of one ordinary click over `name` in this scratch flows directory.
        fn save(&self, name: &str) -> Result<Value, SaveError> {
            let env: std::collections::HashMap<String, String> = [("IRIS_ARTIFACT_ROOT".to_string(), self.0.join("root").to_string_lossy().into_owned())].into();
            let flows = [self.0.join("flows").to_string_lossy().into_owned()];
            let path = self.0.join("flows").join(name).to_string_lossy().into_owned();
            save(&Door::new(&env), &[logged(1, vec![("action", vs("click")), ("locator", button("Go"))])], &path, false, &flows, &Head::default(), 1.0)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn saving_never_replaces_a_flow_that_carries_a_sign_in_placeholder() {
        let box_ = Scratch::new("login");
        let login = br#"{"format": 3, "steps": [{"kind": "act", "verb": "type", "locator": {"role": "textbox", "name": "P"}, "value": "{{pass}}"}]}"#;
        let escaped = br#"{"format": 3, "steps": [{"kind": "check", "expected": "\u007b\u007buser}}"}]}"#;
        let half_written = br#"{"format": 3, "steps": [{"value": "{{user}}" "#;
        for (name, body) in [("login.json", &login[..]), ("escaped.json", &escaped[..]), ("half.json", &half_written[..])] {
            let path = box_.0.join("flows").join(name);
            std::fs::write(&path, body).unwrap();
            let err = box_.save(name).expect_err(name);
            assert!(err.0.contains(name) && err.0.contains("save under another name"), "{}", err.0);
            assert_eq!(std::fs::read(&path).unwrap(), body, "{name} is untouched");
        }
        // other encodings a flow is read in, bytes that are no UTF-8, and a file that can be written and not read
        let utf16: Vec<u8> = "\u{feff}{\"format\": 3, \"steps\": [{\"value\": \"{{pass}}\"}]}".encode_utf16().flat_map(u16::to_le_bytes).collect();
        for (name, body) in [("utf16.json", utf16.as_slice()), ("binary.json", b"\xff\xfe\x00 {{pass}}".as_slice())] {
            let path = box_.0.join("flows").join(name);
            std::fs::write(&path, body).unwrap();
            box_.save(name).expect_err(name);
            assert_eq!(std::fs::read(&path).unwrap(), body, "{name} is untouched");
        }
        let unread = box_.0.join("flows/unread.json");
        std::fs::write(&unread, login).unwrap();
        iris_os::files::set_permission_bits(&unread, 0o200).unwrap();
        if std::fs::read(&unread).is_err() {
            let err = box_.save("unread.json").expect_err("unread.json");
            assert!(err.0.contains("could not be checked"), "{}", err.0);
            iris_os::files::set_permission_bits(&unread, 0o600).unwrap();
            assert_eq!(std::fs::read(&unread).unwrap(), login);
        }
    }

    #[test]
    fn a_new_flow_and_an_ordinary_flow_are_written_as_before() {
        let box_ = Scratch::new("ordinary");
        box_.save("new.json").unwrap();
        box_.save("new.json").unwrap();
        // the tokens outside the steps are not a login flow's: nothing substitutes them
        std::fs::write(box_.0.join("flows/note.json"), br#"{"format": 3, "header": {"route": "{{pass}}"}, "steps": []}"#).unwrap();
        box_.save("note.json").unwrap();
        std::fs::write(box_.0.join("flows/braces.json"), br#"{"format": 3, "steps": [{"value": "{{name}}"}]}"#).unwrap();
        box_.save("braces.json").unwrap();
    }

    #[test]
    fn an_upload_step_is_refused_by_name() {
        let log = vec![d(vec![("n", Value::Int(1)), ("action", vs("upload"))])];
        let doc = document(&log, &Head::default(), 1.0);
        let Some(Value::List(skipped)) = doc.get("skipped") else { panic!() };
        assert_eq!(skipped[0].get("state"), Some(&vs("refused:upload-step")));
    }

    #[test]
    fn a_hold_makes_the_document_format_five_and_a_loose_locator_format_four() {
        let held = vec![d(vec![("action", vs("press")), ("locator", d(vec![("role", vs("button")), ("name", vs("Go"))])), ("hold", Value::Float(0.5))])];
        assert_eq!(document(&held, &Head::default(), 1.0).get("format"), Some(&Value::Int(5)));
        let loose = vec![d(vec![("action", vs("click")), ("locator", d(vec![("role", vs("button")), ("name", vs("Go")), ("name_mode", vs("prefix"))]))])];
        assert_eq!(document(&loose, &Head::default(), 1.0).get("format"), Some(&Value::Int(4)));
        let plain = vec![d(vec![("action", vs("click")), ("locator", d(vec![("role", vs("button")), ("name", vs("Go"))]))])];
        assert_eq!(document(&plain, &Head::default(), 1.0).get("format"), Some(&Value::Int(3)));
    }

    #[test]
    fn unknown_is_not_a_disagreement_but_a_device_of_none_is_a_real_answer() {
        let rec = d(vec![("browser_build", vs("1")), ("dpr", Value::Null), ("device", vs("iphone-se"))]);
        let now = d(vec![("browser_build", vs("2")), ("dpr", Value::Int(2)), ("device", Value::Null)]);
        let drift = compare_environment(Some(&rec), Some(&now));
        let fields: Vec<&str> = drift.iter().filter_map(|f| f.get("field").and_then(Value::as_str)).collect();
        assert_eq!(fields, ["browser_build", "device"]);
        assert!(compare_environment(Some(&d(vec![("browser_build", vs("1"))])), None).is_empty());
    }

    #[test]
    fn a_pause_over_its_ceiling_is_clamped_and_says_so() {
        let (s, note) = clamped_pause(&Value::Int(1_000_000_000));
        assert_eq!(s, MAX_PAUSE);
        assert!(note.is_some());
        let (s, note) = clamped_pause(&Value::Null);
        assert_eq!((s, note.is_some()), (DEFAULT_PAUSE, true));
    }
}
