//! `iris act --session SID ...` (P8-36): the CLI face of the thirteen verbs.
//!
//! **WHICH FORMS ARE NATIVE FROM THE CLI (T-25, decided here).** An act needs a LIVE session, and a session is real only in the process that holds its CDP pipe. From a
//! shell that process is never this one (the MCP server, which does hold sessions, stays Python until P8-40; `session open --hold` runs no verb), so `cmd_act`'s first
//! line, `session.live(args.session)`, is `None` for every invocation the front can see, and every single-act form (`--ref`, `--role/--name/--nth`, `--offtree`, `--at`,
//! `--hold`, `--effect`, `--humanize`, the thirteen verbs) answers the registry's refusal before any other argument is read: `refused:not-live-here` for a name the registry
//! records, `no-such-session` for one nobody recorded. That answer is NATIVE, decided from argv and the registry alone. ONE THING IS READ FIRST: a single act whose text holds a sign-in placeholder is
//! `refused:credential-step` ([`placeholder_refusal`]), the same answer the MCP server gives. The verbs themselves are
//! `iris_ritual::act` (replayed against the frozen `perform_golden` and driven against a real Chrome by `tests/act_real.rs`), and the MCP server of P8-40 is their caller.
//!
//! **`--steps` (P8-37) is the same refusal, with the verb `steps`** (`cmd_act`: `"steps" if steps_given else args.verb`), decided before the batch is read, so a batch with a
//! `dialog`, upload or sign-in step in it answers here exactly as one without (nothing of it is validated: `_steps_plan` runs only on a live session). The batch runner itself,
//! `iris_ritual::batch` (validate, stop at the first failure, the four act doors, the dialog step, the credential refusals; proven equal to the frozen `batch.py` by
//! `tests/batch_differential.rs`), has no caller in this binary: its caller is the MCP server's `iris_act` (P8-40), the one process that holds a session.
//!
//! An EMPTY `--session` is answered here (P8-48c stage 4): it is a session nobody recorded, `no-such-session` naming `''`, as the Python's registry lookup says.

use iris_verdict::{pystr, Value};

use iris_ritual::act::steps::step_result;

use crate::argparse::Parsed;
use crate::route::Answer;

/// Decide who answers `iris act`: Rust, for every argv the parse accepts.
#[must_use]
pub fn decide(parsed: &Parsed) -> Answer {
    answer(parsed)
}

/// The refusal of a single act whose text holds a sign-in placeholder, read off the command line. Both faces ask it before any session is looked for, so the CLI and the MCP
/// server answer alike. A batch (`--steps`) is validated by [`iris_ritual::batch::validate`].
#[must_use]
pub fn placeholder_refusal(parsed: &Parsed) -> Option<Value> {
    const FIELDS: [(&str, &str); 10] = [
        ("value", "--value"),
        ("to", "--to"),
        ("text", "--text"),
        ("ref", "--ref"),
        ("role", "--role"),
        ("name", "--name"),
        ("name_mode", "--name-mode"),
        ("offtree", "--offtree"),
        ("offtree_text", "--offtree-text"),
        ("at", "--at"),
    ];
    if parsed.value("--steps").is_some() {
        return None;
    }
    let given: Vec<(&str, Option<Value>)> = FIELDS.iter().map(|(field, flag)| (*field, parsed.value(flag).map(|v| Value::Str(v.to_string())))).collect();
    let fields: Vec<(&str, Option<&Value>)> = given.iter().map(|(field, v)| (*field, v.as_ref())).collect();
    iris_ritual::batch::placeholder_refusal(parsed.value("--verb"), &fields)
}

/// The registry's refusal `cmd_act` prints before it reads anything else.
#[must_use]
pub fn answer(parsed: &Parsed) -> Answer {
    crate::verbs::reap();
    let as_json = parsed.flags.contains(&"--json");
    if let Some(refused) = placeholder_refusal(parsed) {
        return Answer { stdout: crate::doctor::render_flat(refused, as_json), stderr: String::new(), code: 1 };
    }
    let Some(sid) = parsed.value("--session") else { return Answer { stdout: String::new(), stderr: "iris: act: no session\n".to_string(), code: 70 } };
    let recorded = match crate::snap_cli::recorded(sid) {
        Ok(k) => k,
        Err(message) => return Answer { stdout: String::new(), stderr: format!("{message}\n"), code: 1 },
    };
    let verb = if parsed.value("--steps").is_some() { Some("steps".to_string()) } else { parsed.value("--verb").map(ToString::to_string) };
    let (state, reason) = if recorded {
        (
            "refused:not-live-here",
            format!(
                "session {} is recorded but was opened by another process, and a session cannot be driven from outside the process holding its CDP pipe",
                pystr::str_repr(sid)
            ),
        )
    } else {
        ("no-such-session", format!("iris has no record of a session {}", pystr::str_repr(sid)))
    };
    let res = step_result(state, verb.as_deref(), &reason, vec![]);
    let _ = Value::Null;
    Answer { stdout: crate::doctor::render_flat(res, as_json), stderr: String::new(), code: 1 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_carries_every_key_of_a_step() {
        let r = step_result("no-such-session", Some("click"), "x", vec![]);
        for k in iris_ritual::act::vocab::STEP_KEYS {
            assert!(r.get(k).is_some(), "{k}");
        }
        assert_eq!(r.get("humanize"), Some(&Value::Bool(false)));
    }
}
