//! `iris check`, `wait`, `pause`, `tabs`, `tab switch`, `tab close` and `downloads` (P8-37), and `upload` (P8-38): the verbs that drive a session this process HOLDS.
//!
//! **WHICH FORMS ARE NATIVE FROM THE CLI (T-25, decided here, as `iris act` decided it at P8-36).** A session is real only in the process that holds its CDP pipe, and from a shell
//! that process is never this one (the MCP server, which does hold sessions, stays Python until P8-40; `session open --hold` runs no verb). So the first line of every one of these
//! handlers in the frozen `cli.py`, `session.live(args.session)`, is `None` for every invocation the front can see, and each verb answers the registry's refusal before it reads any
//! other argument: `refused:not-live-here` for a name the registry records, `no-such-session` for one nobody recorded. That answer is NATIVE, decided from argv and the registry
//! alone; the verbs themselves are `iris_ritual::{check, wait, tabs, popups, downloads, uploads}`, driven by a held session (the tests, and the MCP server of P8-40).
//!
//! Each verb words its refusal as the Python does, and the words differ: `check`, `wait` and `pause` say "recorded but was opened by another process", the tab verbs and
//! `downloads` add "and a session cannot be driven from outside the process holding its CDP pipe" and name the session as `printable(sid, 80)`.

use iris_verdict::{pystr, text, Value};

use iris_ritual::act::steps::step_result;
use iris_ritual::{check, tabs, uploads};

use crate::argparse::Parsed;
use crate::route::Answer;

/// Decide who answers one of the eight verbs: always this front (an empty or odd session name is still a name the registry has no record of).
#[must_use]
pub fn decide(parsed: &Parsed) -> Answer {
    answer(parsed)
}

/// `(state, reason)` of the registry's refusal, in the short words `check`, `wait` and `pause` use.
fn short(sid: &str, recorded: bool) -> (&'static str, String) {
    if recorded {
        ("refused:not-live-here", format!("session {} is recorded but was opened by another process", pystr::str_repr(sid)))
    } else {
        ("no-such-session", format!("iris has no record of a session {}", pystr::str_repr(sid)))
    }
}

/// The long words `_tab_gate` uses, over `shown`, the session as `printable(sid, 80)`.
fn long(shown: &str, recorded: bool) -> (&'static str, String) {
    if recorded {
        (
            "refused:not-live-here",
            format!(
                "session {} is recorded but was opened by another process, and a session cannot be driven from outside the process holding its CDP pipe",
                pystr::str_repr(shown)
            ),
        )
    } else {
        ("no-such-session", format!("iris has no record of a session {}", pystr::str_repr(shown)))
    }
}

/// The refusal `cmd_check`, `cmd_wait`, `cmd_pause`, `cmd_tabs`, `cmd_tab` and `cmd_downloads` print before they read anything else.
#[must_use]
pub fn answer(parsed: &Parsed) -> Answer {
    crate::verbs::reap();
    let as_json = parsed.flags.contains(&"--json");
    let Some(sid) = parsed.value("--session") else { return Answer { stdout: String::new(), stderr: format!("iris: {}: no session\n", parsed.path), code: 70 } };
    let recorded = match crate::snap_cli::recorded(sid) {
        Ok(k) => k,
        Err(message) => return Answer { stdout: String::new(), stderr: format!("{message}\n"), code: 1 },
    };
    let res = match parsed.path {
        "check" => {
            let (state, reason) = short(sid, recorded);
            check::result(state, parsed.value("--check").unwrap_or(""), &reason, vec![])
        }
        "wait" => {
            let (state, reason) = short(sid, recorded);
            step_result(state, Some("wait"), &reason, vec![])
        }
        "pause" => {
            let (state, reason) = short(sid, recorded);
            step_result(state, Some("pause"), &reason, vec![])
        }
        // `cmd_upload` words it with the long sentence over the RAW name (`%r` of `args.session`, not the printable form) and carries the empty `upload` block
        "upload" => uploads::not_live_result(sid, recorded),
        path => {
            let shown = text::printable(sid, Some(80)).into_string();
            let (state, reason) = long(&shown, recorded);
            let mut res = tabs::result(state, &shown, &reason, vec![]);
            if path == "downloads" {
                res.insert("downloads", Value::Null);
            }
            res
        }
    };
    Answer { stdout: crate::doctor::render_flat(res, as_json), stderr: String::new(), code: 1 }
}
