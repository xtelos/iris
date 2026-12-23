//! `iris flow save|run PATH [--session SID] [--route R] [--outside-root] [--json]` (P8-39): the CLI face of `cmd_flow` for the two actions that need a session.
//!
//! **WHICH FORMS ARE NATIVE FROM THE CLI (T-25, decided here, as `iris act` decided it at P8-36).** `save` writes a session's step log and `run` replays a flow on a session's
//! browser, and a session is real only in the process that holds its CDP pipe. From a shell that process is never this one (the MCP server, which does hold sessions, stays
//! Python until P8-40; `session open --hold` runs no verb), so `cmd_flow`'s own order is what a CLI process can answer, and it answers it before it reads the path:
//!
//! 1. no `--session` (or an EMPTY one: `not args.session`): `unverified:no-session`, "flow save needs --session; only `validate` runs without one";
//! 2. a `--session` NAME: `session.live(name)` is `None` for every name the front can see, so the registry's refusal, `refused:not-live-here` for a name the registry records
//!    and `no-such-session` for one nobody recorded. The refusal is decided from argv and the registry alone, before the flow path is resolved, so a path that climbs out of
//!    the flows directory, a missing file and a document in a format iris cannot read all get the SAME answer here that they get from the Python.
//!
//! The save and the replay themselves are `iris_ritual::flow` (`save`, `run`), proven equal to the frozen `flow.py` over the same page by `tests/flow_differential.rs`, and their
//! caller is the MCP server's `iris_flow` (P8-40).

use iris_verdict::pystr;

use crate::argparse::Parsed;
use crate::route::Answer;

/// The refusal `cmd_flow` prints for `flow save` and `flow run` from a process that holds no session.
#[must_use]
pub fn answer(parsed: &Parsed) -> Answer {
    crate::verbs::reap();
    let as_json = parsed.flags.contains(&"--json");
    let action = parsed.value("action").unwrap_or("");
    let sid = parsed.value("--session").filter(|s| !s.is_empty());
    let res = match sid {
        None => iris_ritual::flow::result("unverified:no-session", &format!("flow {action} needs --session; only `validate` runs without one")),
        Some(sid) => {
            let recorded = match crate::snap_cli::recorded(sid) {
                Ok(k) => k,
                Err(message) => return Answer { stdout: String::new(), stderr: format!("{message}\n"), code: 1 },
            };
            if recorded {
                iris_ritual::flow::result("refused:not-live-here", &format!("session {} is recorded but was opened by another process", pystr::str_repr(sid)))
            } else {
                iris_ritual::flow::result("no-such-session", &format!("iris has no record of a session {}", pystr::str_repr(sid)))
            }
        }
    };
    Answer { stdout: crate::doctor::render_flat(res, as_json), stderr: String::new(), code: 1 }
}
