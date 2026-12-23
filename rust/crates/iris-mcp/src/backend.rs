//! What the server asks of the code that runs the tools, and what it hears back.
//!
//! The server owns the protocol (the eras, the table, the checks `_dispatch` makes, the envelope of a result or an error), the scheduling (a task per call, one
//! gate per session, cancellation, the reaper tick, shutdown) and the stamp. A [`Backend`] owns the tools: it is given a tool that passed the table's checks,
//! its arguments, and the call's cancellation flag, and returns the payload and WHO produced it (`rust`, or `python` for a verb a later row ports, C-17).

use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use iris_verdict::Value;

use crate::table::Tool;

/// Who answered a tool call (SPEC C-17): the one fact the stamp line says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Who {
    Rust,
    Python,
}

impl Who {
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Who::Rust => "rust",
            Who::Python => "python",
        }
    }
}

/// How a tool call failed.
#[derive(Debug, PartialEq)]
pub enum Failure {
    /// A refusal iris built itself (`_tool_error`): the text, as it is.
    Refusal(String),
    /// An exception a tool is expected to raise (a bad argument, a browser that went away, an unreadable file): `<tool> failed: <exc>: <detail>`. The detail is
    /// already scrubbed of every configured password and escaped and bounded (the backend knows what a credential is; the server never sees one).
    Expected { exc: String, detail: String },
    /// Anything nobody planned for: a JSON-RPC `-32603` naming only the type. The message of an unplanned fault is the place a credential would travel, so
    /// it is never carried.
    Internal { exc: String },
}

/// One answered call.
#[derive(Debug)]
pub struct Done {
    /// The payload (a dict) or why there is none.
    pub payload: Result<Value, Failure>,
    pub who: Who,
}

impl Done {
    #[must_use]
    pub fn rust(payload: Value) -> Done {
        Done { payload: Ok(payload), who: Who::Rust }
    }

    #[must_use]
    pub fn refused(reason: impl Into<String>) -> Done {
        Done { payload: Err(Failure::Refusal(reason.into())), who: Who::Rust }
    }
}

/// Why the server is closing its sessions (`session.close_own(cause=)`): stdin EOF, or the signal that stopped it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    Eof,
    Sigterm,
    Sighup,
    /// SIGINT: the frozen server lets it raise `KeyboardInterrupt` out of its loop, and `run`'s `finally` closes the sessions with this cause.
    Sigint,
    Signal,
}

impl Cause {
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Cause::Eof => "eof",
            Cause::Sigterm => "sigterm",
            Cause::Sighup => "sighup",
            Cause::Sigint => "sigint",
            Cause::Signal => "signal",
        }
    }
}

/// The tools.
pub trait Backend: Sync {
    /// The session a call acts on, by which calls are serialised: the `session` argument when it is a string. A tool with none (a one-shot, an open) runs at
    /// once, in parallel with everything.
    fn session_key(&self, _tool: &Tool, args: &Value) -> Option<String> {
        args.get("session").and_then(Value::as_str).map(str::to_string)
    }

    /// Run one tool. `cancel` is set when the client cancels the call; the server has installed it as the thread's cancellation flag
    /// (`iris_cdp::cancel_scope`), so every deadline the call asks runs out at once.
    fn call(&self, tool: &Tool, args: &Value, cancel: &Arc<AtomicBool>) -> Done;

    /// The reaper, every tick, on its own thread (never inside a call: a long call does not stop the sessions of the others aging).
    fn tick(&self) {}

    /// The downloads service, after each tick: true while a download may still be running, so the next tick is the fast one.
    fn service(&self) -> bool {
        false
    }

    /// Close every session this process holds, after the last call returned.
    fn shutdown(&self, _cause: Cause) {}
}
