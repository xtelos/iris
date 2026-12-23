//! What a CDP call can come to. Every variant is a NAMED state with a stable [`CdpError::kind`]: a caller maps it to
//! `unverified:...` or `refused:...` and never to a pass. Nothing here is ever retried through another transport (SPEC standing
//! rule 4): a pipe that failed is `Closed`, a write that failed is `WriteFailed`, and that is the end of that browser.

use std::fmt;
use std::time::Duration;

use crate::codec::{DecodeError, EncodeError};

#[derive(Clone, Debug, PartialEq)]
pub enum CdpError {
    /// The deadline passed with no answer. The pipe was quiet (or Chrome was busy): the message says which call, how long, and
    /// what the reader saw meanwhile, and it never claims a cause.
    Timeout { what: String, waited: Duration, malformed: u64, missed: u64 },
    /// Chrome closed its end of the pipe (it exited, or crashed), or this side closed it.
    Closed(String),
    /// A write to Chrome failed or could not finish inside its deadline. A write that stopped part way leaves a torn message in
    /// the pipe, so the connection refuses every later write too.
    WriteFailed(String),
    /// Chrome answered the call with an error object.
    Remote { method: String, code: i64, message: String },
    /// A JavaScript dialog the session HOLDS (never answers) is open, so a page-level reply cannot come (T-09).
    DialogOpen { kind: String, message: String },
    /// The call was refused here, before anything was sent.
    Refused(String),
    /// No isolated world could be had, so nothing was evaluated (I-7: fail closed).
    WorldUnavailable(String),
    /// `Page.navigate` committed no document (T-03): `kind` is `cancelled`, `stopped` or `download`.
    NoDocument { kind: &'static str, detail: String },
    /// The document never reached `readyState: complete` inside the deadline (a page whose subresource never answers).
    /// `stalled` is the Python's `_stall_note()` taken as the wait gave up (`; N request(s) were still in flight ...`), empty when nothing was pending.
    NotReady { last_state: String, waited: Duration, stalled: String },
    /// An isolated-world evaluation threw.
    Threw(String),
    /// Chrome answered, and the reply could not be read as JSON (it nests deeper than the reader's limit, or is not valid UTF-8): the
    /// call fails at once with this, and never waits out its deadline for a reply that has already arrived.
    Unreadable { method: String, why: String },
    /// The reply did not fit its type.
    Decode(DecodeError),
    /// The message could not be written as JSON (a non-finite number).
    Encode(EncodeError),
}

impl CdpError {
    /// A short stable token for the state.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            CdpError::Timeout { .. } => "cdp-timeout",
            CdpError::Closed(_) => "cdp-closed",
            CdpError::WriteFailed(_) => "cdp-write-failed",
            CdpError::Remote { .. } => "cdp-remote-error",
            CdpError::DialogOpen { .. } => "cdp-dialog-open",
            CdpError::Refused(_) => "cdp-refused",
            CdpError::WorldUnavailable(_) => "cdp-world-unavailable",
            CdpError::NoDocument { .. } => "cdp-no-document",
            CdpError::NotReady { .. } => "cdp-not-ready",
            CdpError::Threw(_) => "cdp-threw",
            CdpError::Unreadable { .. } => "cdp-unreadable",
            CdpError::Decode(_) => "cdp-decode",
            CdpError::Encode(_) => "cdp-encode",
        }
    }

    #[must_use]
    pub fn is_timeout(&self) -> bool {
        matches!(self, CdpError::Timeout { .. } | CdpError::NotReady { .. })
    }
}

impl fmt::Display for CdpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CdpError::Timeout { what, waited, malformed, missed } => {
                write!(f, "CDP timeout after {:.1}s waiting for {what}", waited.as_secs_f64())?;
                if *malformed > 0 {
                    write!(f, " ({malformed} malformed message(s) were received meanwhile)")?;
                }
                if *missed > 0 {
                    write!(f, " ({missed} log entries were evicted unread)")?;
                }
                Ok(())
            }
            CdpError::Closed(why) => write!(f, "browser closed the pipe: {why}"),
            CdpError::WriteFailed(why) => write!(f, "write to chrome failed: {why}"),
            CdpError::Remote { method, code, message } => write!(f, "{method} failed ({code}): {message}"),
            CdpError::DialogOpen { kind, message } => write!(f, "a {kind} dialog is open and held: {message}"),
            CdpError::Refused(why) => write!(f, "refused: {why}"),
            CdpError::WorldUnavailable(why) => write!(f, "no isolated world, nothing was evaluated: {why}"),
            CdpError::NoDocument { kind, detail } => write!(f, "the navigation committed no document ({kind}): {detail}"),
            CdpError::NotReady { last_state, waited, .. } => write!(f, "the document was not complete after {:.1}s (readyState {last_state})", waited.as_secs_f64()),
            CdpError::Threw(why) => write!(f, "the probe threw: {why}"),
            CdpError::Unreadable { method, why } => write!(f, "the reply to {method} arrived and could not be read: {why}"),
            CdpError::Decode(e) => write!(f, "{e}"),
            CdpError::Encode(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for CdpError {}

impl From<DecodeError> for CdpError {
    fn from(e: DecodeError) -> CdpError {
        CdpError::Decode(e)
    }
}

impl From<EncodeError> for CdpError {
    fn from(e: EncodeError) -> CdpError {
        CdpError::Encode(e)
    }
}
