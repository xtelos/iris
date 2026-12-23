//! `iris-session` (SPEC crate table): what a session, a profile and a target may be.
//!
//! P8-21 starts the crate with what `iris doctor` reports and cannot do without:
//!
//! * [`hostlist`]: the one validator behind every host allowlist (`iris/hostlist.py`);
//! * [`policy`]: the scheme policy `doctor` describes (`iris/policy.py`, `describe`);
//! * [`pyjson`]: a JSON reader that fails with the frozen Python's own messages, which a profile file's refusal quotes;
//! * [`localprofiles`]: the profile files a box declares in `~/.config/iris/profiles` and the doctor block that lists them.
//!
//! The rest of the SPEC's list for this crate (the session record halves, signin, credentials, uploads) comes with the rows that
//! port it. The shipped profile table is a generated copy (`tests/session_port.py`), pinned to the frozen Python by a test.

//! * [`listing`] (P8-22): one profile as the row `iris profiles --json` lists, whichever declaration it came from.

pub mod chromeurl;
pub mod guard;
pub mod hostlist;
pub mod listing;
pub mod localprofiles;
pub mod policy;
pub mod pyjson;
pub mod pyprint;
pub mod shipped;
