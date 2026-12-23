//! `iris-script`: the flow document (formats 1 to 5), read, parsed and validated, with no browser and no media (P8-22, SPEC C-25).
//!
//! `batch` and `flow validate` both call `screenplay.validate`, so leaving it in a media crate would make a verdict-path crate
//! depend on one (invariant I-8). The media crate depends on this one and never the reverse; nothing here imports a browser crate.
//!
//! It is the port of the document half of three frozen Python modules, and the frozen Python is the oracle for every sentence:
//! `flow` (the format numbers, `load`, `format_problem`), `screenplay` (`validate`, `pacing`) and the closed shapes they judge a step
//! by (`locators.problem`, `presence.parse`, `waits.parse`, the bounds of `timeline_schema` and `stills`). `tests/script_port.py`
//! records the Python's answer for a corpus of documents and byte strings and `tests/differential.rs` replays it here.

pub mod credentials;
pub mod flow;
pub mod locators;
pub mod presence;
pub mod pyjson;
pub mod pyrepr;
pub mod sandboxes;
pub mod screenplay;
pub mod signin;
pub mod unicode;
pub mod unicode_tables;
pub mod waits;
