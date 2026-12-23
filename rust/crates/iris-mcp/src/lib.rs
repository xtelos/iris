//! `iris-mcp`: the MCP server's stdio layer (P8-40).
//!
//! * [`protocol`], [`wire`]: both protocol eras, the line as the frozen server reads and writes it;
//! * [`table`]: the 28-tool table as constant data, and the checks `_dispatch` makes before a tool runs;
//! * [`digest`]: the output budget guard every payload passes through;
//! * [`server`], [`gate`], [`stop`]: the reader, a cancellable task per call, one gate per session, the reaper's thread, the stamp and the shutdown;
//! * [`backend`]: what the server asks of the code that runs the tools (the `iris` front crate implements it over the session block).
//!
//! The crate knows nothing of browsers or sessions: it schedules calls and speaks the protocol. See `server.rs` for the shape.

#![cfg(unix)]

pub mod backend;
pub mod digest;
pub mod gate;
pub mod protocol;
pub mod server;
pub mod stop;
pub mod table;
pub mod wire;

pub use backend::{Backend, Cause, Done, Failure, Who};
pub use server::{serve, Options};
pub use table::{table, Table, Tool};
