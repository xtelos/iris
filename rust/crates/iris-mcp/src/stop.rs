//! A request to stop serving (`mcp_server.Stop`). The flag, the self-pipe, the signal handlers and the wait for stdin are `iris_os::stop`; what a stop does to the
//! calls in flight is [`crate::server`].

pub use iris_os::stop::{Installed, Stop};
