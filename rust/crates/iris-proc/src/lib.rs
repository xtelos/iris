//! `iris-proc`: the Linux supervisor (P8-18). A child iris starts is a guard that ends it, identity is read from `/proc`, a held
//! pidfd pins the process a signal is meant for, and the box-wide browser slot pool is shared with the frozen Python.
//!
//! * [`sys`]: the system calls `std` does not wrap, with no signal 0 and no broadcast to be had from them;
//! * [`snapshot`]: `(exe, start time)`, state, group and command line, read once per decision (SPEC I-3);
//! * [`pin`]: a pidfd for a process iris did not spawn, so a signal goes to the confirmed process and no other;
//! * [`supervise`]: the dedicated spawn thread (C-24), the guard, process groups, `PR_SET_PDEATHSIG`; and `Spec::tool` (P8-48), a child run by a direct `execve` under a file-size cap with `SIGXFSZ` back at its default;
//! * [`interrupt`]: the operator's ctrl-C over a one-shot run, which ends what the run started and then ends the process by the signal (P8-32 round 2);
//! * [`procnet`]: the kernel's list of listening TCP sockets, for the one answer an empty `lsof` cannot give (a listener of another user is not "free");
//! * [`tree`]: the children a dev server moved out of its group (`setsid`), found by parent link and signalled through a pin (P8-32);
//! * [`profile`]: a profile directory whose name carries its creator, and the launch guard that undoes a half-finished open;
//! * [`slots`]: the slot pool, `flock` files in the format the frozen Python reads and writes (C-5).
//!
//! `sys`, `snapshot`, `pin`, `procnet` and `marked` are `iris-os`'s, re-exported here: that crate holds the operating system calls, and
//! this one holds what is done with them.
//!
//! Linux only for now: macOS (kqueue, `proc_pidinfo`) and Windows (job objects) are P8-05 and P8-24.

#[cfg(not(target_os = "linux"))]
compile_error!("iris-proc is Linux only until the macOS and Windows supervisors are ported; see lib.rs");

pub use iris_os::{confine, marked, pin, procnet, snapshot, sys};

pub mod interrupt;
pub mod profile;
pub mod slots;
pub mod supervise;
pub mod tree;
