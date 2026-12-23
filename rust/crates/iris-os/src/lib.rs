//! `iris-os`: the operating system calls under iris's process supervision, in one crate, so that another platform can be added
//! as a directory beside `linux/` that answers to the same names. What is done with the answers (which child is guarded, what an
//! interrupt tears down, when a process may be signalled) stays in `iris-proc`, which re-exports what its callers use.
//!
//! * [`spawn`]: the one door a supervised child is started through, the containment it is started under, and the handle held on it;
//! * [`snapshot`]: `(exe, start time)`, state, group and command line of one process, and this process's own uid;
//! * [`pin`]: a held handle for a process iris did not spawn, so a signal goes to the confirmed process and no other;
//! * [`interrupt`]: the handlers behind the operator's ctrl-C and the pipe that wakes the thread which tears a run down;
//! * [`procnet`]: the kernel's list of listening TCP sockets;
//! * [`sys`]: the Linux system calls `std` does not wrap, with no signal 0 and no broadcast to be had from them.
//!
//! **A process's start time and its owner's uid are one capability.** Both are in [`snapshot`], and a platform supplies both or
//! neither: a sweep that can read whose a profile directory is but not whether its creator still runs would remove the directory
//! of a live browser.
//!
//! Linux is the one implementation. There is no stand-in for another platform: a build for one stops here.

#[cfg(not(target_os = "linux"))]
compile_error!("iris-os has no implementation for this platform: Linux is the only one");

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "linux")]
pub use linux::{interrupt, pin, procnet, snapshot, spawn, sys};
