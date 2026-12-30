//! `iris-os`: the operating system calls under iris's process supervision, the DevTools pipe, the MCP server's wait, the doors to
//! its files and what it asks of the host, and the rules for the text of a local path, in one crate, so that another platform can be added
//! as a directory beside `linux/` that answers to the same names. What is done with the answers (which child is guarded, what an
//! interrupt tears down, when a process may be signalled) stays in `iris-proc`, which re-exports what its callers use, and which
//! path is refused, in which words and in which order it is checked stays with the crate that owns the door.
//!
//! * [`confine`]: what a child and everything it starts may not execute;
//! * [`spawn`]: the one door a supervised child is started through, the containment it is started under, and the handle held on it;
//! * [`snapshot`]: `(exe, start time)`, state, group and command line of one process, what it costs, this process's own uid and
//!   the time since boot;
//! * [`pin`]: a held handle for a process iris did not spawn, so a signal goes to the confirmed process and no other;
//! * [`interrupt`]: the handlers behind the operator's ctrl-C and the pipe that wakes the thread which tears a run down;
//! * [`procnet`]: the kernel's list of listening TCP sockets;
//! * [`marked`]: the processes that carry a folder this run made and handed to an app it launched, and whether one pid still does;
//! * [`pipe`]: the two pipes to a browser, how its ends are handed to it, and a read or a write with a time limit (what is said on them is `iris-cdp`'s);
//! * [`stop`]: the MCP server's wait for stdin or a request to stop, and the handlers behind that request (what a stop does is `iris-mcp`'s);
//! * [`sys`]: the Linux system calls `std` does not wrap, with no signal 0 and no broadcast to be had from them, and what the
//!   kernel says of itself and of a child iris spawned;
//! * [`files`]: opens that follow no link, a directory held open and worked in by name, a file's owner, mode, identity and link
//!   count, access and free-space questions, and the sync of a directory;
//! * [`flock`]: a lock on an open file, and the kernel's table of who holds one;
//! * [`account`]: the real and effective uid this process runs as, its home in the password database, and whether a group is a user's own
//!   private one;
//! * [`path`]: what is absolute, how two parts join, dots, the last component, the parent, the parts, and whether one path is
//!   inside another, all from the text alone;
//! * [`errno`]: which failure an error number is, for a caller that words each one itself;
//! * [`library`]: a shared library loaded by name, and the address of a symbol in it (what the symbol is, is the caller's).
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
pub use linux::{account, confine, errno, files, flock, interrupt, library, marked, path, pin, pipe, procnet, snapshot, spawn, stop, sys};
