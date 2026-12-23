//! `iris-state`: the registries the Rust port shares with the frozen Python, and the rules that decide what a record lets iris
//! signal or delete (P8-17).
//!
//! `sessions.json` and `servers.json` are ONE file each for the whole box, written by the frozen Python and by this crate while
//! both run (SPEC C-5), and a reaper acts on what a file says. The file is user-writable, so a record can be forged. Everything
//! here exists so that a Rust reader never disagrees with the Python about a record, and so that a delete can only be handed a
//! path that was contained:
//!
//! * [`json`]: `json.load` and `json.dump(indent=2)` as CPython 3.10 does them (and where this is stricter, and why);
//! * [`registry`]: the `Store` (a reaped view, a refused write over a file it cannot read, the format `version` of C-29);
//! * [`lock`]: `flock` on the `.lock` sidecar, exclusive across the two implementations;
//! * [`identity`]: `(exe, start time)`, boot id, process group, from `/proc` (I-3);
//! * [`contain`]: the containment TOKEN and the only delete that takes one (I-4);
//! * [`session`], [`servers`]: the record halves, holder records, the owner tag;
//! * [`teardown`]: the decision to signal or to refuse, and never a signal sent here;
//! * [`signals`]: the real signaller (P8-18): a pidfd, the identity read again through it, then the signal;
//! * [`orphans`]: the sweep of profile directories whose creating process is gone and that no record stands on (P8-18);
//! * [`outpath`]: the out-path door (P8-30): the artifact root, `outside_root`, the sensitive-location list and the one writer of a caller-chosen path;
//! * [`doors`]: the reaper and the three doors that reach it, which the forged-record setups attack;
//! * [`held`]: what a process that HOLDS a session does to its record (touch, the call lease, `end_call`) and the scope of a bulk close (P8-34);
//! * [`dirs`], [`testclock`]: per-OS locations, and the test clock that arms only inside a private root (C-30).
//!
//! Unix only for now. The Windows form of every path rule (drive letters, `\`, case folding, junctions) and of the lock
//! (`LockFileEx`) is P8-25's, and a build for it fails here rather than judge a Windows path with POSIX text rules.

#[cfg(not(unix))]
compile_error!("iris-state is Unix only until the Windows path and lock rules are ported; see lib.rs");

pub mod contain;
pub mod dirs;
pub mod doors;
pub mod held;
pub mod identity;
pub mod json;
pub mod lock;
pub mod orphans;
pub mod outpath;
pub mod partials;
pub mod registry;
pub mod servers;
pub mod session;
pub mod signals;
pub mod teardown;
pub mod testclock;
pub mod writability;
