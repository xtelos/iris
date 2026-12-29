//! The sweep of orphaned profile directories (P8-18): a directory a Rust open made and was killed before it could record.
//!
//! The registry names a profile directory only once the browser is up, so a process that dies between making the directory and
//! recording it (a SIGKILL, a power cut: no `Drop` runs) leaves a directory nothing names. The Python has no answer to that. The
//! Rust's directories carry their creator in their name (`iris_proc::profile`: `iris-session-p<pid>t<starttime>-<random>`), made by
//! the same system call that makes the directory, so there is no window without it. This sweep removes such a directory when ALL of:
//!
//! * the name carries a creator, and no process with that `(pid, start time)` is running (ONE read of that process's `stat`, never a
//!   signal and never its command line or exe);
//! * it is directly inside the temp directory, with iris's prefix, a real directory (not a link) this user owns, and is removed
//!   through the containment token and nothing else (I-4);
//! * no record in the sessions registry (confirmed or held) stands on it.
//!
//! A name is a CLAIM, not an identity: a forged name naming a live process is simply skipped, and one naming a dead process only
//! costs the forger their own directory. A directory the frozen Python made carries no creator and is never touched. Nothing is
//! signalled and no process is searched for: the only process read is the one a name says made the directory.
//!
//! **The work is bounded, because any account can plant names in a shared temp directory** (security audit LOW-4: each planted name
//! cost a read of up to 1 MiB of command line). The cheap facts of the DIRECTORY (is it a real directory this user owns, does a record
//! stand on it) are judged first, and only a name the sweep could act on costs a process read, and that read is the one `stat`. At most
//! [`Caps::candidates`] names that passed those directory checks are examined per run (a name the sweep could never take does not use a
//! slot, review P8-18 round 2) and at most [`Caps::entries`] directory entries listed. A run that hits the candidate cap says so in
//! [`Sweep::note`] with the count, and the next run examines those (each run removes what it examined). A run that hits the LISTING cap
//! says that the names after it were not seen and stay unseen while that many entries precede them: the listing order repeats, so it
//! never promises the next run (the sweep never claims it looked at what it did not).

use std::fs;

use iris_proc::profile::{creator_of, PREFIX};

use crate::contain::{self, Refusal, Removal, TempRoot};
use crate::identity::Procs;

/// What the sweep did to one directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Swept {
    pub dir: String,
    pub result: Result<Removal, Refusal>,
}

/// How much one run may do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caps {
    /// Names carrying a creator that are examined.
    pub candidates: usize,
    /// Directory entries listed.
    pub entries: usize,
}

impl Default for Caps {
    fn default() -> Caps {
        Caps { candidates: 1024, entries: 65_536 }
    }
}

/// What a run did, and what it did not get to.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Sweep {
    pub swept: Vec<Swept>,
    /// Names with a creator that were NOT examined because the cap was hit (the next run examines them).
    pub unexamined: usize,
    /// Whether the listing stopped at the entry cap, so names past it were not even seen.
    pub listing_capped: bool,
    /// The sentence that says so, `None` when the run looked at everything.
    pub note: Option<String>,
}

/// Remove the orphaned profile directories under `tmp`. `in_use` is every `user_data_dir` a live or held record names (as the
/// registry holds it; normalised here), so a directory a record stands on is never taken.
#[must_use]
pub fn sweep(tmp: &TempRoot, procs: &dyn Procs, in_use: &[String]) -> Sweep {
    sweep_with(tmp, procs, in_use, Caps::default())
}

/// [`sweep`] with explicit caps (the tests use small ones).
#[must_use]
pub fn sweep_with(tmp: &TempRoot, procs: &dyn Procs, in_use: &[String], caps: Caps) -> Sweep {
    let mut out = Sweep::default();
    let Ok(entries) = fs::read_dir(tmp.as_str()) else { return out };
    let in_use: Vec<String> = in_use.iter().map(|d| iris_os::path::normalize(d)).collect();
    let (mut listed, mut examined) = (0usize, 0usize);
    for entry in entries.flatten() {
        listed += 1;
        if listed > caps.entries {
            out.listing_capped = true;
            break;
        }
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !name.starts_with(PREFIX) {
            continue;
        }
        let Some((pid, start)) = creator_of(name) else { continue };
        // the cheap facts of the DIRECTORY first: a link, a file, another user's directory or one a record stands on costs no process
        // read, and it does NOT count against the cap (review P8-18 round 2: counted first, planted names the sweep can never remove
        // took every slot on every run, in the same listing order, and a real orphan behind them was never reached)
        let path = iris_os::path::join_relative(tmp.as_str(), name);
        let Ok(token) = contain::contain_profile_dir(&path, tmp) else { continue };
        if in_use.iter().any(|d| d == token.as_str()) || !contain::is_real_dir_owned_by_us(&token) {
            continue;
        }
        if examined >= caps.candidates {
            out.unexamined += 1;
            continue;
        }
        examined += 1;
        // the creator is running if a process with that number has that start time (one `stat`): another start time is a reused pid
        if procs.running_start(pid) == Some(start) {
            continue;
        }
        out.swept.push(Swept { dir: path, result: Ok(contain::remove_profile_dir(&token)) });
    }
    if out.unexamined > 0 || out.listing_capped {
        let mut parts = Vec::new();
        if out.unexamined > 0 {
            // each run removes what it examined, so the next one reaches these
            parts.push(format!(
                "{} candidate profile directories were not examined (at most {} are per run; the next run examines them)",
                out.unexamined, caps.candidates
            ));
        }
        if out.listing_capped {
            // NOT "the next run": the listing order repeats, and the entries ahead of the cap may be ones no run removes
            parts.push(format!(
                "the temp directory listing stopped after {} entries, so later names were not seen and stay unseen while that many entries precede them",
                caps.entries
            ));
        }
        out.note = Some(format!("orphan sweep did not look at everything: {}", parts.join("; ")));
    }
    out
}
