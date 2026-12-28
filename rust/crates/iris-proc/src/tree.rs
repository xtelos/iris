//! The children a supervised tree moved OUT of its process group (SPEC supervisor table: "a subreaper or cgroup for a dev server that
//! `setsid`s away"; P8-32).
//!
//! A teardown signals the recorded GROUP. `npx` forks `vite`, and the pair is one group, so the group signal reaches both. A dev server
//! that calls `setsid` on a child (a launcher that detaches its worker) moves that child to a group the signal does not reach, and
//! the frozen Python can only REPORT it afterwards, by the port it still holds. On Linux iris can do better, because the escaped child
//! is still a CHILD of something in the tree until that parent dies: its parent link is the proof it is part of what iris started.
//!
//! The order is the safety argument, and it is the pin's ([`crate::pin`]):
//!
//! 1. [`escaped_from`] walks the parent links from the confirmed, still running leader (`/proc/<pid>/stat` only, never a name) and
//!    keeps the descendants whose group is not the leader's;
//! 2. each is PINNED (`pidfd_open`) and its identity is read again through the pin; a process whose start time is not the one the
//!    walk saw (the number was reused between the walk and the pin) is dropped, never signalled;
//! 3. a signal goes through the descriptor, to that one process.
//!
//! **What this does not reach, by construction:** a process whose parent exited BEFORE the walk is a child of init (or of a subreaper)
//! and nothing links it to the tree; it is not iris's to find, and the survivors check of the caller (the port it holds) reports it,
//! as the Python does. **macOS** has no `pidfd`: a descendant cannot be held between the walk and the signal, so the same sweep would
//! signal a pid it could not prove, and the row that ports the supervisor there (P8-05) must choose between refusing the sweep and a
//! kqueue-guarded one (`docs/gotchas/sessions-processes-state.md`).

use std::time::{Duration, Instant};

use crate::pin::{pin, Pinned};
use crate::snapshot::{self, Descendant};
use crate::sys::Sig;

/// A process that left the leader's group, held by a pidfd.
#[derive(Debug)]
pub struct Escaped {
    pub pid: u32,
    pub starttime: u64,
    pinned: Pinned,
}

impl Escaped {
    /// Has it exited (zombie or reaped)? A read of the descriptor.
    #[must_use]
    pub fn has_exited(&self) -> bool {
        self.pinned.has_exited().unwrap_or(false)
    }

    /// Signal it, and only it: through the descriptor, which answers for a process that is gone whatever has its number now.
    pub fn signal(&self, sig: Sig) -> bool {
        self.pinned.signal(sig, None).is_ok()
    }
}

/// The descendants of the running leader `leader` (whose own group is `leader_group`) that are NOT in that group, pinned. Call it while
/// the leader is alive: once it has exited its children are children of init and the link is gone.
#[must_use]
pub fn escaped_from(leader: u32, leader_group: u32) -> Vec<Escaped> {
    escaped_in(snapshot::PROC_ROOT, leader, leader_group)
}

/// [`escaped_from`] over a `/proc` root (a test's own tree), for THIS process as the one that sweeps.
#[must_use]
pub fn escaped_in(root: &str, leader: u32, leader_group: u32) -> Vec<Escaped> {
    let me = std::process::id();
    escaped_in_as(root, leader, leader_group, me, snapshot::read_in(root, me).map(|s| s.pgid))
}

/// Who a sweep must never signal, whatever the walk found: the sweeping process `me`, every process between it and `leader` (its ancestors by parent link:
/// `iris down` run from a shell a dev server's own worker opened is a DESCENDANT of the server it is stopping, and its shell, its terminal and the
/// process that ran it are the chain above it), and every other member of `my_group` (the pipeline or job it runs in). `found` is the walk's table.
///
/// The Python's `down` signals only the recorded group, so a worker that left it is spared by construction and `down` answers (`terminated`, or
/// `port-still-held` with the survivor named when that worker holds the port): the sweep must not turn that answer into a SIGTERM to its own caller
/// (P8-32 round 2, review 3 and the security audit's L3).
#[must_use]
pub fn spared(found: &[Descendant], leader: u32, me: u32, my_group: Option<u32>) -> Vec<u32> {
    let mut out = vec![me];
    // the chain above `me`, up to (not including) the leader; bounded by the table, so a parent loop in a forged table ends it
    let mut at = me;
    for _ in 0..=found.len() {
        let Some(d) = found.iter().find(|d| d.pid == at) else { break };
        if d.ppid == leader || d.ppid == 0 || out.contains(&d.ppid) {
            break;
        }
        out.push(d.ppid);
        at = d.ppid;
    }
    if let Some(g) = my_group {
        out.extend(found.iter().filter(|d| d.pgid == g).map(|d| d.pid));
    }
    // a set: a process that is both an ancestor and in my group is named once
    out.sort_unstable();
    out.dedup();
    out
}

/// [`escaped_in`] with the sweeping process named (a test names one that is not itself).
#[must_use]
pub fn escaped_in_as(root: &str, leader: u32, leader_group: u32, me: u32, my_group: Option<u32>) -> Vec<Escaped> {
    let mut out = Vec::new();
    let found = snapshot::descendants_in(root, leader);
    let never = spared(&found, leader, me, my_group);
    for d in found {
        if d.pgid == leader_group || never.contains(&d.pid) {
            continue;
        }
        let Ok(pinned) = pin(d.pid) else { continue };
        // the identity read again THROUGH the pin: the same process the walk saw, and the descriptor still names it
        match pinned.snapshot() {
            Some(seen) if seen.starttime == d.starttime && seen.is_running() => out.push(Escaped { pid: d.pid, starttime: d.starttime, pinned }),
            _ => {}
        }
    }
    out
}

/// SIGTERM every one of `escaped` that is still running.
pub fn term_all(escaped: &[Escaped]) {
    for e in escaped.iter().filter(|e| !e.has_exited()) {
        e.signal(Sig::Term);
    }
}

/// Wait up to `grace` for them to exit, then SIGKILL the ones that did not. Returns how many needed the SIGKILL.
pub fn finish(escaped: &[Escaped], grace: Duration) -> usize {
    let end = Instant::now() + grace;
    while escaped.iter().any(|e| !e.has_exited()) && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(25));
    }
    let mut killed = 0;
    for e in escaped.iter().filter(|e| !e.has_exited()) {
        e.signal(Sig::Kill);
        killed += 1;
    }
    killed
}

/// SIGKILL each of `targets` (`(pid, start time)` as a walk read them) that is still the binary `want` (`cut._stop_tree`): identity is `(exe, start time)`. Each pid is PINNED first and its identity read
/// again through the pin: a process whose start time is not the one the walk saw is a number that was reused between the walk and the signal, a stranger, whatever binary it runs (another session's
/// `chrome-headless-shell` included), and is not signalled; then the process's own `/proc/<pid>/exe`, resolved, against `want` resolved, never a name. The signal goes through the descriptor, to that
/// one process. Returns how many it signalled.
pub fn kill_if_exe(targets: &[(u32, u64)], want: &str) -> usize {
    let want = std::fs::canonicalize(want).unwrap_or_else(|_| std::path::PathBuf::from(want));
    let mut signalled = 0;
    for (pid, starttime) in targets {
        let Ok(pinned) = pin(*pid) else { continue };
        let Some(seen) = pinned.snapshot().filter(snapshot::Snapshot::is_running) else { continue };
        if seen.starttime != *starttime {
            continue;
        }
        let Some(exe) = seen.exe else { continue };
        if std::fs::canonicalize(&exe).unwrap_or_else(|_| std::path::PathBuf::from(&exe)) == want && pinned.signal(Sig::Kill, None).is_ok() {
            signalled += 1;
        }
    }
    signalled
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(pid: u32, ppid: u32, pgid: u32) -> Descendant {
        Descendant { pid, ppid, pgid, starttime: u64::from(pid) }
    }

    #[test]
    fn only_a_process_that_is_still_the_named_binary_is_killed() {
        use std::os::unix::process::ExitStatusExt as _;
        let mut child = std::process::Command::new("sleep").arg("60").spawn().expect("sleep starts");
        let pid = child.id();
        let start = snapshot::read(pid).expect("a running child").starttime;
        let exe = std::fs::read_link(format!("/proc/{pid}/exe")).expect("its exe").to_string_lossy().into_owned();
        // another binary's name: nothing is signalled, and the process runs on
        assert_eq!(kill_if_exe(&[(pid, start)], "/bin/true"), 0);
        assert_eq!(kill_if_exe(&[(pid, start)], "/nonexistent/binary"), 0);
        assert!(child.try_wait().expect("wait").is_none(), "a process that is not the named binary is never signalled");
        // a pid that is nothing is skipped; the one that IS the binary is killed by SIGKILL
        assert_eq!(kill_if_exe(&[(u32::MAX, 1), (pid, start)], &exe), 1);
        let status = child.wait().expect("reaped");
        assert_eq!(status.signal(), Some(9));
    }

    #[test]
    fn a_pid_that_matches_but_whose_start_time_does_not_is_a_stranger_even_when_it_runs_the_same_binary() {
        use std::os::unix::process::ExitStatusExt as _;
        let mut child = std::process::Command::new("sleep").arg("60").spawn().expect("sleep starts");
        let pid = child.id();
        let start = snapshot::read(pid).expect("a running child").starttime;
        let exe = std::fs::read_link(format!("/proc/{pid}/exe")).expect("its exe").to_string_lossy().into_owned();
        // the walk saw another process under this number (another start time); this one runs the very binary asked for and is NOT signalled
        assert_eq!(kill_if_exe(&[(pid, start + 1)], &exe), 0);
        assert_eq!(kill_if_exe(&[(pid, start.wrapping_sub(1))], &exe), 0);
        assert!(child.try_wait().expect("wait").is_none(), "a process whose start time is not the one the walk saw is never signalled");
        // the identity the walk did read is signalled
        assert_eq!(kill_if_exe(&[(pid, start)], &exe), 1);
        assert_eq!(child.wait().expect("reaped").signal(), Some(9));
    }

    #[test]
    fn the_sweeping_process_its_ancestors_up_to_the_leader_and_its_own_group_are_spared() {
        // leader 100 (group 100); 101 in its group; 102 a worker that left (its own group, `setsid`); 103 the shell it opened (group 102) that runs
        // 104 `iris down` (group 102, ME); 105 a sibling worker that left; 106 a child of 105; 110 a stranger's process in ME's group
        let found = [d(101, 100, 100), d(102, 100, 102), d(103, 102, 102), d(104, 103, 102), d(105, 100, 105), d(106, 105, 105), d(110, 1, 102)];
        let mut inside = spared(&found, 100, 104, Some(102));
        inside.sort_unstable();
        assert_eq!(inside, vec![102, 103, 104, 110], "me, the shell and the worker above me (up to the leader), and everything in my group");
        // a sweep run from outside the tree spares only itself and its group
        let mut outside = spared(&found, 100, 9000, Some(9000));
        outside.sort_unstable();
        assert_eq!(outside, vec![9000]);
    }

    #[test]
    fn a_forged_parent_loop_ends_the_chain() {
        let found = [d(201, 202, 201), d(202, 201, 202)];
        let out = spared(&found, 100, 201, None);
        assert!(out.contains(&201) && out.contains(&202), "{out:?}");
    }
}
