//! Who a process is, read ONCE: `(exe, start time)` from `/proc` (SPEC I-3), plus the state, the group and what the process's own
//! command line says about its profile directory.
//!
//! A pid is a number the kernel hands out again, and a persisted record outlives the process it names, so a recorded pid is a
//! claim. What a record can be checked against is the `(exe, start time)` pair of the process that has that number NOW, and
//! that pair has to be read as ONE observation: three separate reads (alive, exe, start time) can each be answered by a
//! different process when the pid is reused between them. [`read_in`] brackets the reads with two reads of `stat` and answers
//! `None` when they disagree, so a [`Snapshot`] is one process or nothing.
//!
//! Nothing here enumerates processes. [`read_in`] opens `/proc/<pid>/...` for the one pid it was given, and
//! `iris-proc`'s `tests/census.rs` fails a source file that lists `/proc` outside the group scan below (a scan by process GROUP number, the
//! teardown's own question), or reads a `comm` or a command line anywhere else.

use std::fs;
use std::io::Read;

/// The most of a command line this reads. A real browser's is under a kilobyte; the cap is a bound on a read of another
/// process's memory, and a longer one is read as far as the cap and no further.
pub const CMDLINE_MAX: u64 = 1 << 16;

/// One observation of one process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub pid: u32,
    /// `readlink /proc/<pid>/exe`, `None` when it could not be read (a process of another user, a kernel thread) or is not UTF-8.
    pub exe: Option<String>,
    /// Field 22 of `stat`: ticks since boot.
    pub starttime: u64,
    /// Field 3 of `stat`.
    pub state: char,
    /// Field 5 of `stat`.
    pub pgid: u32,
    /// The raw bytes of `/proc/<pid>/cmdline`, up to [`CMDLINE_MAX`], or `None` when unreadable. A browser rewrites its own into ONE
    /// space-joined string (measured, P8-18, with the real `chrome-headless-shell`), so it is never split on NUL here.
    pub cmdline: Option<Vec<u8>>,
}

impl Snapshot {
    /// The process exists and is not a zombie or dead. Read from the snapshot, never signalled.
    #[must_use]
    pub fn is_running(&self) -> bool {
        self.state != 'Z' && self.state != 'X'
    }

    /// Does this process's command line carry `--user-data-dir=<dir>` as a whole argument? `false` when the command line could not
    /// be read: an unreadable one never confirms. See [`cmdline_names_user_data_dir`].
    #[must_use]
    pub fn names_user_data_dir(&self, dir: &str) -> bool {
        self.cmdline.as_deref().is_some_and(|line| cmdline_names_user_data_dir(line, dir))
    }
}

/// Does this command line carry `--user-data-dir=<dir>` as a whole argument? The directory must be followed by the end of the
/// line, a NUL or a space, and preceded by the start, a NUL or a space, so a stranger launched with
/// `--user-data-dir=/tmp/iris-session-ab/sub` or `x--user-data-dir=...` does not name `/tmp/iris-session-ab`. A browser rewrites its
/// own command line into ONE space-joined string (measured, P8-18), so this is a delimited substring match, not an argv compare.
#[must_use]
pub fn cmdline_names_user_data_dir(line: &[u8], dir: &str) -> bool {
    let want: Vec<u8> = [b"--user-data-dir=".as_slice(), dir.as_bytes()].concat();
    if dir.is_empty() || want.len() > line.len() {
        return false;
    }
    let boundary = |b: Option<&u8>| b.is_none_or(|c| *c == 0 || *c == b' ');
    (0..=line.len() - want.len()).any(|at| line[at..at + want.len()] == want[..] && boundary(line.get(at + want.len())) && boundary(at.checked_sub(1).and_then(|i| line.get(i))))
}

/// The fields after the parenthesised `comm`, which may itself hold spaces and parentheses: anchor on the LAST `)`.
fn stat_fields(stat: &str) -> Option<Vec<&str>> {
    let after = &stat[stat.rfind(')')? + 1..];
    Some(after.split_whitespace().collect())
}

/// Field 22 of a stat line, the start time, index 19 after the comm. Nothing else of the line has to read.
#[must_use]
pub fn starttime_from_stat(stat: &str) -> Option<u64> {
    stat_fields(stat)?.get(19)?.parse().ok()
}

/// `(state letter, pgrp)` of a stat line: fields 3 and 5, indices 0 and 2 after the comm.
#[must_use]
pub fn state_and_group(stat: &str) -> Option<(char, u32)> {
    let f = stat_fields(stat)?;
    Some((f.first()?.chars().next()?, f.get(2)?.parse().ok()?))
}

// The single questions about one pid, each one read, for a caller that keeps them apart. `proc_root` is [`PROC_ROOT`] or a
// test's own tree. A decision about a recorded pid reads [`read_in`] instead.

/// Where the process table is.
pub const PROC_ROOT: &str = "/proc";

fn stat_text(proc_root: &str, pid: u32) -> Option<String> {
    fs::read_to_string(format!("{proc_root}/{pid}/stat")).ok()
}

/// The resolved binary behind `pid`, `None` when it is gone, unreadable or not UTF-8.
#[must_use]
pub fn exe_in(proc_root: &str, pid: u32) -> Option<String> {
    fs::read_link(format!("{proc_root}/{pid}/exe")).ok()?.into_os_string().into_string().ok()
}

/// The start time of `pid`, a zombie's included.
#[must_use]
pub fn starttime_in(proc_root: &str, pid: u32) -> Option<u64> {
    starttime_from_stat(&stat_text(proc_root, pid)?)
}

/// The process exists and is not a zombie. A stat line that reads but does not parse counts as alive.
#[must_use]
pub fn is_alive_in(proc_root: &str, pid: u32) -> bool {
    match stat_text(proc_root, pid) {
        None => false,
        Some(stat) => state_and_group(&stat).is_none_or(|(state, _)| state != 'Z'),
    }
}

/// The process group of `pid`.
#[must_use]
pub fn pgid_in(proc_root: &str, pid: u32) -> Option<u32> {
    state_and_group(&stat_text(proc_root, pid)?).map(|(_, g)| g)
}

/// [`group_has_live_member`] under `proc_root`, asking no more of a stat line than its state and group.
#[must_use]
pub fn group_alive_in(proc_root: &str, pgid: u32) -> bool {
    let Ok(entries) = fs::read_dir(proc_root) else {
        // cannot inspect: do not pretend the group is gone
        return true;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|n| n.parse::<u32>().ok()) else { continue };
        if let Some((state, group)) = stat_text(proc_root, pid).as_deref().and_then(state_and_group) {
            if group == pgid && state != 'Z' {
                return true;
            }
        }
    }
    false
}

/// This boot's id, `None` when unreadable.
#[must_use]
pub fn boot_id_in(proc_root: &str) -> Option<String> {
    fs::read_to_string(format!("{proc_root}/sys/kernel/random/boot_id")).ok().map(|s| s.trim().to_string())
}

/// Seconds since this boot, `None` when unreadable.
#[must_use]
pub fn uptime_seconds() -> Option<f64> {
    fs::read_to_string(format!("{PROC_ROOT}/uptime")).ok()?.split_whitespace().next()?.parse().ok()
}

/// The proportional resident set of `pid` in KiB, from `smaps_rollup`.
#[must_use]
pub fn pss_kib(pid: u32) -> Option<u64> {
    let text = fs::read_to_string(format!("{PROC_ROOT}/{pid}/smaps_rollup")).ok()?;
    text.lines().find_map(|l| l.strip_prefix("Pss:")).and_then(|r| r.split_whitespace().next()).and_then(|n| n.parse().ok())
}

/// The clock ticks `pid` has run for, user and system together (fields 14 and 15 of `stat`).
#[must_use]
pub fn cpu_ticks(pid: u32) -> Option<u64> {
    let stat = stat_text(PROC_ROOT, pid)?;
    let after = stat.rfind(')').map(|i| &stat[i + 2..])?;
    let f: Vec<&str> = after.split_whitespace().collect();
    let (user, system) = (f.get(11)?.parse::<u64>().ok()?, f.get(12)?.parse::<u64>().ok()?);
    Some(user + system)
}

/// The children of `pid`, as each of its threads lists them.
#[must_use]
pub fn children_of(pid: u32) -> Vec<u32> {
    let mut found = Vec::new();
    if let Ok(tasks) = fs::read_dir(format!("{PROC_ROOT}/{pid}/task")) {
        for t in tasks.flatten() {
            if let Ok(c) = fs::read_to_string(t.path().join("children")) {
                found.extend(c.split_whitespace().filter_map(|x| x.parse::<u32>().ok()));
            }
        }
    }
    found
}

/// `(state, pgrp, starttime)` of a stat line.
#[must_use]
pub fn parse_stat(stat: &str) -> Option<(char, u32, u64)> {
    let f = stat_fields(stat)?;
    Some((f.first()?.chars().next()?, f.get(2)?.parse().ok()?, f.get(19)?.parse().ok()?))
}

fn read_stat(root: &str, pid: u32) -> Option<(char, u32, u64)> {
    parse_stat(&fs::read_to_string(format!("{root}/{pid}/stat")).ok()?)
}

fn read_cmdline(root: &str, pid: u32) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    fs::File::open(format!("{root}/{pid}/cmdline")).ok()?.take(CMDLINE_MAX).read_to_end(&mut out).ok()?;
    Some(out)
}

/// Does this command line, read as the NUL-separated argv `sh -c <cmd>` leaves, say exactly `<anything> -c <cmd>`? That is what
/// `subprocess.Popen(cmd, shell=True)` execs (the frozen `servers.start`: `/bin/sh -c <profile.start>`), measured on this box:
/// `/bin/sh\0-c\0<cmd>\0`. Exactly three arguments, the second `-c`, the third byte-equal to the recorded command. A shell that
/// exec-optimises a simple command (bash) leaves the command's own argv, which does NOT match: that is a record held, never a
/// record signalled (the safe direction, `docs/gotchas/sessions-processes-state.md`).
#[must_use]
pub fn cmdline_is_shell_c(line: &[u8], cmd: &str) -> bool {
    let mut parts: Vec<&[u8]> = line.split(|b| *b == 0).collect();
    if parts.last().is_some_and(|p| p.is_empty()) {
        parts.pop();
    }
    parts.len() == 3 && parts[1] == b"-c" && parts[2] == cmd.as_bytes()
}

/// `(starttime)` of `pid` under `root` if it is a running (not zombie, not dead) process, from ONE read of `stat`: all a decision about
/// a recorded creator needs. Reads no command line and no exe, so it costs the same whatever the process has in its arguments.
#[must_use]
pub fn running_start_in(root: &str, pid: u32) -> Option<u64> {
    if pid == 0 {
        return None;
    }
    let (state, _, start) = read_stat(root, pid)?;
    (state != 'Z' && state != 'X').then_some(start)
}

/// One observation of `pid` under `root` (`/proc`, or a test's own tree). `None` when the process is gone, cannot be read, or
/// is not the same process before and after the reads (its start time moved: the number was reused in between).
#[must_use]
pub fn read_in(root: &str, pid: u32) -> Option<Snapshot> {
    if pid == 0 {
        return None;
    }
    let (state, pgid, starttime) = read_stat(root, pid)?;
    let exe = fs::read_link(format!("{root}/{pid}/exe")).ok().and_then(|p| p.into_os_string().into_string().ok());
    let cmdline = read_cmdline(root, pid);
    let (_, _, again) = read_stat(root, pid)?;
    (again == starttime).then_some(Snapshot { pid, exe, starttime, state, pgid, cmdline })
}

/// [`read_in`] on the real `/proc`.
#[must_use]
pub fn read(pid: u32) -> Option<Snapshot> {
    read_in("/proc", pid)
}

/// This process's own uid: the owner of `/proc/self`.
#[must_use]
pub fn own_uid() -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    fs::metadata("/proc/self").ok().map(|m| m.uid())
}

/// This process's pid namespace, or `?` where `/proc` does not say: a pid recorded in another one says nothing here.
#[must_use]
pub fn own_pid_namespace() -> String {
    fs::read_link("/proc/self/ns/pid").map_or_else(|_| "?".to_string(), |p| p.to_string_lossy().into_owned())
}

/// Does the process GROUP `pgid` have at least one member that is not a zombie? The ONE place this crate lists `/proc`: it is
/// asked by group number (field 5 of each `stat`), never by name, and never signals. `true` when `/proc` cannot be listed: a
/// group iris cannot inspect is not one it may call empty.
#[must_use]
pub fn group_has_live_member(pgid: u32) -> bool {
    let Ok(entries) = fs::read_dir("/proc") else { return true };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|n| n.parse::<u32>().ok()) else { continue };
        if let Some((state, group, _)) = read_stat("/proc", pid) {
            if group == pgid && state != 'Z' {
                return true;
            }
        }
    }
    false
}

/// One process of a tree walk: who it is (`pid`, `starttime`), whose child it was when the table was read, and its group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Descendant {
    pub pid: u32,
    pub ppid: u32,
    pub pgid: u32,
    pub starttime: u64,
}

/// `(pid, ppid, pgid, starttime, state)` of a stat line: the fields after the parenthesised `comm`.
fn parse_stat_tree(stat: &str) -> Option<(char, u32, u32, u64)> {
    let f = stat_fields(stat)?;
    Some((f.first()?.chars().next()?, f.get(1)?.parse().ok()?, f.get(2)?.parse().ok()?, f.get(19)?.parse().ok()?))
}

/// Every live process under `root` that is a descendant of `leader` by PARENT LINKS (children, grandchildren and so on), whatever group
/// or session it has moved to since. A server that `setsid`s a child away leaves the group the teardown signals, but not its parent: this
/// is how the escaped one is found, structurally and never by name. The ONE other place this crate lists `/proc` (the first asks by
/// group number); it reads `stat` only, never a command line or a `comm`, and signals nothing. A process that reparented to init
/// because its parent died is not a descendant of anything iris recorded and is NOT found: that is the residual (`docs/gotchas/`).
///
/// One table read, so the answer is a snapshot: a caller that acts on it must pin each process and re-read its identity first
/// ([`crate::pin`]). A zombie is not listed. `leader` itself is not in the answer.
#[must_use]
pub fn descendants_in(root: &str, leader: u32) -> Vec<Descendant> {
    let Ok(entries) = fs::read_dir(root) else { return Vec::new() };
    let mut table: Vec<Descendant> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|n| n.parse::<u32>().ok()) else { continue };
        let Ok(text) = fs::read_to_string(format!("{root}/{pid}/stat")) else { continue };
        if let Some((state, ppid, pgid, starttime)) = parse_stat_tree(&text) {
            if state != 'Z' && state != 'X' {
                table.push(Descendant { pid, ppid, pgid, starttime });
            }
        }
    }
    let mut found: Vec<Descendant> = Vec::new();
    let mut frontier = vec![leader];
    while let Some(parent) = frontier.pop() {
        let children: Vec<Descendant> = table.iter().filter(|d| d.ppid == parent && d.pid != leader && !found.iter().any(|f| f.pid == d.pid)).copied().collect();
        for d in children {
            found.push(d);
            frontier.push(d.pid);
        }
    }
    found
}

/// The resident set of `leader` and every descendant of it by PARENT LINK, in MiB, and their `(pid, start time)` pairs (sorted by pid, `leader` included; the start time is the one the walk read, so a caller that
/// signals later can tell the process it saw from a stranger that has the number now), or `None` when `leader` itself cannot be read: the
/// browser tree of a cut whose audio is decoding (`cut._tree_rss_mib`). The descendants are found by the parent links from the pid recorded at spawn, never by a name, from
/// the one table [`descendants_in`] reads; each resident figure is field 2 of that process's own `statm` times the page size, and a process that exited between the two reads counts nothing.
#[must_use]
pub fn tree_resident_in(root: &str, leader: u32) -> Option<(f64, Vec<(u32, u64)>)> {
    let (_, _, leader_start) = read_stat(root, leader)?;
    let mut pids: Vec<(u32, u64)> = std::iter::once((leader, leader_start)).chain(descendants_in(root, leader).into_iter().map(|d| (d.pid, d.starttime))).collect();
    pids.sort_unstable();
    pids.dedup_by_key(|p| p.0);
    // SAFETY: `sysconf` reads a constant of the running system and has no argument that can be wrong.
    let page = u64::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).ok().filter(|p| *p > 0).unwrap_or(4096);
    let mut bytes: u64 = 0;
    for (pid, _) in &pids {
        let Ok(text) = fs::read_to_string(format!("{root}/{pid}/statm")) else { continue };
        if let Some(pages) = text.split_whitespace().nth(1).and_then(|p| p.parse::<u64>().ok()) {
            bytes = bytes.saturating_add(pages.saturating_mul(page));
        }
    }
    Some((bytes as f64 / f64::from(1u32 << 20), pids))
}

/// [`tree_resident_in`] on the real `/proc`.
#[must_use]
pub fn tree_resident(leader: u32) -> Option<(f64, Vec<(u32, u64)>)> {
    tree_resident_in("/proc", leader)
}

/// [`descendants_in`] on the real `/proc`.
#[must_use]
pub fn descendants_of(leader: u32) -> Vec<Descendant> {
    descendants_in("/proc", leader)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stat_line_gives_its_parent_group_and_start() {
        let stat = "123 (a) b ) c) S 77 456 789 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 98765 1 2";
        assert_eq!(parse_stat_tree(stat), Some(('S', 77, 456, 98765)));
        assert_eq!(parse_stat_tree("garbage"), None);
    }

    #[test]
    fn this_process_has_a_resident_set_and_a_missing_one_has_none() {
        let me = std::process::id();
        let (mib, pids) = tree_resident(me).expect("self is readable");
        assert!(mib > 0.0 && pids.iter().any(|p| p.0 == me), "{mib} {pids:?}");
        assert!(pids.windows(2).all(|w| w[0].0 < w[1].0), "sorted and unique");
        assert_eq!(pids.iter().find(|p| p.0 == me).map(|p| p.1), read(me).map(|s| s.starttime), "each pid carries the start time the walk read");
        assert_eq!(tree_resident(u32::MAX), None);
        assert_eq!(tree_resident_in("/nonexistent-root", me), None);
    }

    #[test]
    fn this_process_is_not_its_own_descendant_and_a_missing_root_has_none() {
        let me = std::process::id();
        assert!(descendants_of(me).iter().all(|d| d.pid != me));
        assert_eq!(descendants_in("/nonexistent-root", me), Vec::new());
    }

    fn snap(cmdline: Option<&[u8]>) -> Snapshot {
        Snapshot { pid: 1, exe: None, starttime: 1, state: 'S', pgid: 1, cmdline: cmdline.map(<[u8]>::to_vec) }
    }

    #[test]
    fn the_stat_line_is_read_from_the_last_paren() {
        let stat = "123 (a) b ) c) S 1 456 789 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 98765 1 2";
        assert_eq!(parse_stat(stat), Some(('S', 456, 98765)));
        assert_eq!(parse_stat("garbage"), None);
    }

    #[test]
    fn a_directory_is_named_only_as_a_whole_argument() {
        let d = "/tmp/iris-session-ab";
        // the browser's own form (measured): one space-joined string, one trailing NUL
        assert!(snap(Some(b"/x/chrome-headless-shell --headless --user-data-dir=/tmp/iris-session-ab --window-size=1,1 about:blank\0")).names_user_data_dir(d));
        // the argv form a process that did not rewrite its title would have
        assert!(snap(Some(b"/x/chrome\0--headless\0--user-data-dir=/tmp/iris-session-ab\0about:blank\0")).names_user_data_dir(d));
        assert!(snap(Some(b"/x/chrome --user-data-dir=/tmp/iris-session-ab")).names_user_data_dir(d), "the end of the line ends an argument");
        for no in [
            &b"/x/chrome --user-data-dir=/tmp/iris-session-ab/sub about:blank\0"[..],
            b"/x/chrome --user-data-dir=/tmp/iris-session-abc about:blank\0",
            b"/x/chrome --user-data-dir=/tmp/iris-session-a about:blank\0",
            b"/x/chrome x--user-data-dir=/tmp/iris-session-ab about:blank\0",
            b"/x/chrome --user-data-dir /tmp/iris-session-ab about:blank\0",
            b"/x/chrome --other=--user-data-dir=/tmp/iris-session-abc\0",
            b"",
        ] {
            assert!(!snap(Some(no)).names_user_data_dir(d), "{:?}", String::from_utf8_lossy(no));
        }
        assert!(!snap(None).names_user_data_dir(d), "an unreadable command line never confirms");
        assert!(!snap(Some(b"--user-data-dir=\0")).names_user_data_dir(""), "an empty directory is no directory");
    }

    #[test]
    fn a_shell_c_command_line_is_exactly_three_arguments_with_the_recorded_command_last() {
        let cmd = "npx vite --port 3000";
        assert!(cmdline_is_shell_c(b"/bin/sh\0-c\0npx vite --port 3000\0", cmd), "the form Popen(shell=True) leaves (measured)");
        assert!(cmdline_is_shell_c(b"sh\0-c\0npx vite --port 3000", cmd), "no trailing NUL");
        for no in [
            &b"npx\0vite\0--port\03000\0"[..],                 // a shell that exec-optimised the simple command: held, not signalled
            b"/bin/sh\0-c\0npx vite --port 3000 \0",          // not byte-equal
            b"/bin/sh\0-c\0npx vite\0--port 3000\0",          // a fourth argument
            b"/bin/sh\0-ic\0npx vite --port 3000\0",
            b"/bin/sh\0-c\0\0",
            b"/bin/sh -c npx vite --port 3000\0",             // one rewritten string, not argv
            b"",
        ] {
            assert!(!cmdline_is_shell_c(no, cmd), "{:?}", String::from_utf8_lossy(no));
        }
    }

    #[test]
    fn a_creator_is_read_from_stat_alone_and_a_zombie_or_a_stranger_pid_is_not_running() {
        let me = std::process::id();
        assert_eq!(running_start_in("/proc", me), read(me).map(|s| s.starttime));
        assert_eq!(running_start_in("/proc", 0), None);
        assert_eq!(running_start_in("/proc", u32::MAX), None);
        assert_eq!(running_start_in("/nonexistent-root", me), None);
    }

    #[test]
    fn this_process_reads_as_itself_and_a_missing_one_as_nothing() {
        let me = read(std::process::id()).expect("self");
        assert!(me.is_running() && me.exe.is_some() && me.cmdline.is_some());
        assert_eq!(read(u32::MAX), None);
        assert_eq!(read(0), None);
        assert_eq!(read_in("/nonexistent-root", me.pid), None);
    }
}
