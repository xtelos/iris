//! The orphan sweep (P8-18): a profile directory a killed Rust open left, removed when its creator is gone and no record stands on it,
//! and never anything else. Every directory here is made by the test inside its own private temp root.

mod common;

use std::fs;
use std::os::unix::fs::symlink;

use common::Scratch;
use iris_state::contain::TempRoot;
use iris_state::doors::Doors;
use iris_state::identity::LinuxProc;
use iris_state::orphans::sweep;
use iris_state::signals::ProcSignals;
use iris_proc::snapshot;

fn tmp_of(s: &Scratch) -> TempRoot {
    fs::create_dir_all(s.path("tmp")).unwrap();
    TempRoot::new(&s.text("tmp")).unwrap()
}

/// `(pid, start time)` of a process that has finished and been reaped: a creator that is gone.
fn dead_creator() -> (u32, u64) {
    let mut child = std::process::Command::new("true").spawn().unwrap();
    let pid = child.id();
    let start = snapshot::read(pid).map(|s| s.starttime).unwrap_or(1);
    child.wait().unwrap();
    (pid, start)
}

fn make(s: &Scratch, name: &str) -> std::path::PathBuf {
    let d = s.path(&format!("tmp/{name}"));
    fs::create_dir_all(d.join("Default")).unwrap();
    fs::write(d.join("Default/Preferences"), "{}").unwrap();
    d
}

#[test]
fn a_directory_whose_creator_is_gone_and_that_no_record_names_is_removed_and_nothing_else_is() {
    let s = Scratch::new("orphans");
    let tmp = tmp_of(&s);
    let (dead_pid, dead_start) = dead_creator();
    let me = snapshot::read(std::process::id()).unwrap();
    let orphan = make(&s, &format!("iris-session-p{dead_pid}t{dead_start}-aaaa"));
    let reused = make(&s, &format!("iris-session-p{}t{}-bbbb", me.pid, me.starttime + 1)); // a live pid with another start: the creator is gone
    let live = make(&s, &format!("iris-session-p{}t{}-cccc", me.pid, me.starttime)); // its creator is running
    let python = make(&s, "iris-session-abcd1234"); // the frozen Python's own: no creator on it
    let recorded = make(&s, &format!("iris-session-p{dead_pid}t{dead_start}-dddd"));
    let other = make(&s, &format!("not-iris-session-p{dead_pid}t{dead_start}-eeee"));
    let swept = sweep(&tmp, &LinuxProc::default(), &[recorded.display().to_string()]).swept;
    let mut names: Vec<String> = swept.iter().map(|x| x.dir.clone()).collect();
    names.sort();
    let mut want = vec![orphan.display().to_string(), reused.display().to_string()];
    want.sort();
    assert_eq!(names, want);
    assert!(!orphan.exists() && !reused.exists());
    assert!(live.is_dir(), "a directory whose creator is running is an open in progress");
    assert!(python.is_dir(), "a directory with no creator on it is not the sweep's");
    assert!(recorded.is_dir(), "a directory a record stands on is never taken");
    assert!(other.is_dir(), "and a name without iris's prefix is nobody's but its owner's");
}

#[test]
fn a_link_a_file_and_a_forged_name_are_never_followed_or_deleted_through() {
    let s = Scratch::new("orphans-forged");
    let tmp = tmp_of(&s);
    let (dead_pid, dead_start) = dead_creator();
    let outside = s.path("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("precious.txt"), "canary").unwrap();
    // a symlink named like an orphan, pointing at a directory outside
    let link = s.path(&format!("tmp/iris-session-p{dead_pid}t{dead_start}-link"));
    symlink(&outside, &link).unwrap();
    // a regular file named like one
    let file = s.path(&format!("tmp/iris-session-p{dead_pid}t{dead_start}-file"));
    fs::write(&file, "x").unwrap();
    // a real orphan with a link inside it that points outside
    let inner = make(&s, &format!("iris-session-p{dead_pid}t{dead_start}-inner"));
    symlink(&outside, inner.join("Default/escape")).unwrap();
    // names that do not parse as a creator
    let odd: Vec<_> = ["iris-session-p-1t2-x", "iris-session-pxt2-x", "iris-session-p1t2", "iris-session-p1t2-", "iris-session-P1t2-x"].iter().map(|n| make(&s, n)).collect();
    let swept = sweep(&tmp, &LinuxProc::default(), &[]).swept;
    assert_eq!(swept.len(), 1, "only the real directory with a dead creator: {swept:?}");
    assert!(!inner.exists());
    assert!(link.symlink_metadata().is_ok(), "the link itself is left");
    assert!(file.is_file());
    assert!(outside.join("precious.txt").is_file(), "nothing was deleted through a link");
    assert!(odd.iter().all(|d| d.is_dir()));
}

#[test]
fn a_creator_that_is_a_zombie_is_gone_and_one_that_is_running_is_not() {
    let s = Scratch::new("orphans-zombie");
    let tmp = tmp_of(&s);
    // a creator that has exited but is NOT reaped: a zombie is not running
    let mut child = std::process::Command::new("true").spawn().unwrap();
    common::wait_until("it exits", || snapshot::read(child.id()).is_some_and(|x| !x.is_running()));
    let start = snapshot::read(child.id()).unwrap().starttime;
    let d = make(&s, &format!("iris-session-p{}t{start}-zzzz", child.id()));
    assert_eq!(sweep(&tmp, &LinuxProc::default(), &[]).swept.len(), 1);
    assert!(!d.exists());
    child.wait().unwrap();
}

#[test]
fn the_door_sweeps_only_when_it_can_say_what_is_in_use() {
    let s = Scratch::new("orphans-doors");
    let tmp = tmp_of(&s);
    let (dead_pid, dead_start) = dead_creator();
    let procs = LinuxProc::default();
    let now = || 1.0e9;
    let signals = ProcSignals::new();
    let doors = Doors::new(s.path("sessions.json"), s.path("servers.json"), tmp, &procs, &signals, &now);
    let name = format!("iris-session-p{dead_pid}t{dead_start}-door");
    // a registry that cannot be read could be naming the very directory: nothing is swept
    for bad in ["{not json", "[]"] {
        let d = make(&s, &name);
        fs::write(s.path("sessions.json"), bad).unwrap();
        assert!(doors.sweep_orphans().swept.is_empty(), "{bad}");
        assert!(d.is_dir(), "{bad}: an unreadable registry sweeps nothing");
        fs::remove_dir_all(&d).unwrap();
    }
    // a registry of a NEWER format could be naming it too
    let d = make(&s, &name);
    fs::write(s.path("sessions.json"), "{\"boot_id\": \"x\", \"version\": 99, \"sessions\": {}}").unwrap();
    assert!(doors.sweep_orphans().swept.is_empty() && d.is_dir());
    // a missing registry names nothing: swept
    fs::remove_file(s.path("sessions.json")).unwrap();
    assert_eq!(doors.sweep_orphans().swept.len(), 1);
    assert!(!d.exists());
    // and a reap on the way past (every entrypoint does it) sweeps too
    let d = make(&s, &name);
    let _ = doors.reap_expired();
    assert!(!d.exists());
}

// ------------------------------------------------------------------------------------------------------------------------------
// P8-18 review (security audit LOW-4): the sweep's work is bounded, and says when it did not look at everything
// ------------------------------------------------------------------------------------------------------------------------------

use std::cell::Cell;
use iris_state::identity::{Observed, Procs};
use iris_state::orphans::{sweep_with, Caps};

/// The real `/proc` reader that counts how it is asked.
#[derive(Default)]
struct Counting {
    inner: LinuxProc,
    observed: Cell<u32>,
    started: Cell<u32>,
}

impl Procs for Counting {
    fn observe(&self, pid: u32) -> Option<Observed> {
        self.observed.set(self.observed.get() + 1);
        self.inner.observe(pid)
    }

    fn running_start(&self, pid: u32) -> Option<u64> {
        self.started.set(self.started.get() + 1);
        self.inner.running_start(pid)
    }

    fn exe_of(&self, pid: u32) -> Option<String> {
        self.inner.exe_of(pid)
    }

    fn starttime_of(&self, pid: u32) -> Option<u64> {
        self.inner.starttime_of(pid)
    }

    fn is_alive(&self, pid: u32) -> bool {
        self.inner.is_alive(pid)
    }

    fn getpgid(&self, pid: u32) -> Option<u32> {
        self.inner.getpgid(pid)
    }

    fn group_alive(&self, pgid: u32) -> bool {
        self.inner.group_alive(pgid)
    }

    fn boot_id(&self) -> Option<String> {
        self.inner.boot_id()
    }
}

#[test]
fn a_process_is_read_only_for_a_name_the_sweep_could_act_on_and_never_its_command_line() {
    let s = Scratch::new("orphans-cost");
    let tmp = tmp_of(&s);
    let (dead_pid, dead_start) = dead_creator();
    let outside = s.path("outside");
    fs::create_dir_all(&outside).unwrap();
    // names the sweep must not spend a process read on: a link, a file, a directory a record stands on
    symlink(&outside, s.path(&format!("tmp/iris-session-p{dead_pid}t{dead_start}-link"))).unwrap();
    fs::write(s.path(&format!("tmp/iris-session-p{dead_pid}t{dead_start}-file")), "x").unwrap();
    let recorded = make(&s, &format!("iris-session-p{dead_pid}t{dead_start}-recorded"));
    // names it could act on: two real directories
    let a = make(&s, &format!("iris-session-p{dead_pid}t{dead_start}-aaaa"));
    let b = make(&s, &format!("iris-session-p{dead_pid}t{dead_start}-bbbb"));
    let procs = Counting::default();
    let done = sweep(&tmp, &procs, &[recorded.display().to_string()]);
    assert_eq!(done.swept.len(), 2);
    assert!(!a.exists() && !b.exists() && recorded.is_dir());
    assert_eq!(procs.observed.get(), 0, "the sweep never takes a whole observation, so it never reads a command line (up to 1 MiB each, before)");
    assert_eq!(procs.started.get(), 2, "one `stat` read per directory it could act on, and none for the link, the file or the recorded one");
    assert_eq!(done.note, None, "it looked at everything");
}

#[test]
fn a_run_that_hits_its_cap_says_so_with_the_count_and_the_next_run_takes_the_rest() {
    let s = Scratch::new("orphans-cap");
    let tmp = tmp_of(&s);
    let (dead_pid, dead_start) = dead_creator();
    let dirs: Vec<_> = (0..8).map(|i| make(&s, &format!("iris-session-p{dead_pid}t{dead_start}-{i:04}"))).collect();
    let procs = LinuxProc::default();
    let caps = Caps { candidates: 5, entries: 1000 };
    let first = sweep_with(&tmp, &procs, &[], caps);
    assert_eq!((first.swept.len(), first.unexamined), (5, 3));
    let note = first.note.expect("a capped run says so");
    assert!(note.contains("3 candidate profile directories were not examined") && note.contains("at most 5") && note.contains("next run"), "{note}");
    assert_eq!(dirs.iter().filter(|d| d.exists()).count(), 3, "the ones it did not examine are still there, and it said so");
    let second = sweep_with(&tmp, &procs, &[], caps);
    assert_eq!((second.swept.len(), second.unexamined, second.note), (3, 0, None));
    assert!(dirs.iter().all(|d| !d.exists()), "nothing was silently dropped from consideration");
    // the listing is capped too, and says so
    for i in 0..6 {
        fs::create_dir_all(s.path(&format!("tmp/other-{i}"))).unwrap();
    }
    let listing = sweep_with(&tmp, &procs, &[], Caps { candidates: 100, entries: 3 });
    assert!(listing.listing_capped);
    assert!(listing.note.unwrap().contains("listing stopped after 3 entries"));
}

#[test]
fn names_the_sweep_can_never_remove_do_not_use_up_the_cap_and_hide_a_real_orphan() {
    // review P8-18 round 2: counted before the directory checks, planted links took every slot on every run (the listing order
    // repeats), and a real orphan behind them survived 30 runs. A name counts only once it is a real directory the sweep could take.
    let s = Scratch::new("orphans-crowd");
    let tmp = tmp_of(&s);
    let (dead_pid, dead_start) = dead_creator();
    let target = s.path("elsewhere");
    fs::create_dir_all(&target).unwrap();
    for i in 0..40 {
        std::os::unix::fs::symlink(&target, s.path(&format!("tmp/iris-session-p{dead_pid}t{dead_start}-link{i:04}"))).unwrap();
    }
    let orphan = make(&s, &format!("iris-session-p{dead_pid}t{dead_start}-real"));
    let swept = sweep_with(&tmp, &LinuxProc::default(), &[], Caps { candidates: 5, entries: 1000 });
    assert_eq!(swept.unexamined, 0, "no candidate was left: the links never were candidates");
    assert_eq!(swept.swept.iter().map(|x| x.dir.clone()).collect::<Vec<_>>(), vec![orphan.display().to_string()]);
    assert!(!orphan.exists(), "the real orphan is removed in the first run, whatever the links' order");
    assert!(target.is_dir(), "and nothing was followed through a link");
}

#[test]
fn the_binary_prints_the_cap_note_and_the_default_cap_leaves_the_rest_for_the_next_run() {
    let root = common::Root::new("orphans-cap-binary");
    let (dead_pid, dead_start) = dead_creator();
    let total = Caps::default().candidates + 6;
    for i in 0..total {
        fs::create_dir(root.tmp().join(format!("iris-session-p{dead_pid}t{dead_start}-{i:05}"))).unwrap();
    }
    let (code, _, err) = root.doors(&["sessions"]);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("orphan sweep did not look at everything: 6 candidate profile directories were not examined"), "{err}");
    assert_eq!(fs::read_dir(root.tmp()).unwrap().count(), 6, "exactly the cap was removed");
    let (_, _, err) = root.doors(&["sessions"]);
    assert!(!err.contains("orphan sweep"), "the second run looked at everything: {err}");
    assert_eq!(fs::read_dir(root.tmp()).unwrap().count(), 0);
}
