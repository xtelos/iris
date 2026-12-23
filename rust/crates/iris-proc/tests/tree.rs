//! The sweep of the children a tree moved out of its group (P8-32): who is found, who is pinned, and what is never signalled.
//!
//! Every process here is one the test started and ends itself. The walk reads parent links only (never a name), so a stranger with the same command
//! line is invisible to it, and a descendant whose start time is not the one the walk saw (the number was reused between the walk and the pin) is
//! dropped before any signal.

use std::fs;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use iris_proc::snapshot;
use iris_proc::sys::Sig;
use iris_proc::tree;

fn sleeper(new_group: bool) -> Child {
    let mut c = Command::new("sleep");
    c.arg("600").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    if new_group {
        c.process_group(0);
    }
    c.spawn().expect("sleep")
}

/// A `/proc` of the test's own: `<root>/<pid>/stat` for each `(pid, ppid, pgid, start)`, in the kernel's format.
fn fake_proc(rows: &[(u32, u32, u32, u64)]) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let root = std::env::temp_dir().join(format!("iris-tree-proc-{}-{}", std::process::id(), NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
    let _ = fs::remove_dir_all(&root);
    for (pid, ppid, pgid, start) in rows {
        fs::create_dir_all(root.join(pid.to_string())).unwrap();
        fs::write(root.join(pid.to_string()).join("stat"), format!("{pid} (x) S {ppid} {pgid} {pgid} 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 {start} 1 2\n")).unwrap();
    }
    root
}

/// Removes a fake `/proc` on every way out of a test, a failing assertion included.
struct Cleanup(PathBuf);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn wait_exit(c: &mut Child, secs: u64) -> bool {
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        if matches!(c.try_wait(), Ok(Some(_))) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

#[test]
fn the_walk_follows_parent_links_through_every_generation_and_not_beyond() {
    let rows = [(100, 1, 100, 5), (101, 100, 100, 6), (102, 101, 102, 7), (103, 102, 102, 8), (200, 1, 200, 9), (201, 200, 200, 10)];
    let root = fake_proc(&rows);
    let _cleanup = Cleanup(root.clone());
    let found: Vec<u32> = {
        let mut f: Vec<u32> = snapshot::descendants_in(root.to_str().unwrap(), 100).iter().map(|d| d.pid).collect();
        f.sort_unstable();
        f
    };
    assert_eq!(found, vec![101, 102, 103], "children, grandchildren and great-grandchildren of 100, and nothing of 200's tree");
    assert!(snapshot::descendants_in(root.to_str().unwrap(), 4242).is_empty(), "a leader nothing is a child of has no descendants");
}

#[test]
fn a_zombie_is_not_a_descendant() {
    let root = fake_proc(&[(100, 1, 100, 5), (101, 100, 100, 6)]);
    let _cleanup = Cleanup(root.clone());
    fs::write(root.join("101").join("stat"), "101 (x) Z 100 100 100 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 6 1 2\n").unwrap();
    assert!(snapshot::descendants_in(root.to_str().unwrap(), 100).is_empty());
}

#[test]
fn a_descendant_whose_start_time_is_not_the_one_the_walk_saw_is_not_pinned_or_signalled() {
    // The pid is a REAL process of this test (so the pin and the re-read through it are real), listed in a fake table as a child of the leader
    // with a start time that is not its own: the number was reused between the walk and the pin. It must be dropped, and it must live.
    let mut real = sleeper(true);
    let mine = snapshot::read(real.id()).expect("the sleeper").starttime;
    let root = fake_proc(&[(777_001, 1, 777_001, 5), (real.id(), 777_001, real.id(), mine + 1)]);
    let _cleanup = Cleanup(root.clone());
    let escaped = tree::escaped_in(root.to_str().unwrap(), 777_001, 777_001);
    assert!(escaped.is_empty(), "a process whose identity is not the one the walk recorded was pinned for a signal");
    // the control: the SAME table with the right start time pins it, so the test above is about the start time and nothing else
    fs::write(root.join(real.id().to_string()).join("stat"), format!("{} (x) S 777001 {} {} 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 {mine} 1 2\n", real.id(), real.id(), real.id())).unwrap();
    let escaped = tree::escaped_in(root.to_str().unwrap(), 777_001, 777_001);
    assert_eq!(escaped.iter().map(|e| e.pid).collect::<Vec<_>>(), vec![real.id()]);
    assert_eq!(escaped[0].starttime, mine);
    let alive_before = real.try_wait().unwrap().is_none();
    let _ = real.kill();
    let _ = real.wait();
    assert!(alive_before, "listing a process is not signalling it");
}

#[test]
fn only_the_children_outside_the_leaders_group_are_escaped_and_each_is_ended_through_its_pin() {
    // A real tree: a shell that is the leader of its own group, one child in that group (a plain `sleep`), one child that moved to a group of its own
    // (`setsid`: a sleeper in a new process group made by `process_group(0)` stands in for it from outside the shell, so the parent link is the shell's
    // fork and the group is its own) and an unrelated sleeper that is nobody's descendant.
    let mut leader = Command::new("sh")
        .args(["-c", "sleep 600 & setsid sleep 601 & wait"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .expect("sh");
    let mut stranger = sleeper(true);
    let stranger_start = snapshot::read(stranger.id()).unwrap().starttime;
    // the two children appear, and the `setsid` one has MOVED (between its fork and its `setsid` it is still in the leader's group)
    let end = Instant::now() + Duration::from_secs(10);
    while !(snapshot::descendants_of(leader.id()).len() == 2 && snapshot::descendants_of(leader.id()).iter().any(|d| d.pgid != leader.id())) && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(20));
    }
    let all = snapshot::descendants_of(leader.id());
    assert_eq!(all.len(), 2, "{all:?}");
    let escaped = tree::escaped_from(leader.id(), leader.id());
    assert_eq!(escaped.len(), 1, "exactly one child left the leader's group: {all:?}");
    let gone_group = escaped[0].pid;
    assert!(all.iter().any(|d| d.pid == gone_group && d.pgid == gone_group), "it leads a group of its own");
    assert!(escaped.iter().all(|e| e.pid != stranger.id()), "an unrelated process with the same command line is not a descendant");
    tree::term_all(&escaped);
    assert_eq!(tree::finish(&escaped, Duration::from_secs(5)), 0, "SIGTERM was enough for a sleeper: none needed the SIGKILL");
    assert!(escaped[0].has_exited());
    let stranger_alive = snapshot::read(stranger.id()).is_some_and(|s| s.starttime == stranger_start && s.is_running());
    let _ = stranger.kill();
    let _ = stranger.wait();
    // end the rest of the tree: the shell and its in-group child
    let _ = iris_proc::sys::kill_group(leader.id(), Sig::Kill);
    assert!(wait_exit(&mut leader, 10));
    assert!(stranger_alive, "a stranger was signalled");
}
