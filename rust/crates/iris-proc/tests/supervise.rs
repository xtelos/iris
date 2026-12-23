//! The supervised child (P8-18): a guard that ends it, a held pidfd, tree containment, and the C-24 survival of a retiring thread.
//!
//! Every process here is one the test started itself. Nothing is ever signalled by pid, and nothing is looked up by name.

use std::fs;
use std::io::Read;
use std::process::Stdio;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use iris_proc::snapshot;
use iris_proc::supervise::{Ended, Isolation, Lifetime, Spec, Supervised, Supervisor};

fn sleeper(sup: &Supervisor, spec: Spec) -> Supervised {
    sup.spawn(spec, |c| {
        c.args(["600"]);
    })
    .expect("spawn sleep")
}

fn sleep_spec(lifetime: Lifetime) -> Spec {
    Spec { program: "sleep".into(), isolation: Isolation::Session, lifetime, keep_fds: Vec::new(), limits: None, direct_exec: false }
}

/// Has the kernel finished with this pid (no zombie, no process)? Read, never signalled.
fn gone_from_proc(pid: u32) -> bool {
    !std::path::Path::new(&format!("/proc/{pid}")).exists()
}

fn wait_until(what: &str, mut f: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(10);
    while !f() {
        assert!(Instant::now() < end, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn dropping_the_guard_ends_the_child_and_reaps_it() {
    let sup = Supervisor::global().unwrap();
    let child = sleeper(sup, sleep_spec(Lifetime::DiesWithParent));
    let pid = child.pid();
    assert!(child.is_running().unwrap());
    assert!(snapshot::read(pid).is_some_and(|s| s.is_running()));
    drop(child);
    assert!(gone_from_proc(pid), "a dropped guard leaves no process and no zombie (it reaped)");
}

#[test]
fn a_child_leads_its_own_group_or_session_and_not_ours() {
    let sup = Supervisor::global().unwrap();
    let mine = snapshot::read(std::process::id()).unwrap().pgid;
    for isolation in [Isolation::Session, Isolation::ProcessGroup] {
        let child = sup.spawn(Spec { program: "sleep".into(), isolation, lifetime: Lifetime::DiesWithParent, keep_fds: Vec::new(), limits: None, direct_exec: false }, |c| {
            c.arg("600");
        });
        let child = child.unwrap();
        let snap = snapshot::read(child.pid()).unwrap();
        assert_eq!(snap.pgid, child.pid(), "{isolation:?}: the child leads its own group");
        assert_ne!(snap.pgid, mine);
        assert_eq!(child.pgid(), child.pid());
    }
}

#[test]
fn the_identity_at_spawn_is_the_exe_and_start_time_a_record_carries() {
    let sup = Supervisor::global().unwrap();
    let child = sleeper(sup, sleep_spec(Lifetime::DiesWithParent));
    let snap = snapshot::read(child.pid()).unwrap();
    assert_eq!(child.identity().starttime, Some(snap.starttime));
    assert_eq!(child.identity().exe, snap.exe);
    assert!(child.identity().exe.as_deref().is_some_and(|e| e.ends_with("/sleep") || e.ends_with("/coreutils")), "{:?}", child.identity());
}

#[test]
fn liveness_is_read_from_the_pidfd_and_a_zombie_is_not_running() {
    let sup = Supervisor::global().unwrap();
    let mut child = sup.spawn(Spec { program: "sh".into(), isolation: Isolation::Session, lifetime: Lifetime::DiesWithParent, keep_fds: Vec::new(), limits: None, direct_exec: false }, |c| {
        c.args(["-c", "exit 3"]);
    })
    .unwrap();
    // it exits at once, and is NOT reaped until we wait: a zombie holds its pid, so the pidfd says exited
    assert!(child.wait_exit(Duration::from_secs(10)).unwrap(), "the pidfd reports the exit of an unreaped child");
    assert!(!child.is_running().unwrap());
    assert!(snapshot::read(child.pid()).is_some_and(|s| !s.is_running()), "the /proc read agrees: a zombie");
    let status = child.try_wait().unwrap().expect("exited");
    assert_eq!(status.code(), Some(3));
    assert!(!child.is_running().unwrap(), "reaped is not running either");
}

#[test]
fn terminate_says_terminated_when_sigterm_was_enough() {
    let sup = Supervisor::global().unwrap();
    let mut child = sleeper(sup, sleep_spec(Lifetime::DiesWithParent));
    let pid = child.pid();
    let exit = child.terminate(Duration::from_secs(10)).unwrap();
    assert_eq!(exit.how, Ended::Terminated);
    assert!(gone_from_proc(pid));
    assert_eq!(child.terminate(Duration::from_secs(1)).unwrap().how, Ended::AlreadyExited, "a second teardown is a no-op, never a signal");
}

#[test]
fn terminate_says_killed_when_the_tree_ignores_sigterm_and_leaves_no_straggler() {
    let sup = Supervisor::global().unwrap();
    // a shell that ignores TERM (and passes the disposition to what it starts) with a grandchild that prints its pid
    let mut child = sup
        .spawn(Spec { program: "sh".into(), isolation: Isolation::Session, lifetime: Lifetime::DiesWithParent, keep_fds: Vec::new(), limits: None, direct_exec: false }, |c| {
            c.args(["-c", "trap '' TERM; sleep 600 & echo $!; wait"]).stdout(Stdio::piped());
        })
        .unwrap();
    let mut out = child_stdout(&mut child);
    let grandchild: u32 = read_line(&mut out).trim().parse().expect("the grandchild's pid");
    wait_until("the grandchild is up", || snapshot::read(grandchild).is_some_and(|s| s.is_running() && s.pgid == child.pid()));
    let pid = child.pid();
    let exit = child.terminate(Duration::from_millis(300)).unwrap();
    assert_eq!(exit.how, Ended::Killed, "SIGTERM was not enough");
    assert!(gone_from_proc(pid));
    wait_until("the grandchild was taken with its group", || gone_from_proc(grandchild) || snapshot::read(grandchild).is_none_or(|s| !s.is_running()));
}

#[test]
fn a_tree_that_exits_on_sigterm_leaves_no_grandchild() {
    let sup = Supervisor::global().unwrap();
    let mut child = sup
        .spawn(Spec { program: "sh".into(), isolation: Isolation::Session, lifetime: Lifetime::DiesWithParent, keep_fds: Vec::new(), limits: None, direct_exec: false }, |c| {
            c.args(["-c", "sleep 600 & echo $!; wait"]).stdout(Stdio::piped());
        })
        .unwrap();
    let mut out = child_stdout(&mut child);
    let grandchild: u32 = read_line(&mut out).trim().parse().unwrap();
    wait_until("the grandchild is up", || snapshot::read(grandchild).is_some_and(|s| s.is_running()));
    drop(child);
    // the grandchild was reparented and is reaped by init: either way it must not be running
    wait_until("the grandchild is not running", || snapshot::read(grandchild).is_none_or(|s| !s.is_running()));
}

fn child_stdout(child: &mut Supervised) -> std::process::ChildStdout {
    child.take_stdout().expect("stdout was piped")
}

fn read_line(out: &mut std::process::ChildStdout) -> String {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    while out.read(&mut byte).unwrap() == 1 && byte[0] != b'\n' {
        line.push(byte[0]);
    }
    String::from_utf8(line).unwrap()
}

// ------------------------------------------------------------------------------------------------------------------------------
// C-24: the parent-death signal follows the spawning thread
// ------------------------------------------------------------------------------------------------------------------------------

#[test]
fn a_child_survives_the_exit_of_the_worker_thread_that_asked_for_it() {
    let sup = Supervisor::global().unwrap();
    let (tx, rx) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        let sup = Supervisor::global().unwrap();
        let child = sleeper(sup, sleep_spec(Lifetime::DiesWithParent));
        tx.send(child).unwrap();
        // the worker returns here: this thread EXITS
    });
    let child = rx.recv().unwrap();
    worker.join().unwrap();
    assert_eq!(child.spawned_on(), sup.spawner_thread_id(), "it was forked from the dedicated thread, not from the worker");
    // give a wrongly-armed parent-death signal every chance to land (the control below measures how long that takes)
    std::thread::sleep(Duration::from_millis(500));
    assert!(child.is_running().unwrap(), "the worker exited and the child is still running");
}

#[test]
fn a_child_survives_the_retirement_of_an_idle_pool_thread() {
    // No async runtime exists in the tree yet (the dependency policy added none), so the thing an async runtime does to a blocking
    // pool thread is stood in for: a pool thread that takes work, goes idle, and RETIRES when its idle timeout passes.
    let (job_tx, job_rx) = mpsc::channel::<mpsc::Sender<Supervised>>();
    let pool = std::thread::spawn(move || {
        let idle = Duration::from_millis(150);
        while let Ok(reply) = job_rx.recv_timeout(idle) {
            let sup = Supervisor::global().unwrap();
            reply.send(sleeper(sup, sleep_spec(Lifetime::DiesWithParent))).unwrap();
        }
        // idle for `idle`: the pool thread retires
    });
    let (reply_tx, reply_rx) = mpsc::channel();
    job_tx.send(reply_tx).unwrap();
    let child = reply_rx.recv().unwrap();
    pool.join().unwrap(); // the retirement has happened
    std::thread::sleep(Duration::from_millis(500));
    assert!(child.is_running().unwrap(), "the pool thread retired and the child is still running");
}

#[test]
fn a_panic_in_a_spawn_is_answered_and_does_not_end_the_spawn_thread_or_its_children() {
    let sup = Supervisor::start().unwrap();
    let before = sleeper(&sup, sleep_spec(Lifetime::DiesWithParent));
    let err = sup.spawn(sleep_spec(Lifetime::DiesWithParent), |_| panic!("configure blew up")).unwrap_err();
    assert!(matches!(&err, iris_proc::supervise::SpawnError::Panicked(m) if m.contains("configure blew up")), "{err}");
    std::thread::sleep(Duration::from_millis(300));
    assert!(before.is_running().unwrap(), "the spawn thread survived the panic, so the child spawned before it was not signalled");
    let after = sleeper(&sup, sleep_spec(Lifetime::DiesWithParent));
    assert!(after.is_running().unwrap(), "and it still spawns");
}

#[test]
fn a_spawn_that_fails_leaves_nothing_and_says_why() {
    let sup = Supervisor::global().unwrap();
    let err = sup.spawn(Spec::browser("/nonexistent/chrome-headless-shell"), |_| {}).unwrap_err();
    assert!(matches!(err, iris_proc::supervise::SpawnError::Spawn(_)), "{err}");
}

#[test]
fn a_detached_child_outlives_its_supervisor_and_a_browser_does_not() {
    let sup = Supervisor::start().unwrap();
    let browser = sleeper(&sup, sleep_spec(Lifetime::DiesWithParent));
    let server = sleeper(&sup, sleep_spec(Lifetime::Detached));
    drop(sup); // the spawn thread ends: its children's parent-death signal fires
    assert!(browser.wait_exit(Duration::from_secs(10)).unwrap(), "a browser dies with its spawn thread (the whole point of C-24 in reverse)");
    std::thread::sleep(Duration::from_millis(300));
    assert!(server.is_running().unwrap(), "a dev server a later process stops is never given the signal");
    let mut left = server.leave_running().expect("a child");
    left.kill().unwrap();
    left.wait().unwrap();
}

#[test]
fn a_guard_dropped_on_a_panic_unwind_ends_its_child() {
    let sup = Supervisor::global().unwrap();
    let child = sleeper(sup, sleep_spec(Lifetime::DiesWithParent));
    let pid = child.pid();
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _held = child;
        panic!("between spawn and record");
    }));
    assert!(r.is_err());
    assert!(gone_from_proc(pid));
}

#[test]
fn the_default_stdio_is_the_null_device_and_nothing_of_ours_is_inherited() {
    let sup = Supervisor::global().unwrap();
    let child = sleeper(sup, sleep_spec(Lifetime::DiesWithParent));
    // right after exec the dynamic loader may still hold a library or two open: look once the program is asleep in its `sleep`
    wait_until("the child is asleep", || snapshot::read(child.pid()).is_some_and(|s| s.state == 'S'));
    let mut fds: Vec<(String, String)> = fs::read_dir(format!("/proc/{}/fd", child.pid()))
        .unwrap()
        .flatten()
        .map(|e| (e.file_name().to_string_lossy().into_owned(), fs::read_link(e.path()).map(|p| p.display().to_string()).unwrap_or_default()))
        .collect();
    fds.sort();
    assert_eq!(fds.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(), ["0", "1", "2"], "{fds:?}");
    assert!(fds.iter().all(|(_, t)| t == "/dev/null"), "{fds:?}");
}

fn fds_of(pid: u32) -> Vec<(String, String)> {
    let mut fds: Vec<(String, String)> = fs::read_dir(format!("/proc/{pid}/fd"))
        .unwrap()
        .flatten()
        .map(|e| (e.file_name().to_string_lossy().into_owned(), fs::read_link(e.path()).map(|p| p.display().to_string()).unwrap_or_default()))
        .collect();
    fds.sort();
    fds
}

#[test]
fn a_descriptor_this_process_inherited_without_close_on_exec_never_reaches_a_child_unless_it_is_kept() {
    use std::os::unix::process::CommandExt;
    // A pipe made WITHOUT close-on-exec, as a launching shell's lock descriptor is (the gate's own `flock` fd 9 reached a browser
    // stand-in and failed this test the first time it ran under `bin/gate`: `std` closes nothing it did not open).
    let mut pipe = [0i32; 2];
    // SAFETY: `pipe` is two ints, as the call needs.
    assert_eq!(unsafe { libc::pipe(pipe.as_mut_ptr()) }, 0);
    let sup = Supervisor::global().unwrap();
    let plain = sleeper(sup, sleep_spec(Lifetime::DiesWithParent));
    wait_until("asleep", || snapshot::read(plain.pid()).is_some_and(|s| s.state == 'S'));
    let seen: Vec<String> = fds_of(plain.pid()).into_iter().map(|(n, _)| n).collect();
    assert_eq!(seen, ["0", "1", "2"], "the inheritable pipe {pipe:?} reached the child: {seen:?}");
    // a descriptor the caller PLACES (here at 7, as the CDP pipe is placed at 3 and 4) and names in `keep_fds` survives; nothing else does
    let read_end = pipe[0];
    let kept = sup
        .spawn(sleep_spec(Lifetime::DiesWithParent).keeping(&[7]), move |c| {
            c.arg("600");
            // SAFETY: `dup2` is async-signal-safe.
            unsafe {
                c.pre_exec(move || if libc::dup2(read_end, 7) < 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) });
            }
        })
        .unwrap();
    wait_until("asleep", || snapshot::read(kept.pid()).is_some_and(|s| s.state == 'S'));
    let fds = fds_of(kept.pid());
    assert_eq!(fds.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(), ["0", "1", "2", "7"], "{fds:?}");
    assert!(fds.iter().any(|(n, t)| n == "7" && t.starts_with("pipe:")), "{fds:?}");
    // SAFETY: closing the two descriptors this test made.
    unsafe {
        libc::close(pipe[0]);
        libc::close(pipe[1]);
    }
}
