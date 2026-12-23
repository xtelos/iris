//! An inherited `SIGCHLD = SIG_IGN` (security audit LOW-3): the kernel then reaps every child the moment it exits, so an exited child
//! does NOT hold its pid, and a guard's signal to its group by number would go to a number it no longer holds.
//!
//! This test is the ONLY one in its binary on purpose: it sets a process-wide disposition, which would make every sibling test's `wait`
//! answer `ECHILD`. It signals nothing at all.

use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use iris_proc::supervise::{Spec, Supervisor};
use iris_proc::sys;

#[test]
fn an_ignored_sigchld_is_repaired_before_a_spawn_so_an_exited_child_still_holds_its_pid() {
    // SAFETY: setting a disposition; nothing else in this binary runs concurrently.
    unsafe { libc::signal(libc::SIGCHLD, libc::SIG_IGN) };
    assert!(sys::sigchld_is_ignored().unwrap());

    // CONTROL: under SIG_IGN a plain child is auto-reaped, so its pid is free the moment it exits and `wait` says ECHILD
    let mut plain = Command::new("true").spawn().unwrap();
    let plain_pid = plain.id();
    let end = Instant::now() + Duration::from_secs(10);
    while Path::new(&format!("/proc/{plain_pid}")).exists() {
        assert!(Instant::now() < end, "under SIG_IGN the exited child should have been reaped by the kernel");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(plain.try_wait().is_err(), "and its status is gone: ECHILD");

    // the supervisor repairs the disposition before it forks
    let mut child = Supervisor::global().unwrap().spawn(Spec::browser("sh"), |c| {
        c.args(["-c", "exit 3"]);
    })
    .unwrap();
    assert!(!sys::sigchld_is_ignored().unwrap(), "SIGCHLD is back to its default");
    assert!(child.wait_exit(Duration::from_secs(10)).unwrap(), "it exited");
    std::thread::sleep(Duration::from_millis(300));
    assert!(Path::new(&format!("/proc/{}", child.pid())).exists(), "an exited, unreaped child (a zombie) still holds its pid");
    assert_eq!(child.try_wait().unwrap().and_then(|s| s.code()), Some(3), "and its exit status is there to collect");
}
