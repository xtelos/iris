//! A held pidfd for a process iris did not spawn in this process (P8-18). Every process is one the test started; the pin is taken
//! on its pid the way a reaper takes it on a recorded pid.

use std::io::Read;
use std::process::Stdio;
use std::time::{Duration, Instant};

use iris_proc::pin::{pin, PinError, SignalFailure};
use iris_proc::snapshot;
use iris_proc::supervise::{Isolation, Lifetime, Spec, Supervised, Supervisor};
use iris_proc::sys::Sig;

fn sleeper() -> Supervised {
    Supervisor::global().unwrap().spawn(Spec::browser("sleep"), |c| {
        c.arg("600");
    })
    .unwrap()
}

fn wait_until(what: &str, mut f: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(10);
    while !f() {
        assert!(Instant::now() < end, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn a_pinned_process_reads_as_itself() {
    let child = sleeper();
    let pinned = pin(child.pid()).expect("pin");
    assert_eq!(pinned.pid(), child.pid());
    assert!(pinned.still_pins());
    let snap = pinned.snapshot().expect("a live child");
    assert_eq!(Some(snap.starttime), child.identity().starttime);
    assert_eq!(snap.exe, child.identity().exe);
    assert!(!pinned.has_exited().unwrap());
}

#[test]
fn a_signal_goes_through_the_descriptor_to_the_process_it_pins() {
    let mut child = sleeper();
    let pinned = pin(child.pid()).unwrap();
    pinned.signal(Sig::Term, None).expect("signal");
    assert!(child.wait_exit(Duration::from_secs(10)).unwrap());
    let status = child.try_wait().unwrap().expect("exited");
    use std::os::unix::process::ExitStatusExt;
    assert_eq!(status.signal(), Some(libc::SIGTERM), "it died of the SIGTERM the pidfd carried");
    assert!(pinned.has_exited().unwrap());
}

#[test]
fn a_reaped_process_pins_nothing_and_a_signal_to_it_is_gone() {
    let mut child = sleeper();
    let pid = child.pid();
    let pinned = pin(pid).unwrap();
    child.kill().unwrap(); // kills and REAPS
    assert!(!pinned.still_pins(), "fdinfo says -1 once the process is reaped");
    assert_eq!(pinned.snapshot(), None, "an identity read is only kept while the descriptor still pins the process it was read from");
    assert!(matches!(pinned.signal(Sig::Kill, None), Err(SignalFailure::Gone)));
    assert!(matches!(pinned.signal(Sig::Kill, Some(pid)), Err(SignalFailure::Gone)));
}

#[test]
fn nothing_can_be_pinned_that_is_not_a_pid() {
    assert!(matches!(pin(0), Err(PinError::Unavailable(_))), "pid 0 is not a process");
    assert!(matches!(pin(u32::MAX), Err(PinError::Unavailable(_))), "nor is a number past pid_t");
    assert!(matches!(pin(0x7FFF_FFFE), Err(PinError::Gone)), "a pid nobody has");
}

fn tree() -> (Supervised, u32) {
    let mut child = Supervisor::global()
        .unwrap()
        .spawn(Spec { program: "sh".into(), isolation: Isolation::Session, lifetime: Lifetime::DiesWithParent, keep_fds: Vec::new(), limits: None, direct_exec: false }, |c| {
            c.args(["-c", "sleep 600 & echo $!; wait"]).stdout(Stdio::piped());
        })
        .unwrap();
    let mut out = child.take_stdout().unwrap();
    let mut line = Vec::new();
    let mut b = [0u8; 1];
    while out.read(&mut b).unwrap() == 1 && b[0] != b'\n' {
        line.push(b[0]);
    }
    let grandchild: u32 = String::from_utf8(line).unwrap().trim().parse().unwrap();
    wait_until("the grandchild is in the group", || snapshot::read(grandchild).is_some_and(|s| s.pgid == child.pid() && s.is_running()));
    (child, grandchild)
}

#[test]
fn a_group_is_signalled_through_the_descriptor_on_a_kernel_that_can() {
    let (mut child, grandchild) = tree();
    let pinned = pin(child.pid()).unwrap();
    match pinned.signal_with(Sig::Kill, Some(child.pid()), true) {
        Ok(()) => {}
        Err(e) => panic!("this kernel (6.9 or newer is what the flag needs) refused the group flag: {e:?}"),
    }
    assert!(child.wait_exit(Duration::from_secs(10)).unwrap());
    wait_until("the grandchild died with its group", || snapshot::read(grandchild).is_none_or(|s| !s.is_running()));
    child.wait().unwrap();
}

#[test]
fn esrch_from_the_group_form_is_gone_only_when_the_pinned_process_has_exited() {
    // review MED-1: the group flag signals the group the PINNED pid leads. Pin a MEMBER of a live group and ask for the leader's group:
    // the kernel answers ESRCH although nothing has exited, and that must be a failure to signal, never "gone".
    let (mut leader, member) = tree();
    let pinned = pin(member).unwrap();
    assert!(!pinned.has_exited().unwrap());
    let r = pinned.signal_with(Sig::Term, Some(leader.pid()), true);
    assert!(!matches!(r, Err(SignalFailure::Gone)), "a live pinned process must never be reported gone: {r:?}");
    if r.is_ok() {
        // a kernel older than the group flag would have signalled by number instead (the fallback); nothing to assert further
        let _ = leader.wait_exit(Duration::from_secs(10));
    } else {
        assert!(leader.is_running().unwrap() && snapshot::read(member).is_some_and(|s| s.is_running()), "and nothing was signalled");
    }
    leader.kill().unwrap();
}

#[test]
fn the_fallback_for_an_older_kernel_signals_the_group_by_number_while_the_leader_is_still_pinned() {
    let (mut child, grandchild) = tree();
    let pinned = pin(child.pid()).unwrap();
    pinned.signal_with(Sig::Kill, Some(child.pid()), false).expect("fallback");
    assert!(child.wait_exit(Duration::from_secs(10)).unwrap());
    wait_until("the grandchild died with its group", || snapshot::read(grandchild).is_none_or(|s| !s.is_running()));
    child.wait().unwrap();
}

#[test]
fn the_fallback_refuses_once_the_leader_is_reaped_so_a_reused_group_number_is_never_signalled() {
    let (mut child, grandchild) = tree();
    let pid = child.pid();
    let pinned = pin(pid).unwrap();
    child.kill().unwrap(); // leader reaped
    let r = pinned.signal_with(Sig::Kill, Some(pid), false);
    assert!(matches!(r, Err(SignalFailure::Gone)), "{r:?}: with no pinned leader the group number is nobody's to signal");
    // tidy the straggler this test made: the group number is unsafe to signal now, so end the grandchild by its pidfd
    if let Ok(g) = pin(grandchild) {
        if g.snapshot().is_some_and(|s| s.pgid == pid) {
            let _ = g.signal(Sig::Kill, None);
        }
    }
}

// (The guard against a group below 2 is tested where it is a pure function, `sys::tests`: a test that SENT a signal to group 0 or 1
// would, with the guard broken, signal its own group or broadcast to every process of the user, which a mutation sweep did once.)
