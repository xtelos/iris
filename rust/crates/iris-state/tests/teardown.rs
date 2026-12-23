//! The teardown decision, branch by branch, over a fake process table (no process is started, none is signalled).
//!
//! Every refusal must send NOTHING. The recording signaller is the proof: its log is asserted empty on each of them.

mod common;

use std::time::Duration;

use common::{FakeProcs, RecordingSignals};
use iris_state::identity::Procs;
use iris_state::json::loads;
use iris_state::teardown::{teardown, NoSignals, TeardownState, Waits};
use iris_verdict::Value;

const EXE: &str = "/opt/chrome-headless-shell";

fn fast() -> Waits {
    Waits { timeout: Duration::from_millis(60), poll: Duration::from_millis(5) }
}

fn entry(fields: &str) -> Value {
    loads(format!("{{{fields}}}").as_bytes()).unwrap()
}

fn live(pid: u32, pgid: u32) -> FakeProcs {
    let p = FakeProcs::with_boot("b");
    p.add(pid, EXE, 5000, pgid);
    p
}

fn good(pgid: &str) -> Value {
    entry(&format!("\"pid\": 100, \"exe\": \"{EXE}\", \"starttime\": 5000, \"pgid\": {pgid}"))
}

#[test]
fn a_confirmed_process_with_its_own_group_is_sent_term_to_the_group_and_nothing_else() {
    let p = live(100, 100);
    p.add(101, "/x/renderer", 5001, 100);
    let sig = RecordingSignals::new(&p, true, true);
    let out = teardown(&good("100"), &p, &sig, fast());
    assert_eq!(out.state, TeardownState::Terminated);
    assert_eq!(*sig.log.borrow(), vec![("term".to_string(), 100, Some(100))]);
    assert!(out.state.is_gone());
}

#[test]
fn a_group_that_survives_term_gets_kill_and_is_called_killed() {
    let p = live(100, 100);
    let sig = RecordingSignals::new(&p, true, false);
    let out = teardown(&good("100"), &p, &sig, fast());
    assert_eq!(out.state, TeardownState::Killed);
    assert_eq!(*sig.log.borrow(), vec![("term".to_string(), 100, Some(100)), ("kill".to_string(), 100, Some(100))]);
}

#[test]
fn with_no_recorded_group_the_bare_pid_is_signalled() {
    let p = live(100, 100);
    let sig = RecordingSignals::new(&p, true, true);
    let out = teardown(&entry(&format!("\"pid\": 100, \"exe\": \"{EXE}\", \"starttime\": 5000")), &p, &sig, fast());
    assert_eq!(out.state, TeardownState::Terminated);
    assert_eq!(*sig.log.borrow(), vec![("term".to_string(), 100, None)]);
    let sig = RecordingSignals::new(&p, true, true);
    p.add(100, EXE, 5000, 100);
    let out = teardown(&entry(&format!("\"pid\": 100, \"exe\": \"{EXE}\", \"starttime\": 5000, \"pgid\": null")), &p, &sig, fast());
    assert_eq!((out.state, sig.log.borrow().len()), (TeardownState::Terminated, 1), "a null group is no group");
}

#[test]
fn a_forged_group_is_refused_with_the_pythons_sentence_and_nothing_is_sent() {
    let p = live(100, 100);
    p.add(200, "/x/other", 9, 200);
    for forged in ["200", "0", "1", "99", "true", "\"100\"", "100.0", "[100]", "-1", "2147483648"] {
        let sig = RecordingSignals::new(&p, true, true);
        let out = teardown(&good(forged), &p, &sig, fast());
        assert_eq!(out.state, TeardownState::IdentityUnconfirmed, "pgid {forged}");
        assert!(sig.log.borrow().is_empty(), "pgid {forged}: signalled {:?}", sig.log.borrow());
        assert!(out.note.as_deref().unwrap().ends_with("; refusing to signal a group iris cannot confirm"), "{:?}", out.note);
    }
    let out = teardown(&good("200"), &p, &RecordingSignals::new(&p, true, true), fast());
    assert_eq!(out.note.as_deref(), Some("recorded pgid 200 does not match pid 100's actual group 100; refusing to signal a group iris cannot confirm"));
    assert!(p.is_alive(200) && p.is_alive(100), "both are still in the table");
}

#[test]
fn another_binary_or_another_run_is_pid_reused_and_an_unreadable_side_is_unconfirmed() {
    let p = live(100, 100);
    let sig = RecordingSignals::new(&p, true, true);
    let wrong_exe = entry("\"pid\": 100, \"exe\": \"/usr/bin/node\", \"starttime\": 5000, \"pgid\": 100");
    assert_eq!(teardown(&wrong_exe, &p, &sig, fast()).state, TeardownState::PidReused);
    let wrong_start = entry(&format!("\"pid\": 100, \"exe\": \"{EXE}\", \"starttime\": 5001, \"pgid\": 100"));
    assert_eq!(teardown(&wrong_start, &p, &sig, fast()).state, TeardownState::PidReused);
    for text in [
        format!("\"pid\": 100, \"starttime\": 5000, \"pgid\": 100"),
        format!("\"pid\": 100, \"exe\": null, \"starttime\": 5000, \"pgid\": 100"),
        format!("\"pid\": 100, \"exe\": \"{EXE}\", \"pgid\": 100"),
        format!("\"pid\": 100, \"exe\": \"{EXE}\", \"starttime\": null, \"pgid\": 100"),
        "\"exe\": \"x\"".to_string(),
        "\"pid\": 0, \"exe\": \"x\", \"starttime\": 1".to_string(),
        "\"pid\": true, \"exe\": \"x\", \"starttime\": 1".to_string(),
    ] {
        assert_eq!(teardown(&entry(&text), &p, &sig, fast()).state, TeardownState::IdentityUnconfirmed, "{text}");
    }
    // the process side unreadable: alive, but its start time cannot be read
    let q = FakeProcs::with_boot("b");
    q.table.borrow_mut().insert(100, common::FakeProc { exe: Some(EXE.into()), start: None, pgid: 100, zombie: false, cmdline: None });
    assert_eq!(teardown(&good("100"), &q, &sig, fast()).state, TeardownState::IdentityUnconfirmed);
    assert!(sig.log.borrow().is_empty(), "not one of these sent a signal");
}

#[test]
fn a_float_start_time_that_equals_the_recorded_int_confirms_as_in_python() {
    let p = live(100, 100);
    let sig = RecordingSignals::new(&p, true, true);
    let e = entry(&format!("\"pid\": 100, \"exe\": \"{EXE}\", \"starttime\": 5000.0, \"pgid\": 100"));
    assert_eq!(teardown(&e, &p, &sig, fast()).state, TeardownState::Terminated);
}

#[test]
fn a_dead_leader_with_a_live_group_is_unconfirmed_and_never_signalled() {
    let p = FakeProcs::with_boot("b");
    p.add(555, "/x/renderer", 1, 100); // the group survives, its leader (100) is gone
    let sig = RecordingSignals::new(&p, true, true);
    let out = teardown(&good("100"), &p, &sig, fast());
    assert_eq!(out.state, TeardownState::IdentityUnconfirmed);
    assert_eq!(out.note.as_deref(), Some("group 100 still has members but its leader is gone; iris cannot confirm the group is its own and will not signal it"));
    assert!(sig.log.borrow().is_empty() && !out.state.is_gone(), "a refusal keeps its record");
    // the group is gone too: already gone
    p.remove(555);
    assert_eq!(teardown(&good("100"), &p, &sig, fast()).state, TeardownState::AlreadyGone);
    // no recorded group: already gone
    let no_group = entry(&format!("\"pid\": 100, \"exe\": \"{EXE}\", \"starttime\": 5000"));
    assert_eq!(teardown(&no_group, &p, &sig, fast()).state, TeardownState::AlreadyGone);
    // a zombie leader is dead, and a group of only zombies is gone
    p.table.borrow_mut().insert(100, common::FakeProc { exe: Some(EXE.into()), start: Some(5000), pgid: 100, zombie: true, cmdline: None });
    assert_eq!(teardown(&good("100"), &p, &sig, fast()).state, TeardownState::AlreadyGone);
}

#[test]
fn this_build_cannot_signal_and_never_calls_that_gone() {
    let p = live(100, 100);
    let out = teardown(&good("100"), &p, &NoSignals, fast());
    assert_eq!(out.state, TeardownState::SignalUnavailable);
    assert!(!out.state.is_gone(), "a record forgotten over a process that still runs is the orphan this exists to stop");
    assert_eq!(out.state.word(), "signal-unavailable");
}

#[test]
fn killed_is_claimed_only_for_a_group_observed_empty_and_the_record_is_kept_otherwise() {
    // security audit MED-2: `Killed` used to be returned for a SIGKILL that was merely asked for. A group that is still there when the
    // wait after the SIGKILL ends is `still-running`, which is not a gone state, so the door keeps the record.
    let p = live(100, 100);
    let sig = RecordingSignals::new(&p, false, false); // sends, and removes nothing: the group survives everything
    let out = teardown(&good("100"), &p, &sig, fast());
    assert_eq!(out.state, TeardownState::StillRunning);
    assert_eq!(out.state.word(), "still-running");
    assert!(!out.state.is_gone(), "a refusal keeps its record");
    assert_eq!(*sig.log.borrow(), vec![("term".to_string(), 100, Some(100)), ("kill".to_string(), 100, Some(100))]);
    // no recorded group: the bare pid is what is watched
    let p = live(100, 100);
    let out = teardown(&entry(&format!("\"pid\": 100, \"exe\": \"{EXE}\", \"starttime\": 5000")), &p, &RecordingSignals::new(&p, false, false), fast());
    assert_eq!(out.state, TeardownState::StillRunning);
}

/// A signaller whose SIGTERM goes out and whose SIGKILL cannot (a kernel with no pidfd group form, a pin that is gone).
struct KillRefused(std::cell::RefCell<Vec<&'static str>>);

impl iris_state::teardown::Signals for KillRefused {
    fn term(&self, _pid: u32, _group: Option<u32>) -> Result<(), iris_state::teardown::SignalError> {
        self.0.borrow_mut().push("term");
        Ok(())
    }

    fn kill(&self, _pid: u32, _group: Option<u32>) -> Result<(), iris_state::teardown::SignalError> {
        self.0.borrow_mut().push("kill");
        Err(iris_state::teardown::SignalError::Unavailable)
    }

    fn release(&self, _target: &iris_state::teardown::Target) {
        self.0.borrow_mut().push("release");
    }
}

#[test]
fn a_sigkill_that_cannot_be_sent_is_signal_unavailable_never_killed_and_the_pin_is_released() {
    let p = live(100, 100);
    let sig = KillRefused(std::cell::RefCell::default());
    let out = teardown(&good("100"), &p, &sig, fast());
    assert_eq!(out.state, TeardownState::SignalUnavailable);
    assert!(!out.state.is_gone());
    assert_eq!(*sig.0.borrow(), ["term", "kill", "release"]);
}
