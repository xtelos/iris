//! The lock sidecar is one lock: while a writer holds it another blocks (acquisition 2). The cross-implementation halves (a held lock blocking the frozen Python and the reverse, four tests that ran the
//! frozen `iris.registry` as a live peer) went with the Python tree: the on-disk format and the sidecar's NAME stay the frozen ones (D-4), which the tests below and `cross_impl.rs`'s recordings hold.
//!
//! "It blocked" is not a sleep race. Each test (1) makes the holder say it holds (a line on its stdout, or the `Lock` returning),
//! (2) starts the other side's BLOCKING acquire, (3) waits for the KERNEL to list that request as a blocked waiter in
//! `/proc/locks` (the `->` lines) on the sidecar's own inode and the waiter's own pid, (4) checks the waiter has not got the
//! lock, and only then (5) releases the holder and watches the waiter go through. A lock that did not exclude would let the
//! waiter through at step 2 and the waiter would never appear in `/proc/locks`.

mod common;

use std::fs;
use std::path::Path;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use common::{inode_of, proc_locks, Scratch};
use iris_state::lock::{sidecar_of, Lock};

/// Poll until `cond` holds (a kernel fact, not a duration under test), failing after ten seconds.
fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(10);
    while !cond() {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(5));
    }
}

fn blocked_on(inode: u64, pid: u32) -> bool {
    proc_locks().iter().any(|&(waiter, p, i)| waiter && p == pid && i == inode)
}

#[test]
fn two_rust_writers_exclude_each_other_too() {
    let s = Scratch::new("rs-rs");
    let state = s.path("sessions.json");
    let first = Lock::acquire(&state).unwrap();
    let inode = inode_of(&sidecar_of(&state));
    let (tx, rx) = mpsc::channel();
    let path = state.clone();
    let second = thread::spawn(move || {
        let l = Lock::acquire(&path).unwrap();
        tx.send(()).unwrap();
        drop(l);
    });
    wait_for("the second Rust acquire to be listed as blocked", || blocked_on(inode, std::process::id()));
    assert!(rx.try_recv().is_err());
    drop(first);
    rx.recv_timeout(Duration::from_secs(10)).expect("the second acquires after the first lets go");
    second.join().unwrap();
}

#[test]
fn the_sidecar_is_the_state_file_name_plus_dot_lock_and_the_lock_is_not_on_the_state_file() {
    assert_eq!(sidecar_of(Path::new("/x/sessions.json")), Path::new("/x/sessions.json.lock"));
    let s = Scratch::new("sidecar");
    let state = s.path("sessions.json");
    fs::write(&state, "{}").unwrap();
    let held = Lock::acquire(&state).unwrap();
    // the state file's own inode is free: a write that replaces it releases nothing it did not hold
    assert!(!proc_locks().iter().any(|&(_, p, i)| p == std::process::id() && i == inode_of(&state)));
    drop(held);
}
