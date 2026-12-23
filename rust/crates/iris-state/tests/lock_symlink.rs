//! The lock sidecar is never opened through a symlink and never truncated (security audit LOW-6).
//!
//! `open(path, "w")` follows a symlink at `<state>.lock` and truncates its target, so a link planted in a state directory another
//! account can write empties any file this user can. The Rust opens the sidecar without truncation and with `O_NOFOLLOW`, and a
//! sidecar that is a symlink is a named refusal. (The Python still truncates through it: the frozen tree is not changed, and the
//! Rust is the stricter.)

mod common;

use std::fs;
use std::os::unix::fs::symlink;

use common::Scratch;
use iris_state::identity::LinuxProc;
use iris_state::lock::Lock;
use iris_state::registry::{Kind, Store};
use iris_verdict::Value;

struct Any;

impl Kind for Any {
    fn name(&self) -> &'static str {
        "sessions"
    }

    fn confirm(&self, _record: &Value) -> bool {
        true
    }
}

fn planted() -> (Scratch, std::path::PathBuf, std::path::PathBuf) {
    let s = Scratch::new("lock-link");
    let precious = s.path("precious.txt");
    fs::write(&precious, "seventeen bytes!!").unwrap();
    let state = s.path("sessions.json");
    symlink(&precious, s.path("sessions.json.lock")).unwrap();
    (s, state, precious)
}

#[test]
fn a_symlinked_sidecar_is_refused_and_its_target_is_not_truncated() {
    let (_s, state, precious) = planted();
    assert!(Lock::acquire(&state).is_err(), "acquire through a symlink must be refused");
    assert!(Lock::try_acquire(&state).is_err(), "so must the non-blocking form");
    assert_eq!(fs::read_to_string(&precious).unwrap(), "seventeen bytes!!", "the target is untouched");
}

#[test]
fn an_update_over_a_symlinked_sidecar_writes_nothing_and_names_why() {
    let (s, state, precious) = planted();
    let (k, pr) = (Any, LinuxProc::default());
    let r = Store::new(&state, &k, &pr).update(|d| d.insert("a", Value::Null));
    assert!(!r.persisted);
    assert_eq!(r.fallback.map(|f| f.word()), Some("unsafe-lock"));
    assert!(!state.exists(), "no registry was written");
    assert_eq!(fs::read_to_string(&precious).unwrap(), "seventeen bytes!!");
    let why = Store::new(&state, &k, &pr).blocked_reason().expect("a blocked reason");
    assert!(why.contains("symlink") && why.contains("sessions.json.lock"), "{why}");
    // a sentence `iris doctor` prints to a stranger names no other implementation of iris
    assert!(!why.contains("frozen") && why.contains("would follow the link and truncate whatever it points at"), "{why}");
    drop(s);
}

#[test]
fn an_ordinary_sidecar_is_not_truncated_by_a_lock() {
    let s = Scratch::new("lock-keep");
    let state = s.path("sessions.json");
    fs::write(s.path("sessions.json.lock"), "left alone").unwrap();
    drop(Lock::acquire(&state).unwrap());
    assert_eq!(fs::read_to_string(s.path("sessions.json.lock")).unwrap(), "left alone");
}
