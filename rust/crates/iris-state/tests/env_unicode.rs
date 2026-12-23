//! A variable that is SET but not UTF-8 is not "unset" (review LOW).
//!
//! The Python reads the same bytes through surrogateescape and uses them, so a Rust that read the variable as absent would fall
//! back to the default and open a different, possibly the real, state file. It must refuse with a named error instead.
//!
//! This test owns the process environment for one variable it names itself, and sets and restores it inside one test: no other test
//! of this binary reads `XDG_STATE_HOME`. The result is printed with `{:?}` so the assertion reads the same on either shape.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;

use iris_state::dirs::{self, Platform, ProcessEnv};

#[test]
fn a_non_utf8_state_variable_is_refused_and_never_falls_back_to_the_default() {
    let bad = OsStr::from_bytes(b"/tmp/not-utf8-\xff/state");
    // SAFETY: this is the only test in this binary, so no other thread reads the environment while it is changed.
    unsafe { std::env::set_var("XDG_STATE_HOME", bad) };
    let sessions = format!("{:?}", dirs::sessions_file(Platform::Linux, &ProcessEnv));
    let state = format!("{:?}", dirs::state_dir(Platform::Linux, &ProcessEnv));
    unsafe { std::env::remove_var("XDG_STATE_HOME") };
    for (what, got) in [("sessions_file", sessions), ("state_dir", state)] {
        assert!(got.starts_with("Err"), "{what}: a set but unrepresentable variable must refuse, got {got}");
        assert!(got.contains("XDG_STATE_HOME"), "{what}: and name the variable, got {got}");
    }
}
