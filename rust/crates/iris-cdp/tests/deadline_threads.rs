//! The cancel scope across threads (P8-40, `deadline::cancel_scope`): a flag set on one call's thread cancels only that thread's
//! deadlines. It lives here, outside `src/`, because `structure.rs` counts every `thread::spawn` in the crate's source and holds the
//! reader as the only thread the crate starts.

use iris_cdp::deadline::{cancel_scope, cancelled, Deadline};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

#[test]
fn a_cancelled_call_has_nothing_remaining_and_only_on_its_own_thread() {
    let flag = Arc::new(AtomicBool::new(false));
    let d = Deadline::after(Duration::from_secs(60));
    cancel_scope(&flag, || {
        assert!(!d.expired() && d.remaining() > Duration::from_secs(50), "armed and not set: nothing changes");
        flag.store(true, Ordering::SeqCst);
        assert!(d.expired() && d.remaining() == Duration::ZERO, "set: every deadline this thread asks has run out");
        assert!(cancelled());
        let other = std::thread::spawn(move || d.expired());
        assert!(!other.join().unwrap(), "another thread installed no flag and is never cancelled");
    });
    assert!(!cancelled() && !d.expired(), "the scope puts the thread back");
}
