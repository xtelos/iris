//! A deadline on every await (SPEC C-7). There is no wait in this crate that takes no [`Deadline`], and a deadline cannot be
//! made unbounded: a request past [`MAX`] is clamped to it, so "wait forever" is not something a caller can say by mistake.
//! Time is `Instant` (monotonic), so a clock step or a suspended VM cannot lengthen a wait.

use std::cell::RefCell;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

thread_local! {
    /// The cancellation flag of the call this thread is running (P8-40), if any. See [`cancel_scope`].
    static CANCEL: RefCell<Option<Arc<AtomicBool>>> = const { RefCell::new(None) };
}

/// Is the call this thread runs cancelled? Always false on a thread that installed no flag (every CLI verb, every test).
#[must_use]
pub fn cancelled() -> bool {
    CANCEL.with(|c| c.borrow().as_ref().is_some_and(|f| f.load(Ordering::SeqCst)))
}

/// Run `f` with `flag` as this thread's cancellation flag, and put back whatever was there. While the flag is set every [`Deadline`] this thread
/// asks reads as expired with nothing remaining: a cancelled MCP call (`notifications/cancelled`) is not killed, its every await simply runs out
/// at once, so it returns through the code's own named refusals and the session it held is left in the state any timed-out call leaves it in.
/// This is the whole of cancellation (SPEC "MCP concurrency and cancellation", C-7: every await carries a deadline). A thread other than the
/// call's (the browser's reader) installs nothing and is never cancelled.
pub fn cancel_scope<R>(flag: &Arc<AtomicBool>, f: impl FnOnce() -> R) -> R {
    let previous = CANCEL.with(|c| c.borrow_mut().replace(Arc::clone(flag)));
    let out = f();
    CANCEL.with(|c| *c.borrow_mut() = previous);
    out
}

/// The longest any one wait may be asked to last.
pub const MAX: Duration = Duration::from_secs(3600);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Deadline(Instant);

impl Deadline {
    /// `d` from now, clamped to [`MAX`].
    #[must_use]
    pub fn after(d: Duration) -> Deadline {
        Deadline(Instant::now() + d.min(MAX))
    }

    /// The deadline at `instant` (a mark someone else took: `time.monotonic() + n` in the frozen Python), clamped to [`MAX`] from now.
    #[must_use]
    pub fn at(instant: Instant) -> Deadline {
        Deadline(instant.min(Instant::now() + MAX))
    }

    /// What is left, zero once it has passed.
    #[must_use]
    pub fn remaining(&self) -> Duration {
        if cancelled() {
            return Duration::ZERO;
        }
        self.0.saturating_duration_since(Instant::now())
    }

    #[must_use]
    pub fn expired(&self) -> bool {
        cancelled() || Instant::now() >= self.0
    }

    /// The sooner of this deadline and `d` from now: what a step that has its own cap inside a larger budget asks for.
    #[must_use]
    pub fn capped(self, d: Duration) -> Deadline {
        Deadline(self.0.min(Instant::now() + d.min(MAX)))
    }

    #[must_use]
    pub fn instant(&self) -> Instant {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_deadline_runs_out_and_cannot_be_unbounded() {
        let d = Deadline::after(Duration::from_millis(20));
        assert!(!d.expired());
        std::thread::sleep(Duration::from_millis(40));
        assert!(d.expired() && d.remaining() == Duration::ZERO);
        assert!(Deadline::after(Duration::MAX).remaining() <= MAX);
        assert!(Deadline::after(Duration::from_secs(60)).capped(Duration::from_millis(5)).remaining() <= Duration::from_millis(5));
    }
    // The cross-thread half of the cancel scope is `tests/deadline_threads.rs`: a thread it starts would be counted by
    // `structure.rs`, which holds that the reader is the only thread this crate's source starts.
}
