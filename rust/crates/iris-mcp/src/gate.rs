//! One gate per session: the session's actor, as far as the server is concerned.
//!
//! Calls on one session are SERIALISED, in the order they arrived (the frozen server answered every call in arrival order, and two calls on one session must
//! not drive one browser at once); calls on different sessions run in parallel. A call that is cancelled while it waits for its turn leaves the queue and
//! never runs, which is what the Python did for a call still QUEUED when `notifications/cancelled` arrived.
//!
//! A ticket queue and not a bare `Mutex`: a mutex does not promise to wake the longest waiter, and a later `iris_close` could then overtake the `iris_act` the
//! client sent before it.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Duration;

#[derive(Default)]
struct State {
    busy: bool,
    queue: VecDeque<u64>,
    next: u64,
}

/// The queue of one key.
#[derive(Default)]
pub struct Gate {
    state: Mutex<State>,
    turn: Condvar,
}

/// A turn on a gate. Dropping it hands the gate to the next ticket.
pub struct Turn {
    gate: Arc<Gate>,
}

impl Drop for Turn {
    fn drop(&mut self) {
        let mut st = self.gate.state.lock().unwrap_or_else(PoisonError::into_inner);
        st.busy = false;
        drop(st);
        self.gate.turn.notify_all();
    }
}

impl Gate {
    /// Take a ticket NOW, in the order calls arrive: the reader does this before it spawns the call's thread, because threads reach a gate in any order.
    fn reserve(self: &Arc<Gate>) -> Reserved {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let ticket = st.next;
        st.next += 1;
        st.queue.push_back(ticket);
        drop(st);
        Reserved { gate: Arc::clone(self), ticket, live: true }
    }

    /// Wait for this ticket's turn. `None` when `cancel` was set while waiting (the ticket is removed and the call must not run).
    fn wait_turn(self: &Arc<Gate>, ticket: u64, cancel: &AtomicBool) -> Option<Turn> {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if cancel.load(Ordering::SeqCst) {
                st.queue.retain(|t| *t != ticket);
                drop(st);
                self.turn.notify_all();
                return None;
            }
            if !st.busy && st.queue.front() == Some(&ticket) {
                st.queue.pop_front();
                st.busy = true;
                return Some(Turn { gate: Arc::clone(self) });
            }
            // a bounded wait: the cancel flag is a plain atomic the reader sets and nothing notifies this condvar for
            let (guard, _) = self.turn.wait_timeout(st, Duration::from_millis(20)).unwrap_or_else(PoisonError::into_inner);
            st = guard;
        }
    }

    /// Is a call running or waiting on this gate?
    fn idle(&self) -> bool {
        let st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        !st.busy && st.queue.is_empty()
    }
}

/// A place in a session's queue, taken when the call arrived. Used by [`Reserved::enter`]; dropped unused, it leaves the queue.
pub struct Reserved {
    gate: Arc<Gate>,
    ticket: u64,
    live: bool,
}

impl Reserved {
    /// Wait for the turn (`None` when cancelled first).
    pub fn enter(mut self, cancel: &AtomicBool) -> Option<Turn> {
        self.live = false;
        self.gate.wait_turn(self.ticket, cancel)
    }
}

impl Drop for Reserved {
    fn drop(&mut self) {
        if self.live {
            let mut st = self.gate.state.lock().unwrap_or_else(PoisonError::into_inner);
            st.queue.retain(|t| *t != self.ticket);
            drop(st);
            self.gate.turn.notify_all();
        }
    }
}

/// The gates of the sessions this server has seen, made on first use and dropped when idle.
#[derive(Default)]
pub struct Gates {
    map: Mutex<HashMap<String, Arc<Gate>>>,
}

impl Gates {
    /// Take a place in the queue of `key`, in arrival order.
    pub fn reserve(&self, key: &str) -> Reserved {
        let gate = {
            let mut map = self.map.lock().unwrap_or_else(PoisonError::into_inner);
            // a bounded table: an id nobody holds any more is dropped when no call waits on it
            if map.len() > 256 {
                map.retain(|_, g| !g.idle());
            }
            Arc::clone(map.entry(key.to_string()).or_default())
        };
        gate.reserve()
    }

    /// Reserve and wait in one step (for a caller that is already on the call's own thread).
    pub fn enter(&self, key: &str, cancel: &AtomicBool) -> Option<Turn> {
        self.reserve(key).enter(cancel)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::thread;

    #[test]
    fn calls_on_one_key_run_one_at_a_time_in_arrival_order_and_other_keys_do_not_wait() {
        let gates = Gates::default();
        let order = Mutex::new(Vec::new());
        let running = AtomicUsize::new(0);
        let cancel = AtomicBool::new(false);
        thread::scope(|s| {
            let first = gates.enter("s1", &cancel).unwrap();
            let mut waiters = Vec::new();
            for n in 0..4 {
                waiters.push(s.spawn({
                    let (gates, order, running, cancel) = (&gates, &order, &running, &cancel);
                    move || {
                        let _t = gates.enter("s1", cancel).unwrap();
                        assert_eq!(running.fetch_add(1, Ordering::SeqCst), 0, "two calls on one session at once");
                        order.lock().unwrap().push(n);
                        thread::sleep(Duration::from_millis(10));
                        running.fetch_sub(1, Ordering::SeqCst);
                    }
                }));
                thread::sleep(Duration::from_millis(30));
            }
            // another session's call is not behind the held one
            let started = std::time::Instant::now();
            drop(gates.enter("s2", &cancel).unwrap());
            assert!(started.elapsed() < Duration::from_millis(100));
            drop(first);
            for w in waiters {
                w.join().unwrap();
            }
        });
        assert_eq!(*order.lock().unwrap(), vec![0, 1, 2, 3]);
    }

    #[test]
    fn a_call_cancelled_while_it_waits_never_runs_and_does_not_block_the_next() {
        let gates = Gates::default();
        let held = gates.enter("s", &AtomicBool::new(false)).unwrap();
        let cancel = AtomicBool::new(false);
        thread::scope(|s| {
            let waiting = s.spawn(|| gates.enter("s", &cancel).is_none());
            thread::sleep(Duration::from_millis(60));
            cancel.store(true, Ordering::SeqCst);
            assert!(waiting.join().unwrap(), "the cancelled ticket left the queue");
        });
        drop(held);
        assert!(gates.enter("s", &AtomicBool::new(false)).is_some(), "the gate is free for the next call");
    }
}
