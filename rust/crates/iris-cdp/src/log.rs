//! The ordered log: every message the reader task takes off the pipe, stamped with a sequence number in the order it arrived
//! (SPEC C-7). One reader means ONE total order of CDP messages, which is what the frozen Python's "no reader thread" rule
//! protected: a response and the events around it are comparable by `seq`, and `Page.navigate`'s answer is provably before its own
//! `frameNavigated` (T-03) because the log says so, not because anybody timed it.
//!
//! The log is bounded (entries and bytes). When it evicts, the eviction is COUNTED and a reader that comes back for what was
//! evicted is told how many entries it missed ([`Read::missed`]): never silently dropped (`Browser._buffer_event`'s discipline in
//! the Python, 4000 entries). A response's payload is NOT held here (a flood of events must not evict an answer a caller is about
//! to read): only its place in the order is.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Instant;

use crate::codec::Value;

/// How many entries the log keeps, and the most bytes (as received) they may add up to.
pub const MAX_ENTRIES: usize = 4000;
pub const MAX_BYTES: usize = 128 << 20;

/// A CDP event: a message with no `id`.
#[derive(Clone, Debug, PartialEq)]
pub struct EventData {
    pub method: String,
    /// The flattened session the event came from (`sessionId` of the message), or `None` for a browser-level one.
    pub session: Option<String>,
    pub params: Value,
}

#[derive(Clone, Debug)]
pub enum Entry {
    Event(Arc<EventData>),
    /// A response arrived, in this place in the order. Its payload went to the caller waiting for `id`.
    Response { id: u64, ok: bool },
    /// A message that was not JSON, or not an object with an `id` or a `method`.
    Malformed { bytes: usize },
    /// The reader stopped: the pipe closed, or the stream was refused.
    Closed(String),
}

#[derive(Clone, Debug)]
pub struct Stamped {
    pub seq: u64,
    pub at: Instant,
    pub size: usize,
    pub entry: Entry,
}

impl Stamped {
    #[must_use]
    pub fn event(&self) -> Option<&EventData> {
        match &self.entry {
            Entry::Event(e) => Some(e),
            _ => None,
        }
    }
}

/// Where a consumer has read to: the next sequence number it wants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cursor(pub u64);

/// What a read of the log found.
#[derive(Clone, Debug)]
pub struct Read {
    pub entries: Vec<Stamped>,
    pub next: Cursor,
    /// Entries between the cursor and the oldest one still held: evicted before this reader came for them.
    pub missed: u64,
}

#[derive(Debug)]
pub struct Log {
    entries: VecDeque<Stamped>,
    next_seq: u64,
    bytes: usize,
    dropped: u64,
    max_entries: usize,
    max_bytes: usize,
}

impl Default for Log {
    fn default() -> Log {
        Log::with_caps(MAX_ENTRIES, MAX_BYTES)
    }
}

impl Log {
    #[must_use]
    pub fn with_caps(max_entries: usize, max_bytes: usize) -> Log {
        Log { entries: VecDeque::new(), next_seq: 1, bytes: 0, dropped: 0, max_entries, max_bytes }
    }

    /// Stamp and append. Returns the sequence number given.
    pub fn push(&mut self, at: Instant, size: usize, entry: Entry) -> u64 {
        let seq = self.next_seq;
        self.next_seq += 1;
        self.bytes += size;
        self.entries.push_back(Stamped { seq, at, size, entry });
        while self.entries.len() > self.max_entries || (self.bytes > self.max_bytes && self.entries.len() > 1) {
            if let Some(old) = self.entries.pop_front() {
                self.bytes -= old.size;
                self.dropped += 1;
            }
        }
        seq
    }

    /// The cursor at the end: a read from it sees only what arrives after.
    #[must_use]
    pub fn end(&self) -> Cursor {
        Cursor(self.next_seq)
    }

    /// Entries evicted since the start, ever.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Everything at or after `from`, in order.
    #[must_use]
    pub fn since(&self, from: Cursor) -> Read {
        let first = self.entries.front().map_or(self.next_seq, |e| e.seq);
        let missed = first.saturating_sub(from.0);
        let entries: Vec<Stamped> = self.entries.iter().filter(|e| e.seq >= from.0).cloned().collect();
        Read { entries, next: self.end(), missed }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(n: u64) -> Entry {
        Entry::Event(Arc::new(EventData { method: format!("T.e{n}"), session: None, params: Value::Null }))
    }

    #[test]
    fn sequence_numbers_are_one_total_order_and_a_cursor_reads_what_came_after() {
        let mut log = Log::default();
        let now = Instant::now();
        let a = log.push(now, 10, ev(1));
        let b = log.push(now, 10, Entry::Response { id: 4, ok: true });
        let c = log.push(now, 10, ev(2));
        assert_eq!((a, b, c), (1, 2, 3));
        let r = log.since(Cursor(2));
        assert_eq!(r.entries.iter().map(|e| e.seq).collect::<Vec<_>>(), vec![2, 3]);
        assert_eq!(r.next, Cursor(4));
        assert_eq!(r.missed, 0);
        assert!(log.since(r.next).entries.is_empty());
    }

    #[test]
    fn eviction_is_counted_and_a_late_reader_is_told_what_it_missed() {
        let mut log = Log::with_caps(3, usize::MAX);
        let now = Instant::now();
        for n in 1..=5 {
            log.push(now, 1, ev(n));
        }
        assert_eq!((log.len(), log.dropped()), (3, 2));
        let r = log.since(Cursor(1));
        assert_eq!(r.missed, 2);
        assert_eq!(r.entries.first().unwrap().seq, 3);
    }

    #[test]
    fn the_byte_cap_evicts_the_oldest_and_keeps_the_newest() {
        let mut log = Log::with_caps(100, 25);
        let now = Instant::now();
        for n in 1..=4 {
            log.push(now, 10, ev(n));
        }
        assert_eq!(log.dropped(), 2);
        assert_eq!(log.since(Cursor(1)).entries.last().unwrap().seq, 4);
    }
}
