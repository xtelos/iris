//! The actor's shared core: the writer, the state the reader task owns the writing of, and the reader task itself (SPEC C-7).
//!
//! **One reader per browser.** It is the only thing that ever reads the pipe. Every message it takes off is parsed, stamped with a
//! sequence number and appended to the ordered log ([`crate::log`]) under one lock, and a caller waiting for a reply sleeps on a
//! condition variable that the reader signals. No caller reads the pipe, so no caller can swallow a message another needs, which
//! is the defect the Python's `call()`-blocks-in-`_recv` design had to work around with `send_no_wait` and `pump` (browser-cdp#7).
//!
//! **What the reader does itself, before any caller could ask (the event path).** These are the things whose absence is a false
//! green or a hang, so they cannot depend on a caller being in a wait:
//!
//! * `Page.screencastFrame` is acknowledged AT ONCE (T-06). `screencastFrameAck` is Chrome's flow control: stop acking and Chrome
//!   sends three frames and goes silent while staying perfectly responsive, which reads as a page that changed briefly and held still.
//! * `Page.javascriptDialogOpening` is answered at once, per the session's [`DialogPolicy`] (T-09). While a dialog is open every
//!   page-level call hangs to its cap and only `Page.handleJavaScriptDialog` answers, so the answer cannot wait for a caller, who
//!   is the very thing that is stuck.
//! * navigation lifecycle (`frameStartedNavigating`, `frameNavigated`, `frameStoppedLoading`) is tracked, so "did this navigation
//!   commit a document" is a question about the loader's life in the log and never about the moment of the response (T-03).
//! * isolated-world contexts (`executionContextCreated`, `Cleared`, `Destroyed`) are tracked (I-7).
//!
//! **Every await has a deadline**, the reader's own writes included: its acknowledgements go out through the same bounded writer.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use iris_verdict::text;

use crate::codec::{self, Value};
use crate::deadline::Deadline;
use crate::error::CdpError;
use crate::log::{Entry, EventData, Log};

/// What the reader does when a JavaScript dialog opens (SPEC T-09; `Browser(dialogs=...)` in the Python).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DialogPolicy {
    /// Answer every dialog at once: `accept: false`, except a `beforeunload`, which is ACCEPTED whoever raised it (the frozen `Browser._note_dialog`: `accept = kind == "beforeunload" and
    /// (dialog_mode == "dismiss" or own_navigation)`). A dismissed one cancels the navigation and leaves `ERR_ABORTED` (T-11 measured that on iris's own), and a one-shot, a take and a
    /// rehearsal leave a page by their own act as often as by iris's: the page's own `beforeunload` is accepted too, so the click that navigates the page navigates it.
    Dismiss,
    /// A `confirm` or `prompt` is somebody's "delete everything?": never answered. It is recorded as pending, a page-level call
    /// then fails [`CdpError::DialogOpen`] at once and never waits out its deadline. `alert` is dismissed; a `beforeunload` is accepted only on a navigation iris itself started
    /// and DISMISSED when the page raised it (a held session does not choose "leave" for the caller; the act that triggered it reads `unverified:dialog`).
    Hold,
}

/// A dialog the session holds and has not answered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingDialog {
    pub seq: u64,
    pub session: Option<String>,
    pub kind: String,
    /// The PAGE's text, escaped and cut at 200 characters (`text::printable`).
    pub message: String,
}

/// One dialog the page raised, as the log of them (newest 50) records it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DialogRecord {
    pub seq: u64,
    pub kind: String,
    pub message: String,
    pub url: String,
    /// `Some(accept)` when the reader answered it, `None` when it is held.
    pub answered: Option<bool>,
    pub own_navigation: bool,
    /// When the dialog opened, in whole milliseconds since the epoch (the Python's `at` is `round(time.time(), 3)`).
    pub at_ms: u64,
}

/// How a navigation's loader has fared, as the lifecycle events say.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Loader {
    pub committed: bool,
    pub stopped: bool,
}

pub(crate) struct Reply {
    pub result: Result<Value, ReplyError>,
}

pub(crate) enum ReplyError {
    /// Chrome's error object: `(code, message)`.
    Remote(i64, String),
    /// The reply arrived and could not be parsed.
    Unreadable(String),
}

pub(crate) type Fence = Box<dyn FnOnce() + Send>;
/// The most fenced commands left unanswered; past it the oldest is forgotten (its action never runs, which leaves a shield up).
const FENCES_MAX: usize = 16;

#[derive(Default)]
pub(crate) struct State {
    pub log: Log,
    pub responses: HashMap<u64, Reply>,
    /// Ids whose reply nobody will read (fire-and-forget sends, and calls that timed out): the reply is dropped on arrival.
    pub ignored: HashSet<u64>,
    pub closed: Option<String>,
    pub malformed: u64,
    pub frames_received: u64,
    pub ack_failures: u64,
    pub dialog_total: u64,
    /// The values typed into credential fields on this browser ([`crate::Browser::set_page_secrets`]): a dialog message is recorded without them. Never printed.
    pub page_secrets: Vec<String>,
    pub dialog_log: VecDeque<DialogRecord>,
    pub pending_dialog: Option<PendingDialog>,
    pub ignored_errors: Vec<String>,
    pub loaders: HashMap<String, Loader>,
    /// `Browser._pending_nav`: the id of the raw `Page.navigate` [`crate::Browser::begin_navigation`] sent without waiting. Its reply is kept in `responses` (it is
    /// never in `ignored`) for [`crate::Browser::navigation_outcome`] to read.
    pub pending_nav: Option<u64>,
    /// Commands whose reply the reader must ACT on, in the order it reads the pipe (`(id, action)`): see [`crate::Browser::restart_handle`]. Bounded by [`FENCES_MAX`].
    pub fences: Vec<(u64, Fence)>,
    pub frame_loader: HashMap<String, String>,
    /// `(session, frame id)` to the context id of iris's isolated world there.
    pub worlds: HashMap<(String, String), i64>,
    /// The active capture's own buffer (screencast.rs), fed here so no event flood can evict its frames.
    pub capture: Option<crate::screencast::CaptureBuf>,
    /// Per session: the id of the `Page.stopScreencast` a finished capture sent and whose reply has not come. While one is out, an
    /// EARLIER stream may still deliver frames, so a new capture cannot assume a frame it sees is its own.
    pub pending_stop: HashMap<String, u64>,
    /// `Browser._events` of the frozen Python: the FIRST [`log::MAX_ENTRIES`] events since the last clear (`Target.*` never: the popup tracker's, not
    /// evidence), and the overflow COUNTED. The verdict reads this, not the ring: a flood past the cap loses its NEWEST events in the Python, and a ring
    /// loses its oldest, which is a different evidence set (and a different `dropped`).
    pub evidence: Option<Evidence>,
    /// `Browser._network_borrowed`: a wait switched the Network domain on for itself, so the `Network.*` events it causes are NOT evidence (`_borrowed_network_event`).
    pub network_borrowed: bool,
    /// `Browser.network_armed` (`note_network_on`): `netwatch.arm` turned the Network domain on for the run's OWN evidence. Only then does a load timeout name the requests still in flight
    /// (`Browser._stall_note`): a domain switched on for another reason (the sandbox pin's certificate read) leaves the Python's reason bare.
    pub network_noted: bool,
    /// Per session: the top frame the browser last named (`Browser._top_frame`): learnt from the first `Page.getFrameTree`, replaced by every
    /// top-frame `Page.frameNavigated`, forgotten when the page iris drives is replaced. The frozen Python asks the tree ONCE and reads this after.
    pub top_frames: HashMap<String, String>,
    /// `popups.Tracker` (P8-37): the pages this browser has opened, fed by the `Target.*` events on the event path.
    pub popups: crate::popups::Tracker,
    /// `downloads.Tracker` (P8-37): off until a session opted into saving (`Browser::allow_downloads`).
    pub downloads: crate::downloads::Tracker,
    /// The tab watchers (`Browser.tab_watch`): the WATCHER sessions of iris's own, session id to the target each watches. An event of one is a background tab's, never the page's:
    /// the page-dialog arm and the evidence buffer skip them.
    pub tab_watch: HashMap<String, String>,
    /// `Browser.tab_watching`: browser-level auto-attach is on (only while a step reads the pipe).
    pub tab_watching: bool,
    /// `Browser._paused`: popups caught by auto-attach and not resumed yet (target id, the auto session), oldest first.
    pub paused: Vec<(String, String)>,
    /// `Browser._attach_pending`: the id of an `attachToTarget` iris sent for a paused popup, to the `(auto session, target)` it waits on.
    pub attach_pending: HashMap<u64, (String, String)>,
    /// `Browser._close_deferred`: closes held back while their popup may be paused: target id, when asked, when resumed.
    pub close_deferred: Vec<(String, Instant, Option<Instant>)>,
    /// `Browser._dead_sessions`: sessions `switch_target` let go of. Their in-flight events are the old tab's, never read as the new page's.
    pub dead_sessions: VecDeque<String>,
    /// The take's relay (P8-44 stage 4): handed every `Page.screencastFrame` the reader sees, AFTER the frame was acked and the lock let go (see [`crate::FrameSink`]).
    pub frame_sink: Option<Arc<dyn crate::FrameSink>>,
    /// A live take's observers (P8-46): top-frame commits, tab switches, the verbs' gate readings. Each is `None` unless a take installed it.
    pub nav_watch: Option<Arc<dyn crate::NavWatch>>,
    pub switch_watch: Option<Arc<dyn crate::SwitchWatch>>,
    pub gate_watch: Option<Arc<dyn crate::GateWatch>>,
    /// `Browser._nav_kinds`: HOW each document was reached, by loader id (`Page.frameStartedNavigating.navigationType`, and `type:<restored>` for a back/forward cache restore), the latest
    /// word winning, at most [`NAV_KINDS_MAX`]. Noted only while a nav watch is installed.
    pub nav_kinds: VecDeque<(String, String)>,
}

/// `len(self._nav_kinds) > 256`.
pub(crate) const NAV_KINDS_MAX: usize = 256;

impl State {
    /// `text` the page wrote, without the typed values (`withhold::scrub_page`).
    pub(crate) fn page_text(&self, text: &str) -> String {
        let held: Vec<&str> = self.page_secrets.iter().map(String::as_str).collect();
        if held.is_empty() { text.to_string() } else { iris_verdict::withhold::scrub_page(text, &held) }
    }

    /// `_note_nav_kind`: the LATEST word wins (a back/forward cache restore may reuse a loader id).
    pub(crate) fn note_nav_kind(&mut self, loader: &str, kind: &str) {
        if loader.is_empty() || kind.is_empty() {
            return;
        }
        self.nav_kinds.retain(|(l, _)| l != loader);
        self.nav_kinds.push_back((loader.to_string(), kind.chars().take(64).collect()));
        while self.nav_kinds.len() > NAV_KINDS_MAX {
            self.nav_kinds.pop_front();
        }
    }
}

/// The evidence buffer ([`State::evidence`]).
#[derive(Default)]
pub(crate) struct Evidence {
    pub events: Vec<Arc<EventData>>,
    pub dropped: u64,
}

/// A message the READER wants sent (a frame ack, a dialog answer): small, complete, and queued, never written inline.
struct Control {
    /// The message and its terminating NUL. Always at most `PIPE_BUF` bytes, so one `write` to the pipe is all or nothing.
    bytes: Vec<u8>,
    ack: bool,
}

/// What a pipe write is atomic up to (POSIX `PIPE_BUF`, 4096 on Linux): a control message is kept under it.
const PIPE_BUF: usize = 4096;

/// The writing half. ONE message is on the pipe at a time (two callers' bytes must not interleave), so there is a gate, and:
///
/// * **Acquiring the gate is bounded by the caller's own deadline.** A second caller behind a blocked write gets a named
///   `Timeout` ("the pipe writer is busy") inside ITS deadline, never the holder's (measured by the P8-19 review: 3.90 s for a
///   300 ms deadline when the holder was a 4 MiB write to a browser that was not reading).
/// * **The reader never writes inline and never waits.** A frame ack or a dialog answer is QUEUED ([`Writer::queue_control`]); the
///   reader then tries the gate without waiting and, if somebody holds it, goes straight back to reading. Whoever holds the gate
///   flushes the queue before its own message and again after it, and the reader retries every 10 ms while the queue is not empty.
///   Why not a priority path: the pipe is one byte stream, and a message half written cannot be passed, so the most an ack can
///   ever do is wait for the ONE message in flight. What it must not do is stop the reader, because a reader blocked on a write
///   is not draining Chrome's output, and a Chrome that cannot write stops reading: a deadlock of the two ends. A control message
///   is under `PIPE_BUF`, so on the non-blocking pipe it is written whole or not at all and a flush never tears a stream.
/// * The caller's write is non-blocking and polled for room in slices of at most 50 ms (so `close` and a deadline are seen).
pub(crate) struct Writer {
    busy: Mutex<bool>,
    freed: Condvar,
    fd: Mutex<Option<OwnedFd>>,
    closing: AtomicBool,
    poisoned: AtomicBool,
    trace: Option<Mutex<Vec<String>>>,
    outbox: Mutex<VecDeque<Control>>,
    acked: AtomicU64,
    control_dropped: AtomicU64,
}

/// Holding the gate: the right to put bytes on the pipe. Released on drop.
struct Gate<'a>(&'a Writer);

impl Drop for Gate<'_> {
    fn drop(&mut self) {
        *self.0.busy.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = false;
        self.0.freed.notify_one();
    }
}

fn lock_ok<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Writer {
    pub(crate) fn new(fd: OwnedFd, trace: bool) -> Writer {
        Writer {
            busy: Mutex::new(false),
            freed: Condvar::new(),
            fd: Mutex::new(Some(fd)),
            closing: AtomicBool::new(false),
            poisoned: AtomicBool::new(false),
            trace: trace.then(|| Mutex::new(Vec::new())),
            outbox: Mutex::new(VecDeque::new()),
            acked: AtomicU64::new(0),
            control_dropped: AtomicU64::new(0),
        }
    }

    /// Close our end. A holder of the gate sees `closing` within one poll slice.
    pub(crate) fn close(&self) {
        self.closing.store(true, Ordering::SeqCst);
        *lock_ok(&self.fd) = None;
        self.freed.notify_all();
    }

    pub(crate) fn sent(&self) -> Vec<String> {
        self.trace.as_ref().map(|t| lock_ok(t).clone()).unwrap_or_default()
    }

    /// Frame acks actually written to the pipe.
    pub(crate) fn acked(&self) -> u64 {
        self.acked.load(Ordering::SeqCst)
    }

    /// Control messages dropped because the stream was closed or torn before they could be written.
    pub(crate) fn control_dropped(&self) -> u64 {
        self.control_dropped.load(Ordering::SeqCst)
    }

    /// Is the gate held right now (a write in flight)? Read only: it takes no gate and waits for none. For a test that must start
    /// behind a write it knows is blocked, so it waits for this instead of a sleep that a slow encode of the message can outrun.
    pub(crate) fn held(&self) -> bool {
        *lock_ok(&self.busy)
    }

    pub(crate) fn has_pending_control(&self) -> bool {
        !lock_ok(&self.outbox).is_empty()
    }

    fn acquire(&self, what: &str, deadline: Deadline) -> Result<Gate<'_>, CdpError> {
        let started = Instant::now();
        let mut busy = lock_ok(&self.busy);
        loop {
            if !*busy {
                *busy = true;
                return Ok(Gate(self));
            }
            let left = deadline.remaining();
            if left.is_zero() {
                return Err(CdpError::Timeout { what: format!("the pipe writer to be free for {what} (another message is still being written)"), waited: started.elapsed(), malformed: 0, missed: 0 });
            }
            busy = self.freed.wait_timeout(busy, left).unwrap_or_else(std::sync::PoisonError::into_inner).0;
        }
    }

    fn trace_push(&self, bytes: &[u8]) {
        if let Some(t) = &self.trace {
            lock_ok(t).push(String::from_utf8_lossy(bytes.strip_suffix(&[0]).unwrap_or(bytes)).into_owned());
        }
    }

    /// Queue a control message and try to flush it now without waiting.
    pub(crate) fn queue_control(&self, json: &[u8], ack: bool) {
        let mut bytes = Vec::with_capacity(json.len() + 1);
        bytes.extend_from_slice(json);
        bytes.push(0);
        if bytes.len() > PIPE_BUF {
            self.control_dropped.fetch_add(1, Ordering::SeqCst);
            return;
        }
        lock_ok(&self.outbox).push_back(Control { bytes, ack });
        self.try_flush();
    }

    /// Flush the queue if the gate is free right now. Never waits.
    pub(crate) fn try_flush(&self) {
        if !self.has_pending_control() {
            return;
        }
        {
            let mut busy = lock_ok(&self.busy);
            if *busy {
                return;
            }
            *busy = true;
        }
        let gate = Gate(self);
        let fd = lock_ok(&self.fd);
        self.drain(fd.as_ref());
        drop(fd);
        drop(gate);
    }

    /// Write queued control messages while the pipe has room, whole ones only. Holder of the gate only.
    fn drain(&self, fd: Option<&OwnedFd>) {
        let mut q = lock_ok(&self.outbox);
        while let Some(front) = q.front() {
            let Some(fd) = fd.filter(|_| !self.poisoned.load(Ordering::SeqCst)) else {
                self.control_dropped.fetch_add(q.len() as u64, Ordering::SeqCst);
                q.clear();
                return;
            };
            // SAFETY: `fd` is open (the caller holds the fd lock) and the slice is in bounds.
            let n = unsafe { libc::write(fd.as_raw_fd(), front.bytes.as_ptr().cast(), front.bytes.len()) };
            if n == front.bytes.len() as isize {
                self.trace_push(&front.bytes);
                if front.ack {
                    self.acked.fetch_add(1, Ordering::SeqCst);
                }
                q.pop_front();
                continue;
            }
            let err = io::Error::last_os_error().raw_os_error();
            if n < 0 && matches!(err, Some(libc::EAGAIN | libc::EINTR)) {
                return; // no room now: the next holder of the gate, or the reader's retry, writes it
            }
            // closed, or (impossible under PIPE_BUF) a short write: the control messages cannot be sent, said by the counter
            self.control_dropped.fetch_add(q.len() as u64, Ordering::SeqCst);
            q.clear();
            return;
        }
    }

    /// Write `json` and its terminating NUL as one unit, waiting for the gate and for room no longer than `deadline`.
    pub(crate) fn send(&self, json: &[u8], deadline: Deadline) -> Result<(), CdpError> {
        let _gate = self.acquire("this message", deadline)?;
        let guard = lock_ok(&self.fd);
        let Some(fd) = guard.as_ref() else { return Err(CdpError::Closed("the pipe to the browser was closed on this side".into())) };
        if self.poisoned.load(Ordering::SeqCst) {
            return Err(CdpError::WriteFailed("an earlier write stopped part way, so the stream is torn".into()));
        }
        self.drain(Some(fd)); // the reader's messages go first, between whole messages
        let mut buf = Vec::with_capacity(json.len() + 1);
        buf.extend_from_slice(json);
        buf.push(0);
        let result = self.write_all(fd, &buf, deadline);
        if result.is_ok() {
            self.trace_push(&buf);
        }
        self.drain(Some(fd));
        result
    }

    fn write_all(&self, fd: &OwnedFd, buf: &[u8], deadline: Deadline) -> Result<(), CdpError> {
        let started = Instant::now();
        let mut off = 0;
        while off < buf.len() {
            if self.closing.load(Ordering::SeqCst) {
                if off > 0 {
                    self.poisoned.store(true, Ordering::SeqCst);
                }
                return Err(CdpError::Closed("the pipe to the browser was closed on this side".into()));
            }
            // SAFETY: `fd` is open (the caller holds the fd lock) and the slice is in bounds.
            let n = unsafe { libc::write(fd.as_raw_fd(), buf[off..].as_ptr().cast(), buf.len() - off) };
            if n >= 0 {
                off += n as usize;
                continue;
            }
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => {}
                Some(libc::EAGAIN) => {
                    let left = deadline.remaining();
                    if left.is_zero() {
                        if off > 0 {
                            self.poisoned.store(true, Ordering::SeqCst);
                        }
                        return Err(CdpError::Timeout { what: "room in the pipe to the browser (it is not reading)".into(), waited: started.elapsed(), malformed: 0, missed: 0 });
                    }
                    let slice = left.min(Duration::from_millis(50)).as_millis().max(1) as i32;
                    let mut p = libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLOUT, revents: 0 };
                    // SAFETY: one valid `pollfd`.
                    unsafe { libc::poll(&raw mut p, 1, slice) };
                }
                Some(libc::EPIPE) => {
                    // the browser is gone: every later write meets the same EPIPE and says `Closed` again (not a torn stream)
                    return Err(CdpError::Closed("the browser's end of the pipe is gone (it exited)".into()));
                }
                _ => {
                    if off > 0 {
                        self.poisoned.store(true, Ordering::SeqCst);
                    }
                    return Err(CdpError::WriteFailed(err.to_string()));
                }
            }
        }
        Ok(())
    }
}

pub(crate) struct Shared {
    pub state: Mutex<State>,
    pub cv: Condvar,
    pub writer: Writer,
    pub next_id: AtomicU64,
    pub stop: AtomicBool,
    pub policy: DialogPolicy,
    /// Navigations iris itself started and has not finished (what makes a `beforeunload` iris's own).
    pub nav_depth: AtomicUsize,
}

/// The most of one message the reader will buffer before it calls the stream refused.
pub const MAX_MESSAGE: usize = 256 << 20;

impl Shared {
    pub(crate) fn new(writer: Writer, policy: DialogPolicy) -> Shared {
        Shared { state: Mutex::new(State::default()), cv: Condvar::new(), writer, next_id: AtomicU64::new(1), stop: AtomicBool::new(false), policy, nav_depth: AtomicUsize::new(0) }
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Send a message nobody awaits a reply to. Its reply, whenever it comes, is dropped.
    pub(crate) fn send_ignored(&self, session: Option<&str>, method: &str, params: Value, deadline: Deadline) -> Result<u64, CdpError> {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        self.lock().ignored.insert(id);
        let bytes = encode_message(id, session, method, params)?;
        match self.writer.send(&bytes, deadline) {
            Ok(()) => Ok(id),
            Err(e) => {
                self.lock().ignored.remove(&id);
                Err(e)
            }
        }
    }

    /// QUEUE a message from the reader (a frame ack, a dialog answer): the reader never writes inline and never waits for the pipe.
    pub(crate) fn queue_control(&self, session: Option<&str>, method: &str, params: Value, ack: bool) {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let Ok(bytes) = encode_message(id, session, method, params) else { return };
        self.lock().ignored.insert(id);
        self.writer.queue_control(&bytes, ack);
    }

    /// [`Shared::queue_control`] for a message whose reply the reader must act on: `fence` runs on the reader's thread when it reads that reply, so after every message Chrome wrote before it.
    /// Recorded BEFORE the write (the reply could otherwise beat the record). False when the message could not be encoded.
    pub(crate) fn queue_fenced(&self, session: Option<&str>, method: &str, params: Value, fence: Fence) -> bool {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let Ok(bytes) = encode_message(id, session, method, params) else { return false };
        {
            let mut st = self.lock();
            st.fences.push((id, fence));
            if st.fences.len() > FENCES_MAX {
                drop(st.fences.remove(0));
            }
        }
        self.writer.queue_control(&bytes, false);
        true
    }

    /// [`Shared::queue_control`] for a message whose reply the READER reads (`attach_pending`): its id is not an ignored one, and is returned.
    pub(crate) fn queue_control_tracked(&self, session: Option<&str>, method: &str, params: Value) -> Option<u64> {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let bytes = encode_message(id, session, method, params).ok()?;
        self.writer.queue_control(&bytes, false);
        Some(id)
    }

    /// Send a capture's `Page.stopScreencast`, recording its id in `pending_stop` BEFORE the write (its reply could otherwise beat the
    /// record and leave the entry for ever).
    pub(crate) fn send_stop_tracked(&self, session: &str, deadline: Deadline) -> Result<(), CdpError> {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        {
            let mut st = self.lock();
            st.ignored.insert(id);
            st.pending_stop.insert(session.to_string(), id);
        }
        let bytes = encode_message(id, Some(session), "Page.stopScreencast", codec::dict(vec![]))?;
        self.writer.send(&bytes, deadline).inspect_err(|_| {
            let mut st = self.lock();
            st.ignored.remove(&id);
            st.pending_stop.retain(|_, v| *v != id);
        })
    }

    fn close_stream(&self, why: &str) {
        let mut st = self.lock();
        if st.closed.is_none() {
            st.closed = Some(why.to_string());
            st.log.push(Instant::now(), 0, Entry::Closed(why.to_string()));
        }
        drop(st);
        self.cv.notify_all();
    }
}

pub(crate) fn encode_message(id: u64, session: Option<&str>, method: &str, params: Value) -> Result<Vec<u8>, CdpError> {
    let mut pairs = vec![("id", Value::Int(i64::try_from(id).unwrap_or(i64::MAX))), ("method", Value::Str(method.to_string())), ("params", params)];
    if let Some(s) = session {
        pairs.push(("sessionId", Value::Str(s.to_string())));
    }
    Ok(codec::to_bytes(&codec::dict(pairs))?)
}

/// Bytes read off the pipe and not yet a whole message. The scan for the NUL resumes where the last one stopped, so a 40 MB answer
/// arriving in 64 KB chunks is scanned once, not once per chunk.
#[derive(Default)]
struct Inbox {
    buf: Vec<u8>,
    scanned: usize,
}

impl Inbox {
    fn feed(&mut self, chunk: &[u8]) {
        self.buf.extend_from_slice(chunk);
    }

    fn next(&mut self) -> Option<Vec<u8>> {
        let at = self.buf[self.scanned..].iter().position(|b| *b == 0).map(|i| i + self.scanned);
        match at {
            Some(i) => {
                let rest = self.buf.split_off(i + 1);
                let mut msg = std::mem::replace(&mut self.buf, rest);
                msg.pop();
                self.scanned = 0;
                Some(msg)
            }
            None => {
                self.scanned = self.buf.len();
                None
            }
        }
    }
}

/// The reader task. Ends on EOF, on a stream it refuses, or when `stop` is set (it polls every 100 ms, so a stop is never lost to a
/// quiet pipe).
pub(crate) fn reader_main(shared: Arc<Shared>, fd: OwnedFd) {
    let mut inbox = Inbox::default();
    let mut chunk = vec![0u8; 64 << 10];
    loop {
        if shared.stop.load(Ordering::SeqCst) {
            shared.close_stream("the reader was stopped");
            return;
        }
        let mut p = libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: one valid `pollfd`.
        shared.writer.try_flush();
        let deferred = crate::watch::tick(&shared);
        let tick = if shared.writer.has_pending_control() || deferred { 10 } else { 100 };
        let r = unsafe { libc::poll(&raw mut p, 1, tick) };
        if r == 0 {
            continue;
        }
        if r < 0 {
            if io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            shared.close_stream(&format!("poll on the pipe failed: {}", io::Error::last_os_error()));
            return;
        }
        // SAFETY: `fd` is open and `chunk` is a valid writable buffer of its length.
        let n = unsafe { libc::read(fd.as_raw_fd(), chunk.as_mut_ptr().cast(), chunk.len()) };
        if n == 0 {
            shared.close_stream("browser closed the pipe");
            return;
        }
        if n < 0 {
            match io::Error::last_os_error().raw_os_error() {
                Some(libc::EINTR | libc::EAGAIN) => continue,
                _ => {
                    shared.close_stream(&format!("read from the pipe failed: {}", io::Error::last_os_error()));
                    return;
                }
            }
        }
        inbox.feed(&chunk[..n as usize]);
        while let Some(msg) = inbox.next() {
            handle(&shared, &msg);
        }
        if inbox.buf.len() > MAX_MESSAGE {
            shared.close_stream("a message grew past the size the reader will hold, so the stream is refused");
            return;
        }
    }
}

/// The `id` of a message that starts `{"id":<digits>,` (how Chrome writes a reply), without parsing the rest.
fn peek_id(bytes: &[u8]) -> Option<u64> {
    let rest = bytes.strip_prefix(b"{\"id\":")?;
    let end = rest.iter().position(|b| !b.is_ascii_digit())?;
    if end == 0 || end > 18 || !matches!(rest[end], b',' | b'}') {
        return None;
    }
    std::str::from_utf8(&rest[..end]).ok()?.parse().ok()
}

fn str_of<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

/// A write the reader decided on while it held the lock, made after it let go.
pub(crate) struct Outgoing {
    pub session: Option<String>,
    pub method: &'static str,
    pub params: Value,
    pub ack: bool,
    /// An `attachToTarget` iris sent for a paused popup: its reply is read by the reader (`attach_pending`), so it is not an ignored one.
    pub track: Option<(String, String)>,
}

impl Outgoing {
    pub(crate) fn new(session: Option<&str>, method: &'static str, params: Value) -> Outgoing {
        Outgoing { session: session.map(str::to_string), method, params, ack: false, track: None }
    }
}

fn handle(shared: &Shared, bytes: &[u8]) {
    let now = Instant::now();
    let mut msg = match iris_state::json::loads_standin(bytes) {
        Ok(m) => m,
        Err(why) => {
            let mut st = shared.lock();
            st.malformed += 1;
            st.log.push(now, bytes.len(), Entry::Malformed { bytes: bytes.len() });
            // A reply that cannot be read is still the reply to ONE call, and Chrome writes `{"id":N,` first: the waiter is told at once,
            // instead of waiting out its deadline for an answer that has already come (a DOM nested past the reader's depth limit).
            if let Some(id) = peek_id(bytes) {
                if !st.ignored.remove(&id) {
                    st.responses.insert(id, Reply { result: Err(ReplyError::Unreadable(format!("{why:?}"))) });
                }
            }
            drop(st);
            shared.cv.notify_all();
            return;
        }
    };
    if let Some(Value::Int(id)) = msg.get("id") {
        let id = u64::try_from(*id).unwrap_or(0);
        let result = match msg.get("error") {
            Some(e) => Err(ReplyError::Remote(match e.get("code") { Some(Value::Int(c)) => *c, _ => 0 }, str_of(e, "message").to_string())),
            // MOVED out of the parsed reply, never cloned: a clone keeps the whole tree alive beside its own copy (a 100k-element `DOM.getDocument` is ~26 MB on the wire)
            None => Ok(msg.remove("result").unwrap_or_else(|| codec::dict(vec![]))),
        };
        let ok = result.is_ok();
        let mut st = shared.lock();
        st.log.push(now, bytes.len(), Entry::Response { id, ok });
        // Replies come in the order Chrome's renderer ran the commands, so the reply to a capture's own start is the proof that its
        // stream, and no earlier one, is the one now delivering; and the reply to a stop is the proof that stream has ended.
        if let Some(cap) = st.capture.as_mut() {
            if cap.start_id == id && ok {
                cap.started = true;
            }
        }
        st.pending_stop.retain(|_, v| *v != id);
        if let Some(i) = st.fences.iter().position(|(fenced, _)| *fenced == id) {
            let (_, fence) = st.fences.remove(i);
            drop(st);
            fence();
            shared.cv.notify_all();
            return;
        }
        if let Some(waiting) = st.attach_pending.remove(&id) {
            // the reply to the attach a paused popup waited on: the reader enables the Page domain, resumes the popup and lets the auto session go (`_watcher_attached`)
            let mut out: Vec<Outgoing> = Vec::new();
            crate::watch::watcher_attached(&mut st, &waiting, &result, &mut out);
            drop(st);
            shared.cv.notify_all();
            send_all(shared, out);
            return;
        }
        if st.ignored.remove(&id) {
            if let Err(ReplyError::Remote(code, message)) = &result {
                if st.ignored_errors.len() < 50 {
                    st.ignored_errors.push(format!("({code}) {message}"));
                }
            }
        } else {
            st.responses.insert(id, Reply { result });
        }
        drop(st);
        shared.cv.notify_all();
        return;
    }
    // taken before `method` borrows `msg`, and moved, not cloned (a `Page.screencastFrame` carries a megabyte of base64)
    let params = msg.remove("params").unwrap_or_else(|| codec::dict(vec![]));
    let Some(method) = msg.get("method").and_then(Value::as_str) else {
        let mut st = shared.lock();
        st.malformed += 1;
        st.log.push(now, bytes.len(), Entry::Malformed { bytes: bytes.len() });
        drop(st);
        shared.cv.notify_all();
        return;
    };
    let session = msg.get("sessionId").and_then(Value::as_str).map(str::to_string);
    // the event owns the one copy of its params; the reader below reads them through it
    let event = Arc::new(EventData { method: method.to_string(), session: session.clone(), params });
    let params = &event.params;
    let mut out: Vec<Outgoing> = Vec::new();
    let mut to_sink: Option<Arc<dyn crate::FrameSink>> = None;
    let mut to_nav: Option<(Arc<dyn crate::NavWatch>, String)> = None;
    {
        let mut st = shared.lock();
        // A DETACHED SESSION'S event is the old tab's, and a WATCHER session's is a background tab's (`_deliver`): neither is the page's evidence, dialog or lifecycle.
        let foreign = session.as_deref().is_some_and(|s| st.dead_sessions.iter().any(|d| d == s));
        let watched = !foreign && session.as_deref().is_some_and(|s| st.tab_watch.contains_key(s));
        // A SCREENCAST FRAME IS NEVER EVIDENCE (P8-31, the INTENDED DIFFERENCE of `ALLOWED-DIFFERENCES.md`): it is a megabyte of base64 that would fill the
        // buffer the console and network arms read, and it would count against their cap. The Python keeps frames out of that buffer only inside its own
        // `pump`, so the frames chrome had sent before `Page.stopScreencast` was read were buffered after all (exactly 3, chrome's unacked window, on a stop
        // sent 50 ms late). Here no frame is ever buffered, on any path, trailing ones included; the capture owns the frames it keeps (`screencast`).
        if !foreign && !watched && !method.starts_with("Target.") && method != "Page.screencastFrame" && !(st.network_borrowed && method.starts_with("Network.")) {
            if let Some(ev) = st.evidence.as_mut() {
                if ev.events.len() >= crate::seam::evidence_cap() {
                    ev.dropped += 1;
                } else {
                    ev.events.push(Arc::clone(&event));
                }
            }
        }
        let seq = st.log.push(now, bytes.len(), Entry::Event(Arc::clone(&event)));
        if foreign {
            drop(st);
            shared.cv.notify_all();
            return;
        }
        if watched {
            crate::watch::watcher_event(&mut st, session.as_deref().unwrap_or_default(), method, &params, &mut out);
            drop(st);
            shared.cv.notify_all();
            send_all(shared, out);
            return;
        }
        match method {
            m if m.starts_with("Target.") => crate::watch::target_event(&mut st, m, &params, &mut out),
            "Browser.downloadWillBegin" | "Browser.downloadProgress" => {
                let mut cancels: Vec<String> = Vec::new();
                st.downloads.note(method, &params, &mut |g| cancels.push(g.to_string()));
                for g in cancels {
                    out.push(Outgoing::new(None, "Browser.cancelDownload", codec::dict(vec![("guid", Value::Str(g))])));
                }
            }
            "Page.screencastFrame" => {
                st.frames_received += 1;
                to_sink = st.frame_sink.clone();
                if st.capture.is_some() {
                    let frame = match params.get("sessionId") {
                        Some(Value::Int(n)) => Some(crate::screencast::Frame { seq, at: now, number: *n, data: str_of(&params, "data").to_string() }),
                        _ => None,
                    };
                    if let Some(cap) = st.capture.as_mut() {
                        cap.offer(session.as_deref(), frame);
                    }
                }
                if let Some(n @ Value::Int(_)) = params.get("sessionId") {
                    out.push(Outgoing { session: session.clone(), method: "Page.screencastFrameAck", params: codec::dict(vec![("sessionId", n.clone())]), ack: true, track: None });
                } else {
                    st.ack_failures += 1;
                }
            }
            "Page.javascriptDialogOpening" => {
                let kind = str_of(&params, "type").to_string();
                // `Browser._navigating()`: a `navigate` in flight, or a `begin_navigation` whose reply is not read yet (P8-44: the take's own route, and `learn`'s). Without the second
                // half a `beforeunload` raised by the take's own navigation from a live page was DISMISSED, which cancels it (`net::ERR_ABORTED`, no loader) while the take films the old page
                let begun_unanswered = st.pending_nav.is_some_and(|id| !st.responses.contains_key(&id));
                let own = shared.nav_depth.load(Ordering::SeqCst) > 0 || begun_unanswered;
                // `accept = kind == "beforeunload" and (self.dialog_mode == "dismiss" or entry["own_navigation"])`: a dismiss browser accepts EVERY `beforeunload`, a hold browser only an own one
                let answer: Option<bool> = if kind == "beforeunload" {
                    Some(own || shared.policy == DialogPolicy::Dismiss)
                } else {
                    match shared.policy {
                        DialogPolicy::Dismiss => Some(false),
                        DialogPolicy::Hold if kind == "alert" => Some(false),
                        DialogPolicy::Hold => None,
                    }
                };
                // the typed values come out of the page's words before the cut, so no cut leaves a part of one
                let message = text::printable(&st.page_text(str_of(&params, "message")), Some(200)).into_string();
                st.dialog_total += 1;
                if st.dialog_log.len() >= 50 {
                    st.dialog_log.pop_front();
                }
                // `"at": round(time.time(), 3)`: whole milliseconds since the epoch, so the record stays `Eq`; the reader divides by 1000
                let at_ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(0));
                st.dialog_log.push_back(DialogRecord { seq, kind: kind.clone(), message: message.clone(), url: text::printable(&iris_verdict::userinfo::mask_address(str_of(&params, "url")), Some(200)).into_string(), answered: answer, own_navigation: own, at_ms });
                match answer {
                    Some(accept) => out.push(Outgoing::new(session.as_deref(), "Page.handleJavaScriptDialog", codec::dict(vec![("accept", Value::Bool(accept))]))),
                    None => st.pending_dialog = Some(PendingDialog { seq, session: session.clone(), kind, message }),
                }
            }
            "Page.javascriptDialogClosed" => {
                if st.pending_dialog.as_ref().is_some_and(|d| d.session == session) {
                    st.pending_dialog = None;
                }
            }
            "Page.frameStartedNavigating" => {
                let (frame, loader) = (str_of(&params, "frameId").to_string(), str_of(&params, "loaderId").to_string());
                if st.nav_watch.is_some() {
                    st.note_nav_kind(&loader, str_of(&params, "navigationType"));
                }
                if !loader.is_empty() {
                    cap_loaders(&mut st);
                    st.loaders.entry(loader.clone()).or_default();
                    st.frame_loader.insert(frame, loader);
                }
            }
            "Page.frameNavigated" => {
                if let Some(frame) = params.get("frame") {
                    let (id, loader) = (str_of(frame, "id").to_string(), str_of(frame, "loaderId").to_string());
                    if str_of(frame, "parentId").is_empty() && !id.is_empty() {
                        st.top_frames.insert(session.clone().unwrap_or_default(), id.clone());
                    }
                    // `_see_nav`: a top frame's commit is told to a live take's observer (a back/forward cache restore is noted as such first), after the lock is let go and before the next message is read
                    if let Some(watch) = st.nav_watch.clone() {
                        if str_of(frame, "parentId").is_empty() && !loader.is_empty() {
                            let restored = str_of(&params, "type");
                            if !restored.is_empty() && restored != "Navigation" {
                                st.note_nav_kind(&loader, &format!("type:{restored}"));
                            }
                            to_nav = Some((watch, loader.clone()));
                        }
                    }
                    if !loader.is_empty() {
                        cap_loaders(&mut st);
                        st.loaders.entry(loader.clone()).or_default().committed = true;
                        st.frame_loader.insert(id, loader);
                    }
                }
            }
            "Page.frameStoppedLoading" => {
                // the event carries only a frame id: it stops the loader THAT FRAME most recently started
                // (crediting the latest-started loader mis-attributes the stop the moment a subframe starts)
                let frame = str_of(&params, "frameId").to_string();
                if let Some(loader) = st.frame_loader.get(&frame).cloned() {
                    st.loaders.entry(loader).or_default().stopped = true;
                }
            }
            "Runtime.executionContextCreated" => {
                if let Some(ctx) = params.get("context") {
                    let aux = ctx.get("auxData");
                    let isolated = aux.is_some_and(|a| str_of(a, "type") == "isolated");
                    if isolated && str_of(ctx, "name") == crate::worlds::WORLD_NAME {
                        if let (Some(Value::Int(id)), Some(a)) = (ctx.get("id"), aux) {
                            st.worlds.insert((session.clone().unwrap_or_default(), str_of(a, "frameId").to_string()), *id);
                        }
                    }
                }
            }
            "Runtime.executionContextsCleared" => {
                let key = session.clone().unwrap_or_default();
                st.worlds.retain(|(s, _), _| *s != key);
            }
            "Runtime.executionContextDestroyed" => {
                if let Some(Value::Int(id)) = params.get("executionContextId") {
                    st.worlds.retain(|_, v| v != id);
                }
            }
            _ => {}
        }
    }
    shared.cv.notify_all();
    send_all(shared, out);
    if let Some((watch, loader)) = to_nav {
        watch.nav(&loader, session.as_deref());
    }
    if let Some(sink) = to_sink {
        // AFTER THE ACK IS QUEUED (flow control first, always) and the lock is let go: the sink must not write to the pipe or wait on it (the reader is what drains Chrome)
        let stamp = match params.get("metadata").and_then(|m| m.get("timestamp")) {
            Some(Value::Float(f)) => Some(*f),
            Some(Value::Int(i)) => Some(*i as f64),
            _ => None,
        };
        let number = |k: &str| match params.get("metadata").and_then(|m| m.get(k)) {
            Some(Value::Float(f)) => Some(*f),
            Some(Value::Int(i)) => Some(*i as f64),
            _ => None,
        };
        let device = number("deviceWidth").zip(number("deviceHeight"));
        sink.frame_meta(now, str_of(&params, "data"), stamp, &crate::FrameMeta { session: session.as_deref(), device });
    }
}

/// Queue what the reader decided on, after it let go of the lock. A tracked attach records its id (nothing else can read its reply: the reader is the one that does).
pub(crate) fn send_all(shared: &Shared, out: Vec<Outgoing>) {
    for o in out {
        match o.track {
            Some(waiting) => {
                if let Some(id) = shared.queue_control_tracked(o.session.as_deref(), o.method, o.params) {
                    let mut st = shared.lock();
                    st.attach_pending.insert(id, waiting);
                    if st.attach_pending.len() > 64 {
                        if let Some(first) = st.attach_pending.keys().min().copied() {
                            st.attach_pending.remove(&first);
                        }
                    }
                }
            }
            None => shared.queue_control(o.session.as_deref(), o.method, o.params, o.ack),
        }
    }
}

fn cap_loaders(st: &mut State) {
    if st.loaders.len() > 4000 {
        st.loaders.clear();
        st.frame_loader.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_id_of_a_reply_is_read_from_its_first_bytes() {
        assert_eq!(peek_id(b"{\"id\":42,\"result\":{}}"), Some(42));
        assert_eq!(peek_id(b"{\"id\":7}"), Some(7));
        for no in [&b"{\"method\":\"A.b\"}"[..], b"{\"id\":,", b"{\"id\":x,", b"{\"id\":99999999999999999999,", b"[]", b""] {
            assert_eq!(peek_id(no), None);
        }
    }

    #[test]
    fn the_inbox_splits_on_nul_across_chunks_and_resumes_its_scan() {
        let mut inbox = Inbox::default();
        inbox.feed(b"{\"a\":1}");
        assert!(inbox.next().is_none());
        inbox.feed(b"\0{\"b\"");
        assert_eq!(inbox.next().unwrap(), b"{\"a\":1}");
        assert!(inbox.next().is_none());
        inbox.feed(b":2}\0\0");
        assert_eq!(inbox.next().unwrap(), b"{\"b\":2}");
        assert_eq!(inbox.next().unwrap(), b"");
        assert!(inbox.next().is_none());
    }
}
