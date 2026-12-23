//! The screencast (SPEC T-06, T-07, T-08), with the three things that make it honest.
//!
//! * **Every frame is acknowledged, by the reader task, before anyone decides to keep it** (T-06; `core::handle`). Chrome's
//!   `Page.screencastFrameAck` is flow control: unacked, Chrome delivers three frames, stops at 0.058 s and stays responsive with
//!   nothing raised anywhere, so an unacked film of a spinner reads as a page that changed briefly and then held still.
//! * **Zero frames is never stillness** (T-07). A settled page still sends one frame, so zero means something else: the renderer is
//!   pinned (a synchronous JS loop), nothing was acked, the screencast never really started (10 of 12 runs on a WebGL route, with
//!   `startScreencast` reporting success) or the film never ran. [`judge_frames`] has NO outcome that means "still": its answer for
//!   zero frames is [`Capture::NoFrames`] (`refused:no-frames` to the caller), and it does not name a cause.
//! * **A capture never returns a set of frames with a gap and calls it complete** (P8-19 review F1). The frames of an active capture
//!   do NOT live in the general ordered log, whose bound is shared with every console message and DOM event and evicts the OLDEST
//!   (a console flood measured 179 frames received and acked but 11 returned, the early motion gone). The reader hands each frame
//!   of the capturing session to a capture-owned buffer ([`CaptureBuf`]), bounded by the capture's own [`CaptureLimits`]; past its cap
//!   the buffer keeps the EARLIEST frames, counts the rest, and the answer is [`Capture::Lost`] (`refused:frames-lost`) carrying the
//!   count. The frozen Python (`motion._film`) keeps a list and has no eviction, and its own named loss is `refused:budget` (frames
//!   arrived and the byte budget held none) with `dropped_frames`; `frames-lost` is the partial case it has no word for, and it is a
//!   state the vocabulary does not carry yet (a later row maps it).
//! * **A capture counts only frames that belong to its OWN stream** (P8-19, review U2). The frames of an earlier capture whose
//!   `startScreencast` timed out are still coming when the renderer unpins, and the next capture's window can open before they do.
//!   Chrome answers commands in the order it ran them, so a frame is the capture's own once the reply to ITS start has arrived (the
//!   reader marks the buffer started at that reply), or at once when no earlier capture's `stopScreencast` is still unanswered on
//!   the session (then no earlier stream can be delivering, and a frame that beats the reply is ours). A frame seen before that is
//!   counted in [`NoFrames::unowned`] and never kept. A stream that never started is `NoFrames`, whatever arrived.
//! * **The wall-clock bound covers the call, not only the loop** (T-08). `Page.startScreencast` is renderer-bound (8.00 s measured
//!   against a page pinned by a synchronous JS loop), so the start call takes what is LEFT of the budget, and the stop is sent
//!   whenever the start was SENT, answered or not: a call that timed out may still have been processed, and frames then arrive into
//!   the next consumer's stream.

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use crate::actor::Shared;

use crate::browser::Browser;
use crate::codec::{self, Value};
use crate::deadline::Deadline;
use crate::error::CdpError;

/// One frame of the stream, in the place the log stamped it.
#[derive(Clone, PartialEq)]
pub struct Frame {
    pub seq: u64,
    pub at: Instant,
    /// The frame's own `sessionId` number (what the ack carries), not the CDP session.
    pub number: i64,
    /// The image, base64, as Chrome sent it.
    pub data: String,
}

impl std::fmt::Debug for Frame {
    // the image is up to a megabyte of base64: a failed assertion must not print it
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Frame {{ seq: {}, number: {}, data: <{} bytes> }}", self.seq, self.number, self.data.len())
    }
}

/// What became of the `Page.startScreencast` call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StartOutcome {
    Answered,
    /// No answer inside what was left of the budget. The command may still have been processed.
    TimedOut,
    /// Chrome answered with an error.
    Refused(String),
}

/// Zero frames, and what is known about the start. It never asserts WHY: the browser had not gone away, it answered every later call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoFrames {
    pub start: StartOutcome,
    /// Frames that arrived in the window and were not this capture's: an earlier stream's, seen before the reply to this capture's
    /// own start. Counted so a caller can see the hazard was real; never kept.
    pub unowned: u64,
}

/// Frames Chrome sent inside the capture's window and this capture could not keep. The frames it did keep are NOT returned: a set
/// with a gap in it is not a film, and a caller that was handed one could not tell the gap from a still page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FramesLost {
    /// Frames Chrome sent inside the window (`kept + lost`).
    pub received: u64,
    pub kept: u64,
    pub lost: u64,
    pub start: StartOutcome,
}

/// What a bounded capture found. There is no variant for "the page held still".
#[derive(Clone, Debug, PartialEq)]
pub enum Capture {
    /// Every frame Chrome sent inside the window, in order, none missing.
    Frames(Vec<Frame>),
    /// `refused:no-frames`.
    NoFrames(NoFrames),
    /// `refused:frames-lost`: frames arrived and some could not be kept.
    Lost(FramesLost),
}

impl Capture {
    /// The state word a caller reports: `frames`, `refused:no-frames` or `refused:frames-lost`.
    #[must_use]
    pub fn state(&self) -> &'static str {
        match self {
            Capture::Frames(_) => "frames",
            Capture::NoFrames(_) => "refused:no-frames",
            Capture::Lost(_) => "refused:frames-lost",
        }
    }
}

/// The ONE place a capture is judged. A lost frame is `Lost` whatever else was kept (even when none was: "zero kept of 179" is not
/// "zero frames"); zero received is `NoFrames`; only a capture with every frame is `Frames`.
#[must_use]
pub fn judge_frames(frames: Vec<Frame>, lost: u64, unowned: u64, start: StartOutcome) -> Capture {
    if lost > 0 {
        Capture::Lost(FramesLost { received: frames.len() as u64 + lost, kept: frames.len() as u64, lost, start })
    } else if frames.is_empty() {
        Capture::NoFrames(NoFrames { start, unowned })
    } else {
        Capture::Frames(frames)
    }
}

/// `_film`'s `on_started`: runs once per attempt, right after the start was ANSWERED and before the window opens. It is how a caller films a NAVIGATION without the film
/// ever performing one (`learn`'s raw `Page.navigate`). An `Err` ends the attempt: the stream is stopped and the error is the film's.
#[derive(Clone, Copy)]
pub struct OnStarted<'a>(pub &'a (dyn Fn() -> Result<(), CdpError> + 'a));

impl std::fmt::Debug for OnStarted<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OnStarted(..)")
    }
}

/// One attempt of `motion._film`: what to start, and the three bounds on it.
#[derive(Clone, Debug)]
pub struct FilmAsk<'a> {
    /// The command that starts the stream: `Page.startScreencast`, unless a conformance seam renamed it.
    pub start_method: &'a str,
    /// Exactly the parameters sent (`format`, `everyNthFrame`, `quality`, `maxWidth`, `maxHeight`).
    pub params: Value,
    /// How long the stream runs once the start returned (`seconds`).
    pub window: Duration,
    /// The wall-clock bound over the whole attempt: the start call, the window and the stop (T-08).
    pub hard: Deadline,
    /// Frames kept (`max_frames`).
    pub max_frames: usize,
    /// Decoded bytes kept (`byte_budget`).
    pub raw_budget: usize,
    /// `on_started`, or `None`.
    pub on_started: Option<OnStarted<'a>>,
}

/// What one attempt found. Facts only: the caller reads `received`, `lost` and `bad` to say `filmed`, `refused:budget` or `refused:no-frames`.
#[derive(Clone, Debug)]
pub struct FilmCapture {
    /// The frames kept, in order.
    pub frames: Vec<Frame>,
    /// Frames that arrived with readable data (`arrived`): kept or not.
    pub received: u64,
    /// Frames that arrived and did not fit the frame count or the byte budget.
    pub lost: u64,
    /// The decoded bytes of those (`dropped_bytes`).
    pub lost_bytes: u64,
    /// Frames with empty or undecodable data.
    pub bad: u64,
    /// Frames of an earlier stream, seen before this capture's own start was answered.
    pub unowned: u64,
    /// When the first frame that arrived came in: the zero of `t`.
    pub first_at: Option<Instant>,
    pub start: StartOutcome,
    /// The error a start that timed out or was refused came back as, so the caller words it as the Python's `BrowserError` is worded.
    pub start_error: Option<CdpError>,
}

/// How much one capture may hold. Past either, the earliest frames are kept and the rest are counted as lost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CaptureLimits {
    pub max_frames: usize,
    /// Bytes of base64 image data.
    pub max_bytes: usize,
}

impl Default for CaptureLimits {
    fn default() -> CaptureLimits {
        CaptureLimits { max_frames: 4000, max_bytes: 256 << 20 }
    }
}

/// The buffer an active capture owns, fed by the reader task under the core's lock. Not the general log: nothing else evicts it.
#[derive(Debug)]
pub(crate) struct CaptureBuf {
    pub session: String,
    limits: CaptureLimits,
    pub frames: Vec<Frame>,
    bytes: usize,
    /// Frames of this session that arrived, kept or not.
    pub received: u64,
    /// Frames that arrived and were not kept: over the capture's cap, or with no readable frame number.
    pub lost: u64,
    /// The reply to this capture's own start was seen (or no earlier stream could be delivering): frames are this capture's.
    pub started: bool,
    /// The id of this capture's `Page.startScreencast`, so the reader can see its reply arrive.
    pub start_id: u64,
    /// Frames seen before `started`: not this capture's.
    pub unowned: u64,
    /// FILM MODE (P8-31, `motion._film`): `Some(raw byte budget)` makes the buffer judge a frame as the frozen Python's does, over its DECODED
    /// bytes. `None` is the P8-19 capture, whose `max_bytes` is base64 characters and which counts no byte of a frame it did not keep.
    raw_cap: Option<usize>,
    /// Film mode: the decoded bytes of the frames that arrived and were not kept (`dropped_bytes`).
    pub lost_bytes: u64,
    /// Film mode: frames whose data was empty or not base64, counted and never "arrived" (`motion` drops them before it counts one).
    pub bad: u64,
    /// Film mode: when the first frame that ARRIVED came in (kept or not): the zero of a frame's `t`.
    pub first_at: Option<Instant>,
}

impl CaptureBuf {
    pub(crate) fn new(session: &str, limits: CaptureLimits, started: bool, start_id: u64) -> CaptureBuf {
        CaptureBuf { session: session.to_string(), limits, frames: Vec::new(), bytes: 0, received: 0, lost: 0, started, start_id, unowned: 0, raw_cap: None, lost_bytes: 0, bad: 0, first_at: None }
    }

    /// A buffer that judges a frame as `motion._film` does: kept while it fits the frame count and the DECODED byte budget, counted (with its bytes)
    /// when it does not, and a frame with no readable data counted apart.
    pub(crate) fn film(session: &str, max_frames: usize, raw_budget: usize, started: bool, start_id: u64) -> CaptureBuf {
        let mut buf = CaptureBuf::new(session, CaptureLimits { max_frames, max_bytes: usize::MAX }, started, start_id);
        buf.raw_cap = Some(raw_budget);
        buf
    }

    /// One frame of `session` arrived. `None` is a frame whose params had no readable number.
    pub(crate) fn offer(&mut self, session: Option<&str>, frame: Option<Frame>) {
        if session != Some(self.session.as_str()) {
            return;
        }
        if !self.started {
            self.unowned += 1;
            return;
        }
        if let Some(budget) = self.raw_cap {
            self.offer_film(frame, budget);
            return;
        }
        self.received += 1;
        match frame {
            Some(f) if self.frames.len() < self.limits.max_frames && self.bytes + f.data.len() <= self.limits.max_bytes => {
                self.bytes += f.data.len();
                self.frames.push(f);
            }
            _ => self.lost += 1,
        }
    }

    /// `motion._film`'s `on_event`, after the ack: a frame with no data is dropped before it counts as arrived; one that arrived is kept when it
    /// fits (`len(frames) < max_frames` and `total + len(raw) <= byte_budget`, a later SMALLER frame can still fit after a larger one did not).
    fn offer_film(&mut self, frame: Option<Frame>, budget: usize) {
        let Some(f) = frame else {
            self.bad += 1;
            return;
        };
        let Some(raw) = decoded_len(&f.data).filter(|n| *n > 0) else {
            self.bad += 1;
            return;
        };
        self.received += 1;
        self.first_at.get_or_insert(f.at);
        if self.frames.len() >= self.limits.max_frames || self.bytes + raw > budget {
            self.lost += 1;
            self.lost_bytes += raw as u64;
            return;
        }
        self.bytes += raw;
        self.frames.push(f);
    }
}

/// How many bytes `base64.b64decode(text)` gives, or `None` for text it would refuse (a length that is not a multiple of four, a character
/// outside the alphabet, padding anywhere but the end). Chrome's frames are canonical; anything else is counted as a bad frame, never kept.
#[must_use]
pub fn decoded_len(text: &str) -> Option<usize> {
    let b = text.as_bytes();
    if b.len() % 4 != 0 {
        return None;
    }
    let pad = b.iter().rev().take_while(|c| **c == b'=').count();
    if pad > 2 {
        return None;
    }
    let body = &b[..b.len() - pad];
    if !body.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'+' || *c == b'/') {
        return None;
    }
    Some(b.len() / 4 * 3 - pad)
}

/// Removes the capture buffer when the capture ends by any path.
struct Installed<'a>(&'a Shared);

impl Drop for Installed<'_> {
    fn drop(&mut self) {
        self.0.lock().capture = None;
    }
}

impl Browser {
    /// Film `session` for `wall`, in total, and return the frames (every `every_nth_frame`th one Chrome renders; 1 is all of them). `Err` only when the pipe is gone or a write failed; a quiet or
    /// pinned page is `Ok(Capture::NoFrames)`.
    pub fn capture_frames(&self, session: &str, wall: Duration, format: &str, every_nth_frame: i64) -> Result<Capture, CdpError> {
        self.capture_frames_with(session, wall, format, every_nth_frame, CaptureLimits::default())
    }

    /// [`Browser::capture_frames`] with the capture's own cap. One capture at a time per browser (a second is a refusal, not a
    /// shared buffer).
    pub fn capture_frames_with(&self, session: &str, wall: Duration, format: &str, every_nth_frame: i64, limits: CaptureLimits) -> Result<Capture, CdpError> {
        let deadline = Deadline::after(wall);
        let start_id = self.shared.next_id.fetch_add(1, Ordering::SeqCst);
        {
            let mut st = self.shared.lock();
            if st.capture.is_some() {
                return Err(CdpError::Refused("a capture is already running on this browser".into()));
            }
            let trusted_early = !st.pending_stop.contains_key(session);
            st.capture = Some(CaptureBuf::new(session, limits, trusted_early, start_id));
        }
        let _installed = Installed(&self.shared);
        let params = codec::dict(vec![("format", Value::Str(format.to_string())), ("everyNthFrame", Value::Int(every_nth_frame))]);
        crate::worlds::check_world_rule("Page.startScreencast", &params)?;
        let (start, sent) = match self.call_numbered(start_id, Some(session), "Page.startScreencast", params, deadline) {
            Ok(_) => (StartOutcome::Answered, true),
            Err(CdpError::Timeout { .. }) => (StartOutcome::TimedOut, true),
            Err(CdpError::Remote { message, .. }) => (StartOutcome::Refused(message), true),
            Err(e) => return Err(e),
        };
        // the rest of the window: frames are acked by the reader as they arrive; this only waits for the wall to pass
        self.sleep_until(deadline);
        if sent {
            let _ = self.shared.send_stop_tracked(session, Deadline::after(Duration::from_secs(2)));
        }
        let buf = self.shared.lock().capture.take();
        let buf = buf.ok_or_else(|| CdpError::Refused("the capture buffer vanished".into()))?;
        Ok(judge_frames(buf.frames, buf.lost, buf.unowned, start))
    }

    /// ONE ATTEMPT OF `motion._film` (P8-31): start the screencast with `ask.params`, let it run, stop it, and hand back every frame the capture's own
    /// buffer kept with the counts of the rest. The judging of what that means (`filmed`, `refused:budget`, `refused:no-frames`, the retries) is the caller's:
    /// this reports facts and calls nothing "still".
    ///
    /// The three bounds are the Python's, and the hard one covers the CALLS (T-08): the start call takes what is LEFT of `ask.hard` (never less than 0.1 s,
    /// `left()`), the window is `ask.window` after the start returned (capped by what is left), and the stop is sent whenever the start was SENT, answered or not.
    ///
    /// # Errors
    /// The pipe is gone or a write failed, or a capture is already running (the Python's `BrowserError`: "the browser went away"). A start that timed out or was
    /// refused is not an error here: it is [`FilmCapture::start`], and the caller says what it was.
    pub fn film(&self, session: &str, ask: &FilmAsk<'_>) -> Result<FilmCapture, CdpError> {
        let floor = Duration::from_millis(100);
        let start_id = self.shared.next_id.fetch_add(1, Ordering::SeqCst);
        {
            let mut st = self.shared.lock();
            if st.capture.is_some() {
                return Err(CdpError::Refused("a capture is already running on this browser".into()));
            }
            let trusted_early = !st.pending_stop.contains_key(session);
            st.capture = Some(CaptureBuf::film(session, ask.max_frames, ask.raw_budget, trusted_early, start_id));
        }
        let _installed = Installed(&self.shared);
        crate::worlds::check_world_rule(ask.start_method, &ask.params)?;
        let (start, sent, start_error) = match self.call_numbered(start_id, Some(session), ask.start_method, ask.params.clone(), Deadline::after(ask.hard.remaining().max(floor))) {
            Ok(_) => (StartOutcome::Answered, true, None),
            Err(e @ CdpError::Timeout { .. }) => (StartOutcome::TimedOut, true, Some(e)),
            Err(e @ CdpError::Remote { .. }) => {
                let CdpError::Remote { message, .. } = &e else { unreachable!() };
                (StartOutcome::Refused(message.clone()), true, Some(e))
            }
            Err(e) => return Err(e),
        };
        // THE END OF THE PIPE INSIDE THE WINDOW is the Python's `BrowserError("browser closed the pipe")` out of `Browser.pump`: the film ends THEN, and the
        // frames it had are not returned (the exception discards them). A browser that dies AFTER the window is not noticed by the film at all, as in the Python.
        let mut died: Option<String> = None;
        let mut hook_error: Option<CdpError> = None;
        if start == StartOutcome::Answered {
            // `if on_started is not None: on_started()`, INSIDE the `try` of `_film`: a hook that raises is a film that ends, never a stream left running
            if let Some(OnStarted(hook)) = ask.on_started {
                hook_error = hook().err();
            }
        }
        if start == StartOutcome::Answered && hook_error.is_none() {
            // `b.pump(min(seconds, left()))`: the frames are acked by the reader as they arrive; this only waits for the window to pass
            died = self.sleep_until_closed(Deadline::after(ask.window.min(ask.hard.remaining().max(floor))));
        }
        if sent {
            // `finally: b.call("Page.stopScreencast")`: sent whenever the start was, and a dead browser's failure to take it is not a second problem
            let _ = self.shared.send_stop_tracked(session, Deadline::after(Duration::from_secs(2)));
        }
        let buf = self.shared.lock().capture.take();
        if let Some(e) = hook_error {
            return Err(e);
        }
        if let Some(why) = died {
            return Err(CdpError::Closed(why));
        }
        let buf = buf.ok_or_else(|| CdpError::Refused("the capture buffer vanished".into()))?;
        Ok(FilmCapture { frames: buf.frames, received: buf.received, lost: buf.lost, lost_bytes: buf.lost_bytes, bad: buf.bad, unowned: buf.unowned, first_at: buf.first_at, start, start_error })
    }

    /// [`Browser::sleep_until`], but it ENDS EARLY when the reader sees the browser's end of the pipe go: `Some(why)` is a pipe that closed with time left in the
    /// window (what `Browser.pump` raises as `BrowserError`), `None` is a window that ran out with the pipe still open (a pipe that closed after it is not seen).
    pub(crate) fn sleep_until_closed(&self, deadline: Deadline) -> Option<String> {
        let mut st = self.shared.lock();
        loop {
            let left = deadline.remaining();
            if left.is_zero() {
                return None;
            }
            if let Some(why) = &st.closed {
                return Some(why.clone());
            }
            st = self.shared.cv.wait_timeout(st, left).unwrap_or_else(std::sync::PoisonError::into_inner).0;
        }
    }

    /// Wait, on the condition variable the reader signals, until `deadline`.
    pub(crate) fn sleep_until(&self, deadline: Deadline) {
        let mut st = self.shared.lock();
        loop {
            let left = deadline.remaining();
            if left.is_zero() {
                return;
            }
            st = self.shared.cv.wait_timeout(st, left).unwrap_or_else(std::sync::PoisonError::into_inner).0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_frames_is_never_stillness_and_one_frame_is_frames() {
        assert_eq!(judge_frames(vec![], 0, 0, StartOutcome::Answered).state(), "refused:no-frames");
        assert_eq!(judge_frames(vec![], 0, 0, StartOutcome::TimedOut).state(), "refused:no-frames");
        // frames that were not this capture's are counted and are still no frames
        let Capture::NoFrames(n) = judge_frames(vec![], 0, 2, StartOutcome::TimedOut) else { panic!() };
        assert_eq!(n.unowned, 2);
        let f = Frame { seq: 1, at: Instant::now(), number: 1, data: String::new() };
        assert_eq!(judge_frames(vec![f.clone()], 0, 0, StartOutcome::Answered).state(), "frames");
        // a lost frame is never "frames", and "none kept of some received" is not "no frames"
        assert_eq!(judge_frames(vec![f], 3, 0, StartOutcome::Answered).state(), "refused:frames-lost");
        let Capture::Lost(l) = judge_frames(vec![], 5, 0, StartOutcome::Answered) else { panic!() };
        assert_eq!((l.received, l.kept, l.lost), (5, 0, 5));
    }

    #[test]
    fn a_decoded_length_is_what_base64_decode_gives_and_text_it_would_refuse_has_none() {
        assert_eq!(decoded_len("QUJD"), Some(3));
        assert_eq!(decoded_len("QUI="), Some(2));
        assert_eq!(decoded_len("QQ=="), Some(1));
        assert_eq!(decoded_len(""), Some(0));
        for bad in ["QUJ", "QU=D", "QU!D", "====", "QUJDQ==="] {
            assert_eq!(decoded_len(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_film_buffer_judges_a_frame_as_the_pythons_film_does() {
        // 8 decoded bytes per frame ("QUJDREVGR0g=" is 12 characters of 8 bytes)
        let b64 = |n: usize| -> String { "QUJD".repeat(n / 3) + &["", "QQ==", "QUI="][n % 3] };
        let fr = |n: i64, bytes: usize| Frame { seq: n as u64, at: Instant::now(), number: n, data: b64(bytes) };
        let mut b = CaptureBuf::film("S", 3, 20, true, 1);
        b.offer(Some("OTHER"), Some(fr(9, 3))); // another session's frame is not this capture's
        b.offer(Some("S"), Some(fr(1, 9))); // kept: 9
        b.offer(Some("S"), Some(fr(2, 15))); // 9 + 15 > 20: dropped, and its bytes counted
        b.offer(Some("S"), Some(fr(3, 6))); // a SMALLER frame after a dropped one still fits: 15 <= 20
        b.offer(Some("S"), Some(Frame { seq: 4, at: Instant::now(), number: 4, data: String::new() })); // no data: bad, never "arrived"
        b.offer(Some("S"), Some(Frame { seq: 5, at: Instant::now(), number: 5, data: "not base64".to_string() })); // bad
        b.offer(Some("S"), None); // no readable number: bad
        b.offer(Some("S"), Some(fr(6, 3))); // the third kept
        b.offer(Some("S"), Some(fr(7, 3))); // over max_frames: dropped
        assert_eq!(b.frames.iter().map(|f| f.number).collect::<Vec<_>>(), vec![1, 3, 6]);
        assert_eq!((b.received, b.lost, b.lost_bytes, b.bad), (5, 2, 18, 3));
        assert!(b.first_at.is_some());
    }

    #[test]
    fn the_capture_buffer_keeps_the_earliest_frames_and_counts_the_rest() {
        let fr = |n: i64, bytes: usize| Frame { seq: n as u64, at: Instant::now(), number: n, data: "x".repeat(bytes) };
        let mut b = CaptureBuf::new("S", CaptureLimits { max_frames: 2, max_bytes: 100 }, true, 1);
        b.offer(Some("OTHER"), Some(fr(9, 1))); // another session's frame is not this capture's
        b.offer(Some("S"), Some(fr(1, 10)));
        b.offer(Some("S"), Some(fr(2, 10)));
        b.offer(Some("S"), Some(fr(3, 10))); // over max_frames
        b.offer(Some("S"), None); // no readable number
        assert_eq!((b.received, b.lost, b.frames.iter().map(|f| f.number).collect::<Vec<_>>()), (4, 2, vec![1, 2]));
        let mut by_bytes = CaptureBuf::new("S", CaptureLimits { max_frames: 10, max_bytes: 15 }, true, 1);
        by_bytes.offer(Some("S"), Some(fr(1, 10)));
        by_bytes.offer(Some("S"), Some(fr(2, 10)));
        assert_eq!((by_bytes.frames.len(), by_bytes.lost), (1, 1));
        // a buffer that has not seen its own start's reply keeps nothing and counts what it saw
        let mut early = CaptureBuf::new("S", CaptureLimits::default(), false, 7);
        early.offer(Some("S"), Some(fr(1, 10)));
        early.offer(Some("S"), Some(fr(2, 10)));
        assert_eq!((early.frames.len(), early.received, early.unowned), (0, 0, 2));
    }
}
