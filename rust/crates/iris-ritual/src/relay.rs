//! `recorder._Relay` (P8-44 stage 4): frames in, frames plus a cursor out, and the numbers to say what happened.
//!
//! **Where the Python's single thread became two.** The frozen relay is a stream hook run inside `Browser._recv`: it acks a frame, counts it and `send_no_wait`s it to the compositor on
//! the very thread that reads the pipe. This crate's reader thread must never write to the pipe or wait on it (a reader blocked on a write is not draining Chrome, and a Chrome that cannot
//! write stops reading: the deadlock `iris-cdp`'s writer is built around). So the hook is split exactly where that rule cuts: the READER thread acks (that is `iris-cdp`'s, first, always),
//! then calls [`iris_cdp::FrameSink::frame`] on this relay, which does the accounting under a lock and QUEUES the push; one SENDER thread owns the writes, in the order the work was queued.
//! Everything the take sends to the compositor (frames, cursor moves, ripples, stamps, captions) goes through that one queue, so the compositor sees them in the order the take made
//! them, which is the order the Python's one thread gave it.
//!
//! **What a queue can lose, and what is said.** A push waits in memory until the sender writes it. A box that cannot drain the pipe as fast as Chrome produces frames would grow the queue
//! without bound, so past [`QUEUE_BYTES_MAX`] a frame is SHED: counted in `dropped_frames` beside the frames that arrived with no data, never relayed, never silent. A take that sheds
//! nothing (every take measured) is the Python's, frame for frame.
//!
//! IT IS NOT PART OF `direction`: the shield is a privacy guarantee a cosmetic flag must not switch off. While [`Relay::shield`] is up no frame leaves the page (each is still acked by the
//! reader, because `screencastFrameAck` is Chrome's flow control and not a receipt), and `shielded_frames` says how many.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use iris_cdp::{Browser, Deadline, FrameSink, ScratchSender};
use iris_verdict::Value;

use crate::measure::py_round;

/// `recorder.COMPOSITOR_GC_SECONDS`: the compositor is asked to collect about once a second.
pub const COMPOSITOR_GC_SECONDS: f64 = 1.0;
/// The most a take queues for the compositor before it sheds a frame (see the module).
pub const QUEUE_BYTES_MAX: usize = 192 << 20;
/// How long the sender gives one write (a push is megabytes at worst).
const SEND_SECONDS: f64 = 30.0;
/// `len(self.clock_pairs) < 4000`.
const CLOCK_PAIRS_MAX: usize = 4000;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

enum Job {
    Eval(String),
    Collect,
}

struct Queue {
    jobs: VecDeque<Job>,
    bytes: usize,
    busy: bool,
    closed: bool,
    /// The first write that failed: the pipe is gone. The take's own next call says it properly; this only stops the queue growing.
    failed: Option<String>,
}

#[derive(Default)]
struct Counters {
    /// The shield has just come down and the screencast is being started again: every frame until Chrome says the old one ended is still dropped (`0`: none). The number names the lift, so a
    /// late answer of an earlier one opens nothing.
    veil: u64,
    lifts: u64,
    /// The card is still up and the next frame relayed takes it down.
    card_owed: bool,
    /// When that last happened.
    lifted_at: Option<Instant>,
    frames: i64,
    pushed: i64,
    dropped: i64,
    bytes_in: i64,
    first_at: Option<f64>,
    last_at: Option<f64>,
    gaps: Vec<f64>,
    click_pending: bool,
    shielded: bool,
    shielded_frames: i64,
    pointer_moves: i64,
    last_xy: Option<(i64, i64)>,
    cursor_pushes: i64,
    clock_pairs: Vec<(f64, f64)>,
    last_gc: Option<f64>,
    /// Where the pointer was last told to be (`Pointer.drawn_at()`, which the watcher mirrors).
    drawn: Option<(f64, f64)>,
}

/// How a take gets a fresh frame: stop the screencast and start it again, and run the closure when the old one has ended (see [`iris_cdp::RestartHandle`]). False when it could not be asked.
pub type Restart = Box<dyn Fn(Box<dyn FnOnce() + Send>) -> bool + Send + Sync>;

enum Fresh {
    /// Nothing to ask: the card comes down at once (a relay in a unit test).
    None,
    Ask(Restart),
    /// The take has stopped its screencast: no frame will ever come, so a card that is up stays up.
    Ended,
}

struct Inner {
    fresh: Mutex<Fresh>,
    epoch: Instant,
    width: f64,
    height: f64,
    invent_origin: AtomicBool,
    counters: Mutex<Counters>,
    queue: Mutex<Queue>,
    wake: Condvar,
    idle: Condvar,
}

/// The relay: clone it to hand the pointer's watcher and the stamps a way to send.
#[derive(Clone)]
pub struct Relay {
    inner: Arc<Inner>,
    thread: Arc<Mutex<Option<std::thread::JoinHandle<()>>>>,
}

/// `_Relay.report()`: what the relay saw, rounded as the Python rounds it.
#[derive(Clone, Debug)]
pub struct Report {
    pub frames: i64,
    pub pushed: i64,
    pub dropped_frames: i64,
    pub shielded_frames: i64,
    pub bytes_in: i64,
    pub span_seconds: f64,
    pub fps_mean: Option<f64>,
    pub gap_seconds_max: Option<f64>,
    pub gap_seconds_p50: Option<f64>,
    pub dark_stretches: Vec<f64>,
    pub chrome_clock_pairs: usize,
}

impl Report {
    /// The dict the Python returns, in its key order.
    #[must_use]
    pub fn to_value(&self) -> Value {
        let f = |x: Option<f64>| x.map_or(Value::Null, Value::Float);
        Value::dict(vec![
            ("frames".into(), Value::Int(self.frames)),
            ("pushed".into(), Value::Int(self.pushed)),
            ("dropped_frames".into(), Value::Int(self.dropped_frames)),
            ("shielded_frames".into(), Value::Int(self.shielded_frames)),
            ("bytes_in".into(), Value::Int(self.bytes_in)),
            ("span_seconds".into(), Value::Float(self.span_seconds)),
            ("fps_mean".into(), f(self.fps_mean)),
            ("gap_seconds_max".into(), f(self.gap_seconds_max)),
            ("gap_seconds_p50".into(), f(self.gap_seconds_p50)),
            ("dark_stretches".into(), Value::List(self.dark_stretches.iter().map(|g| Value::Float(*g)).collect())),
            ("chrome_clock_pairs".into(), Value::Int(self.chrome_clock_pairs as i64)),
        ])
    }
}

/// `json.dumps(s)` of a string that is base64 and a data-URL prefix (so nothing to escape), falling back to the general escape for anything else.
fn json_data_url(data: &str) -> String {
    let plain = data.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/' || c == b'=');
    if plain {
        let mut s = String::with_capacity(data.len() + 32);
        s.push_str("\"data:image/jpeg;base64,");
        s.push_str(data);
        s.push('"');
        s
    } else {
        crate::pagejs::json_str(&format!("data:image/jpeg;base64,{data}"))
    }
}

impl Relay {
    /// Install the relay on the browser of `comp`: from now every `Page.screencastFrame` the reader sees is counted and pushed at the compositor's
    /// scratch session, a `width` by `height` film. It takes the `Scratch` itself, never a session string, so the sender it mints can only be aimed at
    /// iris's own scratch document (review round 2 L2: a `&str` let a future caller pass a page's session past the `SCRATCH_SENDER_SITES` scan).
    #[must_use]
    pub fn start(comp: &crate::visual::Scratch<'_>, width: i64, height: i64) -> Relay {
        let b = comp.browser();
        let session = comp.session();
        let inner = Arc::new(Inner {
            epoch: Instant::now(),
            width: width as f64,
            height: height as f64,
            invent_origin: AtomicBool::new(true),
            counters: Mutex::new(Counters::default()),
            queue: Mutex::new(Queue { jobs: VecDeque::new(), bytes: 0, busy: false, closed: false, failed: None }),
            wake: Condvar::new(),
            idle: Condvar::new(),
            fresh: Mutex::new(Fresh::None),
        });
        let sender = b.scratch_sender(session);
        let worker = Arc::clone(&inner);
        let handle = std::thread::Builder::new().name("iris-relay".to_string()).spawn(move || sender_main(&worker, &sender)).ok();
        b.set_frame_sink(Some(Arc::new(Sink { inner: Arc::clone(&inner) })));
        Relay { inner, thread: Arc::new(Mutex::new(handle)) }
    }

    /// The relay's own frame sink, for a tap that counts a frame and then hands it on (a live take's pump, P8-46). It is the sink [`Relay::start`] installed.
    #[must_use]
    pub fn sink(&self) -> Arc<dyn FrameSink> {
        Arc::new(Sink { inner: Arc::clone(&self.inner) })
    }

    /// `relay.invent_origin = False` (a live take: a pointer nothing has moved draws NO cursor at all).
    pub fn set_invent_origin(&self, on: bool) {
        self.inner.invent_origin.store(on, Ordering::SeqCst);
    }

    /// Seconds on the relay's own monotonic clock (origin: its start; "only differences mean anything", as the Python's `time.monotonic()`).
    #[must_use]
    pub fn now(&self) -> f64 {
        self.inner.epoch.elapsed().as_secs_f64()
    }

    /// Queue an expression for the compositor, in order with everything else the take sent. Returns false when the queue refused it (the pipe is gone, or the relay is stopped).
    pub fn send(&self, expression: String) -> bool {
        self.enqueue(Job::Eval(expression), false)
    }

    fn enqueue(&self, job: Job, shed_ok: bool) -> bool {
        let size = match &job {
            Job::Eval(e) => e.len(),
            Job::Collect => 0,
        };
        let mut q = lock(&self.inner.queue);
        if q.closed || q.failed.is_some() {
            return false;
        }
        if shed_ok && q.bytes + size > QUEUE_BYTES_MAX {
            return false;
        }
        q.bytes += size;
        q.jobs.push_back(job);
        drop(q);
        self.inner.wake.notify_one();
        true
    }

    /// The pointer's watcher (`Pointer.watch = relay.cursor`): told every point the hand is at, draws the cursor there now (frame or not), and never while shielded.
    #[must_use]
    pub fn watcher(&self) -> Arc<dyn Fn((f64, f64)) + Send + Sync> {
        let me = self.clone();
        Arc::new(move |point| me.cursor(point))
    }

    /// `_Relay.cursor(point)`.
    pub fn cursor(&self, point: (f64, f64)) {
        let shielded = {
            let mut c = lock(&self.inner.counters);
            c.drawn = Some(point);
            c.shielded
        };
        if shielded {
            return;
        }
        lock(&self.inner.counters).cursor_pushes += 1;
        self.send(format!("__iris.cursor({},{})", point.0 as i64, point.1 as i64));
    }

    /// `_Relay.ripple()`: mark that the next relayed frame carries a click.
    pub fn ripple(&self) {
        lock(&self.inner.counters).click_pending = true;
    }

    /// `_Relay.ripple_at(point)`: open a click ripple AT `point`, now (a live take, when the pointer lands for a click). Not while shielded: a ripple over a card would draw where a field is.
    pub fn ripple_at(&self, point: (f64, f64)) {
        if lock(&self.inner.counters).shielded {
            return;
        }
        self.send(format!("__iris.ripple({},{})", point.0 as i64, point.1 as i64));
    }

    /// How the card is replaced by the page when the shield comes down (I-5 and the film's truth). Set by the take that owns the screencast.
    pub fn set_restart(&self, restart: Restart) {
        *lock(&self.inner.fresh) = Fresh::Ask(restart);
    }

    /// The take is about to stop its screencast: from here a shield that comes down has no frame to show, and the card stays.
    pub fn end_restarts(&self) {
        *lock(&self.inner.fresh) = Fresh::Ended;
    }

    /// The card off and relaying resumed, asking for NO fresh frame: the film holds the last frame it had until the page paints again. For the sign-in's end, where the page on screen may still be
    /// showing what was typed (a login form that reveals the password and stays up), so iris must not ask to see it; and for a live take's release of a plain field, which the keys paint.
    pub fn shield_down_unseen(&self) {
        lock(&self.inner.counters).shielded = false;
        self.send("__iris.setShield(null)".to_string());
    }

    /// `_Relay.shield(on, comp, text)`: stop or resume relaying. The compositor holds a card while shielded.
    ///
    /// COMING DOWN, THE CARD WAITS FOR A FRESH FRAME. Chrome sends a frame only when the page paints, and the frames of a page that loaded behind the shield were dropped: lowering the card at once
    /// would show the last frame from BEFORE the shield, for as long as the page stands still. So the screencast is started again, frames of the old one are still dropped, and the card comes down
    /// once the first frame of the new one is drawable. No frame taken while the shield was up reaches the film.
    pub fn shield(&self, on: bool, text: Option<&str>) {
        if on {
            let was_down = {
                let mut c = lock(&self.inner.counters);
                c.veil = 0;
                c.card_owed = false;
                !std::mem::replace(&mut c.shielded, true)
            };
            if was_down {
                // raised again before the card came down for the fresh frame: the shield did come down in between, and the film's list of gaps says so (the frozen camera showed its last frame
                // there). A card that is already down is not changed by this
                self.send("__iris.setShield(null)".to_string());
            }
            let arg = text.map_or_else(|| "null".to_string(), crate::pagejs::json_str);
            self.send(format!("__iris.setShield({arg})"));
            return;
        }
        let fresh = lock(&self.inner.fresh);
        let lift = {
            let mut c = lock(&self.inner.counters);
            if !std::mem::take(&mut c.shielded) || matches!(*fresh, Fresh::None) {
                None
            } else {
                c.lifts += 1;
                c.veil = c.lifts;
                Some(c.lifts)
            }
        };
        if let Some(lift) = lift {
            match &*fresh {
                Fresh::Ended => return,
                Fresh::Ask(restart) => {
                    let inner = Arc::clone(&self.inner);
                    let stopped = Box::new(move || {
                        let mut c = lock(&inner.counters);
                        if c.veil == lift {
                            c.veil = 0;
                            c.card_owed = true;
                        }
                    });
                    if restart(stopped) {
                        return;
                    }
                    lock(&self.inner.counters).veil = 0;
                }
                Fresh::None => {}
            }
        }
        self.send("__iris.setShield(null)".to_string());
    }

    /// Before a take stops its screencast: a shield that has just come down is still waiting for the first frame of the page, or has had it for less than `hold`. Wait for the frame (at most
    /// `patience`) and let the film stay on it until `hold` has passed, so a take that ends right after the lift ends on the page and not on the card. Nothing just lifted: returns at once.
    pub fn finish_lift(&self, patience: Duration, hold: Duration) {
        let owed = || {
            let c = lock(&self.inner.counters);
            c.veil != 0 || c.card_owed
        };
        let end = Instant::now() + patience;
        while owed() {
            if Instant::now() >= end {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let shown = lock(&self.inner.counters).lifted_at.map(|at| at.elapsed());
        if let Some(left) = shown.and_then(|shown| hold.checked_sub(shown)) {
            std::thread::sleep(left);
        }
    }

    /// How many frames the relay has forwarded so far (`relay.frames`).
    #[must_use]
    pub fn frames(&self) -> i64 {
        lock(&self.inner.counters).frames
    }

    /// Is the sign-in shield up?
    #[must_use]
    pub fn is_shielded(&self) -> bool {
        lock(&self.inner.counters).shielded
    }

    /// How many frames arrived while the shield was up.
    #[must_use]
    pub fn shielded_frames(&self) -> i64 {
        lock(&self.inner.counters).shielded_frames
    }

    /// `relay.pointer_moves`.
    #[must_use]
    pub fn pointer_moves(&self) -> i64 {
        lock(&self.inner.counters).pointer_moves
    }

    /// `relay.cursor_pushes`.
    #[must_use]
    pub fn cursor_pushes(&self) -> i64 {
        lock(&self.inner.counters).cursor_pushes
    }

    /// `relay.clock_pairs[:8]` as the sidecar shows them, and how many there are.
    #[must_use]
    pub fn clock_sample(&self) -> (Vec<(f64, f64)>, usize) {
        let c = lock(&self.inner.counters);
        (c.clock_pairs.iter().take(8).copied().collect(), c.clock_pairs.len())
    }

    /// Wait until everything queued has been written (or `seconds` have passed, or the pipe failed). A main-thread call to the compositor that must come AFTER the pushes (the stop, a bank
    /// read) is made after this, so the order the Python's one thread gave is kept. Returns false on a timeout.
    pub fn flush(&self, seconds: f64) -> bool {
        let end = Instant::now() + Duration::from_secs_f64(seconds.max(0.0));
        let mut q = lock(&self.inner.queue);
        while (!q.jobs.is_empty() || q.busy) && q.failed.is_none() {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            q = self.inner.idle.wait_timeout(q, left).unwrap_or_else(std::sync::PoisonError::into_inner).0;
        }
        true
    }

    /// The write that failed, if the pipe went away under the sender.
    #[must_use]
    pub fn failure(&self) -> Option<String> {
        lock(&self.inner.queue).failed.clone()
    }

    /// `_Relay.report()`.
    #[must_use]
    pub fn report(&self) -> Report {
        let c = lock(&self.inner.counters);
        let span = match (c.first_at, c.last_at) {
            (Some(a), Some(z)) => z - a,
            _ => 0.0,
        };
        let mut gaps = c.gaps.clone();
        gaps.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        Report {
            frames: c.frames,
            pushed: c.pushed,
            dropped_frames: c.dropped,
            shielded_frames: c.shielded_frames,
            bytes_in: c.bytes_in,
            span_seconds: py_round(span, 4),
            fps_mean: (span > 0.0).then(|| py_round(c.gaps.len() as f64 / span, 2)),
            gap_seconds_max: gaps.last().map(|g| py_round(*g, 4)),
            gap_seconds_p50: gaps.get(gaps.len() / 2).map(|g| py_round(*g, 4)),
            dark_stretches: c.gaps.iter().filter(|g| **g > 0.25).map(|g| py_round(*g, 3)).take(32).collect(),
            chrome_clock_pairs: c.clock_pairs.len(),
        }
    }

    /// `b.stream_off()`: stop taking frames, finish what is queued, and end the sender. Idempotent.
    pub fn stop(&self, b: &Browser) {
        b.set_frame_sink(None);
        self.flush(10.0);
        lock(&self.inner.queue).closed = true;
        self.inner.wake.notify_all();
        if let Some(h) = lock(&self.thread).take() {
            let _ = h.join();
        }
    }
}

struct Sink {
    inner: Arc<Inner>,
}

impl FrameSink for Sink {
    fn frame(&self, at: Instant, data: &str, chrome_stamp: Option<f64>) {
        let relay = Relay { inner: Arc::clone(&self.inner), thread: Arc::new(Mutex::new(None)) };
        let now = at.saturating_duration_since(self.inner.epoch).as_secs_f64();
        let mut c = lock(&self.inner.counters);
        if data.is_empty() {
            c.dropped += 1;
            return;
        }
        if c.shielded || c.veil != 0 {
            // ACKED BY THE READER, DROPPED HERE: its pixels are never forwarded to the compositor and so can never reach the file
            c.shielded_frames += 1;
            return;
        }
        c.frames += 1;
        c.bytes_in += data.len() as i64;
        match (c.first_at, c.last_at) {
            (None, _) => c.first_at = Some(now),
            (Some(_), Some(last)) => c.gaps.push(now - last),
            _ => {}
        }
        c.last_at = Some(now);
        if let Some(stamp) = chrome_stamp {
            if c.clock_pairs.len() < CLOCK_PAIRS_MAX {
                c.clock_pairs.push((py_round(now, 6), stamp));
            }
        }
        // MID-GLIDE IF ONE IS IN FLIGHT: a frame arriving during a glide carries where the hand is, not where it last landed
        let mut drawn = c.drawn;
        if drawn.is_none() && self.inner.invent_origin.load(Ordering::SeqCst) {
            drawn = Some((self.inner.width / 2.0, self.inner.height / 2.0));
        }
        if let Some(p) = drawn {
            let xy = (p.0 as i64, p.1 as i64);
            if c.last_xy != Some(xy) {
                c.pointer_moves += 1;
                c.last_xy = Some(xy);
            }
        }
        let down = std::mem::take(&mut c.click_pending);
        let (xs, ys) = drawn.map_or(("null".to_string(), "null".to_string()), |p| ((p.0 as i64).to_string(), (p.1 as i64).to_string()));
        let expression = format!("__iris.push({},{xs},{ys},{})", json_data_url(data), if down { "true" } else { "false" });
        if !relay.enqueue(Job::Eval(expression), true) {
            // SHED (the queue is at its bound) or the pipe is gone: counted, never silent
            c.dropped += 1;
            c.frames -= 1;
            return;
        }
        c.pushed += 1;
        if std::mem::take(&mut c.card_owed) {
            c.lifted_at = Some(Instant::now());
            relay.enqueue(Job::Eval(CARD_DOWN_WHEN_DRAWN.to_string()), false);
        }
        // `_collect_garbage(now)`: about once a second, from inside the relay, riding frames
        let collect = match c.last_gc {
            None => {
                c.last_gc = Some(now);
                false
            }
            Some(last) if now - last >= COMPOSITOR_GC_SECONDS => {
                c.last_gc = Some(now);
                true
            }
            Some(_) => false,
        };
        drop(c);
        if collect {
            relay.enqueue(Job::Collect, false);
        }
    }
}

/// Sent right after the first fresh frame's push: take the card down once that frame is decoded, unless the shield went up again meanwhile (`shield_seq` moved).
const CARD_DOWN_WHEN_DRAWN: &str = "(function(d,k){(function w(){if(__iris.shield_seq!==k){return}if(__iris.applied>=d){__iris.setShield(null)}else{requestAnimationFrame(w)}})()})(__iris.seq,__iris.shield_seq)";

fn sender_main(inner: &Arc<Inner>, sender: &ScratchSender) {
    loop {
        let job = {
            let mut q = lock(&inner.queue);
            loop {
                if let Some(job) = q.jobs.pop_front() {
                    q.busy = true;
                    if let Job::Eval(e) = &job {
                        q.bytes = q.bytes.saturating_sub(e.len());
                    }
                    break job;
                }
                if q.closed {
                    inner.idle.notify_all();
                    return;
                }
                q = inner.wake.wait(q).unwrap_or_else(std::sync::PoisonError::into_inner);
            }
        };
        let deadline = Deadline::after(Duration::from_secs_f64(SEND_SECONDS));
        let sent = match &job {
            Job::Eval(e) => sender.evaluate(e, deadline),
            // `HeapProfiler.collectGarbage` on the compositor's session, with NO `HeapProfiler.enable`; a failure costs the one send and nothing else (a take never breaks on it)
            Job::Collect => {
                let _ = sender.collect_garbage(deadline);
                Ok(())
            }
        };
        let mut q = lock(&inner.queue);
        q.busy = false;
        if let Err(e) = sent {
            q.failed = Some(e.to_string());
            q.jobs.clear();
            q.bytes = 0;
        }
        if q.jobs.is_empty() {
            inner.idle.notify_all();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_data_url_that_is_plain_base64_is_quoted_without_a_scan_for_escapes() {
        assert_eq!(json_data_url("QUJD"), "\"data:image/jpeg;base64,QUJD\"");
        assert_eq!(json_data_url("a\"b"), "\"data:image/jpeg;base64,a\\\"b\"");
    }
}
