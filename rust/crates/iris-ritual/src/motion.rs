//! Frame capture: a bounded series of timestamped frames, and nothing else (`iris/motion.py`, P8-31).
//!
//! NO VERDICT MOVES HERE. This module films; what a film means is [`crate::recurrence`]'s and [`crate::filmstrip`]'s business, and only
//! `recurrence` reaches a verdict at all, by lowering a `settled` that was `true` (I-8). It sits on the VERDICT side of the crate boundary (SPEC
//! C-35) for that reason: the settle watch calls it, so putting it in a media crate would make a verdict crate depend on one.
//!
//! The four things the frozen Python's probe found, each a way to ship a false green, are owned where they belong:
//!
//! 1. **Every frame is acked** (T-06): by the reader task in `iris-cdp`, before anyone decides whether to keep it. Unacked, Chrome sends three
//!    frames and goes silent, which reads as a page that changed briefly and held still. `tests/film_real.rs` shows the film of an animating
//!    page keeps coming, and fails when the ack is removed.
//! 2. **Zero frames is never stillness** (T-07, I-15): a screencast is change-driven, so zero frames means pinned, unacked, never started or
//!    not delivered. [`capture`] has no outcome that means "still": zero frames on every attempt is `refused:no-frames`.
//! 3. **The wall-clock bound covers the calls** (T-08): `Page.startScreencast` is renderer-bound (8.00 s measured against a pinned page), so
//!    the start and the stop take what is LEFT of the hard deadline, not a default of their own.
//! 4. **The frames are not evidence.** They live in the capture's own buffer (`iris-cdp::screencast`), never in the buffer the console and
//!    network arms read, and none is left there after the stop (the INTENDED DIFFERENCE in `ALLOWED-DIFFERENCES.md`).
//!
//! `iris-cdp` reports facts (frames kept, frames that arrived and did not fit, frames with no data); the Python's words for them are here:
//! frames that did not fit are `dropped_frames` beside a `filmed`, none kept of some that arrived is `refused:budget`, and the transport's
//! `Capture::Lost` (`refused:frames-lost`, P8-19) is never what a caller of this module sees (SPEC C-35).

use std::time::{Duration, Instant};

use iris_cdp::codec::{self, Value as CdpValue};
use iris_cdp::{Browser, CdpError, Deadline, FilmAsk, FilmCapture, Frame, OnStarted, Page};
use iris_verdict::numeric::{self, Cast, Number};
use iris_verdict::Value;

use crate::visual::b64_decode;

/// Seconds of film. The default is short on purpose: motion is opt-in, and a caller who wants a long look says so.
pub const DEFAULT_SECONDS: f64 = 3.0;
pub const MIN_SECONDS: f64 = 0.1;
pub const MAX_SECONDS: f64 = 30.0;
/// How many frames are kept.
pub const DEFAULT_MAX_FRAMES: i64 = 300;
pub const MAX_MAX_FRAMES: i64 = 2000;
/// The BYTE bound, which the count bound cannot replace.
pub const DEFAULT_BYTE_BUDGET: i64 = 48 * 1024 * 1024;
pub const MAX_BYTE_BUDGET: i64 = 256 * 1024 * 1024;
/// How many times a screencast that delivered nothing is restarted. A cost ceiling, never a confidence target (the measured failure on a WebGL
/// route is 10 of 12, so four attempts leave about one in two refused).
pub const RETRIES: u32 = 3;

/// `motion.DEFAULT_BYTE_BUDGET` as this build reads it: the constant, or what a conformance seam swapped it for.
#[must_use]
pub fn default_byte_budget() -> i64 {
    crate::seam::constant("motion", "DEFAULT_BYTE_BUDGET").and_then(|v| v.parse::<i64>().ok()).unwrap_or(DEFAULT_BYTE_BUDGET)
}

/// What to film, as `motion.capture` is called.
#[derive(Clone, Debug)]
pub struct Ask {
    /// As the caller chose it: `nan` and `inf` are legal here and are answered with the default and a note, never filmed.
    pub seconds: f64,
    pub max_frames: i64,
    pub byte_budget: i64,
    /// `jpeg` or `png`; anything else is filmed as jpeg and says so.
    pub format: String,
    pub quality: i64,
    pub every_nth: i64,
    pub max_width: Option<i64>,
    /// A `time.monotonic()` mark this must not run past, whatever the retries would otherwise cost.
    pub deadline: Option<Instant>,
}

impl Ask {
    #[must_use]
    pub fn new(seconds: f64) -> Ask {
        Ask { seconds, max_frames: DEFAULT_MAX_FRAMES, byte_budget: default_byte_budget(), format: "jpeg".to_string(), quality: 80, every_nth: 1, max_width: None, deadline: None }
    }
}

/// One frame of a film: when it came (seconds since the first frame that arrived), how many bytes it is, and the bytes.
#[derive(Clone, Debug, PartialEq)]
pub struct FilmFrame {
    pub t: f64,
    pub bytes: usize,
    pub data: Vec<u8>,
}

/// `motion.RESULT_KEYS` the rest of the port reads. `dialogs` is the JavaScript dialogs iris answered while it filmed and is not carried: no result
/// that reaches stdout holds a `motion` dict.
#[derive(Clone, Debug, PartialEq)]
pub struct Series {
    /// `filmed`, `refused:budget`, `refused:no-frames` or `unverified:motion`.
    pub state: String,
    pub reason: String,
    pub frames: Vec<FilmFrame>,
    pub dropped_frames: u64,
    pub dropped_bytes: u64,
    pub bytes: u64,
    /// The clamped REQUEST, not how long the film ran.
    pub seconds: Option<f64>,
    pub attempts: u32,
    pub adjusted: Vec<String>,
    /// How long the last attempt ran.
    pub elapsed: Option<f64>,
}

impl Series {
    fn new(state: &str, reason: String) -> Series {
        Series { state: state.to_string(), reason, frames: Vec::new(), dropped_frames: 0, dropped_bytes: 0, bytes: 0, seconds: None, attempts: 0, adjusted: Vec::new(), elapsed: None }
    }

    #[must_use]
    pub fn frame_count(&self) -> usize {
        self.frames.len()
    }
}

/// `round(x, places)`: correctly rounded from the exact binary value, ties to even, as Python's `round` does it.
#[must_use]
pub fn round(x: f64, places: usize) -> f64 {
    if !x.is_finite() {
        return x;
    }
    format!("{x:.places$}").parse().unwrap_or(x)
}

fn clamp_note(name: &str, v: &Value, default: Number, low: Number, high: Number, cast: Cast, adjusted: &mut Vec<String>) -> Number {
    // every bound here is a constant that fits an i64, so `clamped` cannot refuse the call
    let got = numeric::clamped(name, v, default, low, high, cast, true).unwrap_or(numeric::Clamp { value: default, note: None });
    if let Some(n) = got.note {
        adjusted.push(n);
    }
    got.value
}

fn as_f64(n: Number) -> f64 {
    match n {
        Number::Int(i) => i as f64,
        Number::Float(f) => f,
    }
}

fn as_i64(n: Number) -> i64 {
    match n {
        Number::Int(i) => i,
        Number::Float(f) => f as i64,
    }
}

/// `motion.capture` / `_capture`: film the page `page` is already on. Never navigates, never judges.
///
/// States:
/// * `filmed`: at least one frame arrived AND was kept;
/// * `refused:budget`: frames arrived and the byte budget (or the frame count) could not hold even one. A fact about the caller's number, not the
///   page, and deliberately not retried;
/// * `refused:no-frames`: the screencast started and delivered nothing at all, on every attempt. NOT stillness;
/// * `unverified:motion`: the browser went away mid-film, or the page did not answer the start in time.
#[must_use]
pub fn capture(b: &Browser, page: &Page, ask: &Ask) -> Series {
    capture_with(b, page, ask, None)
}

/// [`capture`] with `on_started`: a hook that fires immediately after the screencast starts and before any frame is read, which is how a caller films a NAVIGATION without this
/// function ever performing one (`learn`'s raw `Page.navigate` from inside the film).
///
/// ONCE PER ATTEMPT, not once per call. This retries up to `RETRIES + 1` times when no frames arrive, and each attempt starts a fresh screencast, so a caller navigating from the hook
/// re-navigates on each: that is what a retry of a filmed navigation has to mean, and it matters on a WebGL route, where `refused:no-frames` is common. A hook that fails is a film
/// that refuses (`unverified:motion`), never a stream left running.
#[must_use]
pub fn capture_with(b: &Browser, page: &Page, ask: &Ask, on_started: Option<&dyn Fn() -> Result<(), CdpError>>) -> Series {
    let mut adjusted: Vec<String> = Vec::new();
    let seconds = as_f64(clamp_note("seconds", &Value::Float(ask.seconds), Number::Float(DEFAULT_SECONDS), Number::Float(MIN_SECONDS), Number::Float(MAX_SECONDS), Cast::Float, &mut adjusted));
    let max_frames = as_i64(clamp_note("max_frames", &Value::Int(ask.max_frames), Number::Int(DEFAULT_MAX_FRAMES), Number::Int(1), Number::Int(MAX_MAX_FRAMES), Cast::Int, &mut adjusted));
    let byte_budget = as_i64(clamp_note("byte_budget", &Value::Int(ask.byte_budget), Number::Int(default_byte_budget()), Number::Int(1024), Number::Int(MAX_BYTE_BUDGET), Cast::Int, &mut adjusted));
    let quality = as_i64(clamp_note("quality", &Value::Int(ask.quality), Number::Int(80), Number::Int(1), Number::Int(100), Cast::Int, &mut adjusted));
    let every_nth = as_i64(clamp_note("every_nth", &Value::Int(ask.every_nth), Number::Int(1), Number::Int(1), Number::Int(60), Cast::Int, &mut adjusted));
    let max_width = ask.max_width.map(|w| as_i64(clamp_note("max_width", &Value::Int(w), Number::Int(w), Number::Int(16), Number::Int(4096), Cast::Int, &mut adjusted)));
    let mut fmt = ask.format.as_str();
    if fmt != "jpeg" && fmt != "png" {
        adjusted.push(format!("format {} is not one chrome streams, using jpeg", iris_verdict::pystr::str_repr(fmt)));
        fmt = "jpeg";
    }
    let mut params = vec![("format", CdpValue::Str(fmt.to_string())), ("everyNthFrame", CdpValue::Int(every_nth))];
    if fmt == "jpeg" {
        params.push(("quality", CdpValue::Int(quality)));
    }
    if let Some(w) = max_width.filter(|w| *w != 0) {
        params.push(("maxWidth", CdpValue::Int(w)));
        // chrome scales to fit; this never crops
        params.push(("maxHeight", CdpValue::Int(w * 4)));
    }
    let params = codec::dict(params);

    // THE HARD WALL-CLOCK BOUND, over the retries and not merely over one of them, and it covers the CDP calls (T-08). A caller's own wall clock
    // outranks the retry allowance.
    let began_all = Instant::now();
    let mut hard = began_all + Duration::from_secs_f64((seconds * f64::from(RETRIES + 1)).min(MAX_SECONDS));
    if let Some(d) = ask.deadline {
        hard = hard.min(d);
    }
    let mut attempts = 0_u32;
    let mut elapsed: Option<f64> = None;
    let mut last_dropped = (0_u64, 0_u64);
    let start_method = crate::seam::cdp_method("motion", "Page.startScreencast");
    for attempt in 0..=RETRIES {
        if Instant::now() >= hard {
            break;
        }
        attempts = attempt + 1;
        let began = Instant::now();
        let film = FilmAsk {
            start_method: &start_method,
            params: params.clone(),
            window: Duration::from_secs_f64(seconds),
            hard: Deadline::at(hard),
            max_frames: usize::try_from(max_frames).unwrap_or(1),
            raw_budget: usize::try_from(byte_budget).unwrap_or(1024),
            on_started: on_started.map(OnStarted),
        };
        let got = match b.film(&page.session, &film) {
            Ok(f) => f,
            Err(e) => return browser_error(&e, seconds, attempts, adjusted, elapsed),
        };
        elapsed = Some(began.elapsed().as_secs_f64());
        if let Some(e) = &got.start_error {
            // A START THAT FAILED is the Python's `BrowserError` out of `b.call`, caught outside the retry loop: not retried, not "no frames"
            return browser_error(e, seconds, attempts, adjusted, elapsed);
        }
        let dropped = got.bad + got.lost;
        if !got.frames.is_empty() {
            let frames = decode(&got);
            let total: u64 = frames.iter().map(|f| f.bytes as u64).sum();
            let mut out = Series::new("filmed", format!("{} frame(s) over {seconds:.2}s, {total} bytes", frames.len()));
            out.frames = frames;
            out.dropped_frames = dropped;
            out.dropped_bytes = got.lost_bytes;
            out.bytes = total;
            out.seconds = Some(seconds);
            out.elapsed = elapsed;
            out.attempts = attempts;
            out.adjusted = adjusted;
            return out;
        }
        last_dropped = (dropped, got.lost_bytes);
        if got.received > 0 {
            // FRAMES CAME AND NONE FIT: a fact about the caller's byte budget, not about the page, and retrying it would burn the whole bound to fail the
            // same way three more times. Reporting it as no-frames would blame the browser for a number the caller chose.
            let mut out = Series::new(
                "refused:budget",
                format!(
                    "{} frame(s) arrived and the byte budget of {byte_budget} could not hold one of them ({} bytes dropped); iris filmed fine, the budget did not fit",
                    got.received, got.lost_bytes
                ),
            );
            out.dropped_frames = dropped;
            out.dropped_bytes = got.lost_bytes;
            out.seconds = Some(seconds);
            out.attempts = attempts;
            out.adjusted = adjusted;
            out.elapsed = elapsed;
            return out;
        }
    }
    let mut out = Series::new(
        "refused:no-frames",
        format!(
            "the screencast started {attempts} time(s) and delivered no frames at all; that is NOT the page holding still, it is iris unable to film it (a settled page still sends one frame)"
        ),
    );
    // CARRIED, not discarded: if frames arrived and every one of them failed to decode, these are the only numbers that say so
    out.dropped_frames = last_dropped.0;
    out.dropped_bytes = last_dropped.1;
    out.seconds = Some(seconds);
    out.attempts = attempts;
    out.adjusted = adjusted;
    out
}

/// A `BrowserError` mid-film. THE REASON MUST NOT ASSERT A CAUSE IT DID NOT CHECK: a timeout is the PAGE not answering, and calling it "the browser
/// went away" is the misattribution the frozen Python's first version made.
fn browser_error(e: &CdpError, seconds: f64, attempts: u32, adjusted: Vec<String>, elapsed: Option<f64>) -> Series {
    let text = crate::oneshot::failure_text(e, Duration::ZERO);
    let cause = if text.to_lowercase().contains("timeout") { "the page did not answer in time while filming" } else { "the browser went away while filming" };
    let mut out = Series::new("unverified:motion", format!("{cause}: {text}"));
    out.seconds = Some(seconds);
    out.attempts = attempts;
    out.adjusted = adjusted;
    out.elapsed = elapsed;
    out
}

/// The kept frames as the Python holds them: `t` is the seconds since the first frame that ARRIVED, rounded to four places.
fn decode(got: &FilmCapture) -> Vec<FilmFrame> {
    let zero = got.first_at.or_else(|| got.frames.first().map(|f: &Frame| f.at));
    got.frames
        .iter()
        .filter_map(|f| {
            let data = b64_decode(&f.data)?;
            let t = zero.map_or(0.0, |z| f.at.saturating_duration_since(z).as_secs_f64());
            Some(FilmFrame { t: round(t, 4), bytes: data.len(), data })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_is_pythons_not_a_multiplication_away_from_it() {
        assert_eq!(round(2.675, 2), 2.67, "2.675 is below the tie in binary, as Python's round says");
        assert_eq!(round(0.5, 0), 0.0, "ties to even");
        assert_eq!(round(1.5, 0), 2.0);
        assert_eq!(round(0.03125, 4), 0.0312);
        assert!(round(f64::NAN, 2).is_nan());
    }

    #[test]
    fn the_defaults_are_the_pythons() {
        let a = Ask::new(3.0);
        assert_eq!((a.max_frames, a.byte_budget, a.quality, a.every_nth), (300, 48 * 1024 * 1024, 80, 1));
    }
}
