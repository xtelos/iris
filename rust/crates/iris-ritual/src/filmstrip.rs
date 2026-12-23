//! The artifact a reader can actually read: one PNG holding a whole film (`iris/filmstrip.py`, P8-31).
//!
//! [`crate::motion::capture`] returns a list of frames, and a list of frames is not evidence anybody looks at. This tiles them into one contact sheet
//! with each frame's elapsed time drawn on it and reports a small, boring reading beside every frame (its ink, how much changed since the frame
//! before it, a hash of its bytes).
//!
//! **NOTHING HERE MINTS A VERDICT AND NOTHING HERE MOVES ONE** (I-8). The shoot hangs the result off its own `film` key and the verdict is decided
//! before the first frame is streamed, so a film cannot feed an arm; a film that refuses (`refused:no-frames`, `refused:budget`,
//! `unverified:motion`, `unverified:filmstrip`) is legible in `film.state` and never in the verdict. A contact sheet is a derived picture of a
//! recording and is never evidence of its own (the contact sheet stays the verification artifact; the film of a page is not read by any arm).
//!
//! The composition runs in a scratch `about:blank` target, never in the page under test (Chrome is the image decoder, so iris needs no imaging
//! crate and a page with a restrictive CSP cannot turn "here is the film" into "the composite would not run"). The frames are requested as PNG,
//! never jpeg: the per-frame hash has to be able to say two frames are the same picture, and hashing lossy bytes cannot (P4-03: 299 unique frames
//! out of 299 on a CSS spinner that visibly repeats every second). The sheet is SUBSAMPLED, never truncated: evenly across the frames held, ends
//! included, and the result says how many of how many are on it.
//!
//! The contact sheet's bytes leave through [`Built::sheet`], never the result (a verdict is JSON; base64 of a PNG in it would help nobody), and the
//! caller writes them through the out-path door AFTER the winning run of a `--repeat` is known.

use iris_cdp::{Browser, Page};
use iris_verdict::Value;

use crate::graduation::sha256_hex;
use crate::motion::{self, Ask, Series};
use crate::visual::{self, b64_decode, Scratch};
use crate::pagejs;

/// How many frames a contact sheet holds before the series is subsampled (a 6x6 grid): a legibility ceiling, not a memory one.
pub const DEFAULT_MAX_TILES: i64 = 36;
pub const MAX_MAX_TILES: i64 = 144;
/// The width each frame is streamed at: chrome scales at the source, far cheaper than streaming full-size PNGs and shrinking them afterwards.
pub const DEFAULT_FRAME_WIDTH: i64 = 480;
/// Seconds of film a `--film` asks for by default.
pub const DEFAULT_SECONDS: f64 = motion::DEFAULT_SECONDS;
/// EVERY FRAME. `everyNthFrame` above 1 MANUFACTURES a refusal and blames the page for it: a settled page emits exactly ONE frame, so chrome waits for
/// an nth that never comes. Thinning happens AFTER capture, by [`subsample`], the only place a thinning can state what it dropped.
pub const DEFAULT_EVERY_NTH: i64 = 1;
/// `visual.DEFAULT_CHANNEL_TOLERANCE`.
pub const TOLERANCE: i64 = visual::INK_TOLERANCE;
/// The scratch target's own timeout for every call (`timeout=60.0`).
pub const READ_TIMEOUT: f64 = 60.0;
/// The scratch document's name for the film.
const FILM_NAME: &str = "__iris_film";

/// A contact sheet and the result that describes it.
#[derive(Clone, Debug)]
pub struct Built {
    /// The `film` key of a shoot: every key of `filmstrip.RESULT_KEYS`.
    pub result: Value,
    /// The sheet as a PNG, when one was asked for and was composed.
    pub sheet: Option<Vec<u8>>,
}

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

/// `filmstrip.result`: a full-shaped film result. Every key of `RESULT_KEYS` is present, in that order, `null` unless a default or the caller says.
#[must_use]
pub fn result(state: &str, reason: &str, extra: &[(&str, Value)]) -> Value {
    const KEYS: [&str; 17] =
        ["state", "reason", "path", "frames", "frame_count", "tiled", "subsampled", "seconds", "sheet_bytes", "columns", "rows", "dropped_frames", "dropped_bytes", "series_state", "attempts", "adjusted", "tolerance"];
    let default = |k: &str| match k {
        "state" => s(state),
        "reason" => s(reason),
        "frames" | "adjusted" => Value::List(Vec::new()),
        "frame_count" | "tiled" | "dropped_frames" | "dropped_bytes" => Value::Int(0),
        "subsampled" => Value::Bool(false),
        _ => Value::Null,
    };
    Value::Dict(KEYS.iter().map(|k| ((*k).to_string(), extra.iter().rev().find(|(n, _)| n == k).map_or_else(|| default(k), |(_, v)| v.clone()))).collect())
}

/// `filmstrip.subsample`: indices to keep, spread evenly across the WHOLE series, ends included. Never the first `keep`: a contact sheet built from the
/// head of a film answers a question about the first half of it while looking exactly like an answer about all of it.
#[must_use]
pub fn subsample(count: usize, keep: usize) -> Vec<usize> {
    if count == 0 {
        return Vec::new();
    }
    if keep >= count {
        return (0..count).collect();
    }
    if keep <= 1 {
        return vec![0];
    }
    let step = (count - 1) as f64 / (keep - 1) as f64;
    let mut out: Vec<usize> = (0..keep).map(|i| (i as f64 * step).round_ties_even() as usize).collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// `filmstrip._grid`: columns for `n` tiles, as square as possible, wider than tall.
#[must_use]
pub fn grid(n: usize) -> i64 {
    if n <= 1 {
        1
    } else {
        (n as f64).sqrt().ceil() as i64
    }
}

fn number(v: Option<&Value>) -> Option<f64> {
    match v {
        Some(Value::Int(n)) => Some(*n as f64),
        Some(Value::Float(f)) => Some(*f),
        _ => None,
    }
}

/// `_round`: `None` stays `None`, anything else is `round(float(value), 6)`.
fn round6(v: Option<&Value>) -> Value {
    number(v).map_or(Value::Null, |f| Value::Float(motion::round(f, 6)))
}

/// `filmstrip.build`: read a `motion.capture` series, and compose a sheet only because one was asked for (`want_sheet`: a `--film` always asks).
///
/// NOTHING IS COMPOSITED, CONVERTED OR BASE64'D WHEN NO SHEET WAS WANTED. A film is 30 tiles rather than one image.
#[must_use]
pub fn build(b: &Browser, page: &Page, series: &Series, want_sheet: bool) -> Built {
    let carried: Vec<(&'static str, Value)> = vec![
        ("series_state", s(&series.state)),
        ("dropped_frames", Value::Int(i64::try_from(series.dropped_frames).unwrap_or(i64::MAX))),
        ("dropped_bytes", Value::Int(i64::try_from(series.dropped_bytes).unwrap_or(i64::MAX))),
        ("seconds", series.seconds.map_or(Value::Null, Value::Float)),
        ("attempts", Value::Int(i64::from(series.attempts))),
        ("adjusted", Value::List(series.adjusted.iter().map(|a| s(a)).collect())),
        ("tolerance", Value::Int(TOLERANCE)),
    ];
    let with = |extra: Vec<(&'static str, Value)>| -> Vec<(&'static str, Value)> { carried.iter().cloned().chain(extra).collect() };
    let none = |v: Value| Built { result: v, sheet: None };
    let frames = &series.frames;
    if series.state != "filmed" || frames.is_empty() {
        // THE SERIES' OWN REFUSAL, CARRIED VERBATIM AND NOT RESTATED, and never a sheet out of nothing: an empty contact sheet is a picture of a page
        // holding still. (`filmed` with no frames is a contradiction the Python reads as `unverified:filmstrip`; the typed series cannot say it.)
        let state = if series.state.is_empty() { "unverified:filmstrip" } else { series.state.as_str() };
        let reason = if series.reason.is_empty() { "there was no film to read" } else { series.reason.as_str() };
        return none(result(state, reason, &carried));
    }
    // `_clamp_tiles(max_tiles)`: the CLI never names a number of tiles, so the default is what is kept (and it lies inside `[1, MAX_MAX_TILES]`)
    let keep = usize::try_from(DEFAULT_MAX_TILES.clamp(1, MAX_MAX_TILES)).unwrap_or(36);
    let picked = subsample(frames.len(), keep);
    let labels: Vec<Value> = picked.iter().map(|i| s(&format!("{:.2}s", frames[*i].t))).collect();
    let (keep_w, keep_h) = visual::viewport_crop(b, page);
    let sources: Vec<&[u8]> = picked.iter().map(|i| frames[*i].data.as_slice()).collect();
    let read = (|| -> Result<Value, iris_cdp::CdpError> {
        let scratch = Scratch::open(b, READ_TIMEOUT)?;
        scratch.load_frames(&sources, FILM_NAME, 1)?;
        scratch.json_call_over(
            pagejs::film_function(),
            FILM_NAME,
            &[Value::Int(TOLERANCE), keep_w, keep_h, Value::Int(grid(picked.len())), Value::Bool(want_sheet), Value::List(labels), Value::Int(DEFAULT_FRAME_WIDTH)],
        )
    })();
    let reading = match read {
        Ok(r) => r,
        Err(e) => {
            // A film iris took and then could not READ is blindness about the film, never a claim about the page
            let why = crate::oneshot::failure_text(&e, std::time::Duration::ZERO);
            let reason = format!("iris filmed {} frame(s) and could not read them: {why}", frames.len());
            return none(result("unverified:filmstrip", &reason, &with(vec![("frame_count", Value::Int(frames.len() as i64))])));
        }
    };
    let readings: Vec<Value> = match reading.get("readings") {
        Some(Value::List(r)) => r.clone(),
        _ => Vec::new(),
    };
    if readings.len() != picked.len() {
        // POSITIONAL ZIP, SO A SHORT LIST IS A SILENT LIE: one missing reading shifts every later frame onto the NEXT frame's ink and label
        let reason = format!("the filmstrip read returned {} reading(s) for {} frame(s), so iris cannot say which reading belongs to which frame", readings.len(), picked.len());
        return none(result("unverified:filmstrip", &reason, &with(vec![("frame_count", Value::Int(frames.len() as i64))])));
    }
    let out_frames: Vec<Value> = picked
        .iter()
        .enumerate()
        .map(|(slot, idx)| {
            let f = &frames[*idx];
            let r = &readings[slot];
            Value::Dict(vec![
                ("index".to_string(), Value::Int(*idx as i64)),
                ("t".to_string(), Value::Float(f.t)),
                ("bytes".to_string(), Value::Int(f.bytes as i64)),
                // WHICH FRAME `changed` IS AGAINST, said rather than inferred: on a subsampled film the previous frame of THIS listing is not the previous frame of the film
                ("changed_from".to_string(), if slot == 0 { Value::Null } else { Value::Int(picked[slot - 1] as i64) }),
                // THE HASH IS OVER THE FRAME BYTES AS CHROME SENT THEM (PNG, so two frames of an unchanging page hash the same)
                ("hash".to_string(), s(&sha256_hex(&f.data)[..16])),
                ("ink".to_string(), round6(r.get("ink"))),
                ("changed".to_string(), round6(r.get("changed"))),
                // WHAT WAS ACTUALLY MEASURED: a silently uncropped film reports a scrollbar-inclusive `ink`, and these two are the field a caller could check
                ("w".to_string(), r.get("w").cloned().unwrap_or(Value::Null)),
                ("shot_w".to_string(), r.get("shot_w").cloned().unwrap_or(Value::Null)),
            ])
        })
        .collect();
    let sheet = if want_sheet { reading.get("sheet").and_then(Value::as_str).and_then(b64_decode) } else { None };
    let subsampled = picked.len() < frames.len();
    // THE MEASURED SPAN, never the seconds the caller ASKED for: every drop `motion` makes is a TAIL drop
    let span = frames.last().map_or(0.0, |f| f.t);
    let mut note = String::new();
    if subsampled {
        note.push_str(&format!("; {} of {} frames are on the sheet, sampled evenly across the frames iris HELD rather than truncated to the first {}", picked.len(), frames.len(), picked.len()));
    }
    if series.dropped_frames > 0 {
        // AND THE FILM ITSELF WAS CUT, said as a cut rather than as a count: the missing frames are the END of the film
        note.push_str(&format!(
            "; and the FILM was cut short at the source: {} further frame(s) ({} bytes) arrived after the {} kept here and were dropped, so this covers the FIRST {span:.2}s of the {:.2}s asked for",
            series.dropped_frames,
            series.dropped_bytes,
            frames.len(),
            series.seconds.unwrap_or(0.0)
        ));
    }
    let reason = format!("{} frame(s) read spanning {span:.2}s{note}", frames.len());
    let sheet_bytes = sheet.as_ref().map_or(Value::Null, |b| Value::Int(b.len() as i64));
    let r = result(
        "filmed",
        &reason,
        &with(vec![
            ("frames", Value::List(out_frames)),
            ("frame_count", Value::Int(frames.len() as i64)),
            ("tiled", Value::Int(if want_sheet { picked.len() as i64 } else { 0 })),
            ("subsampled", Value::Bool(subsampled)),
            ("sheet_bytes", sheet_bytes),
            ("columns", reading.get("columns").cloned().unwrap_or(Value::Null)),
            ("rows", reading.get("rows").cloned().unwrap_or(Value::Null)),
        ]),
    );
    Built { result: r, sheet }
}

/// `filmstrip.record`: film the page `page` is already on, read it, and hand back the sheet. One door. PNG frames at 480 wide, every frame.
///
/// Navigates nothing and judges nothing: the verdict this film sits beside was decided before a single frame was streamed.
#[must_use]
pub fn record(b: &Browser, page: &Page, seconds: f64) -> Built {
    let ask = Ask { format: "png".to_string(), every_nth: DEFAULT_EVERY_NTH, max_width: Some(DEFAULT_FRAME_WIDTH), ..Ask::new(seconds) };
    let series = motion::capture(b, page, &ask);
    build(b, page, &series, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sheet_is_subsampled_evenly_and_never_truncated() {
        assert_eq!(subsample(0, 36), Vec::<usize>::new());
        assert_eq!(subsample(5, 36), vec![0, 1, 2, 3, 4]);
        assert_eq!(subsample(100, 1), vec![0]);
        let picked = subsample(180, 36);
        assert_eq!((picked.first(), picked.last(), picked.len()), (Some(&0), Some(&179), 36), "first and last are always kept, across the whole span");
        assert!(picked.windows(2).all(|w| w[0] < w[1]));
        // Python's round() is half-to-even: 0.5 -> 0, 1.5 -> 2, 2.5 -> 2
        assert_eq!(subsample(4, 3), vec![0, 2, 3], "the step is 1.5: indices 0, 1.5 -> 2, 3");
        assert_eq!(subsample(6, 3), vec![0, 2, 5], "the step is 2.5: 0, 2.5 -> 2, 5");
    }

    #[test]
    fn the_grid_is_as_square_as_it_can_be() {
        assert_eq!((grid(0), grid(1), grid(2), grid(4), grid(5), grid(36), grid(37)), (1, 1, 2, 2, 3, 6, 7));
    }

    #[test]
    fn a_result_carries_every_key_in_the_pythons_order() {
        let r = result("unverified:filmstrip", "why", &[]);
        let Value::Dict(items) = &r else { panic!() };
        let keys: Vec<&str> = items.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, ["state", "reason", "path", "frames", "frame_count", "tiled", "subsampled", "seconds", "sheet_bytes", "columns", "rows", "dropped_frames", "dropped_bytes", "series_state", "attempts", "adjusted", "tolerance"]);
        assert_eq!(r.get("tolerance"), Some(&Value::Null), "a film that was never taken has no tolerance");
        assert_eq!(r.get("attempts"), Some(&Value::Null));
    }
}
