//! Did this page return to a picture it has already shown (`iris/recurrence.py`, P8-31).
//!
//! A page that comes back to a frame it showed a moment ago has not settled. That is what a spinner IS, and it is the one thing the settle watch
//! could never see: `wait_for_capture` reads the accessibility tree and a content digest, and a spinner changes neither.
//!
//! **THIS MINTS NO ARM OF ITS OWN** (I-8, I-15). It feeds `unverified:unsettled`, which already says the right sentence, and only ever in ONE
//! direction: the shoot turns a `settled: true` into `false` when this says `recurred`, never the reverse, and a page the DOM watch already refused is
//! refused for that reason. Zero frames is `unverified:recurrence`, never `progressing` (zero frames is never stillness: a screencast that delivered
//! nothing is iris unable to film, the OPPOSITE of iris looking and finding nothing). It is opt-in (`--recurrence`): off means no film at all.
//!
//! THE INSTRUMENT IS PART OF THE SPEC (P4-03's first pass got it wrong and four documents were rewritten on the wrong number): PNG frames, never jpeg;
//! `visual`'s own channel tolerance (8); swept by LAG, never scanned consecutively, because recurrence is a claim about a PERIOD. A cycle is a step
//! function: a `1s` spinner matches at lag 60 and not at 59 or 61, while a page that merely holds still matches at EVERY lag. The neighbour test is the
//! whole discriminator, and a neighbour iris never compared is not evidence of a step (the safe direction: no arm fires).
//!
//! It runs on what is LEFT of the caller's settle budget, and says so when there was not enough: a spinner settles FAST, so the leftover is largest on
//! exactly the pages this exists to catch, and an app that spends its whole budget mounting gets no pixel check and keeps today's verdict (the
//! negative control: an animated WebGL scene that progresses and never returns must never become permanently unverified).

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use iris_cdp::{Browser, Page};
use iris_verdict::numeric::{self, Cast, Number};
use iris_verdict::Value;

use crate::motion::{self, Ask, Series};
use crate::pagejs;
use crate::visual::{Scratch, INK_TOLERANCE};

/// Where in the film to take the frames a lag is measured FROM: more than one, because a single base can miss a real period by PHASE.
pub const DEFAULT_BASES: [i64; 3] = [2, 8, 18];
/// The longest period this looks for, in FRAMES (2.5 s at 60 fps).
pub const DEFAULT_MAX_LAG: i64 = 150;
/// The fewest frames that can produce any comparison at all, whatever the rate.
pub const MIN_FRAMES: usize = 8;
/// Seconds of film to ask for when the budget allows it.
pub const DEFAULT_FILM_SECONDS: f64 = 3.5;
/// The shortest gap that counts as a CYCLE rather than a flicker, IN SECONDS (a frame count only means a duration at a known rate).
pub const MIN_CYCLE_SECONDS: f64 = 0.3;
/// The shortest film worth sweeping, in seconds of wall clock.
pub const MIN_FILM_SPAN_SECONDS: f64 = 0.75;
/// The bound on the SWEEP, which the settle budget deliberately does not cover: proportional to what the film produced, not to its duration.
pub const SWEEP_TIMEOUT: f64 = 30.0;
/// How many frames go into one CDP message when the sweep loads a film.
const PUSH_BATCH: usize = 6;
/// Below this, a film really was starved of budget rather than of repaints.
const SHORT_FILM_SECONDS: f64 = 1.0;
/// The scratch document's name for the film.
const FRAMES_NAME: &str = "__iris_frames";

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

fn int(n: usize) -> Value {
    Value::Int(i64::try_from(n).unwrap_or(i64::MAX))
}

/// `recurrence.result`: a full-shaped recurrence result, every key of `RESULT_KEYS` in order.
#[must_use]
pub fn result(state: &str, reason: &str, extra: &[(&str, Value)]) -> Value {
    const KEYS: [&str; 16] = ["state", "reason", "lag", "seconds_apart", "base", "matches", "frames", "bases", "max_lag", "swept_max_lag", "min_lag", "fps", "tolerance", "compares", "film_seconds", "series_state"];
    let default = |k: &str| match k {
        "state" => s(state),
        "reason" => s(reason),
        "matches" => Value::List(Vec::new()),
        "frames" | "compares" => Value::Int(0),
        _ => Value::Null,
    };
    Value::Dict(KEYS.iter().map(|k| ((*k).to_string(), extra.iter().rev().find(|(n, _)| n == k).map_or_else(|| default(k), |(_, v)| v.clone()))).collect())
}

/// What [`prepare`] settled before any browser call: the clamped inputs, what every result carries, and the film's own arithmetic.
#[derive(Clone, Debug)]
pub struct Plan {
    pub tolerance: i64,
    pub bases: Vec<i64>,
    pub max_lag: i64,
    /// The keys every result of this sweep carries (`bases`, `max_lag`, `tolerance`, `series_state`, and what the film's rate gives).
    pub carried: Vec<(&'static str, Value)>,
    pub min_lag: i64,
    pub first_base: i64,
    pub span: f64,
}

/// `recurrence.sweep` up to the point a browser is needed: clamp the inputs, refuse a series that is not a film, and refuse a film too short to look for
/// a period in. `Err` is the finished result. PURE, so it is tested without a browser.
///
/// # Errors
/// The finished `unverified:recurrence` result: the series' own refusal carried (never rounded to `progressing`), or a film too short to sweep.
pub fn prepare(series: &Series, tolerance: i64, bases: &[i64], max_lag: i64) -> Result<Plan, Value> {
    let clamp = |name: &str, v: i64, default: i64, low: i64, high: i64| {
        match numeric::clamped(name, &Value::Int(v), Number::Int(default), Number::Int(low), Number::Int(high), Cast::Int, false).map_or(Number::Int(default), |c| c.value) {
            Number::Int(i) => i,
            Number::Float(f) => f as i64,
        }
    };
    let tolerance = clamp("tolerance", tolerance, INK_TOLERANCE, 0, 255);
    let max_lag = clamp("max_lag", max_lag, DEFAULT_MAX_LAG, 1, 3600);
    let bases: Vec<i64> = {
        let kept: BTreeSet<i64> = bases.iter().copied().filter(|x| (0..3600).contains(x)).collect();
        if kept.is_empty() {
            DEFAULT_BASES.to_vec()
        } else {
            kept.into_iter().collect()
        }
    };
    let mut carried: Vec<(&'static str, Value)> =
        vec![("bases", Value::List(bases.iter().map(|b| Value::Int(*b)).collect())), ("max_lag", Value::Int(max_lag)), ("tolerance", Value::Int(tolerance)), ("series_state", s(&series.state))];
    let frames = &series.frames;
    if series.state != "filmed" || frames.is_empty() {
        // THE SERIES' OWN REFUSAL, and never rounded to `progressing`. `motion` returning `refused:no-frames` is iris unable to film, which is the
        // OPPOSITE of iris looking and finding nothing: zero frames is exactly what a settled page looks like.
        let why = if series.reason.is_empty() { series.state.as_str() } else { series.reason.as_str() };
        return Err(result("unverified:recurrence", &format!("iris could not film this page to look for a period in it: {why}"), &carried));
    }
    carried.push(("frames", int(frames.len())));
    let span = frames.last().map_or(0.0, |f| f.t);
    carried.push(("film_seconds", Value::Float(span)));
    // THE DELIVERED RATE, from the film's own clock. Every threshold below is a DURATION converted through this, never a frame count assumed to be 60fps.
    let fps = if span > 0.0 && frames.len() > 1 { (frames.len() - 1) as f64 / span } else { 0.0 };
    carried.push(("fps", if fps != 0.0 { Value::Float(motion::round(fps, 2)) } else { Value::Null }));
    let min_lag: i64 = if fps != 0.0 { ((MIN_CYCLE_SECONDS * fps).ceil() as i64).max(1) } else { 0 };
    carried.push(("min_lag", if min_lag != 0 { Value::Int(min_lag) } else { Value::Null }));
    let first_base = bases.iter().copied().min().unwrap_or(0);
    if frames.len() < MIN_FRAMES || span < MIN_FILM_SPAN_SECONDS || fps == 0.0 || (frames.len() as i64) <= first_base + min_lag + 1 {
        // TOO SHORT TO ANSWER, said as such: `progressing` would read as "iris looked for a period and this page has none", over a film that could not have shown one. And the reason
        // must not assert a cause it did not check: a page that has genuinely stopped repainting sends ONE frame however long iris films for.
        let asked = series.seconds.unwrap_or(0.0);
        let dropped = series.dropped_frames;
        let why = if dropped > 0 {
            // IRIS'S OWN BYTE BUDGET CUT THIS FILM, and blaming the page for it is the misattribution this repo has three bullets about
            format!(
                "iris kept {} of {} frame(s) within its own byte budget, so the film it has spans {span:.2}s and is too short to look for a period in. That is iris's limit, not a fact about the page",
                frames.len(),
                frames.len() as u64 + dropped
            )
        } else if span >= MIN_FILM_SPAN_SECONDS && frames.len() >= MIN_FRAMES {
            format!("the film runs {span:.2}s at about {fps:.1} frame(s) per second, which leaves no room for a cycle of at least {MIN_CYCLE_SECONDS:.2}s plus a frame to measure it from")
        } else if asked < SHORT_FILM_SECONDS {
            format!("there was only {asked:.2}s of the settle budget left to film with, so iris could not gather enough frames to look for a period; raise the budget if this page needs the pixel check")
        } else {
            format!(
                "iris filmed for {asked:.2}s and the page painted {} frame(s) in that time, which is too few to look for a period in. A screencast is change-driven, so this is most likely a page that has stopped repainting; it is not a claim either way",
                frames.len()
            )
        };
        return Err(result("unverified:recurrence", &format!("{why} (iris needs a film of at least {MIN_FILM_SPAN_SECONDS:.2}s and {MIN_FRAMES} frame(s) to sweep)"), &carried));
    }
    Ok(Plan { tolerance, bases, max_lag, carried, min_lag, first_base, span })
}

/// `recurrence.sweep`: look for a period in an already-captured film. Never navigates, never judges.
///
/// States: `recurred` (the film both DIFFERED and came back: a frame identical, at the tolerance, to one shown at least a cycle earlier);
/// `progressing` (the sweep ran and found no cycle: NOT a claim the page is finished, only that it never came back within the lags swept);
/// `unverified:recurrence` (iris could not film, could not read, or the film was too short to look for a period in).
#[must_use]
pub fn sweep(b: &Browser, series: &Series, tolerance: i64, bases: &[i64], max_lag: i64, timeout: f64) -> Value {
    let plan = match prepare(series, tolerance, bases, max_lag) {
        Ok(p) => p,
        Err(done) => return done,
    };
    let frames = &series.frames;
    let sources: Vec<&[u8]> = frames.iter().map(|f| f.data.as_slice()).collect();
    let read = (|| -> Result<Value, iris_cdp::CdpError> {
        let scratch = Scratch::open(b, timeout)?;
        scratch.load_frames(&sources, FRAMES_NAME, PUSH_BATCH)?;
        scratch.json_call_over(
            pagejs::recurrence_sweep_function(),
            FRAMES_NAME,
            &[Value::Int(plan.tolerance), Value::List(plan.bases.iter().map(|b| Value::Int(*b)).collect()), Value::Int(plan.max_lag)],
        )
    })();
    match read {
        Ok(reading) => analyse(series, &plan, &reading),
        Err(e) => {
            let why = crate::oneshot::failure_text(&e, Duration::ZERO);
            result("unverified:recurrence", &format!("iris filmed {} frame(s) and could not compare them: {why}", frames.len()), &plan.carried)
        }
    }
}

/// The half of `recurrence.sweep` that reads what the scratch document found (`{matches, skipped, compares, frames}`) and decides. PURE.
#[must_use]
pub fn analyse(series: &Series, plan: &Plan, reading: &Value) -> Value {
    let frames = &series.frames;
    let (max_lag, min_lag, first_base, span, tolerance) = (plan.max_lag, plan.min_lag, plan.first_base, plan.span, plan.tolerance);
    let mut carried = plan.carried.clone();
    let pair = |v: &Value, a: &str, z: &str| -> Option<(i64, i64)> {
        match (v.get(a), v.get(z)) {
            (Some(Value::Int(x)), Some(Value::Int(y))) => Some((*x, *y)),
            _ => None,
        }
    };
    // each match is `{base, lag, index}`; a row that does not read is not a match
    let matches: Vec<(Value, i64, i64, i64)> = match reading.get("matches") {
        Some(Value::List(rows)) => rows
            .iter()
            .filter_map(|m| match (pair(m, "base", "lag"), m.get("index")) {
                (Some((base, lag)), Some(Value::Int(index))) => Some((m.clone(), base, lag, *index)),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    };
    let compares = match reading.get("compares") {
        Some(Value::Int(n)) => *n,
        _ => 0,
    };
    carried.push(("compares", Value::Int(compares)));
    // THE LONGEST PERIOD THIS FILM COULD SHOW, which is not `max_lag`: a lag needs a frame `lag` positions past a base, and the film runs out first.
    let swept = (max_lag.min(frames.len() as i64 - 1 - first_base)).max(0);
    carried.push(("swept_max_lag", Value::Int(swept)));
    if compares == 0 {
        // NO COMPARISON HAPPENED: every candidate pair was out of range or a size mismatch, so the sweep ran and asked nothing. Blindness, not a finding.
        return result("unverified:recurrence", "the sweep compared no frames at all, so iris looked for nothing", &carried);
    }
    // A CYCLE IS A STEP FUNCTION, AND THAT IS THE WHOLE DISCRIMINATOR. No threshold: "did the lag either side also match" is a question about the shape of the signal.
    let matched: BTreeSet<(i64, i64)> = matches.iter().map(|(_, b, l, _)| (*b, *l)).collect();
    // PAIRS THE SWEEP GAVE UP ON, so `compared` is a fact rather than arithmetic
    let skipped: BTreeSet<(i64, i64)> = match reading.get("skipped") {
        Some(Value::List(rows)) => rows
            .iter()
            .filter_map(|r| match r {
                Value::List(p) if p.len() == 2 => match (&p[0], &p[1]) {
                    (Value::Int(a), Value::Int(z)) => Some((*a, *z)),
                    _ => None,
                },
                _ => None,
            })
            .collect(),
        _ => BTreeSet::new(),
    };
    let last = frames.len() as i64 - 1;
    let compared = |base: i64, lag: i64| (1..=max_lag).contains(&lag) && base + lag <= last && !skipped.contains(&(base, lag));
    let is_cycle = |base: i64, lag: i64| -> bool {
        if lag < min_lag {
            return false;
        }
        // A NEIGHBOUR IRIS NEVER COMPARED IS NOT EVIDENCE OF A STEP: refusing the match there is the safe direction
        [lag - 1, lag + 1].iter().all(|n| compared(base, *n) && !matched.contains(&(base, *n)))
    };
    let cycles: Vec<&(Value, i64, i64, i64)> = matches.iter().filter(|(_, b, l, _)| is_cycle(*b, *l)).collect();
    let rows = |of: &mut dyn Iterator<Item = &Value>| Value::List(of.take(20).cloned().collect());
    if !matches.is_empty() && cycles.is_empty() {
        // SOMETHING REPEATED, AND TOO FAST TO BE A LOADING CYCLE: a caret blink, a cursor, a one pixel shimmer. Reported rather than swallowed.
        let reason = format!(
            "iris found {} identical frame pair(s) but none of them is a PERIOD. Each was one of three things: under {MIN_CYCLE_SECONDS:.2}s apart (a flicker rather than a loading cycle), or matching at the lag either side of it too (a page holding still rather than one coming back round), or sitting at the edge of the film where iris never compared the lag either side and so has nothing to rule stillness out with. Not read as a page that failed to finish",
            matches.len()
        );
        let mut extra = carried.clone();
        extra.push(("matches", rows(&mut matches.iter().map(|m| &m.0))));
        return result("progressing", &reason, &extra);
    }
    if let Some(first) = cycles.first() {
        let (_, base, lag, index) = **first;
        // SECONDS, not just a frame count, because a lag is only meaningful against the rate chrome actually delivered
        let apart = usize::try_from(base).ok().zip(usize::try_from(index).ok()).and_then(|(a, z)| Some(motion::round(frames.get(z)?.t - frames.get(a)?.t, 3)));
        let reason = format!(
            "this page returned to a frame it had already shown: frame {index} is identical to frame {base} ({lag} frame(s), {} apart) at a channel tolerance of {tolerance}, and {} such pair(s) were found across {compares} comparison(s). A page that comes back to a picture it has already shown has not finished",
            apart.map_or("unknown time".to_string(), |a| format!("{a:.2}s")),
            cycles.len()
        );
        let mut extra = carried.clone();
        extra.push(("lag", Value::Int(lag)));
        extra.push(("seconds_apart", apart.map_or(Value::Null, Value::Float)));
        extra.push(("base", Value::Int(base)));
        extra.push(("matches", rows(&mut cycles.iter().map(|m| &m.0))));
        return result("recurred", &reason, &extra);
    }
    // THE CLAIM IS BOUNDED BY WHAT WAS SWEPT, and stated in SECONDS as well as frames
    let longest = (span != 0.0 && frames.len() > 1).then(|| motion::round(span * swept as f64 / (frames.len() - 1) as f64, 2));
    let reason = format!(
        "iris compared {compares} frame pair(s) across a {} frame film and never found the page back at a picture it had already shown. It looked for periods up to {swept} frame(s){}, so a longer cycle than that would not have been seen: this says the page did not repeat within the film, never that it has finished",
        frames.len(),
        longest.map_or(String::new(), |l| format!(" (about {l:.2}s)"))
    );
    result("progressing", &reason, &carried)
}

/// `recurrence.check`: film the page `page` is already on for `seconds`, then sweep it. One door. PNG at every frame, for the two reasons in the module
/// docstring: the comparison is over decoded pixels so a lossy frame is a different question, and `everyNthFrame` above 1 both coarsens the periods that
/// can be seen and manufactures a refusal on a page that emits one frame.
#[must_use]
pub fn check(b: &Browser, page: &Page, seconds: f64, film_deadline: Option<Instant>, timeout: f64) -> Value {
    let got = numeric::clamped("seconds", &Value::Float(seconds), Number::Float(DEFAULT_FILM_SECONDS), Number::Float(0.0), Number::Float(motion::MAX_SECONDS), Cast::Float, false)
        .unwrap_or(numeric::Clamp { value: Number::Float(DEFAULT_FILM_SECONDS), note: None });
    let seconds = match got.value {
        Number::Float(f) => f,
        Number::Int(i) => i as f64,
    };
    if seconds <= 0.0 {
        let note = got.note.map_or(String::new(), |n| format!("; {n}"));
        return result("unverified:recurrence", &format!("there was no time left in the settle budget to film this page, so iris did not look for a period{note}"), &[]);
    }
    // THE FILM GETS ITS OWN SHARE AND THE DEADLINE COVERS BOTH: a screencast that delivers nothing is retried, and on a WebGL route that is the normal
    // case, so a consumer spending a settle budget hands the deadline down rather than trusting the ask.
    let ask = Ask { format: "png".to_string(), every_nth: 1, max_frames: motion::MAX_MAX_FRAMES, deadline: film_deadline, ..Ask::new(seconds) };
    let series = motion::capture(b, page, &ask);
    sweep(b, &series, INK_TOLERANCE, &DEFAULT_BASES, DEFAULT_MAX_LAG, timeout)
}

/// `ritual._recurrence_check`: look for a period in what is LEFT of the caller's settle budget. `watched` is the FINAL watch's own seconds (not the
/// pre-bounce watch's). Never panics: a camera that falls over is not evidence about the app, and this runs after a verdict's worth of evidence
/// has already been gathered.
///
/// THE LEFTOVER IS THE BUDGET, a deliberate choice rather than a limitation smuggled in as a feature: reserving part of the budget up front would take
/// it from the watch, and the negative control (a 1137-node animated scene that spends 13.1 to 15.8 s of a 15 s budget) needs all of it. A spinner settles
/// fast, so the leftover is largest exactly on the pages this exists to catch. When there is not enough the answer is `unverified:recurrence` and the
/// settle verdict is UNCHANGED, which is today's behaviour said out loud.
#[must_use]
pub fn check_in_budget(b: &Browser, page: &Page, settle: Option<f64>, watched: f64) -> Value {
    let (budget, refusal) = crate::settle::settle_budget(settle);
    if refusal.is_some() || budget <= 0.0 {
        return result("unverified:recurrence", "nobody asked iris to watch this page settle, so it did not film it either", &[]);
    }
    let left = budget - watched;
    let seconds = left.min(DEFAULT_FILM_SECONDS);
    // THE SETTLE BUDGET BOUNDS THE FILM AND CANNOT BOUND THE SWEEP: the sweep is ANALYSIS, proportional to the frames the film produced, and the larger half
    // (measured 11.5 s on a 3.5 s film). So the sweep gets a bound of its OWN. One partial retry is worth paying for; three is not.
    check(b, page, seconds, Some(Instant::now() + Duration::from_secs_f64((seconds * 2.0).max(1.0))), SWEEP_TIMEOUT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_result_carries_every_key_in_the_pythons_order() {
        let r = result("progressing", "why", &[]);
        let Value::Dict(items) = &r else { panic!() };
        let keys: Vec<&str> = items.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, ["state", "reason", "lag", "seconds_apart", "base", "matches", "frames", "bases", "max_lag", "swept_max_lag", "min_lag", "fps", "tolerance", "compares", "film_seconds", "series_state"]);
        assert_eq!((r.get("frames"), r.get("compares"), r.get("lag")), (Some(&Value::Int(0)), Some(&Value::Int(0)), Some(&Value::Null)));
    }

    fn film_of(n: usize, fps: f64) -> Series {
        let frames = (0..n).map(|i| crate::motion::FilmFrame { t: crate::motion::round(i as f64 / fps, 4), bytes: 3, data: vec![1, 2, 3] }).collect();
        Series { state: "filmed".to_string(), reason: "ok".to_string(), frames, dropped_frames: 0, dropped_bytes: 0, bytes: 0, seconds: Some(3.5), attempts: 1, adjusted: Vec::new(), elapsed: None }
    }

    fn reading(matches: &[(i64, i64, i64)], compares: i64) -> Value {
        let rows = matches.iter().map(|(b, l, i)| Value::Dict(vec![("base".into(), Value::Int(*b)), ("lag".into(), Value::Int(*l)), ("index".into(), Value::Int(*i))])).collect();
        Value::Dict(vec![("matches".into(), Value::List(rows)), ("skipped".into(), Value::List(vec![])), ("compares".into(), Value::Int(compares)), ("frames".into(), Value::Int(0))])
    }

    fn state_of(v: &Value) -> &str {
        v.get("state").and_then(Value::as_str).unwrap_or("")
    }

    #[test]
    fn zero_frames_is_unverified_never_progressing() {
        // I-15: a series that did not film is refused BEFORE the scratch target is ever opened, and it is never `progressing`
        for state in ["refused:no-frames", "refused:budget", "unverified:motion", "filmed"] {
            let mut series = film_of(0, 60.0);
            series.state = state.to_string();
            let done = prepare(&series, 8, &DEFAULT_BASES, 150).expect_err("no film to sweep");
            assert_eq!(state_of(&done), "unverified:recurrence", "{state}");
            assert_eq!(done.get("series_state").and_then(Value::as_str), Some(state));
            assert!(done.get("reason").and_then(Value::as_str).is_some_and(|r| r.starts_with("iris could not film this page to look for a period in it")), "{state}");
        }
    }

    #[test]
    fn a_film_too_short_to_hold_a_period_is_refused_and_says_whose_limit_it_is() {
        let done = prepare(&film_of(5, 60.0), 8, &DEFAULT_BASES, 150).expect_err("five frames");
        assert_eq!(state_of(&done), "unverified:recurrence");
        let mut cut = film_of(5, 60.0);
        cut.dropped_frames = 7;
        let reason = prepare(&cut, 8, &DEFAULT_BASES, 150).expect_err("cut").get("reason").and_then(Value::as_str).unwrap().to_string();
        assert!(reason.contains("iris kept 5 of 12 frame(s) within its own byte budget"), "{reason}");
    }

    #[test]
    fn a_period_is_a_step_and_a_page_holding_still_is_not() {
        let series = film_of(100, 60.0);
        let plan = prepare(&series, 8, &DEFAULT_BASES, 150).expect("a film long enough");
        assert_eq!(plan.min_lag, 18, "0.3 s at 60 fps");
        // lag 60 from base 2 matches and lags 59 and 61 do not: a cycle
        let recurred = analyse(&series, &plan, &reading(&[(2, 60, 62)], 150));
        assert_eq!(state_of(&recurred), "recurred");
        assert_eq!((recurred.get("lag"), recurred.get("base")), (Some(&Value::Int(60)), Some(&Value::Int(2))));
        assert_eq!(recurred.get("seconds_apart"), Some(&Value::Float(1.0)));
        // the same lag matching with its neighbours too is a page that holds still
        let still = analyse(&series, &plan, &reading(&[(2, 59, 61), (2, 60, 62), (2, 61, 63)], 150));
        assert_eq!(state_of(&still), "progressing");
        // a match nearer than a cycle is a flicker, not a period
        let flicker = analyse(&series, &plan, &reading(&[(2, 5, 7)], 150));
        assert_eq!(state_of(&flicker), "progressing");
        // a match whose neighbour lies past the end of the film was never compared, and that is not evidence of a step
        let edge = analyse(&series, &plan, &reading(&[(2, 97, 99)], 150));
        assert_eq!(state_of(&edge), "progressing");
        // no comparison happened: blindness, never a finding
        assert_eq!(state_of(&analyse(&series, &plan, &reading(&[], 0))), "unverified:recurrence");
        // a sweep that found nothing says how far it looked, and that this is not "finished"
        let none = analyse(&series, &plan, &reading(&[], 150));
        assert_eq!(state_of(&none), "progressing");
        assert!(none.get("reason").and_then(Value::as_str).is_some_and(|r| r.contains("never that it has finished")));
        assert_eq!(none.get("swept_max_lag"), Some(&Value::Int(97)));
    }
}
