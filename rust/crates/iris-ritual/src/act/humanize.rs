//! The hand arrives (`actions_pacing._humanize_to`, P8-44): dispatch a glide to a point, the events paced in real time to the path's own absolute times.
//!
//! A glide dispatched as fast as the pipe allows arrives as a teleport with extra steps: the film samples the page, so a cursor that traverses in 4 ms is one frame wide however many
//! events it took. The sleep is between events and never before the first, so the total cost is the path's own duration. Each event tells the pointer where it is NOW (`passing`),
//! which writes no ledger: `moved_to` advances the move count that seeds the next path, so calling it per event would make a take stop reproducing from its seed.

use super::glide::MAX_DURATION;
use super::input::mouse;
use super::pointer::PointerModel;
use super::{Drive, Pt, R};

/// `_humanize_to(b, point, pointer, speed, timeout, target_size)`: `(measured seconds or None, notes)`. `None` means no path was dispatched (no pointer, a pointer that has never moved, or
/// one already there); `glide_seconds: None` beside `humanize: true` is how a reader tells "the hand moved" from "there was nowhere to move from". The seconds are MEASURED, not planned:
/// once per-event dispatch costs more than 1/60 s no sleeping happens and the real glide runs longer than the plan.
///
/// # Errors
/// The glide's `ValueError`, or a browser error from a dispatch (the caller's `except` arms own it).
pub fn humanize_to(d: &mut dyn Drive, point: Pt, pointer: Option<&mut dyn PointerModel>, speed: f64, timeout: f64, target_size: f64) -> R<(Option<f64>, Vec<String>)> {
    let Some(pointer) = pointer else { return Ok((None, vec![])) };
    let Some(path) = pointer.path_to(point, speed, target_size)? else { return Ok((None, vec![])) };
    if path.points.len() < 2 {
        // the pointer is already there: `act` records the landing point either way, so the NEXT act has an origin
        return Ok((None, path.adjusted));
    }
    let started = d.monotonic();
    for (i, (at, x, y)) in path.points.iter().enumerate() {
        if i > 0 {
            let remaining = at - (d.monotonic() - started);
            if remaining > 0.0 {
                d.sleep(remaining.min(MAX_DURATION));
            }
        }
        mouse(d, "mouseMoved", (*x, *y), timeout, 1, "left", &[])?;
        // TELL THE FILM, PER DISPATCHED EVENT, AND NOT THE LEDGER
        pointer.passing((*x, *y));
    }
    Ok((Some(d.monotonic() - started), path.adjusted))
}
