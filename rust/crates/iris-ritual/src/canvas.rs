//! The canvas census (P8-30; `iris/ritual_canvas.py`): what is ON the page that a canvas claim would have to cover, and what iris could not reach to
//! find out.
//!
//! THE ONE RULE (it was got wrong twice): `total` is EXACTLY what the paint read attempts, and everything else is an UNREAD SCOPE. Counting less than
//! the paint read is silence, and silence has a meaning once a verdict says "N canvases were not bounce-tested": no caveat reads as "iris looked and
//! there are none". Counting more is worse: a verdict that asserts a canvas exists AND survived, having never read it. So a canvas inside a shadow
//! root, a frame, an `object` or an `embed` carrying a document is an UNREAD SCOPE, counted and said, never a canvas.
//!
//! A `shoot` that was not asked to bounce reports the census on every pass (`canvases`, `canvas_unread_scopes`) and says in the sentence that the
//! canvases were not bounce-tested, so a canvas app never reads as a page with no canvas on it.

use iris_cdp::{Browser, Page};
use iris_verdict::Value;

use crate::readings::count;
use crate::{closed, scripts};

/// `canvas_census(b, closed)`: `{total, readable, visible, frames, embeds, shadow_canvases}`, or `None` when the read could not run (never "there are
/// none"). `closed` puts the page's resolved closed shadow roots in scope, so a canvas inside one is a `shadow_canvases`.
pub fn census(b: &Browser, page: &Page, roots: Option<&closed::ClosedRoots>) -> Option<Value> {
    let raw = closed::evaluate_with(b, page, &scripts::canvas_census(), roots, 15.0).ok()?;
    let Value::Str(text) = raw else { return None };
    let out = iris_state::json::loads_probe(text.as_bytes()).ok()?;
    matches!(out, Value::Dict(_)).then_some(out)
}

/// `canvas_census_with_roots(b)`: the census read through the page's closed roots: discover, read, release. Called only when the content predicate
/// already READ closed roots on this page, so a page without one pays no discovery for the census.
pub fn census_with_roots(b: &Browser, page: &Page) -> Option<Value> {
    let mut roots = closed::discover(b, page);
    let out = if roots.object_ids.is_empty() { None } else { census(b, page, Some(&roots)) };
    roots.release(b, page);
    out
}

/// `merge_census(a, b)`: the per-field MAX of two censuses, or whichever one exists. A census is a snapshot, and one snapshot cannot describe a page
/// that changes; the maximum cannot invent a canvas and cannot lose one.
#[must_use]
pub fn merge(a: Option<Value>, b: Option<Value>) -> Option<Value> {
    match (a, b) {
        (None, b) => b,
        (a, None) => a,
        (Some(a), Some(b)) => {
            let mut keys: Vec<String> = Vec::new();
            for side in [&a, &b] {
                if let Value::Dict(items) = side {
                    for (k, _) in items {
                        if !keys.contains(k) {
                            keys.push(k.clone());
                        }
                    }
                }
            }
            Some(Value::Dict(keys.into_iter().map(|k| (k.clone(), Value::Int(count(a.get(&k)).max(count(b.get(&k)))))).collect()))
        }
    }
}

/// `unread_scopes(census)`: how many places iris could see but not look inside. `None` if unmeasured.
#[must_use]
pub fn unread_scopes(census: Option<&Value>) -> Option<i64> {
    let c = census.filter(|c| crate::ax::truthy(Some(c)))?;
    Some(count(c.get("frames")) + count(c.get("embeds")) + count(c.get("shadow_canvases")))
}

/// `ritual_canvas._CANVAS_READ_CAP`: how many canvases the paint read attempts.
pub const READ_CAP: i64 = 8;

/// `canvas_paint(b)`: per canvas `{w, h, read_ok, painted}` for the live page, or `None` when it could not run (not measured, never "measured clean").
pub fn paint(b: &Browser, page: &Page) -> Option<Vec<Value>> {
    let raw = crate::closed::probe_top(b, page, &scripts::canvas_paint(), 15.0).ok()?;
    let Value::Str(text) = raw else { return None };
    match iris_state::json::loads_probe(text.as_bytes()).ok()? {
        Value::List(l) => Some(l),
        _ => None,
    }
}

/// One canvas iris SAW painted before the bounce and sees empty after (`canvas_went_dark`'s `{index, was, size}`).
#[derive(Clone, Debug, PartialEq)]
pub struct Dark {
    pub was: i64,
    pub size: (Option<i64>, Option<i64>),
}

fn int_of(v: Option<&Value>) -> Option<i64> {
    match v {
        Some(Value::Int(n)) => Some(*n),
        Some(Value::Float(f)) if f.is_finite() => Some(*f as i64),
        _ => None,
    }
}

/// `canvas_went_dark(before, after)`: the ONLY transition that is evidence. A canvas iris cannot read back reads 0 on both sides, so it can never enter
/// this list: the check is safe against every WebGL app by construction.
#[must_use]
pub fn went_dark(before: Option<&[Value]>, after: Option<&[Value]>) -> Vec<Dark> {
    let (Some(before), Some(after)) = (before.filter(|b| !b.is_empty()), after.filter(|a| !a.is_empty())) else { return Vec::new() };
    let mut gone = Vec::new();
    for (index, was) in before.iter().enumerate() {
        let Some(now) = after.get(index) else { break };
        let ok = |c: &Value| crate::ax::truthy(c.get("read_ok"));
        if ok(was) && ok(now) && crate::ax::truthy(was.get("painted")) && !crate::ax::truthy(now.get("painted")) {
            gone.push(Dark { was: int_of(was.get("painted")).unwrap_or(0), size: (int_of(was.get("w")), int_of(was.get("h"))) });
        }
    }
    gone
}

/// `confirm_canvas(b, before)`: read the canvases, and RE-read any that look newly dark (a canvas that clears and redraws every frame reads 0 whenever
/// the sample lands between the clear and the draw, so ONE reading cannot tell "this scene died" from "iris looked at the wrong millisecond"). Keeps the
/// MAXIMUM paint it saw per canvas over up to `samples` re-reads `gap` seconds apart; a genuinely dead canvas stays 0 through every one. The merge is by
/// POSITION, so it is abandoned when the length changes and a same-length sample is adopted only where the size matches (a HUD must never stand in
/// for a scene that died: that only ever moves the answer TOWARD pass).
pub fn confirm(b: &Browser, page: &Page, before: Option<&[Value]>, samples: usize, gap: f64) -> Option<Vec<Value>> {
    confirm_with(&mut || paint(b, page), before, samples, gap)
}

/// [`confirm`] over a way to read the paint, so the merge is held without a browser.
pub fn confirm_with(read: &mut dyn FnMut() -> Option<Vec<Value>>, before: Option<&[Value]>, samples: usize, gap: f64) -> Option<Vec<Value>> {
    let reading = read();
    if went_dark(before, reading.as_deref()).is_empty() {
        return reading;
    }
    let mut merged: Vec<Value> = reading.clone().unwrap_or_default();
    for _ in 0..samples {
        std::thread::sleep(std::time::Duration::from_secs_f64(gap));
        let Some(again) = read().filter(|a| !a.is_empty()) else { continue };
        if again.len() != merged.len() {
            break;
        }
        for (index, now) in again.iter().enumerate() {
            let same_size = int_of(now.get("w")) == int_of(merged[index].get("w")) && int_of(now.get("h")) == int_of(merged[index].get("h"));
            if !same_size {
                continue;
            }
            if crate::ax::truthy(now.get("read_ok")) && int_of(now.get("painted")).unwrap_or(0) > int_of(merged[index].get("painted")).unwrap_or(0) {
                merged[index].insert("painted", now.get("painted").cloned().unwrap_or(Value::Null));
            }
        }
        if went_dark(before, Some(&merged)).is_empty() {
            break;
        }
    }
    Some(merged)
}

/// `canvases_iris_cannot_vouch_for(readings)`: how many canvases read as empty, which iris cannot tell from unreadable. `None` if nothing was measured.
#[must_use]
pub fn cannot_vouch_for(readings: Option<&[Value]>) -> Option<usize> {
    readings.map(|r| r.iter().filter(|c| !crate::ax::truthy(c.get("painted"))).count())
}

/// The sentence of a `fail:remount` for the canvases that died: `N canvas(es) painted on first mount and are empty now (WxH, P pixels before, ...)`.
#[must_use]
pub fn dark_clause(dark: &[Dark]) -> String {
    let show = |v: Option<i64>| v.map_or("None".to_string(), |n| n.to_string());
    format!(
        "{} canvas(es) painted on first mount and are empty now ({})",
        dark.len(),
        dark.iter().map(|c| format!("{}x{}, {} pixels before", show(c.size.0), show(c.size.1), c.was)).collect::<Vec<_>>().join(", ")
    )
}

/// What the verdict's pass sentence says about the canvases (`ritual_judge.judge`, the `bounce_note` and `unread_note` blocks): the census that could
/// not be taken, the places iris did not look inside, and, of a page that was NOT bounced, the canvases nobody re-tested; of one that WAS, what the
/// bounce cannot vouch for.
#[must_use]
pub fn note(census: Option<&Value>, bounced: bool, canvas: Option<&[Value]>) -> String {
    let mut bounce_note = String::new();
    let unread_note = match census {
        None => ", and iris could not count the canvases on this page".to_string(),
        Some(c) => {
            let mut parts: Vec<String> = Vec::new();
            if crate::ax::truthy(c.get("frames")) {
                parts.push(format!("{} frame(s)", count(c.get("frames"))));
            }
            if crate::ax::truthy(c.get("embeds")) {
                parts.push(format!("{} object/embed element(s)", count(c.get("embeds"))));
            }
            if crate::ax::truthy(c.get("shadow_canvases")) {
                // a canvas iris can SEE and cannot READ: deliberately not in `total`
                parts.push(format!("{} canvas(es) inside a shadow root", count(c.get("shadow_canvases"))));
            }
            if parts.is_empty() {
                String::new()
            } else {
                format!(", and iris did not look inside {}, so any canvas in there is outside every canvas claim above", parts.join(" or "))
            }
        }
    };
    if bounced {
        bounce_note = ", survived bounce".to_string();
        if let Some(blind) = cannot_vouch_for(canvas).filter(|n| *n > 0) {
            // "SURVIVED BOUNCE" MUST NOT IMPLY A CANVAS IRIS NEVER SAW: the verdict stays `pass` and the sentence stops overclaiming
            bounce_note.push_str(&format!(
                " ({blind} canvas(es) read as empty, which iris cannot tell apart from a canvas it cannot read back, so the bounce says nothing about what they draw; a WebGL context needs preserveDrawingBuffer to be inspectable)"
            ));
        }
        if let Some(c) = census.filter(|c| count(c.get("total")) > READ_CAP) {
            // the paint read is capped; the census is not
            bounce_note.push_str(&format!(" ({} canvas(es) on the page, of which only the first {READ_CAP} were read)", count(c.get("total"))));
        }
    } else if let Some(c) = census.filter(|c| crate::ax::truthy(c.get("readable"))) {
        let readable = count(c.get("readable"));
        let hidden = readable - count(c.get("visible"));
        bounce_note = format!(
            ", but {readable} canvas(es) on this page were NOT bounce-tested{}, so this says nothing about whether they survive a remount (iris verify <repo> <route> does it for a declared canvas route, iris shoot --bounce for any url)",
            if hidden == 0 { String::new() } else { format!(" ({hidden} of them not currently rendered)") }
        );
    }
    format!("{bounce_note}{unread_note}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(total: i64, readable: i64, visible: i64, frames: i64, embeds: i64, shadow: i64) -> Value {
        Value::Dict(vec![
            ("total".into(), Value::Int(total)),
            ("readable".into(), Value::Int(readable)),
            ("visible".into(), Value::Int(visible)),
            ("frames".into(), Value::Int(frames)),
            ("embeds".into(), Value::Int(embeds)),
            ("shadow_canvases".into(), Value::Int(shadow)),
        ])
    }

    #[test]
    fn a_page_with_no_canvas_and_nothing_unread_says_nothing() {
        assert_eq!(note(Some(&c(0, 0, 0, 0, 0, 0)), false, None), "");
        assert_eq!(unread_scopes(Some(&c(0, 0, 0, 0, 0, 0))), Some(0));
    }

    #[test]
    fn a_census_that_could_not_be_taken_is_said_and_never_a_zero() {
        assert_eq!(note(None, false, None), ", and iris could not count the canvases on this page");
        assert_eq!(unread_scopes(None), None);
    }

    #[test]
    fn a_canvas_nobody_bounced_and_the_places_iris_did_not_look_are_both_said() {
        let said = note(Some(&c(2, 2, 1, 1, 0, 3)), false, None);
        assert!(said.starts_with(", but 2 canvas(es) on this page were NOT bounce-tested (1 of them not currently rendered), so this says nothing"), "{said}");
        assert!(said.ends_with(", and iris did not look inside 1 frame(s) or 3 canvas(es) inside a shadow root, so any canvas in there is outside every canvas claim above"), "{said}");
        assert_eq!(unread_scopes(Some(&c(2, 2, 1, 1, 0, 3))), Some(4));
    }

    #[test]
    fn two_snapshots_merge_to_the_largest_of_each_field() {
        let m = merge(Some(c(1, 1, 1, 0, 0, 0)), Some(c(3, 0, 0, 2, 0, 1))).unwrap();
        assert_eq!((count(m.get("total")), count(m.get("readable")), count(m.get("frames")), count(m.get("shadow_canvases"))), (3, 1, 2, 1));
        assert_eq!(merge(None, Some(c(1, 1, 1, 0, 0, 0))), Some(c(1, 1, 1, 0, 0, 0)));
        assert_eq!(merge(None, None), None);
    }
    fn canvas_row(w: i64, h: i64, read_ok: bool, painted: i64) -> Value {
        Value::Dict(vec![("w".into(), Value::Int(w)), ("h".into(), Value::Int(h)), ("read_ok".into(), Value::Bool(read_ok)), ("painted".into(), Value::Int(painted))])
    }

    /// A scripted paint read: each call answers the next reading, and the last one forever.
    fn scripted(readings: Vec<Option<Vec<Value>>>) -> impl FnMut() -> Option<Vec<Value>> {
        let mut at = 0;
        move || {
            let got = readings[at.min(readings.len() - 1)].clone();
            at += 1;
            got
        }
    }

    #[test]
    fn a_canvas_only_counts_as_dead_when_iris_could_read_it_both_times() {
        let before = [canvas_row(200, 100, true, 5000)];
        assert_eq!(went_dark(Some(&before), Some(&[canvas_row(200, 100, true, 0)])).len(), 1);
        assert!(went_dark(Some(&before), Some(&[canvas_row(200, 100, false, 0)])).is_empty(), "a canvas iris cannot read back reads 0: that is not death");
        assert!(went_dark(Some(&[canvas_row(200, 100, false, 5000)]), Some(&[canvas_row(200, 100, true, 0)])).is_empty());
        assert!(went_dark(Some(&[canvas_row(200, 100, true, 0)]), Some(&[canvas_row(200, 100, true, 0)])).is_empty(), "it never painted");
    }

    #[test]
    fn a_dark_reading_is_confirmed_and_a_redraw_that_lands_in_a_later_sample_wins() {
        let before = vec![canvas_row(200, 100, true, 5000)];
        // the first reading is the gap between a clear and a redraw; the third sample catches the draw: the MAXIMUM is kept
        let mut read = scripted(vec![Some(vec![canvas_row(200, 100, true, 0)]), Some(vec![canvas_row(200, 100, true, 0)]), Some(vec![canvas_row(200, 100, true, 300)]), Some(vec![canvas_row(200, 100, true, 100)])]);
        let got = confirm_with(&mut read, Some(&before), 10, 0.0).unwrap();
        assert!(went_dark(Some(&before), Some(&got)).is_empty(), "{got:?}");
        assert_eq!(int_of(got[0].get("painted")), Some(300), "the largest paint seen, not the smallest or the last");
    }

    #[test]
    fn a_canvas_that_stays_empty_through_every_sample_is_dead() {
        let before = vec![canvas_row(200, 100, true, 5000)];
        let mut read = scripted(vec![Some(vec![canvas_row(200, 100, true, 0)])]);
        let got = confirm_with(&mut read, Some(&before), 10, 0.0).unwrap();
        assert_eq!(went_dark(Some(&before), Some(&got)).len(), 1);
    }

    #[test]
    fn a_merge_by_position_is_abandoned_when_the_number_of_canvases_changes() {
        let before = vec![canvas_row(200, 100, true, 5000)];
        // a second canvas appeared with a different position: the sample says nothing about canvas 0 and must not stand in for it
        let mut read = scripted(vec![Some(vec![canvas_row(200, 100, true, 0)]), Some(vec![canvas_row(200, 100, true, 900), canvas_row(10, 10, true, 50)])]);
        let got = confirm_with(&mut read, Some(&before), 10, 0.0).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(went_dark(Some(&before), Some(&got)).len(), 1, "{got:?}");
    }

    #[test]
    fn a_sample_of_another_size_never_stands_in_for_a_scene_that_died() {
        let before = vec![canvas_row(200, 100, true, 5000)];
        // same count, but this canvas is a HUD of another size: adopting its paint would move the answer toward pass
        let mut read = scripted(vec![Some(vec![canvas_row(200, 100, true, 0)]), Some(vec![canvas_row(50, 50, true, 900)])]);
        let got = confirm_with(&mut read, Some(&before), 10, 0.0).unwrap();
        assert_eq!(went_dark(Some(&before), Some(&got)).len(), 1, "{got:?}");
    }

    #[test]
    fn a_pass_after_a_bounce_says_how_many_canvases_it_cannot_vouch_for() {
        let readings = [canvas_row(200, 100, false, 0), canvas_row(200, 100, true, 40)];
        assert_eq!(cannot_vouch_for(Some(&readings)), Some(1));
        let said = note(Some(&c(2, 2, 2, 0, 0, 0)), true, Some(&readings));
        assert!(said.starts_with(", survived bounce (1 canvas(es) read as empty, which iris cannot tell apart from a canvas it cannot read back"), "{said}");
        assert_eq!(note(Some(&c(1, 1, 1, 0, 0, 0)), true, Some(&readings[1..])), ", survived bounce");
        assert_eq!(cannot_vouch_for(None), None);
    }
}
