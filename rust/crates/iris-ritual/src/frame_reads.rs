//! What the three readings that read a FRAME add to their own (P8-30): the overflow of every readable frame (`overflow._frame_readings`), the
//! occlusion sweep of every readable frame with the scroll ledger and the second pass from the embedding page (`occlusion._add_frames`), and the
//! text of every readable frame carried into the main viewport (`contrast._add_frames`).
//!
//! Each reads a frame in THAT frame's isolated world (`frames::read_each`), and each says which frames it failed on in the survey: a frame whose
//! probe threw, timed out or answered nonsense is UNREAD for that check, named, and never a frame that was checked and found clean.

use std::time::{Duration, Instant};

use iris_cdp::{codec, Browser, Page};
use iris_verdict::Value;

use crate::frames::{self, Survey};
use crate::measure;
use crate::pagejs;
use crate::readings::{num, OCCLUSION_MAX_NAMED};

fn is_int(v: Option<&Value>) -> bool {
    matches!(v, Some(Value::Int(_)))
}

fn int_or_zero(v: Option<&Value>) -> i64 {
    match v {
        Some(Value::Int(n)) => *n,
        Some(Value::Float(f)) if *f != 0.0 => *f as i64,
        Some(Value::Bool(true)) => 1,
        _ => 0,
    }
}

fn items(v: Option<&Value>) -> Vec<Value> {
    match v {
        Some(Value::List(l)) => l.clone(),
        _ => Vec::new(),
    }
}

// ---------------------------------------------------------------------------------------------------------------- overflow

/// `overflow._frame_readings`: `(frames that overflow, frames read)`.
pub fn overflow_frames(b: &Browser, page: &Page, sv: &mut Survey, keys: &[&str]) -> (Vec<Value>, i64) {
    let mut found = Vec::new();
    let mut read = 0;
    for (i, got) in frames::read_each(b, page, sv, "overflow", &pagejs::overflow_read(), 20.0) {
        read += 1;
        let over = num(got.get("overflow"));
        let Some(over) = over else {
            sv.fail(i, "overflow", "it answered no overflow");
            read -= 1;
            continue;
        };
        if over > crate::readings::OVERFLOW_TOLERANCE_PX {
            let mut entry = Value::Dict(keys.iter().filter(|k| **k != "viewport_width").map(|k| ((*k).to_string(), got.get(k).cloned().unwrap_or(Value::Null))).collect());
            entry.insert("frame", Value::Str(sv.frames[i].label.clone()));
            // A WIDGET SLOT'S OWN OVERFLOW IS READ AND NEVER A VERDICT (`frames.PAGE_LIKE_MIN`)
            entry.insert("small", Value::Bool(!frames::page_like(&sv.frames[i])));
            found.push(entry);
        }
    }
    (found, read)
}

// ---------------------------------------------------------------------------------------------------------------- occlusion

const SUMMED: [&str; 10] = ["controls", "tested", "hit_testable", "in_view", "not_interactive", "unmeasured", "unreached", "below_fold", "occluded_total", "scroll_clears_total"];
/// Most probe points of one control tested from the top (the sweep's own candidate count).
const MAX_POINTS: usize = 15;

/// `frames.scroll_save`: `[(frame id or None for the top, complete)]` for the top document and every readable frame, in the order they are put back.
fn scroll_save(b: &Browser, page: &Page, sv: &Survey) -> Vec<(Option<String>, bool)> {
    scroll_save_with(b, page, sv, false, frames::CALL_TIMEOUT)
}

/// `frames.scroll_save(b, sv, top=, timeout=)`: with `top` the TOP document's ledger is taken even on a page with no readable frame (the keyboard walk scrolls the top document too);
/// `timeout` is what one document's call may wait (a caller with a wall passes what is left of it).
pub(crate) fn scroll_save_with(b: &Browser, page: &Page, sv: &Survey, top: bool, timeout: f64) -> Vec<(Option<String>, bool)> {
    let readable = sv.readable();
    if readable.is_empty() && !top {
        return Vec::new();
    }
    let mut order: Vec<Option<String>> = vec![None];
    order.extend(readable.iter().map(|i| sv.frames[*i].id.clone()));
    order
        .into_iter()
        .map(|fid| {
            let complete = measure::probe_in(b, page, fid.as_deref(), &pagejs::scroll_keep(), timeout)
                .ok()
                .and_then(|raw| match raw {
                    Value::Str(s) => iris_state::json::loads_probe(s.as_bytes()).ok(),
                    _ => None,
                })
                .is_some_and(|got| matches!(got, Value::Dict(_)) && got.get("over") == Some(&Value::Bool(false)));
            (fid, complete)
        })
        .collect()
}

/// `frames.scroll_restore(b, sv, saved, deadline=)` with the caller's wall: each document's call waits `CALL_TIMEOUT` or what is left of `deadline`, and a document reached after it is
/// a document NOT put back (nothing is asked of a page that has already stopped answering).
pub(crate) fn scroll_restore_until(b: &Browser, page: &Page, saved: &[(Option<String>, bool)], deadline: std::time::Instant) -> Vec<Option<String>> {
    let mut failed = Vec::new();
    for (fid, complete) in saved {
        let timeout = frames::CALL_TIMEOUT.min(deadline.saturating_duration_since(std::time::Instant::now()).as_secs_f64());
        if timeout <= 0.05 {
            failed.push(fid.clone());
            continue;
        }
        let ok = measure::probe_in(b, page, fid.as_deref(), &pagejs::scroll_put(), timeout)
            .ok()
            .and_then(|raw| match raw {
                Value::Str(s) => iris_state::json::loads_probe(s.as_bytes()).ok(),
                _ => None,
            })
            .is_some_and(|got| matches!(got, Value::Dict(_)) && got.get("ok") == Some(&Value::Bool(true)));
        if !ok || !complete {
            failed.push(fid.clone());
        }
    }
    failed
}

/// `frames.scroll_restore`: put every saved document's scrollers back. The frame ids (`None` for the top) it could NOT put back, in order.
fn scroll_restore(b: &Browser, page: &Page, saved: &[(Option<String>, bool)]) -> Vec<Option<String>> {
    scroll_restore_with(saved, &mut |fid| {
        measure::probe_in(b, page, fid, &pagejs::scroll_put(), frames::CALL_TIMEOUT)
            .ok()
            .and_then(|raw| match raw {
                Value::Str(s) => iris_state::json::loads_probe(s.as_bytes()).ok(),
                _ => None,
            })
            .is_some_and(|got| matches!(got, Value::Dict(_)) && got.get("ok") == Some(&Value::Bool(true)))
    })
}

/// [`scroll_restore`] over a way to put one document back (`true`: it answered that every scroller is where it was), so the rule is held without a browser:
/// a document is NOT put back when the put failed OR when the ledger kept of it was not complete.
fn scroll_restore_with(saved: &[(Option<String>, bool)], put: &mut dyn FnMut(Option<&str>) -> bool) -> Vec<Option<String>> {
    let mut failed = Vec::new();
    for (fid, complete) in saved {
        let ok = put(fid.as_deref());
        if !ok || !complete {
            failed.push(fid.clone());
        }
    }
    failed
}

/// Name the documents that could not be put back (`the page`, or the frame's label as the survey bounded it) and say so on the reading, which makes the
/// verdict `unverified`: never a page left moved in silence.
fn note_restore_failed(reading: &mut Value, failed: &[Option<String>], sv: &Survey) {
    if failed.is_empty() {
        return;
    }
    let labels: Vec<(Option<&String>, &String)> = sv.frames.iter().map(|f| (f.id.as_ref(), &f.label)).collect();
    let names: Vec<Value> = failed
        .iter()
        .map(|fid| match fid {
            None => Value::Str("the page".into()),
            Some(id) => {
                let label = labels.iter().find(|(i, _)| *i == Some(id)).map(|(_, l)| l.as_str()).filter(|l| !l.is_empty()).unwrap_or("a frame");
                Value::Str(iris_verdict::text::flat(label, Some(80), false).into_string())
            }
        })
        .collect();
    reading.insert("restore_failed", Value::List(names));
}

/// What the top-document test made of one control (numbers, not words: they are not verdict states).
enum Top {
    Clear,
    Covered(Option<i64>, String),
    Outside,
    Untested,
}

/// `occlusion._within`: is `frame_id` the frame `ancestor` or one inside it (the browser's own frame tree)?
fn within(frame_id: &str, ancestor: &str, parents: &std::collections::HashMap<String, Option<String>>) -> bool {
    let mut cur = Some(frame_id.to_string());
    let mut seen = 0;
    while let Some(f) = cur {
        if seen >= 64 {
            break;
        }
        if f == ancestor {
            return true;
        }
        cur = parents.get(&f).cloned().flatten();
        seen += 1;
    }
    false
}

/// `occlusion._top_verdict`: one control, tested the way the sweep tests a control: it is reachable when ANY of the points at which the frame found it
/// can be reached from the top, and covered when every point that can be tested lands on something that is not the frame.
fn top_verdict(b: &Browser, page: &Page, sv: &Survey, frame: usize, m: [f64; 4], points: &[Value], end: Instant) -> Top {
    let f = &sv.frames[frame];
    let Some(bx) = f.visible else { return Top::Untested };
    let empty = std::collections::HashMap::new();
    let parents = sv.ctx.as_ref().map_or(&empty, |c| &c.parents);
    let [ox, oy, sx, sy] = m;
    let mut first: Option<(Option<i64>, String)> = None;
    for p in points.iter().take(MAX_POINTS) {
        let xy = match p {
            Value::List(l) if l.len() == 2 => match (num(l.first()), num(l.get(1))) {
                (Some(x), Some(y)) => (x, y),
                _ => return Top::Untested,
            },
            _ => return Top::Untested,
        };
        let (tx, ty) = (ox + xy.0 * sx, oy + xy.1 * sy);
        if !(bx[0] <= tx && tx < bx[2] && bx[1] <= ty && ty < bx[3]) {
            continue;
        }
        let left = end.saturating_duration_since(Instant::now()).as_secs_f64();
        if left <= 0.05 {
            return Top::Untested;
        }
        let got = b.call(
            Some(&page.session),
            "DOM.getNodeForLocation",
            codec::dict(vec![("x", Value::Int(tx.floor() as i64)), ("y", Value::Int(ty.floor() as i64))]),
            iris_cdp::Deadline::after(Duration::from_secs_f64(left.min(5.0))),
        );
        let Ok(got) = got else { return Top::Untested };
        let Some(fid) = got.get("frameId").and_then(Value::as_str) else { return Top::Untested };
        if f.id.as_deref().is_some_and(|id| within(fid, id, parents)) {
            return Top::Clear;
        }
        if first.is_none() {
            first = Some((got.get("backendNodeId").and_then(|v| if let Value::Int(n) = v { Some(*n) } else { None }), fid.to_string()));
        }
    }
    match first {
        Some((backend, fid)) => Top::Covered(backend, fid),
        None => Top::Outside,
    }
}

/// `occlusion._cover_name`: what the covering element is called, or "" (an element iris could not describe).
fn cover_name(b: &Browser, page: &Page, sv: &Survey, backend: Option<i64>, fid: &str) -> String {
    let Some(backend) = backend else { return String::new() };
    let top = sv.ctx.as_ref().map(|c| c.top.as_str());
    let holder = if Some(fid) == top { None } else { Some(fid) };
    let Ok(got) = measure::call_on(b, page, backend, holder, &pagejs::occlusion_describe(), &[], measure::CALL_TIMEOUT) else { return String::new() };
    match got.get("name") {
        Some(Value::Str(s)) => s.chars().take(120).collect(),
        _ => String::new(),
    }
}

/// `occlusion._from_the_top`: `partly_read`: the frames whose controls the EMBEDDING page covers, or that could not be tested.
fn from_the_top(b: &Browser, page: &Page, sv: &Survey, swept: &[(usize, Vec<Value>)], timeout: f64) -> Vec<Value> {
    let end = Instant::now() + Duration::from_secs_f64(timeout);
    let mut out = Vec::new();
    for (frame, controls) in swept {
        if controls.is_empty() {
            continue;
        }
        let m = sv.fresh_map(b, page, *frame).ok();
        let (mut covered, mut covered_total, mut untested) = (Vec::new(), 0_i64, 0_i64);
        for item in controls {
            let points = match item {
                Value::List(l) if l.len() == 2 => match &l[1] {
                    Value::List(p) => Some(p),
                    _ => None,
                },
                _ => None,
            };
            let Some(points) = points else {
                untested += 1;
                continue;
            };
            let Some(m) = m.filter(|_| sv.frames[*frame].visible.is_some()) else {
                untested += 1;
                continue;
            };
            match top_verdict(b, page, sv, *frame, m, points, end) {
                Top::Untested => untested += 1,
                Top::Covered(backend, fid) => {
                    covered_total += 1;
                    if covered.len() < OCCLUSION_MAX_NAMED {
                        let name = match &item {
                            Value::List(l) if crate::ax::truthy(l.first()) => iris_script::pyrepr::str_of(&l[0]).chars().take(120).collect::<String>(),
                            _ => String::new(),
                        };
                        covered.push(Value::Dict(vec![("name".into(), Value::Str(name)), ("covered_by".into(), Value::Str(cover_name(b, page, sv, backend, &fid)))]));
                    }
                }
                Top::Clear | Top::Outside => {}
            }
        }
        if covered_total != 0 || untested != 0 {
            out.push(Value::Dict(vec![
                ("frame".into(), Value::Str(sv.frames[*frame].label.clone())),
                ("covered".into(), Value::List(covered)),
                ("covered_total".into(), Value::Int(covered_total)),
                ("untested".into(), Value::Int(untested)),
            ]));
        }
    }
    out
}

/// `occlusion._add_frames`: fold every readable frame's sweep into `reading`.
///
/// `scrollIntoView` inside a frame scrolls EVERY scroller above the control, in the frame and in each document that embeds it, so the ledger of every
/// scroller in the top document and in every readable frame is taken first and put back after the last sweep, parents before the frames they hold. A
/// document that could not be put back is `restore_failed` on the reading and the verdict is `unverified`: never a page left moved in silence.
pub fn occlusion_add_frames(b: &Browser, page: &Page, reading: &mut Value, sv: &mut Survey, timeout: f64) {
    let saved = scroll_save(b, page, sv);
    let mut read = 0_i64;
    let mut swept: Vec<(usize, Vec<Value>)> = Vec::new();
    for (frame, got) in frames::read_each(b, page, sv, "occlusion", &pagejs::occlusion_sweep_frame(), timeout) {
        if !SUMMED.iter().all(|k| is_int(got.get(k))) {
            sv.fail(frame, "occlusion", "it answered counts that are not numbers");
            continue;
        }
        read += 1;
        for key in SUMMED {
            let sum = int_or_zero(reading.get(key)) + int_or_zero(got.get(key));
            reading.insert(key, Value::Int(sum));
        }
        let truncated = crate::ax::truthy(reading.get("truncated")) || crate::ax::truthy(got.get("truncated"));
        reading.insert("truncated", Value::Bool(truncated));
        let scopes = int_or_zero(reading.get("unread_scopes")) + int_or_zero(got.get("unread_scopes"));
        reading.insert("unread_scopes", Value::Int(scopes));
        for key in ["occluded", "scroll_clears"] {
            let mut have = items(reading.get(key));
            let room = (OCCLUSION_MAX_NAMED * 4).saturating_sub(have.len());
            for e in items(got.get(key)).into_iter().take(room) {
                if matches!(e, Value::Dict(_)) {
                    let mut e = e;
                    e.insert("frame", Value::Str(sv.frames[frame].label.clone()));
                    have.push(e);
                }
            }
            reading.insert(key, Value::List(have));
        }
        swept.push((frame, items(got.get("points"))));
    }
    let failed = scroll_restore(b, page, &saved);
    note_restore_failed(reading, &failed, sv);
    // THE FRAMES READ ARE NO LONGER SCOPES IRIS DID NOT LOOK INSIDE: each was counted once, as an <iframe> element in the document that holds it
    if read != 0 {
        if let Some(Value::Int(n)) = reading.get("unread_scopes").cloned() {
            reading.insert("unread_scopes", Value::Int((n - read).max(0)));
        }
    }
    if !swept.is_empty() && failed.is_empty() {
        let partly = from_the_top(b, page, sv, &swept, timeout);
        if !partly.is_empty() {
            reading.insert("partly_read", Value::List(partly));
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------- contrast

/// `contrast.SCAN_LIMIT`.
const CONTRAST_SCAN_LIMIT: usize = crate::contrast::SCAN_LIMIT as usize;

/// `contrast._carried`: one frame node moved into the main viewport's coordinates, or `None` when none of it is shown.
fn carried(nd: &Value, frame: &frames::Frame, m: [f64; 4], window: [f64; 4]) -> Option<Value> {
    let (Some(Value::List(rect)), Some(Value::List(glyphs))) = (nd.get("rect"), nd.get("glyphs")) else { return None };
    if rect.len() != 4 {
        return None;
    }
    let r: Vec<f64> = rect.iter().filter_map(|v| num(Some(v))).collect();
    if r.len() != 4 {
        return None;
    }
    let bx = measure::meet(frames::carry(m, [r[0], r[1], r[0] + r[2], r[1] + r[3]]), window)?;
    if bx[2] - bx[0] < 4.0 || bx[3] - bx[1] < 4.0 {
        return None;
    }
    let mut kept = Vec::new();
    for g in glyphs {
        let Value::List(g) = g else { continue };
        if g.len() != 4 {
            continue;
        }
        let gv: Vec<f64> = g.iter().filter_map(|v| num(Some(v))).collect();
        if gv.len() != 4 {
            continue;
        }
        let Some(gi) = measure::meet(frames::carry(m, [gv[0], gv[1], gv[0] + gv[2], gv[1] + gv[3]]), bx) else { continue };
        let (gx, gy) = (gi[0].ceil() as i64, gi[1].ceil() as i64);
        let (gw, gh) = (gi[2].floor() as i64 - gx, gi[3].floor() as i64 - gy);
        if gw >= 1 && gh >= 1 {
            kept.push(Value::List(vec![Value::Int(gx), Value::Int(gy), Value::Int(gw), Value::Int(gh)]));
        }
    }
    if kept.is_empty() {
        return None;
    }
    let (x0, y0, x1, y1) = (bx[0].round_ties_even() as i64, bx[1].round_ties_even() as i64, bx[2].round_ties_even() as i64, bx[3].round_ties_even() as i64);
    let mut out = nd.clone();
    out.insert("rect", Value::List(vec![Value::Int(x0), Value::Int(y0), Value::Int(x1 - x0), Value::Int(y1 - y0)]));
    out.insert("glyphs", Value::List(kept));
    out.insert("idx", Value::Str(format!("{}:{}", frame.id.clone().unwrap_or_default(), nd.get("idx").map_or_else(|| "None".to_string(), iris_script::pyrepr::str_of))));
    out.insert("frame", Value::Str(frame.label.clone()));
    out.insert("faded", Value::Bool(crate::ax::truthy(nd.get("faded")) || frame.faded));
    Some(out)
}

fn sum_numbers(a: Option<&Value>, b: Option<&Value>) -> Value {
    let part = |v: Option<&Value>| match v {
        Some(Value::Int(n)) => (Some(*n), 0.0, *n != 0),
        Some(Value::Float(f)) if *f != 0.0 => (None, *f, true),
        _ => (Some(0), 0.0, false),
    };
    match (part(a), part(b)) {
        ((Some(x), _, _), (Some(y), _, _)) => Value::Int(x + y),
        ((x, xf, _), (y, yf, _)) => Value::Float(x.map_or(xf, |n| n as f64) + y.map_or(yf, |n| n as f64)),
    }
}

/// `contrast._add_frames`: fold the text of every readable frame into `got` (the page's own harvest). Each frame is read in ITS isolated world and
/// carried by a map taken NOW. A frame whose map or harvest cannot be had is UNREAD for contrast, named, and its text is not in the reading.
pub fn contrast_add_frames(b: &Browser, page: &Page, got: &mut Value, sv: &mut Survey, timeout: f64) {
    sv.ask("contrast");
    let mut nodes = items(got.get("nodes"));
    let end = Instant::now() + Duration::from_secs_f64(timeout);
    for frame in sv.readable() {
        let left = end.saturating_duration_since(Instant::now()).as_secs_f64();
        if left <= 0.05 {
            sv.fail(frame, "contrast", "the check's time ran out before this frame");
            continue;
        }
        let m = match sv.fresh_map(b, page, frame) {
            Ok(m) => m,
            Err(why) => {
                sv.fail(frame, "contrast", &why);
                continue;
            }
        };
        let id = sv.frames[frame].id.clone().expect("a readable frame has an id");
        let raw = match measure::probe_in(b, page, Some(&id), &pagejs::contrast_harvest(), left) {
            Ok(Value::Str(s)) => match iris_state::json::loads_probe(s.as_bytes()) {
                Ok(v) => v,
                Err(_) => {
                    sv.fail(frame, "contrast", "its answer could not be parsed");
                    continue;
                }
            },
            Ok(_) => {
                sv.fail(frame, "contrast", "its answer was not text");
                continue;
            }
            Err(e) => {
                sv.fail(frame, "contrast", &crate::oneshot::py_message(&e));
                continue;
            }
        };
        if !matches!(raw, Value::Dict(_)) || !matches!(raw.get("nodes"), Some(Value::List(_))) {
            sv.fail(frame, "contrast", "its text was not read");
            continue;
        }
        sv.done(frame, "contrast");
        let window = sv.frames[frame].visible;
        got.insert("candidates", sum_numbers(got.get("candidates"), raw.get("candidates")));
        got.insert("unexamined", sum_numbers(got.get("unexamined"), raw.get("unexamined")));
        if crate::ax::truthy(raw.get("truncated")) {
            got.insert("truncated", Value::Bool(true));
        }
        if crate::ax::truthy(raw.get("walk_truncated")) {
            got.insert("walk_truncated", Value::Bool(true));
        }
        let Some(window) = window else { continue };
        for nd in items(raw.get("nodes")) {
            let Some(moved) = carried(&nd, &sv.frames[frame], m, window) else { continue };
            if nodes.len() >= CONTRAST_SCAN_LIMIT {
                got.insert("unexamined", sum_numbers(got.get("unexamined"), Some(&Value::Int(1))));
                got.insert("truncated", Value::Bool(true));
                continue;
            }
            nodes.push(moved);
        }
    }
    got.insert("nodes", Value::List(nodes));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frames::{empty_survey, Frame, Status};

    fn frame(id: &str, label: &str) -> Frame {
        Frame {
            id: Some(id.into()),
            parent: None,
            depth: 1,
            label: label.into(),
            origin: "same-origin",
            status: Status::Read,
            why: None,
            rect: Some([0.0, 0.0, 300.0, 200.0]),
            visible: Some([0.0, 0.0, 300.0, 200.0]),
            share: Some(0.1),
            faded: false,
            failed: Vec::new(),
            ok: Vec::new(),
        }
    }

    #[test]
    fn a_document_is_not_put_back_when_the_put_failed_or_its_ledger_was_not_whole() {
        let saved = vec![(None, true), (Some("f1".to_string()), true), (Some("f2".to_string()), false), (Some("f3".to_string()), true)];
        let mut answers = std::collections::HashMap::from([(None, true), (Some("f1".to_string()), true), (Some("f2".to_string()), true), (Some("f3".to_string()), false)]);
        let failed = scroll_restore_with(&saved, &mut |fid| answers.remove(&fid.map(str::to_string)).unwrap_or(false));
        assert_eq!(failed, vec![Some("f2".to_string()), Some("f3".to_string())], "f2 was put back but its ledger was partial, f3 would not go back");
        assert!(scroll_restore_with(&saved[..2], &mut |_| true).is_empty(), "two whole ledgers, both put back");
    }

    #[test]
    fn the_documents_that_could_not_be_put_back_are_named_on_the_reading() {
        let mut sv = empty_survey();
        sv.frames.push(frame("f1", "127.0.0.1:8080"));
        sv.frames.push(frame("f2", ""));
        let mut reading = Value::Dict(Vec::new());
        note_restore_failed(&mut reading, &[], &sv);
        assert!(reading.get("restore_failed").is_none(), "a clean run carries no key");
        note_restore_failed(&mut reading, &[None, Some("f1".to_string()), Some("f2".to_string()), Some("gone".to_string())], &sv);
        let Some(Value::List(names)) = reading.get("restore_failed") else { panic!("{reading:?}") };
        let said: Vec<&str> = names.iter().filter_map(Value::as_str).collect();
        assert_eq!(said, vec!["the page", "127.0.0.1:8080", "a frame", "a frame"]);
    }
}
