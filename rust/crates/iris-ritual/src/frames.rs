//! Frames in the capture checks (P8-30; `iris/frames.py`): read the ones iris can, name the ones it cannot, and say when the ones it cannot
//! DOMINATE the page.
//!
//! * READ: a same-origin frame (the browser's own answer: `contentDocument` is reachable from iris's isolated world in the frame that holds it,
//!   which a cross-origin, a sandboxed and an `<embed>` frame are not) that is rendered and that iris could place in the main viewport. Each check
//!   runs its own probe in THAT frame's isolated world, so a page that rewrote `getComputedStyle` in the frame is not heard either.
//! * UNREAD: everything else that is rendered (a cross-origin or sandboxed frame, an embed, a frame iris could not place, one past the caps) and a
//!   frame a check FAILED to read (a probe that threw, timed out or answered nonsense). A frame that was not read is never "checked clean": it is
//!   named.
//! * NOT SHOWN: a frame with no box, `display:none`, hidden or fully transparent: there is nothing to read. Named, never unread content.
//!
//! **THE DOMINANCE RULE.** An unread frame costs a `pass` only when the unread frames TOGETHER cover `DOMINANCE` (a quarter) of the viewport: the area
//! of the UNION of their visible rects (an overlap counts once) over the viewport's area, compared EXACTLY (`rational.rs`: the Python does it with
//! `Fraction`s, and the galleries the number was derived from sit 0.003 over it). A `fail:` is never touched by it.

use std::time::{Duration, Instant};

use iris_cdp::{codec, Browser, Deadline, Page};
use iris_verdict::{text, Value};

use crate::measure::{self, Context, Stop};
use crate::pagejs;
use crate::rational;

/// `frames.DOMINANCE`.
pub const DOMINANCE: f64 = 0.25;
/// `frames.MAX_FRAMES`, `MAX_DEPTH`, `MAX_READ`.
pub const MAX_FRAMES: usize = 32;
pub const MAX_DEPTH: i64 = 3;
pub const MAX_READ: usize = 16;
/// `frames.PAGE_LIKE_MIN`: a frame is page-like from this size up (CSS pixels, its rect in the main viewport).
pub const PAGE_LIKE_MIN: (f64, f64) = (200.0, 100.0);
/// `frames.NAMED`, `LABEL_LIMIT`, `WHY_LIMIT`.
pub const NAMED: usize = 8;
pub const LABEL_LIMIT: usize = 80;
pub const WHY_LIMIT: usize = 160;
/// `frames.CALL_TIMEOUT`, `SURVEY_BUDGET`.
pub const CALL_TIMEOUT: f64 = 10.0;
pub const SURVEY_BUDGET: f64 = 25.0;

/// The checks that read a frame again on every capture and whose harvest is JUDGED with that capture (`frames.CAPTURE_BOUND`).
pub const CAPTURE_BOUND: [&str; 1] = ["contrast"];
/// The checks that read the page ONCE, on the first survey (`frames.RAN_ONCE`).
pub const RAN_ONCE: [&str; 1] = ["overflow"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Read,
    Unread,
    NotShown,
}

impl Status {
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Status::Read => "read",
            Status::Unread => "unread",
            Status::NotShown => "not-shown",
        }
    }
}

/// One frame of the survey (`frames._blank`'s dict).
#[derive(Clone, Debug)]
pub struct Frame {
    pub id: Option<String>,
    pub parent: Option<String>,
    pub depth: i64,
    pub label: String,
    pub origin: &'static str,
    pub status: Status,
    pub why: Option<String>,
    /// `(x0, y0, x1, y1)` of the frame's rect in the main viewport.
    pub rect: Option<[f64; 4]>,
    /// The part of the frame the capture shows: the rect after every clip, met with the viewport.
    pub visible: Option<[f64; 4]>,
    pub share: Option<f64>,
    pub faded: bool,
    /// `{check: why}` in the order the checks failed (a dict: a second failure of one check replaces its reason and keeps its place).
    pub failed: Vec<(String, String)>,
    /// The checks that read this frame whole.
    pub ok: Vec<String>,
}

/// The frames of one page at one moment, and what each check later made of them (`frames.Survey`).
#[derive(Clone, Debug, Default)]
pub struct Survey {
    pub measured: bool,
    pub reason: Option<String>,
    pub ctx: Option<Context>,
    pub viewport: Option<(f64, f64)>,
    pub frames: Vec<Frame>,
    pub unexamined: i64,
    pub inside_unread: i64,
    pub capped: bool,
    pub asked: Vec<String>,
    maps: Vec<(String, [f64; 4])>,
}

/// `text.flat(str(exc), WHY_LIMIT)`.
fn flat(why: &str) -> String {
    text::flat(why, Some(WHY_LIMIT), false).into_string()
}

impl Survey {
    /// The frames a check reads, in tree order: read-state, placed, and under the cap (indices into [`Survey::frames`]).
    #[must_use]
    pub fn readable(&self) -> Vec<usize> {
        self.frames
            .iter()
            .enumerate()
            .filter(|(_, f)| f.status == Status::Read && f.id.as_deref().is_some_and(|id| self.map_of_id(id).is_some()))
            .map(|(i, _)| i)
            .take(MAX_READ)
            .collect()
    }

    fn map_of_id(&self, id: &str) -> Option<[f64; 4]> {
        self.maps.iter().find(|(k, _)| k == id).map(|(_, m)| *m)
    }

    /// `Survey.map_of`: the `(ox, oy, sx, sy)` carrying this frame's document to the main viewport, as taken when the survey was.
    #[must_use]
    pub fn map_of(&self, frame: usize) -> Option<[f64; 4]> {
        self.frames[frame].id.as_deref().and_then(|id| self.map_of_id(id))
    }

    /// `Survey.fresh_map`: the map from the page as it is NOW (`Ok`), or the reason there is none.
    pub fn fresh_map(&self, b: &Browser, page: &Page, frame: usize) -> Result<[f64; 4], String> {
        let (Some(ctx), Some(id)) = (self.ctx.as_ref(), self.frames[frame].id.as_deref()) else { return Err("the survey has no context".to_string()) };
        measure::frame_map(b, page, id, ctx).map_err(|s| match s {
            Stop::Fault(f) => flat(&f),
            Stop::Reason(r) => r,
        })
    }

    /// `Survey.ask`: record that `check` read (or tried to read) the frames, so the reading says which did.
    pub fn ask(&mut self, check: &str) {
        if !self.asked.iter().any(|c| c == check) {
            self.asked.push(check.to_string());
        }
    }

    /// `Survey.done`: `check` read this frame whole.
    pub fn done(&mut self, frame: usize, check: &str) {
        let f = &mut self.frames[frame];
        if !f.ok.iter().any(|c| c == check) {
            f.ok.push(check.to_string());
        }
    }

    /// `Survey.fail`: `check` could not read this frame: it is UNREAD, named, and never a clean bill.
    pub fn fail(&mut self, frame: usize, check: &str, why: &str) {
        let f = &mut self.frames[frame];
        f.ok.retain(|c| c != check);
        let said = flat(why);
        match f.failed.iter_mut().find(|(c, _)| c == check) {
            Some(entry) => entry.1.clone_from(&said),
            None => f.failed.push((check.to_string(), said.clone())),
        }
        if f.status == Status::Read {
            f.status = Status::Unread;
            f.why = Some(format!("{check} could not read it: {said}"));
        }
    }

    /// `Survey.note_unread_ids`: mark the frames a check reports unread by id (the accessibility read's own list).
    pub fn note_unread_ids(&mut self, ids: &[String], check: &str) {
        for i in 0..self.frames.len() {
            if self.frames[i].id.as_ref().is_some_and(|id| ids.contains(id)) {
                self.fail(i, check, "its tree could not be read");
            }
        }
    }

    /// `Survey.inherit`: carry what the survey of an EARLIER capture of this same verdict learned into this one. The ledger is the VERDICT'S, not a
    /// capture's (P6-30 review round 2): a survey that starts empty forgets that a check failed on a frame, and an `unverified:unread` comes out
    /// `pass`. Over the frames both surveys name by id: a failure of any check on the prior survey stands, unless the check is bound to the capture
    /// (`CAPTURE_BOUND`) and this capture is the one that now wins; a check that ran once, on the prior survey (`RAN_ONCE`, and contrast too when this
    /// capture lost) only vouches for a frame it actually read there; the checks asked are the union. A frame the prior survey had and this one does
    /// not is gone from the page and is dropped.
    pub fn inherit(&mut self, prior: &Survey, won: bool) {
        for check in &prior.asked {
            self.ask(check);
        }
        let replaced: &[&str] = if won { &CAPTURE_BOUND } else { &[] };
        let ran: Vec<&str> = if won { RAN_ONCE.to_vec() } else { RAN_ONCE.iter().chain(CAPTURE_BOUND.iter()).copied().collect() };
        for i in 0..self.frames.len() {
            let was = if prior.measured { prior.frames.iter().find(|p| p.id == self.frames[i].id) } else { None };
            let failed_there: Vec<(String, String)> = was.map(|w| w.failed.clone()).unwrap_or_default();
            for (check, why) in failed_there {
                if replaced.contains(&check.as_str()) || self.frames[i].failed.iter().any(|(c, _)| *c == check) {
                    continue;
                }
                self.fail(i, &check, &why);
            }
            if self.frames[i].status != Status::Read {
                continue;
            }
            for check in &ran {
                if self.frames[i].failed.iter().any(|(c, _)| c == check) {
                    continue;
                }
                if was.is_none_or(|w| !w.ok.iter().any(|c| c == check)) {
                    self.fail(i, check, "it was not read by that check on the capture before (it was not shown, or not there yet)");
                } else {
                    // COVERAGE IS CARRIED TOO: a third survey asks this one, and a check that ran only on the first has to be seen to have read the
                    // frame there (chain of surveys).
                    self.done(i, check);
                }
            }
        }
    }

    /// THE SURVEY OF THE PAGE AS A CAPTURE LEFT IT (P8-30, stricter than the frozen Python, which judges a capture with the survey taken just BEFORE it).
    /// A frame that mounts between that survey and the screenshot is in the picture and not in the survey, and the page passed over it. So the page is
    /// surveyed again after the capture and `self` (the survey taken before it, which the harvests around the capture marked) becomes that survey,
    /// with what the first one learned carried in:
    ///
    /// * a frame the first survey did not have, or did not read, that this one reads was NOT read by the contrast harvest around the capture (the
    ///   harvest reads the frames of the survey it was given), so `contrast` failed on it and it is UNREAD, never a frame checked clean;
    /// * a frame both surveys read keeps what the checks made of it (every failure, every clean bill), and one that is not read now is not;
    /// * the later survey's geometry wins (it is the nearer to the picture): a frame that grew into the viewport dominates;
    /// * an UNREAD frame the first survey saw and the second does not is KEPT: it may be in the picture, and a frame that left is not a frame that was
    ///   never there. (`inherit` drops such a frame, because the capture it belonged to lost; here the capture is the same.)
    ///
    /// A second survey that could not be taken is the reading, and says it could not (a `pass` then carries "iris could not survey the page's
    /// frames"): nothing is vouched for a page that could not be asked.
    pub fn after_capture(&mut self, later: Survey) {
        let earlier = std::mem::take(self);
        *self = later;
        if !self.measured {
            return;
        }
        for check in earlier.asked.iter().rev() {
            if !self.asked.iter().any(|c| c == check) {
                self.asked.insert(0, check.clone());
            }
        }
        for i in 0..self.frames.len() {
            let was = self.frames[i].id.as_ref().and_then(|id| earlier.frames.iter().find(|p| p.id.as_ref() == Some(id)));
            if let Some(w) = was {
                for (check, why) in &w.failed {
                    if !self.frames[i].failed.iter().any(|(c, _)| c == check) {
                        self.fail(i, check, why);
                    }
                }
                if self.frames[i].status == Status::Read {
                    for check in &w.ok {
                        if !self.frames[i].failed.iter().any(|(c, _)| c == check) {
                            self.done(i, check);
                        }
                    }
                }
            }
            if self.frames[i].status == Status::Read && !was.is_some_and(|w| w.status == Status::Read) {
                self.fail(i, "contrast", "it was not read by the contrast harvest around the capture (it mounted, or was shown, after the survey that harvest used)");
            }
        }
        let gone: Vec<Frame> = earlier.frames.iter().filter(|p| p.status == Status::Unread && p.id.is_some() && !self.frames.iter().any(|f| f.id == p.id)).cloned().collect();
        if !gone.is_empty() && self.viewport.is_none() {
            self.viewport = earlier.viewport;
            self.ctx = earlier.ctx;
        }
        self.frames.extend(gone);
        self.unexamined = self.unexamined.max(earlier.unexamined);
        self.inside_unread = self.inside_unread.max(earlier.inside_unread);
        self.capped |= earlier.capped;
    }

    /// `Survey.unread_frames`.
    #[must_use]
    pub fn unread_frames(&self) -> Vec<&Frame> {
        self.frames.iter().filter(|f| f.status == Status::Unread).collect()
    }

    /// The share of the viewport the unread frames cover, exact.
    fn unread_share(&self) -> Option<rational::Share> {
        let (vw, vh) = self.viewport?;
        let rects: Vec<[f64; 4]> = self.unread_frames().iter().filter_map(|f| f.visible).collect();
        rational::union_share(&rects, vw, vh)
    }

    /// `Survey.reading`: the `frames` key of a verdict: a reading, a count of what was read and what was not, the share of the viewport the unread
    /// frames cover, and the frames named (escaped, bounded).
    #[must_use]
    pub fn reading(&self) -> Value {
        if !self.measured {
            return unmeasured(self.reason.as_deref().unwrap_or("iris could not take a survey of the page's frames"));
        }
        let unread = self.unread_frames();
        let share = if self.viewport.is_some() { self.unread_share() } else { None };
        let shown = self.frames.iter().filter(|f| f.status != Status::NotShown).count();
        let mut ordered: Vec<&Frame> = self.frames.iter().collect();
        // `sorted(key=(rank, -share))`: stable, unread first, then read, then not shown; the biggest share first inside each
        ordered.sort_by(|a, b| {
            let rank = |f: &Frame| match f.status {
                Status::Unread => 0,
                Status::Read => 1,
                Status::NotShown => 2,
            };
            rank(a).cmp(&rank(b)).then_with(|| (-a.share.unwrap_or(0.0)).total_cmp(&(-b.share.unwrap_or(0.0))))
        });
        let named: Vec<Value> = ordered
            .iter()
            .take(NAMED)
            .map(|f| {
                Value::Dict(vec![
                    ("host".into(), Value::Str(f.label.clone())),
                    ("origin".into(), Value::Str(f.origin.to_string())),
                    ("status".into(), Value::Str(f.status.word().to_string())),
                    ("share".into(), f.share.map_or(Value::Null, |s| Value::Float(measure::py_round(s, 4)))),
                    ("depth".into(), Value::Int(f.depth)),
                    ("why".into(), f.why.clone().map_or(Value::Null, Value::Str)),
                ])
            })
            .collect();
        let count = |n: usize| Value::Int(n as i64);
        Value::Dict(vec![
            ("measured".into(), Value::Bool(true)),
            ("reason".into(), Value::Null),
            ("viewport".into(), self.viewport.map_or(Value::Null, |(w, h)| Value::List(vec![Value::Float(w), Value::Float(h)]))),
            ("count".into(), count(self.frames.len())),
            ("shown".into(), count(shown)),
            ("read".into(), count(self.frames.iter().filter(|f| f.status == Status::Read).count())),
            ("unread".into(), count(unread.len())),
            ("not_shown".into(), count(self.frames.iter().filter(|f| f.status == Status::NotShown).count())),
            ("unplaced".into(), count(unread.iter().filter(|f| f.visible.is_none() && f.rect.is_none()).count())),
            ("inside_unread".into(), Value::Int(self.inside_unread)),
            ("unexamined".into(), Value::Int(self.unexamined)),
            ("capped".into(), Value::Bool(self.capped)),
            ("union".into(), share.as_ref().map_or(Value::Null, |s| Value::Float(measure::py_round(s.to_f64(), 4)))),
            ("threshold".into(), Value::Float(DOMINANCE)),
            ("dominates".into(), Value::Bool(share.as_ref().is_some_and(rational::Share::at_least_a_quarter))),
            ("frames".into(), Value::List(named)),
            ("checks_asked".into(), Value::List(self.asked.iter().cloned().map(Value::Str).collect())),
        ])
    }
}

/// `frames.RESULT_KEYS`.
const RESULT_KEYS: [&str; 17] = [
    "measured", "reason", "viewport", "count", "shown", "read", "unread", "not_shown", "unplaced", "inside_unread", "unexamined", "capped", "union", "threshold", "dominates", "frames",
    "checks_asked",
];

/// `frames.unmeasured`: the reading when no survey was taken: every count `None`, never a zero (a page iris could not ask about its frames is not a
/// page with none).
#[must_use]
pub fn unmeasured(reason: &str) -> Value {
    let mut out = Value::Dict(RESULT_KEYS.iter().map(|k| ((*k).to_string(), Value::Null)).collect());
    out.insert("measured", Value::Bool(false));
    out.insert("reason", Value::Str(text::flat(reason, Some(240), false).into_string()));
    out.insert("frames", Value::List(Vec::new()));
    out.insert("checks_asked", Value::List(Vec::new()));
    out
}

/// `frames.empty_survey`: a Survey that found no frame (and so needed no viewport).
#[must_use]
pub fn empty_survey() -> Survey {
    Survey { measured: true, ..Survey::default() }
}

// ---------------------------------------------------------------------------------------------------------------- naming a frame

/// `frames.label`: what a reason may say about a frame's address: its host (and port), never a path, a query or a credential.
#[must_use]
pub fn label(src: Option<&str>) -> String {
    let Some(src) = src.filter(|s| !s.trim().is_empty()) else { return "(no src)".to_string() };
    let t = py_strip(src);
    if t == "(srcdoc)" {
        return "(srcdoc)".to_string();
    }
    if t == "(no src)" {
        return "(no src)".to_string();
    }
    if t.to_lowercase().starts_with("about:") {
        return text::printable(&t.chars().take(40).collect::<String>(), None).into_string();
    }
    let Ok(parts) = crate::pyurl::urlparse(t) else { return "(unparseable src)".to_string() };
    let host = parts.hostname();
    let Ok(port) = parts.port() else { return "(unparseable src)".to_string() };
    if let Some(host) = host {
        let said = match port {
            None => host,
            Some(p) => format!("{host}:{p}"),
        };
        return text::printable(&said, Some(LABEL_LIMIT)).into_string();
    }
    if !parts.scheme.is_empty() {
        return text::printable(&format!("{}:", parts.scheme.to_lowercase()), Some(LABEL_LIMIT)).into_string();
    }
    "(no host)".to_string()
}

/// Python's `str.strip()`: Unicode whitespace both ends.
fn py_strip(s: &str) -> &str {
    s.trim_matches(|c: char| c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c))
}

// ---------------------------------------------------------------------------------------------------------------- the survey

fn tree_children(node: &Value) -> Vec<&Value> {
    match node.get("childFrames") {
        Some(Value::List(kids)) => kids.iter().filter(|c| matches!(c, Value::Dict(_))).collect(),
        _ => Vec::new(),
    }
}

/// `frames._count_below`: how many frames sit below this one, counted without recursion.
fn count_below(node: &Value) -> i64 {
    let (mut total, mut stack) = (0, tree_children(node));
    while let Some(n) = stack.pop() {
        total += 1;
        stack.extend(tree_children(n));
    }
    total
}

fn blank(node: &Value, depth: i64, parent: Option<&Frame>) -> Frame {
    let frame = node.get("frame");
    let id = frame.and_then(|f| f.get("id")).and_then(Value::as_str).map(str::to_string);
    Frame {
        id,
        parent: parent.and_then(|p| p.id.clone()),
        depth,
        label: label(frame.and_then(|f| f.get("url")).and_then(Value::as_str)),
        origin: "cross-origin",
        status: Status::Unread,
        why: None,
        rect: None,
        visible: None,
        share: None,
        faded: parent.is_some_and(|p| p.faded),
        failed: Vec::new(),
        ok: Vec::new(),
    }
}

/// `frames._rect_box`: a rect `[x, y, width, height]` as `(x0, y0, x1, y1)`, or `None`.
fn rect_box(rect: Option<[f64; 4]>) -> Option<[f64; 4]> {
    let r = rect?;
    (r[2] > 0.0 && r[3] > 0.0).then_some([r[0], r[1], r[0] + r[2], r[1] + r[3]])
}

/// `frames._screen_box`: the part of the frame the capture shows: the rect after every clip, met with the viewport.
fn screen_box(fields: &measure::Fields, viewport: (f64, f64)) -> Option<[f64; 4]> {
    if fields.in_viewport == Some(false) {
        return None;
    }
    let bx = rect_box(fields.clip_rect).or_else(|| rect_box(fields.rect))?;
    let (x0, y0) = (bx[0].max(0.0), bx[1].max(0.0));
    let (x1, y1) = (bx[2].min(viewport.0), bx[3].min(viewport.1));
    (x1 > x0 && y1 > y0).then_some([x0, y0, x1, y1])
}

/// A survey of the page's frames now. Never fails: a page iris could not ask is `measured` false with the reason, and no check reads a frame from it.
pub fn survey(b: &Browser, page: &Page) -> Survey {
    let mut out = Survey::default();
    let tree = match b.call(Some(&page.session), "Page.getFrameTree", codec::dict(vec![]), Deadline::after(Duration::from_secs_f64(CALL_TIMEOUT))) {
        Ok(t) => t,
        Err(e) => {
            out.reason = Some(format!("the frame tree could not be read: {}", flat(&crate::oneshot::py_message(&e))));
            return out;
        }
    };
    let tree = tree.get("frameTree").cloned().unwrap_or(Value::Null);
    let top = tree.get("frame").and_then(|f| f.get("id")).and_then(Value::as_str).map(str::to_string);
    let Some(top_id) = top else {
        out.reason = Some("the browser named no top frame".to_string());
        return out;
    };
    if tree_children(&tree).is_empty() {
        out.measured = true;
        return out;
    }
    let ctx = match measure::context(b, page) {
        Ok(c) => c,
        Err(Stop::Reason(r)) => {
            out.reason = Some(r);
            return out;
        }
        Err(Stop::Fault(f)) => {
            out.reason = Some(format!("the viewport could not be read: {}", flat(&f)));
            return out;
        }
    };
    out.viewport = Some((ctx.view.vw, ctx.view.vh));
    out.ctx = Some(ctx);
    let end = Instant::now() + Duration::from_secs_f64(SURVEY_BUDGET);
    let mut queue: std::collections::VecDeque<(&Value, i64, Option<usize>)> = tree_children(&tree).into_iter().map(|c| (c, 1, None)).collect();
    while let Some((node, depth, parent)) = queue.pop_front() {
        if out.frames.len() >= MAX_FRAMES || Instant::now() > end {
            out.capped = true;
            out.unexamined += 1 + count_below(node);
            continue;
        }
        let holder = parent.map(|p| out.frames[p].clone());
        let rec = describe(b, page, &mut out, node, depth, holder.as_ref(), &top_id);
        let at = out.frames.len();
        let status = rec.status;
        out.frames.push(rec);
        let below = tree_children(node);
        if below.is_empty() {
            continue;
        }
        if status == Status::Read && depth < MAX_DEPTH {
            queue.extend(below.into_iter().map(|c| (c, depth + 1, Some(at))));
        } else if status == Status::Read {
            out.capped = true;
            out.unexamined += below.iter().map(|c| 1 + count_below(c)).sum::<i64>();
        } else {
            out.inside_unread += below.iter().map(|c| 1 + count_below(c)).sum::<i64>();
        }
    }
    // THE READ CAP: the first `MAX_READ` readable frames are read by every check; a frame past it is UNREAD, named with the reason
    let mut seen = 0;
    for rec in &mut out.frames {
        if rec.status != Status::Read {
            continue;
        }
        seen += 1;
        if seen > MAX_READ {
            rec.status = Status::Unread;
            rec.why = Some(format!("past the {MAX_READ} frames iris reads in one page"));
            out.capped = true;
        }
    }
    out.measured = true;
    out
}

/// One frame's record: what holds it, where it sits, and whether iris can read it (`frames._describe`).
fn describe(b: &Browser, page: &Page, sv: &mut Survey, node: &Value, depth: i64, parent: Option<&Frame>, _top_id: &str) -> Frame {
    let mut rec = blank(node, depth, parent);
    let Some(fid) = rec.id.clone() else {
        rec.why = Some("the browser gave the frame no id".to_string());
        return rec;
    };
    let holder: Option<String> = parent.and_then(|p| p.id.clone());
    let ctx = sv.ctx.clone().expect("a survey with frames has a context");
    let examined = |s: &str| format!("the frame could not be examined: {}", flat(s));
    let owner = match b.call(Some(&page.session), "DOM.getFrameOwner", codec::dict(vec![("frameId", Value::Str(fid.clone()))]), Deadline::after(Duration::from_secs_f64(CALL_TIMEOUT))) {
        Ok(v) => v,
        Err(e) => {
            rec.why = Some(examined(&crate::oneshot::py_message(&e)));
            return rec;
        }
    };
    let Some(Value::Int(owner)) = owner.get("backendNodeId").cloned() else {
        rec.why = Some("the browser did not name the element that holds the frame".to_string());
        return rec;
    };
    let seen = match measure::call_on(b, page, owner, holder.as_deref(), &pagejs::frames_owner(), &[], measure::CALL_TIMEOUT) {
        Ok(v) => v,
        Err(s) => {
            rec.why = Some(examined(s.text()));
            return rec;
        }
    };
    let placed = match measure::place(b, page, owner, holder.as_deref(), &ctx) {
        Ok(f) => Ok(f),
        Err(Stop::Reason(r)) => Err(r),
        Err(Stop::Fault(f)) => {
            rec.why = Some(examined(&f));
            return rec;
        }
    };
    let src = seen.get("src").and_then(Value::as_str).unwrap_or("").to_string();
    let srcdoc = crate::ax::truthy(seen.get("srcdoc"));
    rec.label = if srcdoc {
        "(srcdoc)".to_string()
    } else if !src.is_empty() {
        label(Some(&src))
    } else {
        "(no src)".to_string()
    };
    rec.faded = crate::ax::truthy(seen.get("faded")) || rec.faded;
    let same = seen.get("same") == Some(&Value::Bool(true));
    let tag = seen.get("tag").and_then(Value::as_str).unwrap_or("");
    if same {
        rec.origin = if srcdoc || src.is_empty() || src.to_lowercase().starts_with("about:") { "no-url" } else { "same-origin" };
    } else if tag == "embed" || tag == "object" {
        rec.origin = "embed";
    } else if crate::ax::truthy(seen.get("sandbox")) {
        rec.origin = "sandboxed";
    } else {
        rec.origin = "cross-origin";
    }
    let fields = match placed {
        Ok(f) => f,
        Err(why) => {
            let why = if why.is_empty() { "?".to_string() } else { why };
            rec.why = Some(format!("iris could not place the frame in the viewport: {}", flat(&why)));
            return rec;
        }
    };
    let viewport = sv.viewport.expect("a survey with frames has a viewport");
    let bx = screen_box(&fields, viewport);
    let rendered = fields.visible && rect_box(fields.rect).is_some();
    rec.rect = rect_box(fields.rect);
    if !rendered {
        rec.status = Status::NotShown;
        rec.why = Some("nothing is displayed there (no box, display:none, hidden or fully transparent)".to_string());
        return rec;
    }
    rec.visible = bx;
    rec.share = Some(match bx.and_then(|bx| rational::union_share(&[bx], viewport.0, viewport.1)) {
        Some(s) => s.to_f64(),
        None => 0.0,
    });
    if !same {
        rec.why = Some(
            match rec.origin {
                "cross-origin" => "its document is another origin's, which iris does not enter",
                "sandboxed" => "it is sandboxed, so its document is not reachable",
                "embed" => "an <embed> has no document iris can enter",
                _ => "its document is not reachable",
            }
            .to_string(),
        );
        return rec;
    }
    match measure::frame_map(b, page, &fid, &ctx) {
        Ok(m) => {
            sv.maps.push((fid, m));
            rec.status = Status::Read;
        }
        Err(s) => {
            let why = if s.text().is_empty() { "?" } else { s.text() };
            rec.why = Some(format!("iris could not carry its document to the viewport: {}", flat(why)));
        }
    }
    rec
}

// ---------------------------------------------------------------------------------------------------------------- what the checks borrow

/// `frames.page_like`: is this frame big enough to be a page somebody reads? By its rect in the main viewport; a frame with no rect is not.
#[must_use]
pub fn page_like(frame: &Frame) -> bool {
    frame.rect.is_some_and(|r| r[2] - r[0] >= PAGE_LIKE_MIN.0 && r[3] - r[1] >= PAGE_LIKE_MIN.1)
}

/// `frames.carry`: a box in a frame's own coordinates, in the main viewport's, through the frame's map.
#[must_use]
pub fn carry(m: [f64; 4], bx: [f64; 4]) -> [f64; 4] {
    let [ox, oy, sx, sy] = m;
    [ox + bx[0] * sx, oy + bx[1] * sy, ox + bx[2] * sx, oy + bx[3] * sy]
}

/// `frames.read_each`: `expression` run in the isolated world of every readable frame, parsed. A frame whose probe throws, times out or answers
/// something that is not a JSON object is marked UNREAD for `check` and left out: it is never a frame that was checked and found clean.
pub fn read_each(b: &Browser, page: &Page, sv: &mut Survey, check: &str, expression: &str, timeout: f64) -> Vec<(usize, Value)> {
    let mut out = Vec::new();
    if !sv.measured {
        return out;
    }
    let frames = sv.readable();
    if !frames.is_empty() {
        sv.ask(check);
    }
    let end = Instant::now() + Duration::from_secs_f64(timeout);
    for i in frames {
        // ONE BUDGET FOR ALL THE FRAMES OF A CHECK: a page that stops answering costs the check its timeout once and not once a frame
        let left = end.saturating_duration_since(Instant::now()).as_secs_f64();
        if left <= 0.05 {
            sv.fail(i, check, "the check's time ran out before this frame");
            continue;
        }
        let id = sv.frames[i].id.clone().expect("a readable frame has an id");
        let raw = match measure::probe_in(b, page, Some(&id), expression, left) {
            Ok(v) => v,
            Err(e) => {
                sv.fail(i, check, &crate::oneshot::py_message(&e));
                continue;
            }
        };
        let value = match &raw {
            Value::Str(s) => match iris_state::json::loads_probe(s.as_bytes()) {
                Ok(v) => v,
                Err(_) => {
                    sv.fail(i, check, "its answer could not be parsed");
                    continue;
                }
            },
            _ => {
                sv.fail(i, check, "its answer was not text");
                continue;
            }
        };
        if !matches!(value, Value::Dict(_)) {
            sv.fail(i, check, "it answered something that is not a reading");
            continue;
        }
        sv.done(i, check);
        out.push((i, value));
    }
    out
}

// ---------------------------------------------------------------------------------------------------------------- the sentences

/// `frames.clause`: "N frame(s) iris did not read: host (cross-origin), ...", or "" when every shown frame was read.
#[must_use]
pub fn clause(reading: &Value) -> String {
    if !matches!(reading, Value::Dict(_)) {
        return String::new();
    }
    if reading.get("measured") == Some(&Value::Bool(false)) {
        let why = match reading.get("reason") {
            Some(v) if crate::ax::truthy(Some(v)) => iris_script::pyrepr::str_of(v),
            _ => "unknown".to_string(),
        };
        return format!("iris could not survey the page's frames ({why})");
    }
    let listed: Vec<&Value> = match reading.get("frames") {
        Some(Value::List(l)) => l.iter().filter(|f| matches!(f, Value::Dict(_)) && f.get("status").and_then(Value::as_str) == Some("unread")).collect(),
        _ => Vec::new(),
    };
    let n = crate::readings::count(reading.get("unread"));
    let mut bits: Vec<String> = Vec::new();
    if n != 0 {
        let named: Vec<String> = listed
            .iter()
            .take(NAMED)
            .map(|f| {
                let host = crate::readings::ptxt(f.get("host"), Some(LABEL_LIMIT));
                let origin = crate::readings::ptxt(f.get("origin"), Some(20));
                format!("{} ({origin})", if host.is_empty() { "?" } else { &host })
            })
            .collect();
        let mut s = format!("{n} frame(s) iris did not read: {}", named.join(", "));
        if n > named.len() as i64 {
            s.push_str(&format!(" and {} more", n - named.len() as i64));
        }
        bits.push(s);
    }
    let unexamined = crate::readings::count(reading.get("unexamined"));
    if unexamined != 0 {
        bits.push(format!("{unexamined} more frame(s) past the survey's caps were not examined"));
    }
    bits.join("; and ")
}

/// `frames.dominance_reason`: the sentence for `unverified:unread` when the unread frames dominate the viewport.
#[must_use]
pub fn dominance_reason(reading: &Value) -> String {
    let union = crate::readings::num(reading.get("union"));
    let threshold = crate::readings::num(reading.get("threshold")).filter(|t| *t != 0.0).unwrap_or(DOMINANCE);
    // `"%.0f%%" % (100 * x)`: Python's `%.0f` rounds half to even on the exact value, as Rust's `{:.0}` does
    format!(
        "the frames iris did not read cover {} of the viewport (the threshold is {}): {}, so iris cannot say what the page shows; read the capture",
        union.map_or_else(|| "much".to_string(), |u| format!("{:.0}%", 100.0 * u)),
        format!("{:.0}%", 100.0 * threshold),
        clause(reading)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_label_is_the_host_and_never_a_path() {
        assert_eq!(label(Some("https://Ads.Example.com:8443/slot?id=1")), "ads.example.com:8443");
        assert_eq!(label(Some("about:blank")), "about:blank");
        assert_eq!(label(Some("data:text/html,<b>x")), "data:");
        assert_eq!(label(Some("file:///etc/passwd")), "file:");
        assert_eq!(label(None), "(no src)");
        assert_eq!(label(Some("  ")), "(no src)");
        assert_eq!(label(Some("(srcdoc)")), "(srcdoc)");
        assert_eq!(label(Some("http://host:99999/")), "(unparseable src)");
        assert_eq!(label(Some("/relative/path")), "(no host)");
    }

    #[test]
    fn the_dominance_sentence_names_the_unread_frames() {
        let mut sv = empty_survey();
        sv.viewport = Some((1280.0, 800.0));
        sv.frames.push(Frame {
            id: Some("f1".into()),
            parent: None,
            depth: 1,
            label: "ads.example.com".into(),
            origin: "cross-origin",
            status: Status::Unread,
            why: Some("its document is another origin's, which iris does not enter".into()),
            rect: Some([0.0, 0.0, 1280.0, 400.0]),
            visible: Some([0.0, 0.0, 1280.0, 400.0]),
            share: Some(0.5),
            faded: false,
            failed: Vec::new(),
            ok: Vec::new(),
        });
        let r = sv.reading();
        assert_eq!(r.get("dominates"), Some(&Value::Bool(true)));
        assert_eq!(dominance_reason(&r), "the frames iris did not read cover 50% of the viewport (the threshold is 25%): 1 frame(s) iris did not read: ads.example.com (cross-origin), so iris cannot say what the page shows; read the capture");
    }

    #[test]
    fn a_failure_of_a_check_stands_across_the_surveys_of_one_verdict() {
        let frame = |ok: &[&str]| Frame {
            id: Some("f1".into()),
            parent: None,
            depth: 1,
            label: "x".into(),
            origin: "same-origin",
            status: Status::Read,
            why: None,
            rect: Some([0.0, 0.0, 300.0, 200.0]),
            visible: Some([0.0, 0.0, 300.0, 200.0]),
            share: Some(0.1),
            faded: false,
            failed: Vec::new(),
            ok: ok.iter().map(|s| (*s).to_string()).collect(),
        };
        let mut first = empty_survey();
        first.frames.push(frame(&["contrast"]));
        first.fail(0, "overflow", "it threw");
        let mut second = empty_survey();
        second.frames.push(frame(&[]));
        second.inherit(&first, true);
        // overflow ran once, on the first survey, and failed there: it stands
        assert_eq!(second.frames[0].status, Status::Unread);
        assert!(second.frames[0].failed.iter().any(|(c, _)| c == "overflow"));
        // a frame the earlier survey did not have is unread for the check that ran only there
        let mut third = empty_survey();
        let mut other = frame(&[]);
        other.id = Some("f2".into());
        third.frames.push(other);
        third.inherit(&first, true);
        assert_eq!(third.frames[0].status, Status::Unread, "{:?}", third.frames[0]);
    }
    fn rec(id: &str) -> Frame {
        Frame {
            id: Some(id.into()),
            parent: None,
            depth: 1,
            label: "x".into(),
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
    fn a_check_that_failed_on_a_frame_loses_its_clean_bill_and_the_frame_is_unread() {
        let mut sv = empty_survey();
        let mut f = rec("f1");
        f.ok = vec!["contrast".into(), "overflow".into()];
        sv.frames.push(f);
        sv.fail(0, "contrast", "it threw");
        assert_eq!(sv.frames[0].ok, vec!["overflow".to_string()], "contrast no longer vouches for the frame");
        assert_eq!(sv.frames[0].failed, vec![("contrast".to_string(), "it threw".to_string())]);
        assert_eq!(sv.frames[0].status, Status::Unread);
        assert_eq!(sv.frames[0].why.as_deref(), Some("contrast could not read it: it threw"));
    }

    #[test]
    fn an_earlier_failure_of_a_check_that_is_not_bound_to_the_capture_stands_on_the_next_survey() {
        let mut first = empty_survey();
        first.frames.push(rec("f1"));
        first.fail(0, "occlusion", "boom");
        let mut second = empty_survey();
        second.frames.push(rec("f1"));
        second.inherit(&first, true);
        assert_eq!(second.frames[0].status, Status::Unread, "{:?}", second.frames[0]);
        assert_eq!(second.frames[0].failed, vec![("occlusion".to_string(), "boom".to_string())]);
    }

    #[test]
    fn a_contrast_failure_is_the_captures_own_and_stands_only_when_that_capture_lost() {
        let mut first = empty_survey();
        first.frames.push(rec("f1"));
        first.fail(0, "contrast", "it threw");
        let mut won = empty_survey();
        won.frames.push(rec("f1"));
        won.inherit(&first, true);
        assert!(won.frames[0].failed.iter().all(|(c, _)| c != "contrast"), "the winning capture's own contrast read replaces it: {:?}", won.frames[0]);
        let mut lost = empty_survey();
        lost.frames.push(rec("f1"));
        lost.inherit(&first, false);
        assert!(lost.frames[0].failed.iter().any(|(c, _)| c == "contrast"), "a capture that lost keeps the failure the survey of the one that won learned: {:?}", lost.frames[0]);
    }

    #[test]
    fn the_accessibility_reads_unread_list_marks_each_frame_it_names_and_no_other() {
        let mut sv = empty_survey();
        sv.frames.push(rec("f1"));
        sv.frames.push(rec("f2"));
        sv.note_unread_ids(&["f2".to_string()], "a11y");
        assert_eq!(sv.frames[0].status, Status::Read);
        assert_eq!(sv.frames[1].status, Status::Unread);
        assert_eq!(sv.frames[1].failed, vec![("a11y".to_string(), "its tree could not be read".to_string())]);
    }

    #[test]
    fn only_the_first_sixteen_readable_frames_are_read_by_every_check() {
        let mut sv = empty_survey();
        for i in 0..20 {
            let id = format!("f{i}");
            sv.frames.push(rec(&id));
            sv.maps.push((id, [0.0, 0.0, 1.0, 1.0]));
        }
        let got = sv.readable();
        assert_eq!(got.len(), 16, "{got:?}");
        assert_eq!(got.last(), Some(&15));
        // a frame with no map is never readable, whatever its status
        sv.maps.retain(|(k, _)| k != "f0");
        assert_eq!(sv.readable().first(), Some(&1));
    }

    fn with_ok(id: &str, ok: &[&str]) -> Frame {
        let mut f = rec(id);
        f.ok = ok.iter().map(|s| (*s).to_string()).collect();
        f
    }

    fn survey_of(frames: Vec<Frame>) -> Survey {
        let mut sv = empty_survey();
        sv.viewport = Some((1280.0, 800.0));
        sv.frames = frames;
        sv
    }

    #[test]
    fn a_frame_the_survey_after_the_capture_reads_and_the_one_before_did_not_have_is_unread_for_contrast() {
        let mut sv = survey_of(vec![]);
        sv.after_capture(survey_of(vec![rec("late")]));
        let f = &sv.frames[0];
        assert_eq!(f.status, Status::Unread, "{f:?}");
        assert_eq!(f.failed.len(), 1);
        assert_eq!(f.failed[0].0, "contrast");
        assert!(f.why.as_deref().is_some_and(|w| w.starts_with("contrast could not read it: it was not read by the contrast harvest around the capture")), "{f:?}");
    }

    #[test]
    fn a_frame_that_was_not_read_before_and_is_read_after_is_unread_for_contrast_too() {
        let mut first = rec("f1");
        first.status = Status::NotShown;
        let mut sv = survey_of(vec![first]);
        sv.after_capture(survey_of(vec![rec("f1")]));
        assert_eq!(sv.frames[0].status, Status::Unread);
        let mut unread = rec("f2");
        unread.status = Status::Unread;
        let mut sv = survey_of(vec![unread]);
        sv.after_capture(survey_of(vec![rec("f2")]));
        assert_eq!(sv.frames[0].status, Status::Unread, "a frame the first survey could not read was not read by the harvest");
    }

    #[test]
    fn a_frame_both_surveys_read_keeps_the_clean_bills_of_the_checks_and_stays_read() {
        let mut sv = survey_of(vec![with_ok("f1", &["contrast"])]);
        sv.after_capture(survey_of(vec![rec("f1")]));
        assert_eq!(sv.frames[0].status, Status::Read, "{:?}", sv.frames[0]);
        assert_eq!(sv.frames[0].ok, vec!["contrast".to_string()]);
        assert!(sv.frames[0].failed.is_empty());
    }

    #[test]
    fn what_the_checks_around_the_capture_failed_on_stands_on_the_survey_after_it() {
        let mut sv = survey_of(vec![with_ok("f1", &["contrast"]), with_ok("f2", &["contrast"])]);
        sv.fail(0, "contrast", "it threw");
        sv.after_capture(survey_of(vec![rec("f1"), rec("f2")]));
        assert_eq!(sv.frames[0].status, Status::Unread);
        assert_eq!(sv.frames[0].failed, vec![("contrast".to_string(), "it threw".to_string())]);
        assert_eq!(sv.frames[1].status, Status::Read, "a failure on one frame is never another's");
    }

    #[test]
    fn the_survey_after_the_capture_wins_on_what_a_frame_is_now() {
        // read before, unread after (it navigated away from its origin): the later survey's status stands, and its geometry
        let mut now = rec("f1");
        now.status = Status::Unread;
        now.visible = Some([0.0, 0.0, 1280.0, 800.0]);
        let mut sv = survey_of(vec![with_ok("f1", &["contrast"])]);
        sv.after_capture(survey_of(vec![now]));
        assert_eq!(sv.frames[0].status, Status::Unread);
        assert_eq!(sv.frames[0].visible, Some([0.0, 0.0, 1280.0, 800.0]));
        assert_eq!(sv.reading().get("dominates"), Some(&Value::Bool(true)));
    }

    #[test]
    fn an_unread_frame_the_second_survey_no_longer_has_is_kept_and_a_read_or_unshown_one_is_not() {
        let mut gone = rec("gone");
        gone.status = Status::Unread;
        gone.visible = Some([0.0, 0.0, 1280.0, 800.0]);
        let mut hidden = rec("hidden");
        hidden.status = Status::NotShown;
        let mut later = empty_survey();
        later.viewport = None;
        let mut sv = survey_of(vec![gone, with_ok("read", &["contrast"]), hidden]);
        sv.after_capture(later);
        let ids: Vec<&str> = sv.frames.iter().filter_map(|f| f.id.as_deref()).collect();
        assert_eq!(ids, vec!["gone"], "only the unread frame that may be in the picture stays");
        assert_eq!(sv.viewport, Some((1280.0, 800.0)), "its share needs the viewport it was measured in");
        assert_eq!(sv.reading().get("dominates"), Some(&Value::Bool(true)));
    }

    #[test]
    fn a_second_survey_that_could_not_be_taken_is_the_reading_and_says_so() {
        let mut sv = survey_of(vec![rec("f1")]);
        let mut later = Survey::default();
        later.reason = Some("the frame tree could not be read: boom".to_string());
        sv.after_capture(later);
        assert!(!sv.measured);
        assert!(clause(&sv.reading()).starts_with("iris could not survey the page's frames (the frame tree could not be read"));
    }

    #[test]
    fn the_caps_and_the_checks_asked_are_the_union_of_both_surveys() {
        let mut first = survey_of(vec![]);
        first.asked = vec!["contrast".to_string()];
        first.unexamined = 3;
        first.inside_unread = 2;
        first.capped = true;
        let mut second = survey_of(vec![]);
        second.asked = vec!["overflow".to_string()];
        second.unexamined = 1;
        second.inside_unread = 5;
        first.after_capture(second);
        assert_eq!(first.asked, vec!["contrast".to_string(), "overflow".to_string()]);
        assert_eq!((first.unexamined, first.inside_unread, first.capped), (3, 5, true));
    }

    #[test]
    fn a_frame_is_page_like_from_200_by_100_up() {
        let at = |w: f64, h: f64| {
            let mut f = rec("f1");
            f.rect = Some([10.0, 10.0, 10.0 + w, 10.0 + h]);
            page_like(&f)
        };
        assert!(at(200.0, 100.0));
        assert!(!at(200.0, 99.0));
        assert!(!at(199.0, 100.0));
        assert!(at(1280.0, 800.0));
    }
}
