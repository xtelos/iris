//! `recorder._Stamps`, `_bank_rows`, `_Facts`, `_timeline`, `_cursor_block` and `_motion` (P8-44 stage 4): the sidecar's `timeline`, film-time `start` and `end` per ledger step and what else
//! the take knows about each step.
//!
//! **Stamps.** `begin(n)` and the `close()` that ends it each send `__iris.stamp(n, kind)` to the COMPOSITOR (queued with the relay's own sends, never a `call`, never at the page under test),
//! so a stamp cannot move a step's state and the ledger is the one a rehearsal produces. The compositor banks `performance.now() - __iris.t0` when it RUNS the command, the same clock the film's
//! own frame times are on, and the bank is read once after the take. The host keeps only what it SENT and when, so a stamp the compositor never banked is told apart from one iris never sent.
//! A recording is never evidence: nothing reads these to decide anything, and a stamp that is missing is `null` with a reason, never a guess.
//!
//! The caption, the zoom and the `rect_of` regions (P8-45 stage 2) ride on the same stamps: [`crate::direction`] holds their planner and the drawing calls, and this module the rows they put in
//! the timeline. The marks observer (P8-45 stage 3) rides on them too: [`crate::marks`] installs it before a step's act and reads it after the dwell, and the `marks` block of the timeline is its rows.
//! The stills (P8-45 stage 3) ride on them as well: [`crate::stills`] takes the picture inside `after_step`, behind the region reads and the marks' read, and this module holds the record of each and the
//! `still` and `still_reason` of every step row, the `chapters` list and the `ramp` of a pause. The PNG itself never enters the timeline: `write_take::store_stills` writes it beside the film and fills the `path`.

use std::collections::HashMap;

use iris_script::screenplay::author_id_problem;
use iris_verdict::Value;

use crate::direction::{self, Direction};
use crate::measure::py_round;
use crate::regions;
use crate::relay::Relay;
use crate::take::{Budget, Camera};
use crate::visual::Scratch;

/// `recorder.STAMP_KINDS`.
pub const STAMP_KINDS: [&str; 11] = ["start", "end", "act", "acted", "read", "cap_on", "cap_off", "zoom", "mark", "mark_read", "still"];
/// `timeline_schema.VERSION`.
pub const VERSION: i64 = 1;
/// `timeline_schema.CURSOR_SAMPLES_MAX`.
pub const CURSOR_SAMPLES_MAX: usize = 600;
/// `timeline_schema.CLICKS_MAX`.
pub const CLICKS_MAX: usize = 200;
/// `timeline_schema.NOT_RUN_STATES`.
pub const NOT_RUN_STATES: [&str; 2] = ["unverified:take-deadline", "unverified:unknown-step"];
/// `recorder._MIN_READ_SECONDS`: a read is not started with less than this left of the take's allowance.
pub const MIN_READ_SECONDS: f64 = 0.05;
/// `timeline_schema.CHAPTER_LABEL_MAX`.
const CHAPTER_LABEL_MAX: usize = crate::timeline_schema::CHAPTER_LABEL_MAX;
const CLICK_VERBS: [&str; 3] = ["click", "dblclick", "contextmenu"];

pub(crate) const SHIELD_READ_WHY: &str = "the sign-in shield was up, so iris read nothing from the page then (a credential may have been on it)";
pub(crate) const OUT_OF_TIME_READ_WHY: &str = "the take had no time left for a page read (its allowance for direction was spent), so iris read nothing from the page then";
pub(crate) const FRAME_READ_WHY: &str = "the element is inside a frame, whose box is relative to that frame's viewport and not to the film, so iris did not read it";

/// One step's still as `_Stamps.take_still` records it: `{"png", "reason", "scale_asked", "width", "height", "dpr", "bytes", "sha256", "seconds"}`. `taken` is `bool(rec["png"])` as the builder reads it, so a clone
/// that dropped the bytes (the [`Facts`] one) still says a picture was held.
#[derive(Clone, Debug, Default)]
pub struct StillRec {
    pub png: Option<Vec<u8>>,
    pub taken: bool,
    pub reason: Option<String>,
    pub scale_asked: i64,
    pub width: Option<i64>,
    pub height: Option<i64>,
    pub dpr: Option<f64>,
    pub bytes: Option<i64>,
    pub sha256: Option<String>,
    pub seconds: Option<f64>,
}

impl StillRec {
    /// The same record with its bytes dropped (the timeline reads the facts, never the picture).
    #[must_use]
    pub fn without_bytes(&self) -> StillRec {
        StillRec { png: None, ..self.clone() }
    }
}

/// `_Stamps` (and `_Direction`, which hangs off it in the Python as `direct.stamps`): what the take sent the compositor and read for the timeline.
pub struct Stamps<'c> {
    pub(crate) relay: Relay,
    /// The take's shield for the screenplay's own typing, told where each step starts.
    pub(crate) typing: Option<std::rc::Rc<crate::take_shield::TakeShield<'c>>>,
    /// The film frame in film pixels, `(width, height)`.
    pub(crate) frame: (i64, i64),
    /// `(step n, kind, host monotonic at the send)`, for sends that were queued.
    pub sent: Vec<(i64, String, f64)>,
    /// `(step n, kind)` to the frames the relay had forwarded at that send.
    pub frames: HashMap<(i64, String), i64>,
    /// step n to the acted element's read (a `target` row without its time).
    pub targets: HashMap<i64, Value>,
    /// step n to its `rect_of` regions, in the order they were read (a `regions[]` row without its time).
    pub regions: HashMap<i64, Vec<Value>>,
    pub(crate) open: Option<i64>,
    /// What the take drew and refused: the caption count, the zoom rows, the crop of each (`recorder._Direction`).
    pub direct: Direction,
    /// The compositor, for the one read of it a take makes while it films (`changedRect`).
    pub(crate) comp: Option<&'c Scratch<'c>>,
    /// step n to its `mark` observer's entries and bank (`_Stamps.marks`).
    pub marks: HashMap<i64, crate::marks::MarkRec>,
    /// step n to its still (`_Stamps.stills`, P7-39): held in memory until the film is known to stand, then written or dropped by `write_take::store_stills`.
    pub stills: HashMap<i64, StillRec>,
    /// What a take that keeps no film says to a step that asked for a still (`--out ""`), or `None`.
    pub stills_off: Option<String>,
    /// The bytes of the pictures held so far (`_Stamps.still_bytes`).
    pub still_bytes: usize,
}

impl<'c> Stamps<'c> {
    /// `direction_on` is `film and direct_on`: with it off nothing is drawn, counted or read for direction (a take run with `--no-direction`), and the stamps are the same.
    #[must_use]
    pub fn new(relay: &Relay, frame: (i64, i64), direction_on: bool) -> Stamps<'c> {
        Stamps {
            relay: relay.clone(),
            typing: None,
            frame,
            sent: vec![],
            frames: HashMap::new(),
            targets: HashMap::new(),
            regions: HashMap::new(),
            open: None,
            direct: Direction::new(direction_on),
            comp: None,
            marks: HashMap::new(),
            stills: HashMap::new(),
            stills_off: None,
            still_bytes: 0,
        }
    }

    /// The compositor `changedRect` is asked of.
    #[must_use]
    pub fn with_compositor(mut self, comp: &'c Scratch<'c>) -> Stamps<'c> {
        self.comp = Some(comp);
        self
    }

    fn send(&mut self, n: i64, kind: &str) {
        if !self.relay.send(format!("__iris.stamp({n},\"{kind}\")")) {
            return;
        }
        self.sent.push((n, kind.to_string(), self.relay.now()));
        self.frames.entry((n, kind.to_string())).or_insert_with(|| self.relay.frames());
    }

    /// `(seconds a read may take, None)`, or `(None, why)` when the take has none left (`_Stamps._allowance`).
    pub(crate) fn allowance(d: &mut dyn crate::act::Drive, budget: &Budget) -> (Option<f64>, Option<&'static str>) {
        let left = budget.limit() - d.monotonic();
        if left <= MIN_READ_SECONDS {
            return (None, Some(OUT_OF_TIME_READ_WHY));
        }
        (Some(left), None)
    }
}

fn read_dict(source: &str, reason: Option<&str>, rect: Value) -> Value {
    Value::dict(vec![
        ("source".into(), Value::Str(source.to_string())),
        ("moment".into(), Value::Str("after-act".to_string())),
        ("rect".into(), rect),
        ("reason".into(), reason.map_or(Value::Null, |r| Value::Str(r.to_string()))),
    ])
}

impl Camera for Stamps<'_> {
    fn close(&mut self) {
        if let Some(n) = self.open.take() {
            self.send(n, "end");
        }
    }

    fn begin(&mut self, n: i64) {
        if let Some(shield) = &self.typing {
            shield.step();
        }
        self.close();
        self.send(n, "start");
        self.open = Some(n);
    }

    fn event(&mut self, kind: &str) {
        if let Some(n) = self.open {
            if STAMP_KINDS.contains(&kind) {
                self.send(n, kind);
            }
        }
    }

    fn ripple(&mut self) {
        self.relay.ripple();
    }

    fn read_target(&mut self, d: &mut dyn crate::act::Drive, budget: &Budget, n: i64, r: Option<&Value>) {
        let node = r.and_then(|r| r.get("backend_node_id")).and_then(|v| if let Value::Int(i) = v { Some(*i) } else { None });
        let in_frame = r.and_then(|r| r.get("frame")).is_some_and(|f| !matches!(f, Value::Null | Value::Bool(false)) && !matches!(f, Value::Str(s) if s.is_empty()));
        let (allowance, spent) = Stamps::allowance(d, budget);
        let read = if self.shielded() {
            read_dict("unresolved", Some(SHIELD_READ_WHY), Value::Null)
        } else if node.is_none() {
            read_dict("unresolved", Some("the step resolved no element to measure"), Value::Null)
        } else if in_frame {
            read_dict("unresolved", Some(FRAME_READ_WHY), Value::Null)
        } else if let Some(why) = spent {
            read_dict("unresolved", Some(why), Value::Null)
        } else {
            let began = d.monotonic();
            let (rect, why) = regions::read_node(d, node.unwrap_or(0), self.frame, allowance);
            budget.charge(d.monotonic() - began);
            read_dict("locator", why.as_str(), rect)
        };
        self.targets.insert(n, read);
    }

    fn direction_on(&self) -> bool {
        self.direct.on
    }

    fn caption(&mut self, text: Option<&str>) {
        self.put_caption(text);
    }

    fn card(&mut self, text: Option<&str>) {
        self.put_card(text);
    }

    fn mark_baseline(&mut self) {
        self.put_mark();
    }

    fn zoom_on_change(&mut self, d: &mut dyn crate::act::Drive, budget: &Budget, n: i64, factor: f64, seconds: f64) -> crate::act::R<bool> {
        self.zoom_on_changed(d, budget, n, factor, seconds)
    }

    fn zoom_on_locator(&mut self, d: &mut dyn crate::act::Drive, refs: &crate::observe::RefTable, n: i64, on: &Value, step: &Value, node: Option<i64>, factor: f64, seconds: f64) -> bool {
        self.zoom_on_node(d, refs, n, on, step, node, factor, seconds)
    }

    fn zoom_reset(&mut self, seconds: f64) {
        self.put_reset(seconds);
    }

    fn zoom_crop_of(&self, n: i64) -> Option<Value> {
        self.zoom_crop(n)
    }

    fn watch(&mut self, d: &mut dyn crate::act::Drive, budget: &Budget, n: i64, step: &Value, refs: &crate::observe::RefTable) {
        // THE MARKS (P7-34 slice B): installed ONCE before the step's own work, read ONCE after the dwell; the host calls the page at neither moment in between. `mark: {}` asks nothing
        if let Some(wanted @ Value::Dict(items)) = step.get("mark") {
            if !items.is_empty() {
                self.install_marks(d, budget, n, wanted, refs);
            }
        }
    }

    fn after_step(&mut self, d: &mut dyn crate::act::Drive, budget: &Budget, n: i64, step: &Value, refs: &crate::observe::RefTable, crop: Option<&Value>) {
        // THE REGION READS (P7-34) happen once, AFTER the step's dwell; a step with no `rect_of` reads nothing
        if let Some(wanted @ Value::Dict(_)) = step.get("rect_of") {
            self.read_regions(d, budget, n, wanted, refs, crop);
        }
        // THE MARKS ARE READ AFTER THE REGIONS and before a still would be taken (review P7-39): the observer watches until its read, so a read behind a capture stretched every mark's window
        if matches!(step.get("mark"), Some(Value::Dict(items)) if !items.is_empty()) {
            self.read_marks(d, budget, n);
        }
        // A STILL (P7-39) is taken at that same moment: behind the region reads and the marks' read, with no hold, pump or dwell between
        if let Some(scale) = step.get("still").and_then(crate::stills::ask) {
            self.take_still(d, budget, n, scale);
        }
    }
}

impl Stamps<'_> {
    fn shielded(&self) -> bool {
        self.relay.is_shielded()
    }

    /// `_Stamps.take_still(b, budget, n, scale)`: step `n`'s still, captured ONCE, straight after the region reads (P7-39). Never fails. The logic is [`record_still`], which holds nothing of the
    /// relay, so a differential can drive it over a script.
    pub(crate) fn take_still(&mut self, d: &mut dyn crate::act::Drive, budget: &Budget, n: i64, scale: i64) {
        let shielded = self.shielded();
        let off = self.stills_off.clone();
        let (mut stills, mut bytes) = (std::mem::take(&mut self.stills), self.still_bytes);
        record_still(&mut stills, &mut bytes, off.as_deref(), shielded, self.frame, d, budget, n, scale, &mut || self.event("still"));
        self.stills = stills;
        self.still_bytes = bytes;
    }
}

/// `_Stamps.take_still`'s body: step `n`'s still, captured ONCE, straight after the region reads (P7-39). Never fails.
///
/// THE ONE MOMENT: called from `after_step`, the same call that reads the step's `rect_of` regions, so the rects and the picture are of the page at the end of the step's dwell. The compositor is told
/// (`stamp`, the `still` stamp) and the page is asked for two things only: whether a rendered credential field holds text (`stills::secret_held`, a page that does gets no picture) and then the capture.
/// Both are charged to direction's pool like every film-side page call, share one bound (`stills::call_timeout` of what the take can spare), and are not attempted when the take has less than
/// `stills::CALL_TIMEOUT_MIN` left. A still the take cannot take is a record with a reason and no `png`, never an error and never a changed ledger.
#[allow(clippy::too_many_arguments)]
pub fn record_still(stills: &mut HashMap<i64, StillRec>, still_bytes: &mut usize, stills_off: Option<&str>, shielded: bool, frame: (i64, i64), d: &mut dyn crate::act::Drive, budget: &Budget, n: i64, scale: i64, stamp: &mut dyn FnMut()) {
    use crate::stills as st;
    let mut rec = StillRec { scale_asked: scale, ..StillRec::default() };
    stills.remove(&n);
    let (allowance, spent) = Stamps::allowance(d, budget);
    let taken = stills.values().filter(|r| r.taken).count();
    if let Some(off) = stills_off {
        rec.reason = Some(off.to_string());
    } else if shielded {
        rec.reason = Some("the sign-in shield was up, so iris took no picture of the page then (a credential may have been on it)".to_string());
    } else if spent.is_some() {
        rec.reason = Some("the take had no time left for a page capture (its allowance for direction was spent), so iris took no picture then".to_string());
    } else if allowance.is_some_and(|a| a < st::CALL_TIMEOUT_MIN) {
        rec.reason = Some(format!(
            "the take had no time left for a page capture ({} s of its allowance for direction remained, a capture is given at least {}), so iris took no picture then",
            crate::visual::fixed(allowance.unwrap_or(0.0), 2),
            direction::fmt_g(st::CALL_TIMEOUT_MIN, 6)
        ));
    } else if taken >= st::COUNT_MAX {
        rec.reason = Some(format!("the take already holds {} stills, the most it keeps", st::COUNT_MAX));
    } else if let Some(why) = st::clip_problem(frame.0, frame.1, scale, 1.0) {
        rec.reason = Some(why);
    } else {
        let mut timeout = st::call_timeout(allowance);
        if let Some(a) = allowance {
            timeout = timeout.min(a);
        }
        let began_all = d.monotonic();
        let end = began_all + timeout;
        let (held, mut why) = st::secret_held(d, timeout);
        let mut png: Option<Vec<u8>> = None;
        let mut dpr = None;
        if held == Some(true) {
            why = Some(st::HELD_WHY.to_string());
        } else if held == Some(false) {
            stamp();
            let began = d.monotonic();
            let got = st::capture(d, frame.0, frame.1, scale, (end - began).max(0.05));
            rec.seconds = Some(py_round(d.monotonic() - began, 3));
            png = got.png;
            why = got.why;
            dpr = got.dpr;
        }
        budget.charge(d.monotonic() - began_all);
        rec.dpr = dpr;
        match png {
            None => rec.reason = why,
            Some(bytes) if *still_bytes + bytes.len() > st::TAKE_BYTES_MAX => {
                rec.reason = Some(format!("keeping this picture would pass the {} bytes a take may hold in stills, so it was dropped", st::TAKE_BYTES_MAX));
            }
            Some(bytes) => {
                let (w, h) = crate::emulation::png_size(&bytes).unwrap_or((0, 0));
                *still_bytes += bytes.len();
                rec.width = Some(w);
                rec.height = Some(h);
                rec.bytes = Some(bytes.len() as i64);
                rec.sha256 = Some(crate::graduation::sha256_hex(&bytes));
                rec.taken = true;
                rec.png = Some(bytes);
            }
        }
    }
    stills.insert(n, rec);
}

/// `_bank_rows(bank)`: `({(n, kind): milliseconds}, {(n, kind): decoded})` for the well-formed rows of a stamp bank.
#[must_use]
pub fn bank_rows(bank: Option<&Value>) -> (HashMap<(i64, String), f64>, HashMap<(i64, String), i64>) {
    let (mut got, mut decoded) = (HashMap::new(), HashMap::new());
    let Some(Value::List(rows)) = bank else { return (got, decoded) };
    for row in rows {
        let Value::List(r) = row else { continue };
        if !(r.len() == 3 || r.len() == 4) {
            continue;
        }
        let Value::Int(n) = r[0] else { continue };
        let Some(kind) = r[1].as_str().filter(|k| STAMP_KINDS.contains(k)) else { continue };
        let ms = match &r[2] {
            Value::Int(i) => *i as f64,
            Value::Float(f) if f.is_finite() => *f,
            _ => continue,
        };
        if ms < 0.0 {
            continue;
        }
        let key = (n, kind.to_string());
        if got.contains_key(&key) {
            continue;
        }
        got.insert(key.clone(), ms);
        if let Some(Value::Int(dec)) = r.get(3) {
            if *dec >= 0 {
                decoded.insert(key, *dec);
            }
        }
    }
    (got, decoded)
}

fn seconds(banked: &HashMap<(i64, String), f64>, n: i64, kind: &str) -> Value {
    banked.get(&(n, kind.to_string())).map_or(Value::Null, |v| Value::Float(py_round(v / 1000.0, 3)))
}

/// `_Facts`: what the take knows that [`timeline`] turns into the rows beyond a step's times.
#[derive(Default)]
pub struct Facts {
    pub doc_steps: Vec<Value>,
    pub frame: Option<(i64, i64)>,
    pub targets: HashMap<i64, Value>,
    /// step n to its `rect_of` reads, in the order they were read.
    pub regions: HashMap<i64, Vec<Value>>,
    /// `direct.zooms`: one row per zoom asked, performed or refused.
    pub zooms: Vec<Value>,
    pub frames: HashMap<(i64, String), i64>,
    pub trace: Option<Vec<Value>>,
    pub trace_why: Option<String>,
    pub trace_capped: bool,
    /// step n to `Stamps::marks[n]`.
    pub marks: HashMap<i64, crate::marks::MarkRec>,
    /// step n to its still, bytes dropped (`Stamps::stills`).
    pub stills: HashMap<i64, StillRec>,
    /// The compositor's `timeOrigin + t0` (epoch ms of film time 0), the one number that maps a page's `performance.now()` onto the film's clock (`None`: unreadable).
    pub film_origin_ms: Option<f64>,
}

fn str_of<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(Value::as_str)
}

/// `_read_row(read, banked, key)`: one `regions[]` entry as the timeline shows it, the read plus the film time it was taken at.
fn read_row(read: &Value, banked: &HashMap<(i64, String), f64>, n: i64, kind: &str) -> Value {
    let mut out = read.clone();
    out.insert("t", seconds(banked, n, kind));
    out
}

/// `_caption_row(text, banked, n, start, end, place)`: the caption a step put on screen with its own start and end (the stamps the compositor banked when it went up and came down), or `null` where
/// the step had no caption or direction was off. `place` is a key only where the author asked `iris cut` to place it.
fn caption_row(author: Option<&Value>, banked: &HashMap<(i64, String), f64>, n: i64) -> Value {
    let step = author.cloned().unwrap_or(Value::Null);
    let (on, off) = (seconds(banked, n, "cap_on"), seconds(banked, n, "cap_off"));
    let Some(text) = direction::caption_for(&step) else { return Value::Null };
    if on == Value::Null && off == Value::Null {
        return Value::Null;
    }
    let mut row = Value::dict(vec![("text".into(), Value::Str(text)), ("start".into(), on), ("end".into(), off)]);
    if let Some(place) = direction::caption_place_for(&step) {
        row.insert("place", Value::Str(place));
    }
    row
}

/// `_zoom_row(n, zooms, banked)`: the step's zoom as direction recorded it, with the film time the compositor began it.
fn zoom_row(n: i64, zooms: &[Value], banked: &HashMap<(i64, String), f64>) -> Value {
    let Some(z) = zooms.iter().find(|z| z.get("n") == Some(&Value::Int(n))) else { return Value::Null };
    let get = |k: &str| z.get(k).cloned().unwrap_or(Value::Null);
    let zoomed = z.get("state").and_then(Value::as_str) == Some("zoomed");
    Value::dict(vec![
        ("state".into(), get("state")),
        ("source".into(), get("source")),
        ("crop".into(), get("crop")),
        ("seconds".into(), get("seconds")),
        ("reason".into(), get("reason")),
        ("start".into(), if zoomed { seconds(banked, n, "zoom") } else { Value::Null }),
        ("factor".into(), get("factor")),
        ("rect".into(), get("rect")),
    ])
}

/// `_still_row(asked, rec, banked, n, ran, frame)`: `(still, still_reason)` for step `n` as the builder knows them, BEFORE anything is written (P7-39).
///
/// A step that asked for nothing is `(null, null)`. One that did and ran has either the picture the take captured, as a row with `path: null` (the bytes are in the record; `store_stills` fills the path
/// once the file stands, or nulls the row with the reason it was not written), or `null` with the reason it was not captured. One that never ran says so. `scale` IS WHAT THE PNG SAYS, not what was
/// asked: its width over the WINDOW's in CSS pixels, with `scale_asked` and the `dpr` it was drawn at beside it.
pub fn still_row(asked: Option<i64>, rec: Option<&StillRec>, banked: &HashMap<(i64, String), f64>, n: i64, ran: bool, frame: Option<(i64, i64)>) -> (Value, Value) {
    if asked.is_none() {
        return (Value::Null, Value::Null);
    }
    let said = |why: &str| (Value::Null, Value::Str(why.to_string()));
    if !ran {
        return said("the step did not run, so no picture was taken");
    }
    let Some(rec) = rec else { return said("the take never reached the moment this step's picture is taken") };
    if !rec.taken {
        return said(rec.reason.as_deref().filter(|r| !r.is_empty()).unwrap_or("iris took no picture and did not say why"));
    }
    let scale = match (frame, rec.width) {
        (Some((w, _)), Some(width)) if w > 0 => Value::Float(py_round(width as f64 / w as f64, 4)),
        _ => Value::Null,
    };
    let int = |v: Option<i64>| v.map_or(Value::Null, Value::Int);
    (
        Value::dict(vec![
            ("path".into(), Value::Null),
            ("width".into(), int(rec.width)),
            ("height".into(), int(rec.height)),
            ("scale".into(), scale),
            ("scale_asked".into(), Value::Int(rec.scale_asked)),
            ("dpr".into(), rec.dpr.map_or(Value::Null, Value::Float)),
            ("bytes".into(), int(rec.bytes)),
            ("sha256".into(), rec.sha256.as_deref().map_or(Value::Null, |h| Value::Str(h.to_string()))),
            ("evidence".into(), Value::Bool(false)),
            ("t".into(), seconds(banked, n, "still")),
        ]),
        Value::Null,
    )
}

fn motion(n: i64, facts: &Facts, decoded: &HashMap<(i64, String), i64>) -> Value {
    let first = facts.frames.get(&(n, "start".to_string()));
    let last = facts.frames.get(&(n, "end".to_string()));
    let relayed = match (first, last) {
        (Some(a), Some(z)) if z >= a => Some(z - a),
        _ => None,
    };
    let d0 = decoded.get(&(n, "start".to_string()));
    let d1 = decoded.get(&(n, "end".to_string()));
    let arrived = match (d0, d1) {
        (Some(a), Some(z)) if z >= a => Some(z - a),
        _ => None,
    };
    if relayed.is_none() && arrived.is_none() {
        return Value::Null;
    }
    Value::dict(vec![("frames_relayed".into(), relayed.map_or(Value::Null, Value::Int)), ("frames_decoded".into(), arrived.map_or(Value::Null, Value::Int))])
}

/// `_timeline(steps, sent, bank, why, facts)`: the sidecar's `timeline`. EVERY LEDGER STEP KEEPS ITS PLACE, in the ledger's order and with its state: a step that never ran is `ran: false`, a stamp
/// iris sent and the compositor did not bank is `null` and says so, and nothing is interpolated.
#[must_use]
pub fn timeline(steps: &[Value], sent: &[(i64, String, f64)], bank: Option<&Value>, why: Option<&str>, facts: &Facts) -> Value {
    let banked_all = bank.map(|b| bank_rows(Some(b)));
    let decoded = banked_all.as_ref().map(|(_, d)| d.clone()).unwrap_or_default();
    let sent_at: HashMap<(i64, String), f64> = sent.iter().map(|(n, k, at)| ((*n, k.clone()), *at)).collect();
    let mut spread = Value::Null;
    if let Some((banked, _)) = &banked_all {
        let lags: Vec<f64> = sent_at.iter().filter_map(|(key, at)| banked.get(key).map(|ms| ms / 1000.0 - at)).collect();
        if lags.len() >= 2 {
            let hi = lags.iter().copied().fold(f64::NEG_INFINITY, f64::max);
            let lo = lags.iter().copied().fold(f64::INFINITY, f64::min);
            spread = Value::Float(py_round(hi - lo, 3));
        }
    }
    let empty: HashMap<(i64, String), f64> = HashMap::new();
    let now = banked_all.as_ref().map_or(&empty, |(b, _)| b);
    let mut rows: Vec<Value> = Vec::new();
    let mut chapters: Vec<Value> = Vec::new();
    for st in steps {
        let n = match st.get("n") {
            Some(Value::Int(i)) => *i,
            _ => 0,
        };
        let state = str_of(st, "state").unwrap_or("");
        let author = facts.doc_steps.get((n as usize).wrapping_sub(1)).filter(|_| n > 0);
        let ident = author.and_then(|s| s.get("id"));
        let author_id: Option<String> = match ident {
            Some(v) if author_id_problem(v).is_none() => v.as_str().map(str::to_string),
            _ => None,
        };
        let hidden = author.and_then(|s| s.get("hidden")) == Some(&Value::Bool(true));
        // `_author_step_keys`: the chapter label (flattened, bounded, `None` when nothing is left), the still's scale and a pause's ramp speed
        let chapter: Option<String> = match author.and_then(|s| s.get("chapter")) {
            Some(Value::Str(label)) => Some(iris_verdict::text::flat(label, Some(CHAPTER_LABEL_MAX), true).into_string()).filter(|l| !l.is_empty()),
            _ => None,
        };
        let still_ask = author.and_then(|s| s.get("still")).and_then(crate::stills::ask);
        let ramp = if st.get("kind").and_then(Value::as_str) == Some("pause") { author.and_then(|s| s.get("ramp")).and_then(iris_script::screenplay::ramp_ask_speed) } else { None };
        let ran = !NOT_RUN_STATES.contains(&state);
        let mut reasons: Vec<String> = Vec::new();
        let (mut start, mut end) = (Value::Null, Value::Null);
        if !sent_at.contains_key(&(n, "start".to_string())) {
            // NOT "the step did not run": a start stamp whose send failed leaves a step that DID run (its state says so) with no stamp
            reasons.push(format!("no start stamp was received for this step (its state is {state}), so there is no film time for it"));
        } else {
            for kind in ["start", "end"] {
                let mut value = Value::Null;
                if banked_all.is_none() {
                    reasons.push(format!("no {kind} time: {}", why.unwrap_or("the stamp bank was not read")));
                } else if !sent_at.contains_key(&(n, kind.to_string())) {
                    reasons.push(format!("iris never sent the {kind} stamp"));
                } else if !now.contains_key(&(n, kind.to_string())) {
                    reasons.push(format!("the compositor did not bank the {kind} stamp it was sent"));
                } else {
                    value = seconds(now, n, kind);
                }
                if kind == "start" {
                    start = value;
                } else {
                    end = value;
                }
            }
        }
        let id = author_id.clone().unwrap_or_else(|| format!("step-{n}"));
        let mut row = Value::dict(vec![
            ("n".into(), Value::Int(n)),
            ("id".into(), Value::Str(id)),
            ("id_source".into(), Value::Str(if author_id.is_some() { "author" } else { "position" }.to_string())),
            ("kind".into(), st.get("kind").cloned().unwrap_or(Value::Null)),
            ("verb".into(), st.get("verb").cloned().unwrap_or(Value::Null)),
            ("state".into(), st.get("state").cloned().unwrap_or(Value::Null)),
            ("ran".into(), Value::Bool(ran)),
            ("start".into(), start),
            ("end".into(), end),
            ("reason".into(), if reasons.is_empty() { Value::Null } else { Value::Str(reasons.join("; ")) }),
            ("hidden".into(), Value::Bool(hidden)),
        ]);
        if let Some(speed) = ramp {
            // P7-46: the author's mark, copied and nothing else, and ONLY where asked. The take films the step at real speed; `iris cut` reads it
            row.insert("ramp", Value::dict(vec![("speed".into(), Value::Float(speed))]));
        }
        if ran {
            row.insert("t_action", seconds(now, n, "act"));
            row.insert("t_acted", seconds(now, n, "acted"));
            row.insert("motion", motion(n, facts, &decoded));
            let target = facts.targets.get(&n).map_or(Value::Null, |read| {
                let mut out = read.clone();
                out.insert("t", seconds(now, n, "acted"));
                out
            });
            row.insert("target", target);
            let regions: Vec<Value> = facts
                .regions
                .get(&n)
                .map(|rs| rs.iter().map(|r| read_row(r, now, n, "read")).collect())
                .unwrap_or_default();
            row.insert("regions", Value::List(regions));
            row.insert("caption", caption_row(author, now, n));
            row.insert("zoom", zoom_row(n, &facts.zooms, now));
        } else {
            // `row.update(t_action=None, t_acted=None, motion=None, target=None, regions=[], caption=None, zoom=None)`: `regions` sits between `target` and `caption`
            for k in ["t_action", "t_acted", "motion", "target"] {
                row.insert(k, Value::Null);
            }
            row.insert("regions", Value::List(vec![]));
            row.insert("caption", Value::Null);
            row.insert("zoom", Value::Null);
        }
        let (still, still_reason) = still_row(still_ask, facts.stills.get(&n), now, n, ran, facts.frame);
        row.insert("still", still);
        row.insert("still_reason", still_reason);
        // P7-28: only where the step opened a page or caused a download, so every older timeline and every step without one is byte-identical
        for key in ["opened_pages", "opened_pages_total", "download"] {
            if let Some(v) = st.get(key).filter(|v| crate::act::truthy(v)) {
                row.insert(key, v.clone());
            }
        }
        if ran {
            if let Some(label) = chapter {
                chapters.push(Value::dict(vec![
                    ("n".into(), Value::Int(n)),
                    ("id".into(), row.get("id").cloned().unwrap_or(Value::Null)),
                    ("t".into(), row.get("start").cloned().unwrap_or(Value::Null)),
                    ("label".into(), Value::Str(label)),
                ]));
            }
        }
        rows.push(row);
    }
    let cursor = cursor_block(&rows, facts, now);
    let marks = crate::marks::timeline_rows(&rows, facts, now);
    Value::dict(vec![
        ("version".into(), Value::Int(VERSION)),
        (
            "clock".into(),
            Value::dict(vec![
                ("basis".into(), Value::Str("compositor".into())),
                ("origin".into(), Value::Str("MediaRecorder.start() in the compositor document (__iris.t0): film time 0".into())),
                ("unit".into(), Value::Str("seconds".into())),
                (
                    "source".into(),
                    Value::Str("performance.now() - __iris.t0, read when the compositor RAN the stamp command, so a stamp trails the host's send by the compositor's own queueing".into()),
                ),
                ("stamp_jitter_s".into(), spread),
            ]),
        ),
        (
            "derived_from".into(),
            Value::Str(
                "stamps the compositor banked at each step's boundaries and moments (send_no_wait), DOM rects read from the page's isolated world after each step's effect, and the glide events the compositor drew; a navigation aid, never evidence: no verdict reads it, and the film is what it is regardless"
                    .into(),
            ),
        ),
        ("frame".into(), facts.frame.map_or(Value::Null, |(w, h)| Value::dict(vec![("width".into(), Value::Int(w)), ("height".into(), Value::Int(h))]))),
        ("film".into(), Value::Null),
        ("steps".into(), Value::List(rows)),
        ("chapters".into(), Value::List(chapters)),
        ("cursor".into(), cursor),
        ("marks".into(), Value::List(marks)),
        ("reserved".into(), Value::List(vec![])),
    ])
}

fn finite(v: &Value) -> Option<f64> {
    match v {
        Value::Int(i) => Some(*i as f64),
        Value::Float(f) if f.is_finite() => Some(*f),
        _ => None,
    }
}

fn cursor_block(rows: &[Value], facts: &Facts, _banked: &HashMap<(i64, String), f64>) -> Value {
    let mut trace: Vec<(f64, f64, f64)> = Vec::new();
    if let Some(t) = &facts.trace {
        for r in t {
            if let Value::List(l) = r {
                if l.len() == 3 {
                    if let (Some(a), Some(x), Some(y)) = (finite(&l[0]), finite(&l[1]), finite(&l[2])) {
                        if a >= 0.0 {
                            trace.push((a / 1000.0, x, y));
                        }
                    }
                }
            }
        }
    }
    let raw = trace.len();
    let keep: Vec<(f64, f64, f64)> = if raw > CURSOR_SAMPLES_MAX {
        (0..CURSOR_SAMPLES_MAX).map(|i| trace[((i as f64) * ((raw - 1) as f64) / ((CURSOR_SAMPLES_MAX - 1) as f64)).round_ties_even() as usize]).collect()
    } else {
        trace.clone()
    };
    let mut clicks: Vec<Value> = Vec::new();
    for row in rows {
        let ran = row.get("ran") == Some(&Value::Bool(true));
        let verb = str_of(row, "verb");
        if !(ran && str_of(row, "state") == Some("acted") && verb.is_some_and(|v| CLICK_VERBS.contains(&v))) {
            continue;
        }
        let (Some(a), Some(z)) = (row.get("t_action").and_then(finite), row.get("t_acted").and_then(finite)) else { continue };
        let inside: Vec<&(f64, f64, f64)> = trace.iter().filter(|r| a - 1e-6 <= r.0 && r.0 <= z + 1e-6).collect();
        let (n, id, verb_v) = (row.get("n").cloned().unwrap_or(Value::Null), row.get("id").cloned().unwrap_or(Value::Null), row.get("verb").cloned().unwrap_or(Value::Null));
        if let Some(at) = inside.last() {
            clicks.push(Value::dict(vec![
                ("n".into(), n),
                ("id".into(), id),
                ("verb".into(), verb_v),
                ("t".into(), Value::Float(py_round(at.0, 3))),
                ("t_basis".into(), Value::Str("last-glide-event".into())),
                ("window".into(), Value::List(vec![Value::Float(a), Value::Float(z)])),
                ("point".into(), Value::List(vec![Value::Float(py_round(at.1, 2)), Value::Float(py_round(at.2, 2))])),
            ]));
        } else {
            clicks.push(Value::dict(vec![
                ("n".into(), n),
                ("id".into(), id),
                ("verb".into(), verb_v),
                ("t".into(), Value::Float(z)),
                ("t_basis".into(), Value::Str("act-end".into())),
                ("window".into(), Value::List(vec![Value::Float(a), Value::Float(z)])),
                ("point".into(), Value::Null),
            ]));
        }
        if clicks.len() >= CLICKS_MAX {
            break;
        }
    }
    let reason = if facts.trace.is_none() {
        Value::Str(facts.trace_why.clone().unwrap_or_else(|| "the compositor's cursor bank was not read".to_string()))
    } else if raw == 0 {
        Value::Str("the compositor drew no glide event (the take ran with humanize off, or no step moved the hand)".to_string())
    } else {
        Value::Null
    };
    Value::dict(vec![
        ("basis".into(), Value::Str("glide and drag events the compositor drew, banked on its own clock when it RAN each one; a frame's own cursor position is not a sample".into())),
        ("unit".into(), Value::Str("t in seconds of film; x and y in CSS pixels of the viewport".into())),
        ("samples".into(), Value::List(keep.iter().map(|(t, x, y)| Value::List(vec![Value::Float(py_round(*t, 3)), Value::Float(py_round(*x, 2)), Value::Float(py_round(*y, 2))])).collect())),
        ("raw_count".into(), Value::Int(raw as i64)),
        ("thinned".into(), Value::Bool(raw > CURSOR_SAMPLES_MAX)),
        ("capped_by_compositor".into(), Value::Bool(facts.trace_capped)),
        ("reason".into(), reason),
        ("clicks".into(), Value::List(clicks)),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn step(n: i64, kind: &str, state: &str) -> Value {
        Value::dict(vec![("n".into(), Value::Int(n)), ("kind".into(), Value::Str(kind.into())), ("state".into(), Value::Str(state.into()))])
    }

    fn row(n: i64, kind: &str, ms: f64) -> Value {
        Value::List(vec![Value::Int(n), Value::Str(kind.into()), Value::Float(ms)])
    }

    #[test]
    fn a_step_with_both_stamps_has_film_times_and_no_reason() {
        let sent = vec![(1, "start".to_string(), 10.0), (1, "end".to_string(), 10.5)];
        let bank = Value::List(vec![row(1, "start", 2011.0), row(1, "end", 2522.0)]);
        let t = timeline(&[step(1, "pause", "paused")], &sent, Some(&bank), None, &Facts::default());
        let rows = match t.get("steps") {
            Some(Value::List(l)) => l,
            _ => panic!("no steps"),
        };
        assert_eq!(rows[0].get("start"), Some(&Value::Float(2.011)));
        assert_eq!(rows[0].get("end"), Some(&Value::Float(2.522)));
        assert_eq!(rows[0].get("reason"), Some(&Value::Null));
        assert_eq!(rows[0].get("id"), Some(&Value::Str("step-1".into())));
        assert_eq!(rows[0].get("id_source"), Some(&Value::Str("position".into())));
        assert_eq!(t.get("clock").and_then(|c| c.get("stamp_jitter_s")), Some(&Value::Float(0.011)));
    }

    #[test]
    fn a_step_never_stamped_says_so_and_a_bank_that_was_not_read_says_why() {
        let t = timeline(&[step(2, "act", "acted")], &[], None, Some("the compositor could not be read"), &Facts::default());
        let r = match t.get("steps") {
            Some(Value::List(l)) => l[0].clone(),
            _ => panic!(),
        };
        assert_eq!(r.get("reason").and_then(Value::as_str), Some("no start stamp was received for this step (its state is acted), so there is no film time for it"));
        let sent = vec![(2, "start".to_string(), 1.0), (2, "end".to_string(), 2.0)];
        let t = timeline(&[step(2, "act", "acted")], &sent, None, Some("the compositor could not be read"), &Facts::default());
        let r = match t.get("steps") {
            Some(Value::List(l)) => l[0].clone(),
            _ => panic!(),
        };
        assert_eq!(r.get("reason").and_then(Value::as_str), Some("no start time: the compositor could not be read; no end time: the compositor could not be read"));
    }

    #[test]
    fn a_step_that_never_ran_keeps_its_place_with_nothing_read() {
        let t = timeline(&[step(3, "act", "unverified:take-deadline")], &[], None, None, &Facts::default());
        let r = match t.get("steps") {
            Some(Value::List(l)) => l[0].clone(),
            _ => panic!(),
        };
        assert_eq!(r.get("ran"), Some(&Value::Bool(false)));
        assert_eq!(r.get("t_action"), Some(&Value::Null));
        assert_eq!(r.get("regions"), Some(&Value::List(vec![])));
    }

    fn keys_of(v: &Value) -> Vec<String> {
        match v {
            Value::Dict(items) => items.iter().map(|(k, _)| k.clone()).collect(),
            other => panic!("not a dict: {other:?}"),
        }
    }

    /// The conformance comparator reads key SETS (`compare.py`), so no case can see ORDER: this is one of the three things that hold it (the others are the differential
    /// `film_timeline_differential` and the real-take check in `film_take_real`). The lists below are `recorder._timeline`'s insertion order, read off the frozen source.
    const HEAD: [&str; 11] = ["n", "id", "id_source", "kind", "verb", "state", "ran", "start", "end", "reason", "hidden"];

    #[test]
    fn a_step_that_never_ran_has_its_keys_in_the_frozen_recorders_order() {
        let t = timeline(&[step(3, "act", "unverified:take-deadline")], &[], None, None, &Facts::default());
        let Some(Value::List(rows)) = t.get("steps") else { panic!("no steps") };
        let want: Vec<String> = HEAD.iter().chain(["t_action", "t_acted", "motion", "target", "regions", "caption", "zoom", "still", "still_reason"].iter()).map(|k| (*k).to_string()).collect();
        assert_eq!(keys_of(&rows[0]), want);
    }

    #[test]
    fn a_step_that_ran_has_its_keys_in_the_frozen_recorders_order() {
        let t = timeline(&[step(1, "act", "acted")], &[], None, None, &Facts::default());
        let Some(Value::List(rows)) = t.get("steps") else { panic!("no steps") };
        let want: Vec<String> = HEAD.iter().chain(["t_action", "t_acted", "motion", "target", "regions", "caption", "zoom", "still", "still_reason"].iter()).map(|k| (*k).to_string()).collect();
        assert_eq!(keys_of(&rows[0]), want);
        let want_top = ["version", "clock", "derived_from", "frame", "film", "steps", "chapters", "cursor", "marks", "reserved"];
        assert_eq!(keys_of(&t), want_top);
    }

    #[test]
    fn the_bank_keeps_the_first_row_of_a_key_and_skips_the_malformed() {
        let bank = Value::List(vec![row(1, "start", 5.0), row(1, "start", 9.0), row(1, "bogus", 1.0), Value::List(vec![Value::Int(1), Value::Str("end".into())]), row(1, "end", -1.0)]);
        let (got, _) = bank_rows(Some(&bank));
        assert_eq!(got.len(), 1);
        assert_eq!(got.get(&(1, "start".to_string())), Some(&5.0));
    }

    #[test]
    fn a_click_is_placed_at_the_last_glide_event_inside_the_act_window() {
        let rows = vec![Value::dict(vec![
            ("n".into(), Value::Int(1)),
            ("id".into(), Value::Str("step-1".into())),
            ("ran".into(), Value::Bool(true)),
            ("state".into(), Value::Str("acted".into())),
            ("verb".into(), Value::Str("click".into())),
            ("t_action".into(), Value::Float(1.0)),
            ("t_acted".into(), Value::Float(2.0)),
        ])];
        let facts = Facts { trace: Some(vec![Value::List(vec![Value::Float(500.0), Value::Float(1.0), Value::Float(1.0)]), Value::List(vec![Value::Float(1500.0), Value::Float(10.0), Value::Float(20.0)])]), ..Facts::default() };
        let c = cursor_block(&rows, &facts, &HashMap::new());
        let clicks = match c.get("clicks") {
            Some(Value::List(l)) => l.clone(),
            _ => panic!(),
        };
        assert_eq!(clicks[0].get("t_basis").and_then(Value::as_str), Some("last-glide-event"));
        assert_eq!(clicks[0].get("point"), Some(&Value::List(vec![Value::Float(10.0), Value::Float(20.0)])));
        assert_eq!(c.get("raw_count"), Some(&Value::Int(2)));
    }
}
