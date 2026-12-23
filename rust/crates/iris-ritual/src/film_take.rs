//! `recorder._film_take` for a take that films (P8-44 stage 4): the scratch compositor, the screencast, the replay with a camera, the stop, the write-out and the result, in the Python's order.
//!
//! **What a native take is.** Every take: every step key is native since P8-45 stage 3 (caption, zoom, rect_of, mark, still, chapter, ramp) and the header's cards since stage 4 (title, end_card,
//! card_seconds), `--chunked` since P8-44 stage 4b (the chunk spool, [`crate::spool`], appends the film to its part file as the take runs). There is no "not plain" predicate any more (it named the keys this build did not draw so the
//! front could hand the WHOLE take to the frozen Python rather than doing half of it, C-6, C-16; P8-45 stage 4 emptied it and deleted it). Nothing here is a second route to a verdict: the ledger is the replay's and the
//! camera only draws on the compositor's own page.
//!
//! **Chrome encodes.** The compositor is the pinned `COMPOSITOR.js`, a template filled the way the Python's `%` formatting fills it (and held byte for byte by a test against the recorded
//! `sent_sha256` of `SITES.json`); `MediaRecorder` over `captureStream` makes the film. iris authors no encoder or muxer (I-9).

use iris_cdp::{codec, Browser, Deadline, Page};
use iris_session::hostlist;
use iris_state::outpath::Door;
use iris_verdict::Value;

use crate::act::pointer::Pointer;
use crate::act::{Drive, Raise, R};
use crate::direction;
use crate::film_timeline::{self, Facts, Stamps};
use crate::flow;
use crate::observe::RefTable;
use crate::oneshot::py_message;
use crate::recorder::{self, Plan};
use crate::relay::Relay;
use crate::spool::Spool;
use crate::take::{dialog_note, hold_cam, reborrow, replay, verdict_of, Budget, Camera, TAIL_SECONDS};
use crate::take_login::{login_refused, open_target, sign_in, signed_in, Profiled};
use crate::take_shield::TakeShield;
use crate::timeline_film;
use crate::visual::{fixed, Scratch};
use crate::write_take::{self, scratch_text, SidecarIn, MIME, MIME_HIGH};
use crate::{emulation, mp4, seam};

const COMPOSITOR: &str = include_str!("../../iris-js/assets/recorder/COMPOSITOR.js");
const OPTIONS_HEAD: &str = include_str!("../../iris-js/assets/recorder/film_take.1.js");
const STAMP_BANK: &str = include_str!("../../iris-js/assets/recorder/film_take.2.js");
const TRACE_BANK: &str = include_str!("../../iris-js/assets/recorder/film_take.3.js");
const FILM_BANK: &str = include_str!("../../iris-js/assets/recorder/FILM_BANK.js");
const STOP: &str = include_str!("../../iris-js/assets/recorder/STOP.js");

/// `direction.CAPTION_BAND` and `direction.CAPTION_MARGIN`: the compositor's caption band, which a take with no caption still carries in its template.
pub const CAPTION_BAND: f64 = 0.13;
pub const CAPTION_MARGIN: f64 = 0.04;
/// `recorder.TRACE_CAP`, `recorder.STAMP_CAP` and `int(timeline_film.GAP_MS)`: the literals the Python bakes into the template.
const TRACE_CAP: i64 = 4000;
const STAMP_CAP: i64 = 20000;

/// What the record front knows about the browser it launched and the Python's `TakeConfig` carries: the exact resolver rule, the EFFECTIVE host list and the part of it a local profile file
/// declared.
#[derive(Clone, Debug, Default)]
pub struct HostFacts {
    pub resolver_rule: Option<String>,
    pub effective_hosts: Vec<String>,
    pub file_hosts: Vec<String>,
}

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

fn strings(items: &[String]) -> Value {
    Value::List(items.iter().map(|x| s(x)).collect())
}

/// What `_film_take` does with one header card: the card goes up, the film holds `seconds` under it (charged to the budget as direction's own time, never the screenplay's), and it comes down. A
/// hold that fails leaves the card up, as the Python's `with budget.charging()` does (the charge is paid either way), and the browser error is the caller's.
fn hold_card(d: &mut dyn Drive, budget: &Budget, cam: &mut Option<&mut dyn Camera>, text: &str, seconds: f64) -> R<()> {
    let began = d.monotonic();
    if let Some(c) = cam.as_deref_mut() {
        c.card(Some(text));
    }
    let held = hold_cam(d, seconds, budget.at(), cam);
    if held.is_ok() {
        if let Some(c) = cam.as_deref_mut() {
            c.card(None);
        }
    }
    budget.charge(d.monotonic() - began);
    held
}

/// Python's `%` formatting of the compositor template, in one pass so a value that looks like a hole is never expanded again.
fn format_template(template: &str, holes: &[(&str, String)]) -> String {
    let mut out = String::with_capacity(template.len() + 256);
    let mut rest = template;
    while let Some(at) = rest.find('%') {
        out.push_str(&rest[..at]);
        let tail = &rest[at..];
        if let Some(after) = tail.strip_prefix("%%") {
            out.push('%');
            rest = after;
            continue;
        }
        let named = tail.strip_prefix("%(").and_then(|t| t.find(')').map(|close| (&t[..close], &t[close + 1..])));
        match named {
            Some((name, after)) if after.starts_with(['d', 's', 'f']) => {
                let value = holes.iter().find(|(k, _)| *k == name).map_or_else(|| panic!("the compositor template names no hole {name:?}"), |(_, v)| v.clone());
                out.push_str(&value);
                rest = &after[1..];
            }
            _ => panic!("a stray % in the compositor template"),
        }
    }
    out.push_str(rest);
    out
}

/// `_COMPOSITOR % {...}`: the compositor's source for a film of this size, rate, mime type, cursor and timeslice.
#[must_use]
pub fn compositor_source(width: i64, height: i64, fps: i64, mime: &str, cursor: &str, timeslice: &str) -> String {
    let template = COMPOSITOR
        .replace("@@TRACE_CAP@@", &TRACE_CAP.to_string())
        .replace("@@STAMP_CAP@@", &STAMP_CAP.to_string())
        .replace("@@GAP_MS@@", &(timeline_film::GAP_MS as i64).to_string());
    format_template(
        &template,
        &[
            ("w", width.to_string()),
            ("h", height.to_string()),
            ("fps", fps.to_string()),
            ("mime", crate::pagejs::json_str(mime)),
            ("cursor", crate::pagejs::json_str(cursor)),
            ("cap_band", format!("{CAPTION_BAND:.6}")),
            ("cap_margin", format!("{CAPTION_MARGIN:.6}")),
            ("timeslice", timeslice.to_string()),
        ],
    )
}

/// `json.dumps(_recorder_options(cfg))`.
fn recorder_options(bitrate: Option<i64>) -> String {
    match bitrate.filter(|b| *b != 0) {
        Some(b) => format!("{{\"videoBitsPerSecond\": {b}}}"),
        None => "{}".to_string(),
    }
}

/// The one expression a take sends to install its compositor.
#[must_use]
pub fn install_expression(plan: &Plan) -> String {
    let mime = if plan.high_profile { MIME_HIGH } else { MIME };
    let timeslice = if plan.chunked { write_take_chunk_ms().to_string() } else { String::new() };
    format!("{}{}", OPTIONS_HEAD.replace("%s", &recorder_options(plan.bitrate)), compositor_source(plan.width, plan.height, plan.fps, mime, &plan.cursor, &timeslice))
}

/// `recorder.CHUNK_MS`.
const fn write_take_chunk_ms() -> i64 {
    500
}

fn deadline_of(seconds: f64) -> Deadline {
    Deadline::after(std::time::Duration::from_secs_f64(seconds.max(0.05)))
}

/// The result a take ends with when the browser itself fails under it: `unverified:record`, worded as `record()` words it.
fn went_away(why: &str, plan: &Plan) -> Value {
    recorder::result("unverified:record", &format!("the browser went away during the take: {why}"), vec![("screenplay", s(&plan.resolved)), ("adjusted", strings(&plan.adjusted))])
}

/// `_film_take(b, cfg, None)` for a plain take that films. `began` is the take's clock on `d` (the browser's start), `hosts` what the launch decided.
///
/// # Errors
/// A browser error: the caller words it `the browser went away during the take: <message>` (`unverified:record`).
pub fn film(b: &Browser, page: &Page, d: &mut dyn Drive, door: &Door, plan: &Plan, began: f64, hosts: &HostFacts) -> R<Value> {
    film_with(b, page, d, door, plan, began, hosts, true)
}

/// [`film`] for a PROFILED run: the profile's sign-in BEHIND THE SHIELD (P8-44 stage 5, I-5) before the navigation, and every load of a sandbox's origin through the pin's leaf check.
///
/// # Errors
/// As [`film`].
#[allow(clippy::too_many_arguments)]
pub fn film_profiled(b: &Browser, page: &Page, d: &mut dyn Drive, door: &Door, plan: &Plan, began: f64, hosts: &HostFacts, profiled: &Profiled<'_>) -> R<Value> {
    film_inner(b, page, d, door, plan, began, hosts, true, profiled)
}

/// [`film`] with the screencast optionally never started. `start_screencast = false` is the measured WebGL shape (`startScreencast` answers ok and delivers NOTHING) that no fixture page
/// can produce on demand, the one the Python's `browser_factory` stub stands in for: the compositor, the relay and the stop are all real, only the browser's frames are absent. A
/// settled page, a frozen one and a minimised window each still send ONE frame (measured), so the arm cannot be reached by a page.
///
/// # Errors
/// As [`film`].
#[allow(clippy::too_many_arguments)]
pub fn film_with(b: &Browser, page: &Page, d: &mut dyn Drive, door: &Door, plan: &Plan, began: f64, hosts: &HostFacts, start_screencast: bool) -> R<Value> {
    film_inner(b, page, d, door, plan, began, hosts, start_screencast, &Profiled::default())
}

#[allow(clippy::too_many_arguments)]
fn film_inner(b: &Browser, page: &Page, d: &mut dyn Drive, door: &Door, plan: &Plan, began: f64, hosts: &HostFacts, start_screencast: bool, profiled: &Profiled<'_>) -> R<Value> {
    let comp = Scratch::open(b, 60.0).map_err(|e| Raise::browser(py_message(&e)))?;
    comp.evaluate(&install_expression(plan)).map_err(|e| Raise::browser(scratch_text(&e)))?;
    let relay = Relay::start(&comp, plan.width, plan.height);
    // `_run_take`: a `--chunked` take with a file appends its chunks to the part file as it runs, and this wrapper owns that part file's fate when the take does not reach the write-out
    let mut spool: Option<Spool> = match plan.out.as_deref().filter(|o| !o.is_empty()) {
        Some(out) if plan.chunked && plan.film => Some(Spool::new(out, plan.outside_root)),
        _ => None,
    };
    let out = filmed(b, page, d, door, plan, began, hosts, &comp, &relay, start_screencast, profiled, spool.as_mut());
    // `record()`'s own `b.stream_off()` (idempotent: the take's finally already stopped it)
    relay.stop(b);
    let out = match out {
        // THE PREFIX IS NOT THE TAKE, and the reason says both: a whole-chunk prefix of what was filmed (it plays, it ends where the browser stopped), kept beside `--out` under its own name so it can
        // never replace a good film; no sidecar describes it, because the ledger of a take that did not finish is not a claim iris makes
        Err(raise @ (Raise::Browser { .. } | Raise::Dialog { .. })) => match spool.as_mut().and_then(|sp| sp.keep_prefix(door).map(|kept| (kept, sp.parts, sp.written))) {
            Some((kept, parts, written)) => Ok(recorder::result(
                "unverified:record",
                &format!("the browser went away during the take: {}; the {parts} chunk(s) already on disk are kept as a playable prefix at {kept} (not a finished film, no sidecar)", raise.message()),
                vec![("screenplay", s(&plan.resolved)), ("adjusted", strings(&plan.adjusted)), ("chunked", Value::Bool(true)), ("bytes", Value::Int(written))],
            )),
            None => Err(raise),
        },
        other => other,
    };
    if let Some(sp) = spool.as_mut() {
        sp.discard();
    }
    out
}

/// What a `--chunked` take's camera adds to the stamps: the spool, serviced where the Python's `relay.spool.service` is (a hold's slices, a step boundary, a wait's naps).
struct SpoolCam<'a, 'b> {
    stamps: &'a mut Stamps<'b>,
    spool: &'a mut Spool,
    comp: &'a Scratch<'b>,
    door: &'a Door<'b>,
}

impl Camera for SpoolCam<'_, '_> {
    fn close(&mut self) {
        self.stamps.close();
    }
    fn begin(&mut self, n: i64) {
        self.stamps.begin(n);
    }
    fn event(&mut self, kind: &str) {
        self.stamps.event(kind);
    }
    fn ripple(&mut self) {
        self.stamps.ripple();
    }
    fn read_target(&mut self, d: &mut dyn Drive, budget: &Budget, n: i64, r: Option<&Value>) {
        self.stamps.read_target(d, budget, n, r);
    }
    fn direction_on(&self) -> bool {
        self.stamps.direction_on()
    }
    fn caption(&mut self, text: Option<&str>) {
        self.stamps.caption(text);
    }
    fn card(&mut self, text: Option<&str>) {
        self.stamps.card(text);
    }
    fn mark_baseline(&mut self) {
        self.stamps.mark_baseline();
    }
    fn zoom_on_change(&mut self, d: &mut dyn Drive, budget: &Budget, n: i64, factor: f64, seconds: f64) -> R<bool> {
        self.stamps.zoom_on_change(d, budget, n, factor, seconds)
    }
    fn zoom_on_locator(&mut self, d: &mut dyn Drive, refs: &RefTable, n: i64, on: &Value, step: &Value, node: Option<i64>, factor: f64, seconds: f64) -> bool {
        self.stamps.zoom_on_locator(d, refs, n, on, step, node, factor, seconds)
    }
    fn zoom_reset(&mut self, seconds: f64) {
        self.stamps.zoom_reset(seconds);
    }
    fn zoom_crop_of(&self, n: i64) -> Option<Value> {
        self.stamps.zoom_crop_of(n)
    }
    fn watch(&mut self, d: &mut dyn Drive, budget: &Budget, n: i64, step: &Value, refs: &RefTable) {
        self.stamps.watch(d, budget, n, step, refs);
    }
    fn after_step(&mut self, d: &mut dyn Drive, budget: &Budget, n: i64, step: &Value, refs: &RefTable, crop: Option<&Value>) {
        self.stamps.after_step(d, budget, n, step, refs, crop);
    }
    fn service(&mut self, d: &mut dyn Drive, deadline: f64) {
        self.spool.service(self.door, self.comp, &mut || d.monotonic(), deadline);
    }
}

enum Body {
    Early(Value),
    Done { steps: Vec<Value>, variant: Option<Value>, navigated: Option<String>, login: Value },
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn filmed(b: &Browser, page: &Page, d: &mut dyn Drive, door: &Door, plan: &Plan, began: f64, hosts: &HostFacts, comp: &Scratch<'_>, relay: &Relay, start_screencast: bool, profiled: &Profiled<'_>, mut spool: Option<&mut Spool>) -> R<Value> {
    let deadline = began + plan.deadline_seconds;
    let direct_on = plan.film && plan.direct;
    let mut refs = RefTable::default();
    let mut pointer = Pointer::with_seed(plan.seed);
    let mut stamps = Stamps::new(relay, (plan.width, plan.height), direct_on).with_compositor(comp);
    if plan.out.as_deref().is_none_or(str::is_empty) {
        // `--out ""` KEEPS NO FILM (P7-39), so there is no directory to hang a picture on: the take is not asked for page work whose product it would throw away
        stamps.stills_off = Some("--out was empty, so the take kept no film and there is no directory to put a picture beside".to_string());
    }
    // I-5: the screenplay's own typing into a credential field is filmed behind the shield (the sign-in has its own, below)
    let typing = std::rc::Rc::new(TakeShield::new(b, page, relay));
    stamps.typing = Some(std::rc::Rc::clone(&typing));
    stamps.direct.place_asked = match plan.doc.get("steps") {
        Some(Value::List(steps)) => steps.iter().filter(|st| direction::caption_place_for(st).is_some()).count() as i64,
        _ => 0,
    };
    // ONE SCREENCAST, STARTED BEFORE THE NAVIGATION AND RIDDEN THROUGH IT
    let screencast = || codec::dict(vec![("format", s("jpeg")), ("quality", Value::Int(80)), ("everyNthFrame", Value::Int(1))]);
    if start_screencast {
        let left = (deadline - d.monotonic()).max(1.0);
        b.call(Some(&page.session), &seam::cdp_method("recorder", "Page.startScreencast"), screencast(), deadline_of(left)).map_err(|e| Raise::browser(py_message(&e)))?;
        // a shield that comes down asks for the page as it is now ([`Relay::shield`])
        let (restarter, session) = (b.restart_handle(), page.session.clone());
        relay.set_restart(Box::new(move |stopped| restarter.restart_screencast(&session, screencast(), stopped)));
    }
    pointer.set_watch(Some(relay.watcher()));
    let budget = Budget::new(deadline);
    // A CARD NOBODY DREW IS NOT A HOLD: `--no-direction` pays neither card hold, so "the raw take" does not open with `card_seconds` of black or close with the same length of frozen last frame
    let (title_card, end_card, card_seconds) = direction::cards(&plan.record_head);
    let (title_card, end_card) = if direct_on { (title_card, end_card) } else { (None, None) };
    let mut take_body = |cam: &mut dyn Camera| -> R<Body> {
        let mut cam: Option<&mut dyn Camera> = Some(cam);
        // THE VARIANT IS APPLIED FIRST (P7-38), charged and bounded like the cards and the sign-in
        let t0 = d.monotonic();
        let mut variant = emulation::apply(b, page, plan.color_scheme.as_deref(), plan.reduced_motion, Some(emulation::call_timeout(budget.at() - t0)));
        budget.charge(d.monotonic() - t0);
        // THE TITLE CARD COMES BEFORE THE NAVIGATION, which is the whole point of it: it is drawn over `about:blank`'s own screencast frame
        if let Some(text) = title_card.as_deref() {
            hold_card(d, &budget, &mut cam, text, card_seconds)?;
        }
        // THE SIGN-IN HAPPENS INSIDE THE TAKE, BEHIND THE SHIELD, and both halves of that matter. Inside, because a reel of an app nobody is signed into is a reel of its front door; behind the
        // shield, because the flow types a REAL PASSWORD and a `type="password"` field renders as dots only until an app offers a reveal toggle. The relay stops forwarding for the whole replay, so the
        // guarantee is that those pixels never left the page rather than that something was drawn over them
        let mut login = Value::Null;
        if let Some(ask) = &profiled.login {
            let t = d.monotonic();
            let signed = sign_in(d, Some(relay), ask, profiled.check, &budget);
            budget.charge(d.monotonic() - t);
            let signed = signed?;
            if !signed_in(&signed) {
                // A FAILED LOGIN STOPS THE SCREENPLAY BEING DISPATCHED, the rule `after.perform` already follows
                return Ok(Body::Early(login_refused(plan, signed)));
            }
            login = signed;
        }
        let navigated = (!plan.target.is_empty() && plan.target != "about:blank").then(|| plan.target.clone());
        if let Some(early) = open_target(d, plan, profiled.check, &login, &budget, &mut cam)? {
            return Ok(Body::Early(early));
        }
        // WHAT THE FILM WILL SHOW, ASKED OF THE DOCUMENT IT STARTS ON (P7-38)
        if let Some(v) = variant.as_mut() {
            let t1 = d.monotonic();
            emulation::read_back(b, page, v, Some(emulation::call_timeout(budget.at() - t1)));
            budget.charge(d.monotonic() - t1);
        }
        typing.watch();
        let steps = replay(d, &mut refs, plan, &mut pointer, &budget, None, reborrow(&mut cam))?;
        if seam::forced_is("recorder.tail=browser-gone") {
            return Err(Raise::browser("the browser pipe closed (seam)"));
        }
        hold_cam(d, TAIL_SECONDS, budget.at(), &mut cam)?;
        if let Some(text) = end_card.as_deref() {
            hold_card(d, &budget, &mut cam, text, card_seconds)?;
        }
        Ok(Body::Done { steps, variant, navigated, login })
    };
    let body: R<Body> = match spool.as_deref_mut() {
        Some(sp) => take_body(&mut SpoolCam { stamps: &mut stamps, spool: sp, comp, door }),
        None => take_body(&mut stamps),
    };
    // the take's `finally`
    pointer.set_watch(None);
    relay.finish_lift(crate::live_film::LIFT_PATIENCE, crate::live_film::LIFT_HOLD);
    relay.end_restarts();
    let left = (deadline - d.monotonic()).max(1.0);
    let _ = b.call(Some(&page.session), "Page.stopScreencast", codec::dict(vec![]), deadline_of(left));
    relay.stop(b);
    let (steps, variant, navigated, login) = match body? {
        Body::Early(v) => return Ok(v),
        Body::Done { steps, variant, navigated, login } => (steps, variant, navigated, login),
    };

    let report = relay.report();
    if report.frames == 0 {
        // ZERO FRAMES IS NEVER STILLNESS, and it is never a file either
        let _ = comp.evaluate_within(STOP, 60.0);
        let shielded = relay.shielded_frames();
        let why_none = if shielded != 0 {
            format!("the screencast delivered {shielded} frame(s) and every one arrived while the sign-in shield was up, so none was relayed and there is nothing to film; no file was written")
        } else {
            "the screencast started and delivered no frame at all, so there is nothing to film; no file was written. That is iris unable to record, not a page holding still: a settled page still sends one frame.".to_string()
        };
        return Ok(recorder::result(
            "refused:no-frames",
            &why_none,
            vec![
                ("screenplay", s(&plan.resolved)),
                ("steps", Value::List(steps)),
                ("chunked", Value::Bool(plan.chunked)),
                ("adjusted", strings(&plan.adjusted)),
                ("frames", Value::Int(0)),
                ("forwarded", Value::Int(0)),
            ],
        ));
    }

    // THE STEP STAMPS ARE READ BEFORE THE RECORDER IS STOPPED, in a call of their own
    let (bank, bank_why) = match comp.evaluate_within(STAMP_BANK, 10.0) {
        Ok(v) => (Some(v), None),
        Err(e) => (None, Some(format!("the compositor could not be read for its stamps ({})", scratch_text(&e)))),
    };
    let (mut trace, mut trace_why, mut trace_capped) = (None, None, false);
    match comp.evaluate_within(TRACE_BANK, 10.0) {
        Ok(got) => match got.get("rows") {
            Some(Value::List(rows)) if matches!(got, Value::Dict(_)) => {
                trace = Some(rows.clone());
                trace_capped = crate::act::truthy(got.get("capped").unwrap_or(&Value::Null));
            }
            _ => trace_why = Some("the compositor's cursor bank did not answer in the shape iris reads".to_string()),
        },
        Err(e) => trace_why = Some(format!("the compositor could not be read for its cursor bank ({})", scratch_text(&e))),
    }
    let film_bank = match comp.evaluate_within(FILM_BANK, 10.0) {
        Ok(v @ Value::Dict(_)) => Some(v),
        _ => None,
    };
    let doc_steps: Vec<Value> = match plan.doc.get("steps") {
        Some(Value::List(l)) => l.clone(),
        _ => vec![],
    };
    let facts = Facts {
        doc_steps,
        frame: Some((plan.width, plan.height)),
        targets: stamps.targets.clone(),
        regions: stamps.regions.clone(),
        zooms: stamps.direct.zooms.clone(),
        frames: stamps.frames.clone(),
        trace,
        trace_why,
        trace_capped,
        marks: stamps.marks.clone(),
        stills: stamps.stills.iter().map(|(n, r)| (*n, r.without_bytes())).collect(),
        film_origin_ms: film_bank.as_ref().and_then(|b| b.get("origin")).filter(|o| iris_verdict::numeric::is_finite_number(o)).and_then(|o| match o {
            Value::Int(i) => Some(*i as f64),
            Value::Float(f) => Some(*f),
            _ => None,
        }),
    };
    let mut timeline = film_timeline::timeline(&steps, &stamps.sent, bank.as_ref(), bank_why.as_deref(), &facts);

    // THE WRITE-OUT HAS ITS OWN CLOCK (P6-18, V-01), started now
    let out: Option<&str> = plan.out.as_deref().filter(|o| !o.is_empty());
    let (written, mut detail) = write_take::write_take(door, comp, out, plan.chunked, write_take::max_write_seconds(), plan.outside_root, spool.as_deref_mut());
    if let Some(sp) = spool.as_deref_mut() {
        // the write-out has finished with the part file: handed over and then renamed into place or removed, or (a recorder that would not stop) kept as a partial or removed
        sp.finish();
    }
    let asked_mime = if plan.high_profile { MIME_HIGH } else { MIME };
    detail.insert("mime_type_requested", s(asked_mime));
    let kept: Option<String> = detail.get("kept").and_then(Value::as_str).filter(|k| !k.is_empty()).map(str::to_string);
    let kept_hash = detail.get("sha256").filter(|h| !matches!(h, Value::Null)).cloned();
    let span = detail.get("recorder_span_seconds").cloned().unwrap_or(Value::Null);
    let span_f = match &span {
        Value::Float(f) => Some(*f),
        Value::Int(i) => Some(*i as f64),
        _ => None,
    };
    timeline.insert(
        "film",
        Value::dict(vec![
            ("seconds".into(), span.clone()),
            ("mime_type".into(), detail.get("recorder_mime_type").cloned().unwrap_or(Value::Null)),
            ("mime_type_requested".into(), s(asked_mime)),
            ("sha256".into(), kept_hash.clone().unwrap_or(Value::Null)),
            ("bytes".into(), if kept_hash.is_some() { Value::Int(written) } else { Value::Null }),
            (
                "reason".into(),
                if kept_hash.is_some() {
                    Value::Null
                } else if out.is_none() {
                    s("--out was empty, so no film was written")
                } else if detail.get("write_error").is_some_and(|w| !matches!(w, Value::Null)) {
                    s("the film could not be written")
                } else {
                    s("no film was kept at --out (the take's film_state says what became of it)")
                },
            ),
        ]),
    );
    // `recorded` MEANS THERE IS A FILM, and the file is parsed before iris says it wrote one: only the file THIS take kept
    let container = if out.is_some() { kept.as_deref().map(mp4::read) } else { None };
    if let Value::Dict(items) = timeline_film::film_gap_block(film_bank.as_ref(), span_f) {
        for (k, v) in items {
            timeline.insert(&k, v);
        }
    }
    let mut clock = timeline.get("clock").cloned().unwrap_or(Value::Null);
    clock.insert("span_check", timeline_film::span_check(span_f, container.as_ref()));
    timeline.insert("clock", clock);
    let trouble = write_take::film_fault(out, written, &detail, container.as_ref());
    let quality = write_take::quality(plan, &detail, container.as_ref(), written);
    let (verdict, failed_step) = verdict_of(&steps);
    let arrived = write_take::arrived(&detail);
    let arrived_v = arrived.map_or(Value::Null, Value::Int);
    let escaped = detail.get("escaped") == Some(&Value::Bool(true));
    let wall_seconds = crate::measure::py_round(d.monotonic() - began, 3);
    let recorded_at = d.time();
    let isolation = hostlist::isolation(&hostlist::merge(&[&plan.allow_hosts, &hosts.file_hosts]), !plan.allow_all_hosts);
    let head_for = |say: Vec<(&str, Value)>| -> Value {
        let mut head = Value::dict(vec![
            ("width".into(), Value::Int(plan.width)),
            ("height".into(), Value::Int(plan.height)),
            ("fps".into(), Value::Int(plan.fps)),
            ("seed".into(), Value::Int(plan.seed)),
            ("cursor".into(), s(&plan.cursor)),
            ("chunked".into(), Value::Bool(plan.chunked)),
            ("allow_all_hosts".into(), Value::Bool(plan.allow_all_hosts)),
            ("navigated".into(), navigated.as_deref().map_or(Value::Null, s)),
            ("allow_hosts".into(), strings(&hosts.effective_hosts)),
            ("resolver_rule".into(), hosts.resolver_rule.as_deref().map_or(Value::Null, s)),
            ("isolation".into(), s(isolation)),
            ("file_hosts".into(), strings(&hosts.file_hosts)),
            ("call_hosts".into(), strings(&plan.allow_hosts)),
            ("bitrate".into(), plan.bitrate.map_or(Value::Null, Value::Int)),
            ("high_profile".into(), Value::Bool(plan.high_profile)),
            ("verdict".into(), s(&verdict)),
            ("adjusted".into(), strings(&plan.adjusted)),
            ("wall_seconds".into(), Value::Float(wall_seconds)),
        ]);
        for (k, v) in say {
            head.insert(k, v);
        }
        head
    };
    let variant_v = variant.clone().unwrap_or(Value::Null);
    let direction = stamps.direct.report();
    let sidecar_for = |say: Vec<(&str, Value)>, vtt: &Value, stills: &Value, tl: &Value| -> Result<Option<String>, String> {
        let lost = kept.is_none();
        let target = kept.as_deref().or(out).unwrap_or("");
        let written_to = write_take::write_sidecar(
            door,
            &SidecarIn {
                out: target,
                doc: &plan.doc,
                resolved: &plan.resolved,
                steps: &steps,
                report: &report,
                detail: &detail,
                relay,
                pacing: &plan.pacing,
                direction: direction.clone(),
                head: head_for(say),
                container: container.as_ref(),
                outside_root: if kept.is_some() { escaped } else { plan.outside_root },
                lost,
                timeline: tl,
                arrived,
                quality: &quality,
                vtt: vtt.clone(),
                variant: variant_v.clone(),
                stills: stills.clone(),
                recorded_at_unix: recorded_at,
            },
        );
        if let (Some(k), Ok(Some(_))) = (kept.as_deref(), &written_to) {
            // A FILM NOW STANDS AT `<out>`, so an earlier take's "the film was lost" ledger beside it would contradict it (P6-18)
            write_take::remove_stale_lost_ledger(k);
        }
        written_to
    };

    if let Some((state, mut why)) = trouble {
        let mut vtt_block = Value::Null;
        if let (Some(_), Some(k)) = (out, kept.as_deref()) {
            // A FILM WAS KEPT AND IT IS FAULTY: it stands at `<out>` in place of the earlier take's, so that take's caption file goes too
            vtt_block = write_take::store_vtt(door, k, &timeline, detail.get("escaped") == Some(&Value::Bool(true)), Some(&format!("this take's film is {state}, so no caption file was written for it"))).1;
            if vtt_block.get("removed_stale") == Some(&Value::Bool(true)) {
                why.push_str("; the earlier caption file beside it was removed (its cues described the earlier film)");
            }
        }
        // NO PICTURE FOR A FILM IRIS DOES NOT STAND BEHIND (P7-39), and an earlier take's pictures for this path go with the film they described. The rows say why
        let (_, stills_block) = write_take::store_stills(
            door,
            if out.is_some() { kept.as_deref() } else { None },
            &mut timeline,
            &mut stamps.stills,
            detail.get("escaped") == Some(&Value::Bool(true)),
            Some(&if out.is_some() && kept.is_some() { format!("this take's film is {state}, so no picture was written for it") } else { "the take kept no film, so no picture was written".to_string() }),
        );
        let mut lost_sidecar = Value::Null;
        if out.is_some() && !detail.get("write_error").is_some_and(|w| !matches!(w, Value::Null)) {
            // THE LEDGER SURVIVES A LOST FILM (P6-18)
            match sidecar_for(vec![("film_state", s(&state)), ("film_reason", s(&why))], &vtt_block, &stills_block, &timeline) {
                Ok(Some(path)) => {
                    let base = path.rsplit('/').next().unwrap_or(&path).to_string();
                    why.push_str(&format!("; the step ledger is in {base}"));
                    lost_sidecar = s(&path);
                }
                Ok(None) => {}
                Err(e) => why.push_str(&format!("; the sidecar was NOT written ({e})")),
            }
        }
        return Ok(recorder::result(
            &state,
            &why,
            vec![
                ("screenplay", s(&plan.resolved)),
                ("steps", Value::List(steps.clone())),
                ("seconds", Value::Float(report.span_seconds)),
                ("frames", Value::Int(report.frames)),
                ("forwarded", arrived_v),
                ("film_seconds", span),
                ("dropped_frames", Value::Int(report.dropped_frames)),
                ("bytes", Value::Int(written)),
                ("chunked", Value::Bool(plan.chunked)),
                ("adjusted", strings(&plan.adjusted)),
                ("sidecar", lost_sidecar),
                ("container", write_take::container_summary(container.as_ref())),
                ("timeline", timeline.clone()),
                ("quality", quality.clone()),
                ("variant", variant_v),
                ("stills", stills_block),
            ],
        ));
    }
    // THE CAPTIONS AS A WEBVTT FILE (P7-37), only beside a film this take KEPT; a take with no caption writes no file, and removes an earlier take's by shape
    let (vtt_path, vtt_block) = match (out, kept.as_deref()) {
        (Some(_), Some(k)) => {
            let (p, b) = write_take::store_vtt(door, k, &timeline, escaped, None);
            (p, b)
        }
        _ => (None, Value::Null),
    };
    // THE PICTURES (P7-39), beside a film this take KEPT; `--out ""` kept none, so nothing is written and every row that asked says so. The sidecar names them, so they are written first
    let kept_here = out.is_some() && kept.is_some();
    let (_, stills_block) = write_take::store_stills(
        door,
        if kept_here { kept.as_deref() } else { None },
        &mut timeline,
        &mut stamps.stills,
        escaped,
        if kept_here { None } else { Some("--out was empty, so the take kept no film and no picture was written") },
    );
    let sidecar = sidecar_for(vec![("film_state", s("recorded"))], &vtt_block, &stills_block, &timeline);
    let (sidecar_path, sidecar_error) = match sidecar {
        Ok(p) => (p.map_or(Value::Null, Value::Str), None),
        Err(e) => (Value::Null, Some(e)),
    };
    let mut unchecked = String::new();
    if out.is_some() {
        if let Some(e) = container.as_ref().and_then(|c| c.error.as_deref()).filter(|e| !e.is_empty()) {
            unchecked = format!("; iris did NOT check that this file parses ({e}), so `recorded` here means the bytes were written and nothing more");
        }
    }
    unchecked.push_str(&emulation::describe(variant.as_ref()));
    if let Value::Dict(_) = &vtt_block {
        if vtt_block.get("cues").is_some_and(|c| !matches!(c, Value::Int(0))) && vtt_path.is_none() {
            unchecked.push_str(&format!("; the vtt was NOT written ({})", vtt_block.get("reason").map_or_else(String::new, iris_script::pyrepr::str_of)));
        }
    }
    if let (Some(Value::Int(count)), Some(Value::Int(requested))) = (stills_block.get("count"), stills_block.get("requested")) {
        if count < requested {
            // COUNTS ONLY: the reason for each is on its step (`timeline.steps[].still_reason`)
            unchecked.push_str(&format!("; {} of the {requested} requested still(s) were NOT written (each step's `still_reason` says why)", requested - count));
        }
    }
    if let Some(e) = &sidecar_error {
        unchecked.push_str(&format!("; the sidecar was NOT written ({e})"));
    }
    let dialogs = flow::scrub_dialogs(d, &Value::List(d.dialogs_since(0)));
    let dialog_list: Vec<Value> = match &dialogs {
        Value::List(l) => l.clone(),
        _ => vec![],
    };
    unchecked.push_str(&dialog_note(&dialog_list, "take", "so what the film shows after each is the page after iris's answer"));
    let (state, said) = match out {
        None => (
            "unverified:no-file",
            format!(
                "the take ran and was filmed, and `--out` was empty so no film was written: there is no file to open. {} frame(s) relayed over {}s; {} step(s), verdict {verdict}. Pass an `--out` path to keep the film{unchecked}",
                report.frames,
                fixed(report.span_seconds, 2),
                steps.len()
            ),
        ),
        Some(o) => (
            "recorded",
            format!(
                "{} frame(s) relayed over {}s into {}; {} step(s), verdict {verdict}{unchecked}",
                report.frames,
                fixed(report.span_seconds, 2),
                o.rsplit('/').next().unwrap_or(o),
                steps.len()
            ),
        ),
    };
    let mut extra: Vec<(&str, Value)> = vec![
        ("out", if out.is_some() { s(kept.as_deref().or(out).unwrap_or("")) } else { Value::Null }),
        ("sidecar", sidecar_path),
        ("vtt", vtt_path.map_or(Value::Null, Value::Str)),
        ("stills", stills_block),
        ("bytes", Value::Int(written)),
    ];
    if escaped {
        extra.push(("outside_root", Value::Bool(true)));
    }
    extra.extend(vec![
        ("seconds", Value::Float(report.span_seconds)),
        ("frames", Value::Int(report.frames)),
        ("forwarded", arrived_v),
        ("film_seconds", span),
        ("dropped_frames", Value::Int(report.dropped_frames)),
        ("steps", Value::List(steps.clone())),
        ("verdict", s(&verdict)),
        ("timeline", timeline),
        ("failed_step", failed_step),
        ("chunked", Value::Bool(plan.chunked)),
        ("adjusted", strings(&plan.adjusted)),
        ("screenplay", s(&plan.resolved)),
        ("direction", direction),
        ("login", login),
        ("container", write_take::container_summary(container.as_ref())),
        ("dialogs", dialogs),
        ("quality", quality),
        ("variant", variant_v),
    ]);
    Ok(recorder::result(state, &said, extra))
}

/// The answer for a browser that failed under a take, for the front to print.
#[must_use]
pub fn browser_went_away(why: &str, plan: &Plan) -> Value {
    went_away(why, plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::digest;

    fn plan_with(width: i64, height: i64, fps: i64, high: bool, cursor: &str, chunked: bool, bitrate: Option<i64>) -> String {
        let mime = if high { MIME_HIGH } else { MIME };
        let timeslice = if chunked { "500".to_string() } else { String::new() };
        format!("{}{}", OPTIONS_HEAD.replace("%s", &recorder_options(bitrate)), compositor_source(width, height, fps, mime, cursor, &timeslice))
    }

    fn sha(text: &str) -> String {
        digest::digest(&digest::SHA256, text.as_bytes()).as_ref().iter().map(|b| format!("{b:02x}")).collect()
    }

    /// The two recorded `sent_sha256` of `SITES.json` for `recorder:_film_take#1.arg0`: the install expression is the Python's, byte for byte.
    #[test]
    fn the_install_expression_is_the_pythons_byte_for_byte() {
        let a = plan_with(640, 360, 15, false, "arrow", false, None);
        assert_eq!(a.len(), 18911);
        assert_eq!(sha(&a), "a609d4a9584b30546ff1310d286047b47fe455e4a7052a093509a73cf891a58d");
        let b = plan_with(1280, 720, 30, true, "none", true, Some(2_000_000));
        assert_eq!(b.len(), 18943);
        assert_eq!(sha(&b), "af284ce36df421a675f4f741db52fb70ac0719332b3cde408a47e322ff185c1d");
    }

    #[test]
    fn a_value_that_looks_like_a_hole_is_never_expanded_again() {
        let out = format_template("a %(x)s b %(y)d", &[("x", "%(y)d".to_string()), ("y", "7".to_string())]);
        assert_eq!(out, "a %(y)d b 7");
    }

    /// A driver that has only a clock (every pump advances it, so a hold is measured in virtual seconds) and may fail its pipe after the pump that crosses `fail_at`.
    struct Clock {
        now: f64,
        pumps: Vec<f64>,
        fail_at: Option<f64>,
    }

    impl Drive for Clock {
        fn call(&mut self, _m: &str, _p: Option<Value>, _t: Option<f64>, _kw: &[(&str, Value)]) -> R<Value> {
            Ok(Value::Null)
        }
        fn probe(&mut self, _e: &str, _t: f64, _main: bool) -> R<Value> {
            Ok(Value::Null)
        }
        fn resolve_node(&mut self, _b: i64, _t: f64, _main: bool) -> R<Value> {
            Ok(Value::Null)
        }
        fn pump(&mut self, seconds: f64, _stop: bool, _buffer: bool) -> R<()> {
            self.pumps.push(seconds);
            self.now += seconds;
            match self.fail_at {
                Some(at) if self.now >= at => Err(Raise::browser("the pipe closed")),
                _ => Ok(()),
            }
        }
        fn binding_calls(&mut self, _n: &str) -> Vec<String> {
            vec![]
        }
        fn held_input(&self) -> Option<Value> {
            None
        }
        fn set_held_input(&mut self, _r: Option<Value>) {}
        fn target_id(&self) -> Option<String> {
            None
        }
        fn pending_dialog(&self) -> Option<Value> {
            None
        }
        fn monotonic(&mut self) -> f64 {
            self.now
        }
        fn time(&mut self) -> f64 {
            self.now
        }
        fn sleep(&mut self, seconds: f64) {
            self.now += seconds;
        }
        fn urandom(&mut self, n: usize) -> Vec<u8> {
            vec![0; n]
        }
        fn dialog_mark(&self) -> i64 {
            0
        }
        fn dialogs_since(&self, _mark: i64) -> Vec<Value> {
            vec![]
        }
    }

    /// A camera that remembers the cards it was told to put up (`Some`) and take down (`None`), in order.
    #[derive(Default)]
    struct Cards {
        told: Vec<Option<String>>,
    }

    impl Camera for Cards {
        fn close(&mut self) {}
        fn begin(&mut self, _n: i64) {}
        fn event(&mut self, _kind: &str) {}
        fn ripple(&mut self) {}
        fn read_target(&mut self, _d: &mut dyn Drive, _budget: &Budget, _n: i64, _r: Option<&Value>) {}
        fn card(&mut self, text: Option<&str>) {
            self.told.push(text.map(str::to_string));
        }
    }

    fn held(seconds: f64, fail_at: Option<f64>, deadline: f64) -> (R<()>, Clock, Cards, Budget) {
        let mut d = Clock { now: 100.0, pumps: vec![], fail_at };
        let budget = Budget::new(deadline);
        let mut cards = Cards::default();
        let res = {
            let mut cam: Option<&mut dyn Camera> = Some(&mut cards);
            hold_card(&mut d, &budget, &mut cam, "Title", seconds)
        };
        (res, d, cards, budget)
    }

    /// `with budget.charging(): direct.card(text); _hold(...); direct.card(None)`: the card goes up, the film holds the seconds under it and it comes down, and the hold is DIRECTION'S time, handed back
    /// to the budget so the screenplay's own steps keep the time they were promised.
    #[test]
    fn a_card_goes_up_is_held_for_its_seconds_and_comes_down_and_the_budget_is_charged_the_hold() {
        let (res, d, cards, budget) = held(1.5, None, 200.0);
        assert!(res.is_ok());
        assert_eq!(cards.told, vec![Some("Title".to_string()), None]);
        assert!((d.now - 101.5).abs() < 1e-9, "held {} virtual seconds", d.now - 100.0);
        assert!((budget.at() - 201.5).abs() < 1e-9, "the budget moved to {}", budget.at());
    }

    #[test]
    fn a_zero_second_card_is_put_up_and_taken_down_with_no_hold_and_no_charge() {
        let (res, d, cards, budget) = held(0.0, None, 200.0);
        assert!(res.is_ok());
        assert_eq!(cards.told, vec![Some("Title".to_string()), None]);
        assert!(d.pumps.is_empty(), "a zero hold pumped {:?}", d.pumps);
        assert!((budget.at() - 200.0).abs() < 1e-12);
    }

    /// `_hold(b, card_seconds, budget.at, ...)`: the deadline the hold is bounded by is the one the budget has when the card goes up, so a card cannot outlast the take.
    #[test]
    fn a_card_is_held_no_longer_than_the_take_has_left() {
        let (res, d, cards, budget) = held(10.0, None, 100.5);
        assert!(res.is_ok());
        assert_eq!(cards.told, vec![Some("Title".to_string()), None]);
        assert!((d.now - 100.5).abs() < 1e-9, "held to {}", d.now);
        assert!((budget.at() - 101.0).abs() < 1e-9, "the 0.5 s actually spent is charged: {}", budget.at());
    }

    /// The Python's `with` block skips `direct.card(None)` when the hold raises and still charges what the hold cost: the card is left up, the error is the caller's, the budget is paid.
    #[test]
    fn a_hold_that_fails_leaves_the_card_up_and_still_pays_for_the_time_it_took() {
        let (res, d, cards, budget) = held(2.0, Some(100.1), 200.0);
        assert!(res.is_err());
        assert_eq!(cards.told, vec![Some("Title".to_string())]);
        assert!((budget.at() - (200.0 + (d.now - 100.0))).abs() < 1e-9);
        assert!(d.now - 100.0 > 0.0);
    }
}
