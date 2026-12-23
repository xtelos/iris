//! The live take's CAMERA (`iris/live_film.py`: `Camera`, `_finish`, `_timeline`, `_write_sidecar`; P8-46 stage 2): the compositor, the relay and the spool of a take that lasts across calls.
//!
//! **What is reused.** P8-44's film path is the whole of it: the pinned `COMPOSITOR` template ([`crate::film_take::compositor_source`]), [`Relay`] (frames in, the shield, `flush`), [`Spool`] (the
//! film appended to a part file while the take runs), [`write_take::write_take`] (the out door, the quality read-back), `mp4` (the container's account of itself, never a writer: I-9) and
//! [`film_timeline::timeline`]. What is new is the lifetime: a scripted take's compositor lives inside one `film` call and borrows the browser, a live take's lives across many, so the camera
//! keeps the compositor's TARGET (its id and session, a [`Scratch::view`]) and a `Weak` of the browser, upgrades it for the length of one use, and closes the target itself ([`Scratch::close`]).
//! The relay mints the camera's one scratch sender from the scratch at [`Relay::start`], a site already in `worlds::SCRATCH_SENDER_SITES`: this module mints none.
//!
//! **D-17.** `server_busy` counts the calls on other sessions that ran during the take and their real seconds (the union of the time at least one ran); no `server-busy` film gap is ever marked,
//! because the reader never stops reading, so no stretch of the film is held on its last frame by another session's call.
//!
//! **THE SHIELD AND THE EDGES (stage 3).** The shield's rule, its per-tab stick and lift, the follow of a tab switch, the viewport gate and the gate observer are [`crate::live_shield`] (one [`Core`]
//! behind one lock, shared by the call's thread, the reader's, the server's timer and the switching call's); this module gives that core its world ([`RelayEnv`]: the relay, the browser's two reads
//! and the clocks) and its sidecar. The frame tap's half (the follow itself, the stale and viewport drops, the caps inside a call) is [`crate::live_pump`]. A locator's accessible NAME enters a row
//! only through the credential sweep of the session's typed values and the one escape ([`scrub_name`]).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use iris_cdp::{Browser, GateWatch, NavWatch};
use iris_state::dirs::ProcessEnv;
use iris_state::outpath::Door;
use iris_verdict::{text, Value};
use ring::digest;

use crate::film_take::compositor_source;
use crate::film_timeline::{self, Facts};
use crate::live_pump::{LivePump, TapHooks, TapShared};
use crate::live_registry::{CallRow, Camera, FilmResult, PointerWatchers};
use crate::live_shield::{self as shield, CallStep, Core, Env, Shared};
use crate::live_timeline;
use crate::live_take as lt;
use crate::measure::py_round;
use crate::relay::Relay;
use crate::sessions::Step;
use crate::spool::Spool;
use crate::visual::Scratch;
use crate::write_take::{self, MIME};
use crate::{mp4, seam};

const FILM_BANK: &str = include_str!("../../iris-js/assets/recorder/FILM_BANK.js");
const STOP: &str = include_str!("../../iris-js/assets/recorder/STOP.js");
const LIVE_JS: &str = include_str!("../../iris-js/assets/live_film/LIVE_JS.js");
const LIVE_BANK: &str = include_str!("../../iris-js/assets/live_film/LIVE_BANK.js");

/// `live_film.FPS`, `SHIELD_TEXT`, `SHIELD_MARGIN_S`, `CURSOR_STYLE`.
pub const FPS: i64 = 30;
pub use crate::live_shield::{text_capable, SHIELD_MARGIN_S, SHIELD_TEXT};
const CURSOR_STYLE: &str = "ring";
/// `live_film.PARSE_MAX_BYTES`: the most a server parses.
pub const PARSE_MAX_BYTES: u64 = 96 << 20;
/// `live_film.COMPOSITOR_TIMEOUT_S`.
const COMPOSITOR_TIMEOUT_S: f64 = 60.0;
/// `live_film.DISK_CHECK_S`.
const DISK_CHECK_S: f64 = 2.0;

pub const LIVE_ABSENT: [&str; 3] = [
    "captions and zooms (a live take has no screenplay)",
    "frames of a popup or tab the session did not switch to (`popups_not_filmed` counts them)",
    "frames at a viewport that is not the film's size (dropped, named `viewport`)",
];

const LIVE_DERIVED_FROM: &str = "a live take of an agent's real drive: stamps the compositor banked at each tool call's start, gate and end (send_no_wait, read once at the finish), the box the actionability gate measured before each verb dispatched, the glide and click events the compositor drew, and the compositor's own bank of when the shield, a held dialog and a dark stretch began and ended; a navigation aid, never evidence: no verdict reads it, and no row carries what was typed";

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

fn some_s(x: Option<&str>) -> Value {
    x.map_or(Value::Null, s)
}

fn int(i: usize) -> Value {
    Value::Int(i64::try_from(i).unwrap_or(i64::MAX))
}

/// `_even(n, lo, hi)`.
fn even(n: i64, lo: i64, hi: i64) -> i64 {
    let n = n.clamp(lo, hi);
    n - (n % 2)
}

/// `_scrub`: a sentence from a lower layer with the machine's paths taken out (the artifact root and the home directory name the user), bounded.
fn scrub(door: &Door, value: &str) -> String {
    let mut roots: Vec<String> = Vec::new();
    if let Ok((root, _)) = door.artifact_root_info() {
        if let Ok(real) = std::fs::canonicalize(&root) {
            roots.push(real.to_string_lossy().into_owned());
        }
        roots.push(root);
    }
    roots.retain(|r| !r.is_empty() && r != "/");
    roots.sort_by_key(|r| std::cmp::Reverse(r.len()));
    roots.dedup();
    let mut out = value.to_string();
    for r in &roots {
        out = out.replace(r.as_str(), "<artifact root>");
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() && home != "/" {
            out = out.replace(&home, "~");
        }
    }
    text::printable(&out, Some(600)).into_string()
}

fn num(v: Option<&Value>) -> Option<f64> {
    match v {
        Some(Value::Int(i)) => Some(*i as f64),
        Some(Value::Float(f)) if f.is_finite() => Some(*f),
        _ => None,
    }
}

/// How long the camera gets to FINISH the film, by what ended the take (`live_film.FINISH_BOUND_S`): an end nobody is waiting on stays short and keeps what is spooled as `<out>.partial`; an
/// explicit stop or close has an agent waiting and a chunked film mostly on disk already.
#[must_use]
pub fn finish_bound(cause: &str) -> f64 {
    if cause == "stop" {
        if let Some(v) = seam::constant("live_film", "FINISH_BOUND_S.stop").and_then(|v| v.trim().parse::<f64>().ok()) {
            return v;
        }
    }
    match cause {
        "stop" | "close" | "wall-cap" | "spool-cap" | "disk-low" => 20.0,
        "reap" => 5.0,
        "tab-switch-failed" | "page-gone" => 10.0,
        _ => 1.5,
    }
}

/// The causes that end the SESSION next: the browser is about to close, so the compositor's target is left to it.
const SESSION_ENDING: [&str; 7] = ["close", "reap", "eof", "sigterm", "sighup", "sigint", "signal"];

fn word(value: &str, limit: usize) -> Option<String> {
    (!value.is_empty()).then(|| text::printable(value, Some(limit)).into_string())
}

/// The idle gaps of a live take (`timeline_film.idle_gaps`): the COMPLEMENT of the calls' spans in `[0, end]`. A `None` start or end is a stamp the compositor did not bank: the stretch beside
/// it is UNKNOWN and no gap is listed there; a call with no end (the film ended inside it) ends the list; a stretch under `IDLE_MIN_SECONDS` is inside the stamps' jitter.
fn idle_gaps(spans: &[(Option<f64>, Option<f64>)], end_s: Option<f64>) -> (Vec<(f64, f64)>, bool) {
    use crate::timeline_schema::{IDLE_GAPS_MAX, IDLE_MIN_SECONDS};
    let mut gaps: Vec<(f64, f64)> = Vec::new();
    let cap = |gaps: Vec<(f64, f64)>| -> (Vec<(f64, f64)>, bool) {
        let mut g: Vec<(f64, f64)> = gaps.into_iter().filter(|(a, z)| z > a).collect();
        let capped = g.len() > IDLE_GAPS_MAX;
        g.truncate(IDLE_GAPS_MAX);
        (g, capped)
    };
    let Some(end) = end_s.filter(|e| e.is_finite()) else { return (gaps, false) };
    let mut cursor: Option<f64> = Some(0.0);
    for (t0, t1) in spans {
        let Some(t0) = *t0 else {
            cursor = t1.map(|t1| t1.max(cursor.unwrap_or(t1)));
            continue;
        };
        if let Some(c) = cursor {
            if t0 - c >= IDLE_MIN_SECONDS - 1e-9 {
                gaps.push((py_round(c, 3), py_round(t0.min(end), 3)));
            }
        }
        let Some(t1) = *t1 else { return cap(gaps) };
        cursor = Some(t1.max(cursor.unwrap_or(t1)));
    }
    if let Some(c) = cursor {
        if end - c >= IDLE_MIN_SECONDS - 1e-9 {
            gaps.push((py_round(c, 3), py_round(end, 3)));
        }
    }
    cap(gaps)
}

fn gap_value(t0: f64, t1: f64, why: &str) -> Value {
    Value::dict(vec![("t0".into(), Value::Float(t0)), ("t1".into(), Value::Float(t1)), ("why".into(), s(why))])
}

fn gap_seconds(gaps: &[&Value]) -> Value {
    if gaps.is_empty() {
        // the frozen answer sums an EMPTY list, which is the integer 0
        return Value::Int(0);
    }
    let total: f64 = gaps.iter().map(|g| num(g.get("t1")).unwrap_or(0.0) - num(g.get("t0")).unwrap_or(0.0)).sum();
    Value::Float(py_round(total, 3))
}

/// `live_film.idle_summary`: `(summary, reason)`. NOT BUILT IS NOT ZERO: with no gap list read, or no stamp bank, the summary is `None` and the reason says why.
fn idle_summary(timeline: &Value) -> (Value, Option<String>) {
    let gaps = match timeline.get("film_gaps") {
        Some(Value::List(g)) => Some(g),
        _ => None,
    };
    let listed = timeline.get("idle_gaps").filter(|l| matches!(l, Value::Dict(_)));
    if let (Some(gaps), Some(listed)) = (gaps, listed) {
        if listed.get("built") == Some(&Value::Bool(true)) {
            let idle: Vec<&Value> = gaps.iter().filter(|g| g.get("why").and_then(Value::as_str) == Some("idle")).collect();
            let over: Vec<&Value> = gaps.iter().filter(|g| g.get("why").and_then(Value::as_str) == Some("overflow")).collect();
            return (
                Value::dict(vec![
                    ("gaps".into(), int(idle.len())),
                    ("seconds".into(), gap_seconds(&idle)),
                    ("in_sidecar".into(), Value::Bool(true)),
                    ("capped".into(), Value::Bool(crate::act::truthy(listed.get("capped").unwrap_or(&Value::Null)))),
                    ("calls_unlisted".into(), match listed.get("calls_unlisted") {
                        Some(Value::Int(i)) => Value::Int(*i),
                        _ => Value::Int(0),
                    }),
                    ("overflow_seconds".into(), gap_seconds(&over)),
                ]),
                None,
            );
        }
    }
    let basis = listed.and_then(|l| l.get("basis")).and_then(Value::as_str).filter(|b| !b.is_empty()).map(str::to_string);
    (Value::Null, Some(basis.unwrap_or_else(|| "the film's gap list could not be read, so no idle gaps were looked for".to_string())))
}

/// `live_film.busy_summary`: how many `server-busy` gaps and seconds, and how many other-session calls the camera noted. Not built is `None`, never zero.
fn busy_summary(timeline: &Value, calls: i64) -> Value {
    let listed = timeline.get("server_busy_gaps").filter(|l| matches!(l, Value::Dict(_)));
    let gaps = match timeline.get("film_gaps") {
        Some(Value::List(g)) => Some(g),
        _ => None,
    };
    if let (Some(gaps), Some(listed)) = (gaps, listed) {
        if listed.get("built") == Some(&Value::Bool(true)) {
            let busy: Vec<&Value> = gaps.iter().filter(|g| g.get("why").and_then(Value::as_str) == Some("server-busy")).collect();
            return Value::dict(vec![
                ("gaps".into(), int(busy.len())),
                ("seconds".into(), gap_seconds(&busy)),
                ("in_sidecar".into(), Value::Bool(true)),
                ("capped".into(), Value::Bool(crate::act::truthy(listed.get("capped").unwrap_or(&Value::Null)))),
                ("calls".into(), Value::Int(calls)),
            ]);
        }
    }
    Value::Null
}

fn sha256_streaming(path: &str) -> Option<String> {
    use std::io::Read as _;
    let mut f = std::fs::File::open(path).ok()?;
    let mut ctx = digest::Context::new(&digest::SHA256);
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        ctx.update(&buf[..n]);
    }
    Some(ctx.finish().as_ref().iter().map(|b| format!("{b:02x}")).collect())
}

/// What became of `<out>.partial` (`Camera._judge_partial`): `(headless bytes, unparsed (bytes, sha256))`. Kept as it is when it holds frames; an init segment with no fragment is "a header, not a
/// film" (removed, not named); one PAST the parse bound is never deleted for being large and never read whole, only hashed by streaming and named.
fn judge_partial(detail: &mut Value) -> (u64, Option<(u64, String)>) {
    let Some(partial) = detail.get("partial").and_then(Value::as_str).filter(|p| !p.is_empty()).map(str::to_string) else { return (0, None) };
    let Ok(meta) = std::fs::metadata(&partial) else {
        detail.insert("partial", Value::Null);
        return (0, None);
    };
    let size = meta.len();
    if size > PARSE_MAX_BYTES {
        let sha = sha256_streaming(&partial).unwrap_or_default();
        detail.insert("partial_unparsed", Value::dict(vec![("bytes".into(), Value::Int(i64::try_from(size).unwrap_or(i64::MAX))), ("sha256".into(), s(&sha))]));
        return (0, Some((size, sha)));
    }
    let info = mp4::read_bounded(&partial, PARSE_MAX_BYTES);
    if info.ok && info.samples > 0 {
        return (0, None);
    }
    let _ = std::fs::remove_file(&partial);
    detail.insert("partial", Value::Null);
    (size.max(1), None)
}

/// `Camera._arm_caps_js`: the call that arms the compositor's own caps (the spool cap in bytes, the wall cap as the milliseconds left of it).
fn arm_caps_js(wall_cap_s: f64, spool_cap: u64, began: Instant) -> String {
    let left = (wall_cap_s - began.elapsed().as_secs_f64()) * 1000.0;
    format!("__iris.liveCap({spool_cap}, {:?})", py_round(left, 1).max(0.0))
}

/// The expression that installs the compositor of a live take: `window.__irisRec = {}` and the pinned template, filled for a film of this size.
fn compositor_install(w: i64, h: i64) -> String {
    format!("window.__irisRec = {{}};\n{}", compositor_source(w, h, FPS, MIME, CURSOR_STYLE, &crate::spool::CHUNK_MS.to_string()))
}

/// `_LIVE_JS % {"min_ms": ..., "max": ...}`.
fn live_js() -> String {
    LIVE_JS
        .replace("%(min_ms)d", &((crate::timeline_schema::SERVER_BUSY_MIN_SECONDS * 1000.0) as i64).to_string())
        .replace("%(max)d", &crate::timeline_schema::SERVER_BUSY_GAPS_MAX.to_string())
}

/// What a take hands [`LiveCamera::prepare`]: everything judged already.
pub struct CameraSpec {
    pub out: String,
    pub outside_root: bool,
    pub defaulted: bool,
    pub show_typing: bool,
    /// The take's start: the compositor's wall cap is armed from it, not from the camera's own.
    pub began: Instant,
    /// The viewport the session believes it has (`b.window`), or the frozen default.
    pub window: Option<(i64, i64)>,
    /// The target id of the tab the take films (the shield's record of that tab, `Camera._tgt`).
    pub target_id: String,
    /// How to ask for the credential values typed into the take's session (`b._iris_typed_secrets`, which `actions.scrub_result` sweeps a name with): `None` is a camera with no session to ask,
    /// and then no name enters a row. The camera reads it as each call ends and once as the take finishes, and keeps what it read ([`TypedHold`]).
    pub secrets: Option<SecretsReader>,
}

/// What one ask for the session's typed credentials found. The server's state of a session is NOT the camera's to rely on at the finish: a close takes the session's handle out of the table
/// before it finishes the take, and the server's reaper drops the state of a session it no longer holds, so the state can be gone by then (P8-46 security audit M-1). The three answers are
/// kept apart because "nothing was ever typed" and "the state is gone" and "could not look" are three different things for a name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TypedRead {
    /// The session's state, with every credential value typed so far (possibly none).
    Held(Vec<String>),
    /// The server holds no state for the session: nothing has been typed into it, or the state has been dropped since.
    Absent,
    /// The state is in use by a call and a read would have WAITED (never done: the read runs under the registry's lock, and a call that holds the state asks that lock for the pointer).
    Busy,
}

/// The camera's way to ask the server for the session's typed credentials. It must never wait on a lock the caller of a camera hook might be holding.
pub type SecretsReader = Arc<dyn Fn() -> TypedRead + Send + Sync>;

/// What the camera has read of the session's typed credentials, kept in the camera so a name can be swept at the finish whether or not the server still holds the state.
///
/// `Actions.scrub_result` in the frozen server reads the BROWSER's list, which the camera holds and which cannot go before the take does; the Rust server keeps the list in a table the reaper
/// prunes, so the camera keeps its own copy (wiped when it drops: the audit of P8-39 wiped the state's copy for the same reason). A name is written only when the sweep is KNOWN complete: a call
/// has begun since the last read that held the state, and a state that has gone since then may have taken a credential that call typed with it, so then no name is carried at all.
#[derive(Default)]
struct TypedHold {
    values: Vec<String>,
    /// Some read found the state (held, or in use by a call): from then on an `Absent` is a state that went, not one that never was.
    seen: bool,
    /// A call has begun and no read since has held the state: what it typed is not in `values`.
    gap: bool,
}

impl TypedHold {
    /// A call of the take's own session begins: anything it types is unread until the next read that holds the state.
    fn call_opens(&mut self) {
        self.gap = true;
    }

    fn read(&mut self, got: TypedRead) {
        match got {
            TypedRead::Held(held) => {
                for mut value in held {
                    if value.is_empty() || self.values.contains(&value) {
                        iris_script::credentials::wipe_string(&mut value);
                    } else {
                        self.values.push(value);
                    }
                }
                self.seen = true;
                self.gap = false;
            }
            // a state that never was holds nothing: no call can have typed into it
            TypedRead::Absent if !self.seen => self.gap = false,
            // a state in use by a call EXISTS (it is held), so what a later `Absent` means is a state that went; the gap stays open until a read holds it
            TypedRead::Busy => self.seen = true,
            TypedRead::Absent => {}
        }
    }

    /// The values a name is swept with, or `None` when a credential may be missing from them (no name is then written).
    fn sweep(&self) -> Option<&[String]> {
        (!self.gap).then_some(self.values.as_slice())
    }
}

impl Drop for TypedHold {
    fn drop(&mut self) {
        for value in &mut self.values {
            iris_script::credentials::wipe_string(value);
        }
    }
}

/// The world the shield's rules act in: the relay (the shield, the compositor's queue), the browser's two reads, the take's clock.
struct RelayEnv {
    relay: Relay,
    browser: Weak<Browser>,
    tap: Arc<TapShared>,
    began: Instant,
}

impl Env for RelayEnv {
    fn now(&self) -> f64 {
        self.began.elapsed().as_secs_f64()
    }
    fn shield(&self, on: bool, text: Option<&str>) {
        self.relay.shield(on, text);
    }
    fn shield_up(&self) -> bool {
        self.relay.is_shielded()
    }
    fn release(&self) {
        self.relay.shield_down_unseen();
    }
    fn send(&self, expression: String) -> bool {
        self.relay.send(expression)
    }
    fn relay_now(&self) -> f64 {
        self.relay.now()
    }
    fn frames(&self) -> i64 {
        self.relay.frames()
    }
    fn nav_kind(&self, loader: &str) -> Option<String> {
        self.browser.upgrade()?.nav_kind(loader)
    }
    fn entry_of(&self, session: &str) -> Option<i64> {
        self.browser.upgrade()?.nav_entry(session, Duration::from_secs_f64(shield::ENTRY_READ_S))
    }
    fn page_session(&self) -> String {
        self.tap.page_session()
    }
    fn window(&self) -> Option<(i64, i64)> {
        self.browser.upgrade()?.emulated().window
    }
    fn dpr(&self) -> Option<f64> {
        self.browser.upgrade()?.emulated().dpr
    }
    fn cursor(&self, point: (f64, f64)) {
        self.relay.cursor(point);
    }
    fn ripple_at(&self, point: (f64, f64)) {
        self.relay.ripple_at(point);
    }
    fn dialog_held(&self) -> bool {
        self.browser.upgrade().is_some_and(|b| b.pending_dialog().is_some())
    }
}

/// The tap's two hooks into the camera. A panic in the gate keeps the shield up (`Shared::guarded`) and relays the frame, which the shield then drops.
struct CamHooks(Arc<Shared>);

impl TapHooks for CamHooks {
    fn frame_gate(&self, device: Option<(f64, f64)>) -> bool {
        self.0.guarded(|c, env| c.frame_gate(env, device)).unwrap_or(true)
    }
    fn followed(&self, old: &str, new: &str, target_id: &str) {
        self.0.followed(old, new, target_id);
    }
}

/// The browser's observer of top-frame commits, on the reader's thread.
struct CamNav(Arc<Shared>);

impl NavWatch for CamNav {
    fn nav(&self, loader_id: &str, session: Option<&str>) {
        let _ = self.0.guarded(|c, env| c.note_nav(env, loader_id, session));
    }
}

/// The browser's observer of what a verb's gate and focus readings found.
struct CamGate(Arc<Shared>);

impl GateWatch for CamGate {
    fn note(&self, info: &Value) {
        let _ = self.0.guarded(|c, env| c.note_gate(env, info));
    }
    fn wants(&self, kind: &str) -> bool {
        self.0.lock().wants(kind)
    }
}

/// `_scrub_name`: a page-derived accessible name as a row may carry it: swept of every credential typed in this browser's session (`actions.scrub_result`, the same door every step leaves `act`
/// through), then flattened and bounded (`text.flat`, the one escape). `None` when there is no name. `sweep` is what the camera knows of the typed values ([`TypedHold::sweep`]): `None` is a
/// camera with no way to ask for the session's credentials, or one that cannot be sure it has them all, and it carries NO name (I-5: when in doubt, over-hide).
fn scrub_name(sweep: Option<&[String]>, value: Option<&str>) -> Option<String> {
    let value = value.filter(|v| !v.is_empty())?;
    let held: Vec<&str> = sweep?.iter().map(String::as_str).filter(|x| !x.is_empty()).collect();
    let swept = if held.is_empty() {
        value.to_string()
    } else {
        let dict = Value::dict(vec![("name".into(), Value::Str(value.to_string()))]);
        match iris_verdict::withhold::scrub_deep(&dict, &held, false, iris_verdict::withhold::SHORT_PASSWORD, false, &crate::act::steps::SCRUB_VOCABULARY).get("name") {
            Some(Value::Str(got)) => got.clone(),
            _ => return None,
        }
    };
    (!swept.is_empty()).then(|| text::flat(&swept, Some(NAME_LIMIT), false).into_string()).filter(|x| !x.is_empty())
}

/// `live_timeline.NAME_LIMIT`: the longest escaped role, name or ref a row carries.
const NAME_LIMIT: usize = 120;

/// The live camera.
pub struct LiveCamera {
    browser: Weak<Browser>,
    target_id: String,
    session: String,
    relay: Relay,
    spool: Spool,
    tap: Arc<TapShared>,
    spec: CameraSpec,
    frame: (i64, i64),
    status: &'static str,
    why: Option<String>,
    /// The shield's rules and everything a call, a page event or a timer can change about them.
    shared: Arc<Shared>,
    nav: Arc<dyn NavWatch>,
    gate: Arc<dyn GateWatch>,
    /// The shield's own timer thread (a margin that ran out is lowered when it is due, not at the server's next half second).
    timer_stop: Arc<AtomicBool>,
    timer: Option<std::thread::JoinHandle<()>>,
    busy_calls: i64,
    busy_depth: usize,
    busy_t0: Option<Instant>,
    busy_host_s: f64,
    produced: i64,
    inpage_cap: Option<&'static str>,
    wall_cap_s: f64,
    spool_cap: u64,
    disk_at: Option<Instant>,
    began: Instant,
    finished: Option<FilmResult>,
    /// What this camera has read of the session's typed credentials (a name is swept with it at the finish).
    typed: TypedHold,
}

impl LiveCamera {
    /// Create the compositor, install the pinned template and the live banks, arm the caps, build the relay and the spool. A failure names the step that failed in fixed words (never a path, never
    /// page text) and leaves nothing behind: the half-built compositor's target is closed first.
    ///
    /// # Errors
    /// The fixed sentence of the step that failed.
    pub fn prepare(b: &Arc<Browser>, tap: Arc<TapShared>, spec: CameraSpec) -> Result<LiveCamera, String> {
        let (w, h) = spec.window.unwrap_or((1280, 800));
        let w = even(w, crate::recorder::MIN_WIDTH, crate::recorder::MAX_WIDTH);
        let h = even(h, crate::recorder::MIN_HEIGHT, crate::recorder::MAX_HEIGHT);
        let env = ProcessEnv;
        let wall_cap_s = lt::wall_cap(&env);
        let spool_cap = lt::spool_cap(&env);
        let comp = Scratch::open(b, COMPOSITOR_TIMEOUT_S).map_err(|_| "the compositor could not be created".to_string())?;
        let steps: [(&str, String); 3] = [
            ("the compositor page would not start", compositor_install(w, h)),
            ("the compositor's edge banks could not be installed", live_js()),
            ("the compositor's caps could not be armed", arm_caps_js(wall_cap_s, spool_cap, spec.began)),
        ];
        for (why, expression) in &steps {
            if comp.evaluate(expression).is_err() {
                return Err((*why).to_string());
            }
        }
        let relay = Relay::start(&comp, w, h);
        // a pointer nothing has moved draws NO cursor (no frame-centre invention)
        relay.set_invent_origin(false);
        let spool = Spool::new(&spec.out, spec.outside_root);
        let (target_id, session) = comp.release();
        let began = Instant::now();
        let world: Arc<dyn Env> = Arc::new(RelayEnv { relay: relay.clone(), browser: Arc::downgrade(b), tap: Arc::clone(&tap), began });
        let page = tap.page_session();
        let tab = shield::key_of(&spec.target_id, &page);
        let shared = Arc::new(Shared::new(world, Core::new(spec.show_typing, 0.0, &tab)));
        tap.set_hooks(Arc::new(CamHooks(Arc::clone(&shared))));
        let (restarter, pump) = (b.restart_handle(), Arc::clone(&tap));
        relay.set_restart(Box::new(move |stopped| pump.restart_screencast(&restarter, stopped)));
        tap.set_wall_deadline(spec.began + Duration::from_secs_f64(wall_cap_s));
        let nav: Arc<dyn NavWatch> = Arc::new(CamNav(Arc::clone(&shared)));
        let gate: Arc<dyn GateWatch> = Arc::new(CamGate(Arc::clone(&shared)));
        b.set_nav_watch(Some(Arc::clone(&nav)));
        b.set_gate_watch(Some(Arc::clone(&gate)));
        let timer_stop = Arc::new(AtomicBool::new(false));
        let timer = spawn_timer(Arc::downgrade(&shared), Arc::clone(&timer_stop));
        Ok(LiveCamera {
            browser: Arc::downgrade(b),
            target_id,
            session,
            relay,
            spool,
            tap,
            frame: (w, h),
            spec,
            status: "recording",
            why: None,
            shared,
            nav,
            gate,
            timer_stop,
            timer,
            busy_calls: 0,
            busy_depth: 0,
            busy_t0: None,
            busy_host_s: 0.0,
            produced: 0,
            inpage_cap: None,
            wall_cap_s,
            spool_cap,
            disk_at: Some(Instant::now()),
            began,
            finished: None,
            typed: TypedHold::default(),
        })
    }

    /// The relay, for the pump (the frames it forwards and the report it keeps).
    #[must_use]
    pub fn relay(&self) -> Relay {
        self.relay.clone()
    }

    fn door_env() -> ProcessEnv {
        ProcessEnv
    }

    /// Let go of everything the camera installed on the browser and on the timer, and stop recording: no observer touches the shield after this.
    fn unwatch(&mut self) {
        self.timer_stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.timer.take() {
            let _ = h.join();
        }
        if let Some(b) = self.browser.upgrade() {
            b.clear_nav_watch(&self.nav);
            b.clear_gate_watch(&self.gate);
        }
        self.shared.lock().recording = false;
    }

    /// The tab-switch and viewport blocks of `status` and of the film (`_follow_block`, `_viewport_block`).
    fn follow_block(&self, c: &Core) -> Value {
        Value::dict(vec![
            ("switches".into(), int(c.follows.len())),
            ("capped".into(), Value::Bool(c.follows_capped)),
            ("stale_dropped".into(), Value::Int(self.tap.stale_dropped())),
            ("first_frame_s".into(), Value::List(c.follows.iter().map(|f| f.first_frame_s.map_or(Value::Null, Value::Float)).collect())),
            ("awaiting_first_frame".into(), int(c.awaiting_first_frame())),
        ])
    }

    fn viewport_block(&self, c: &Core) -> Value {
        Value::dict(vec![
            ("reference".into(), Self::reference_of(c)),
            ("spans".into(), int(c.vp_spans.len())),
            ("capped".into(), Value::Bool(c.vp_capped)),
            ("frames_dropped".into(), Value::Int(self.tap.viewport_dropped())),
            ("open_now".into(), Value::Bool(c.vp_is_open())),
        ])
    }

    fn reference_of(c: &Core) -> Value {
        c.ref_size.map_or(Value::Null, |(w, h)| Value::List(vec![Value::Float(w), Value::Float(h)]))
    }

    /// `Camera.status_block`.
    fn status(&self) -> Value {
        let door_env = Self::door_env();
        let door = Door::new(&door_env);
        let relay_report = self.relay.report();
        let sp = &self.spool;
        let c = self.shared.lock();
        Value::dict(vec![
            ("status".into(), s(self.status)),
            ("reason".into(), self.why.as_deref().map_or(Value::Null, |w| Value::Str(scrub(&door, w)))),
            ("frame".into(), Value::dict(vec![("width".into(), Value::Int(self.frame.0)), ("height".into(), Value::Int(self.frame.1))])),
            ("chunked".into(), Value::Bool(true)),
            (
                "shield".into(),
                Value::dict(vec![
                    ("text_capable_calls".into(), Value::Int(c.shielded_calls)),
                    ("raised".into(), Value::Int(c.raises)),
                    ("margin_s".into(), Value::Float(SHIELD_MARGIN_S)),
                    ("sticky".into(), Value::Bool(c.sticky())),
                    ("sticky_set".into(), Value::Int(c.sticky_set)),
                    ("up_now".into(), Value::Bool(self.relay.is_shielded())),
                    ("documents_seen".into(), Value::Int(c.documents_seen)),
                    ("lifted_by_navigation".into(), Value::Int(c.lifted_by_navigation)),
                    ("history_reraised".into(), Value::Int(c.history_reraised)),
                    ("carried".into(), Value::Int(c.carried)),
                    ("switch_reraised".into(), Value::Int(c.switch_reraised)),
                    ("background_reraised".into(), Value::Int(c.background_reraised)),
                    ("entry_unread".into(), Value::Int(c.entry_unread)),
                    ("targets_sticky".into(), Value::Int(c.targets_sticky())),
                    ("gate_sticks".into(), Value::Int(c.gate_sticks)),
                    ("released".into(), Value::Int(c.released)),
                    ("precise".into(), Value::Bool(shield::PRECISE)),
                    ("show_typing".into(), Value::Bool(self.spec.show_typing)),
                    ("value_sticks".into(), Value::Int(c.value_sticks)),
                    ("rechecks".into(), Value::Int(c.rechecks)),
                    ("rechecks_failed".into(), Value::Int(c.rechecks_failed)),
                    ("frames_shielded".into(), Value::Int(relay_report.shielded_frames)),
                ]),
            ),
            ("stamps".into(), Value::dict(vec![("calls".into(), int(c.calls.len())), ("sent".into(), Value::Int(c.stamps_sent)), ("failed".into(), Value::Int(c.stamps_failed))])),
            (
                "caps".into(),
                Value::dict(vec![("produced_bytes".into(), Value::Int(self.produced)), ("in_page".into(), some_s(self.inpage_cap)), ("in_call".into(), self.tap.capped().map_or(Value::Null, |x| s(x)))]),
            ),
            ("follow".into(), self.follow_block(&c)),
            ("viewport".into(), self.viewport_block(&c)),
            // D-17: the calls on other sessions that ran during the take, and their real seconds
            (
                "server_busy".into(),
                Value::dict(vec![("calls".into(), Value::Int(self.busy_calls)), ("host_seconds".into(), Value::Float(py_round(self.busy_host_total(), 3))), ("marks_failed".into(), Value::Int(0))]),
            ),
            (
                "spool".into(),
                Value::dict(vec![
                    ("chunks".into(), Value::Int(sp.parts)),
                    ("bytes".into(), Value::Int(sp.written)),
                    ("strikes".into(), Value::Int(i64::from(sp.strikes()))),
                    ("lost".into(), Value::Bool(sp.lost())),
                    ("cap_skips".into(), Value::Int(0)),
                    ("error".into(), sp.error.as_deref().map_or(Value::Null, |e| Value::Str(scrub(&door, e)))),
                ]),
            ),
            ("dialogs_marked".into(), Value::Int(c.dialogs_marked)),
        ])
    }

    fn busy_host_total(&self) -> f64 {
        self.busy_host_s + self.busy_t0.map_or(0.0, |t| t.elapsed().as_secs_f64())
    }

    fn account(&self, state: &str, filmed: bool, reason: &str, film: Value, sidecar: Value) -> FilmResult {
        let door_env = Self::door_env();
        let door = Door::new(&door_env);
        let mut block = self.status();
        block.insert("status", s("finished"));
        FilmResult { state: state.to_string(), reason: scrub(&door, reason), filmed, film, sidecar, camera: block }
    }

    /// Close the compositor's target unless the browser is about to be (a close, a reap, EOF or a signal ends the session next): a stop, a cap and a take that could not follow end only the TAKE.
    fn close_compositor_for(&mut self, b: &Browser, cause: &str) {
        if !SESSION_ENDING.contains(&cause) {
            Scratch::view(b, &self.target_id, &self.session, COMPOSITOR_TIMEOUT_S).close();
        }
    }

    /// Ask the server for the session's typed credentials and keep what it says. A camera with no way to ask reads nothing (and carries no name).
    fn read_typed(&mut self) {
        if let Some(reader) = self.spec.secrets.clone() {
            self.typed.read(reader());
        }
    }

    fn finish_inner(&mut self, cause: &str) -> FilmResult {
        // FIRST, before anything that waits (the pump's stop, the relay's flush, the banks): the sooner the server's state is read, the less time it has to go. A state that went already leaves
        // what the calls' ends read
        self.read_typed();
        let Some(b) = self.browser.upgrade() else { return self.account(lt::FAILED, false, "the camera was not running, so nothing was filmed", Value::Null, Value::Null) };
        let b: &Browser = &b;
        let comp = Scratch::view(b, &self.target_id, &self.session, COMPOSITOR_TIMEOUT_S);
        let bound = finish_bound(cause);
        let started = Instant::now();
        let left = |floor: f64, ceil: f64| (bound - started.elapsed().as_secs_f64()).clamp(floor, ceil);
        // everything the take queued for the compositor is written before the banks are read (the one thread of the frozen server kept that order)
        self.relay.flush(left(0.5, 5.0));
        // THE BANKS, read before the recorder stops, each in a call of its own: a recorder that will not stop or a pull that is lost does not take the gap list down with it
        let film_bank = comp.evaluate_within(FILM_BANK, left(0.5, 2.0)).ok().filter(|v| matches!(v, Value::Dict(_)));
        let stamp_bank = comp.evaluate_within("window.__iris.stamps", left(0.5, 2.0)).ok().filter(|v| matches!(v, Value::List(_)));
        let live_bank = comp.evaluate_within(LIVE_BANK, left(0.5, 2.0)).ok().filter(|v| matches!(v, Value::Dict(_)));
        self.learn_bank(live_bank.as_ref());
        let (mut trace, mut trace_why, mut trace_capped) = (None, None, false);
        match comp.evaluate_within("({rows: window.__iris.trace, capped: !!window.__iris.trace_capped})", left(0.5, 2.0)) {
            Ok(got) => match got.get("rows") {
                Some(Value::List(rows)) if matches!(got, Value::Dict(_)) => {
                    trace = Some(rows.clone());
                    trace_capped = crate::act::truthy(got.get("capped").unwrap_or(&Value::Null));
                }
                _ => trace_why = Some("the compositor's cursor bank did not answer in the shape iris reads".to_string()),
            },
            Err(_) => trace_why = Some("the compositor could not be read for its cursor bank".to_string()),
        }
        let report = self.relay.report();
        if report.frames == 0 {
            // ZERO FRAMES IS NEVER STILLNESS, and never a file: a black film would be this feature's false green
            let _ = comp.evaluate_within(STOP, (bound - started.elapsed().as_secs_f64()).max(1.0));
            self.spool.discard();
            self.relay.stop(b);
            self.close_compositor_for(b, cause);
            let shielded = self.relay.shielded_frames();
            let why = if shielded != 0 {
                format!("every frame the screencast delivered ({shielded}) arrived while the shield was up, so none was relayed and there is nothing to film")
            } else {
                "the screencast delivered no frame, so there is nothing to film; that is iris unable to record, not a page holding still (a settled page still sends one frame)".to_string()
            };
            return self.account(lt::FAILED, false, &format!("{why}; no file was written"), Value::Null, Value::Null);
        }
        let door_env = Self::door_env();
        let door = Door::new(&door_env);
        let out = self.spec.out.clone();
        let remaining = (bound - started.elapsed().as_secs_f64()).max(0.0);
        let (written, mut detail) = write_take::write_take(&door, &comp, Some(&out), true, remaining, self.spec.outside_root, Some(&mut self.spool));
        self.spool.finish();
        self.spool.discard();
        // the relay's sender ends with the take; the compositor's target is closed unless the browser is about to be
        self.relay.stop(b);
        self.close_compositor_for(b, cause);
        let (headless, unparsed) = judge_partial(&mut detail);
        let kept: Option<String> = detail.get("kept").and_then(Value::as_str).filter(|k| !k.is_empty()).map(str::to_string);
        let partial: Option<String> = detail.get("partial").and_then(Value::as_str).filter(|k| !k.is_empty()).map(str::to_string);
        let container = kept.as_deref().map(|k| mp4::read_bounded(k, PARSE_MAX_BYTES));
        let trouble = write_take::film_fault(Some(&out), written, &detail, container.as_ref());
        let decodable = container.as_ref().is_some_and(|c| c.ok && c.samples > 0 && c.complete != Some(false));
        let span = detail.get("recorder_span_seconds").cloned().unwrap_or(Value::Null);
        let shown = |p: &str| lt::shown_path(&door, p);
        let mut film = Value::dict(vec![
            ("path".into(), kept.as_deref().map_or(Value::Null, |k| Value::Str(shown(k)))),
            ("partial".into(), partial.as_deref().map_or(Value::Null, |k| Value::Str(shown(k)))),
            ("bytes".into(), Value::Int(if kept.is_some() || partial.is_some() { written } else { 0 })),
            ("sha256".into(), if kept.is_some() { detail.get("sha256").cloned().unwrap_or(Value::Null) } else { Value::Null }),
            ("seconds".into(), span.clone()),
            ("mime_type".into(), detail.get("recorder_mime_type").cloned().unwrap_or(Value::Null)),
            ("frame".into(), Value::dict(vec![("width".into(), Value::Int(self.frame.0)), ("height".into(), Value::Int(self.frame.1))])),
            (
                "frames".into(),
                Value::dict(vec![
                    ("relayed".into(), Value::Int(report.frames)),
                    ("shielded".into(), Value::Int(report.shielded_frames)),
                    ("dropped".into(), Value::Int(report.dropped_frames)),
                    ("pushed".into(), Value::Int(report.pushed)),
                    ("arrived".into(), write_take::arrived(&detail).map_or(Value::Null, Value::Int)),
                ]),
            ),
            ("film_gaps".into(), Value::Null),
            ("container".into(), write_take::container_summary(container.as_ref())),
            ("chunks_spooled".into(), detail.get("chunks_spooled").cloned().unwrap_or(Value::Null)),
            ("chunked".into(), Value::Bool(true)),
            ("named_by".into(), s(if self.spec.defaulted { "default" } else { "caller" })),
            ("escaped".into(), Value::Bool(detail.get("escaped") == Some(&Value::Bool(true)))),
        ]);
        if let Some((bytes, sha)) = &unparsed {
            film.insert("partial_bytes", Value::Int(i64::try_from(*bytes).unwrap_or(i64::MAX)));
            film.insert("partial_sha256", s(sha));
        }
        let timeline = self.timeline(&detail, container.as_ref(), film_bank.as_ref(), written, stamp_bank.as_ref(), trace, trace_why, trace_capped, live_bank.as_ref());
        film.insert(
            "film_gaps",
            match timeline.get("film_gaps") {
                Some(Value::List(gaps)) => Value::List(gaps.iter().filter(|g| !matches!(g.get("why").and_then(Value::as_str), Some("idle" | "server-busy"))).cloned().collect()),
                Some(other) => other.clone(),
                None => Value::Null,
            },
        );
        let (idle, idle_reason) = idle_summary(&timeline);
        film.insert("idle", idle);
        if let Some(reason) = idle_reason {
            film.insert("idle_reason", s(&reason));
        }
        film.insert("server_busy", busy_summary(&timeline, self.busy_calls));
        film.insert("follows", self.status().get("follow").cloned().unwrap_or(Value::Null));
        film.insert("viewport", self.status().get("viewport").cloned().unwrap_or(Value::Null));
        // THE SIDECAR SAYS WHAT THE RESULT SAYS: `recorded` only for a film iris parsed and claimed
        let container_error = container.as_ref().and_then(|c| c.error.clone()).unwrap_or_else(|| "no samples".to_string());
        let (film_word, film_reason): (&str, Option<String>) = if trouble.is_none() && kept.is_some() && decodable {
            ("recorded", None)
        } else if let Some((bytes, _)) = &unparsed {
            ("partial-unparsed", Some(format!("the part file is {bytes} byte(s), past the {PARSE_MAX_BYTES} this server parses; it was kept, hashed and named, and is not claimed as a film")))
        } else if partial.is_some() && detail.get("write_error").is_none_or(|w| matches!(w, Value::Null)) {
            ("partial", Some(trouble.as_ref().map_or_else(|| "the finish bound ran out".to_string(), |t| t.1.clone())))
        } else if kept.is_some() {
            ("unparsed", Some(trouble.as_ref().map_or_else(|| format!("iris could not read the film as a decodable mp4 ({container_error})"), |t| t.1.clone())))
        } else {
            ("faulty", trouble.as_ref().map(|t| t.1.clone()))
        };
        let (sidecar, sidecar_error) = self.write_sidecar(&door, kept.as_deref(), &detail, container.as_ref(), &timeline, &report, cause, film_word, film_reason.as_deref());
        let sidecar_v = sidecar.as_deref().map_or(Value::Null, |p| Value::Str(shown(p)));
        let spool_note = spool_note(&self.spool);
        if trouble.is_none() && kept.is_some() && decodable {
            let path = film.get("path").and_then(Value::as_str).unwrap_or_default().to_string();
            let reason = format!(
                "{} frame(s) relayed over {:.2}s, {} shielded; the film is {path}, {written} byte(s){}",
                report.frames,
                report.span_seconds,
                report.shielded_frames,
                if sidecar.is_some() { String::new() } else { format!("; the sidecar was NOT written ({})", scrub(&door, &sidecar_error.unwrap_or_default())) }
            );
            return self.account(lt::RECORDED, true, &format!("{reason}{spool_note}"), film, sidecar_v);
        }
        if let Some((bytes, sha)) = &unparsed {
            let reason = format!(
                "the part file kept as {} is {bytes} byte(s), past the {PARSE_MAX_BYTES} this server will parse, so iris did not look at it: it was kept, hashed (sha256 {sha}) and named, and it is not claimed as a film",
                film.get("partial").and_then(Value::as_str).unwrap_or_default()
            );
            return self.account(lt::FAILED, false, &format!("{reason}{spool_note}"), film, sidecar_v);
        }
        if partial.is_some() && detail.get("write_error").is_none_or(|w| matches!(w, Value::Null)) {
            let why = trouble.as_ref().map_or_else(|| "the finish bound ran out".to_string(), |t| scrub(&door, &t.1));
            let reason = format!(
                "the film is TRUNCATED: {why}. A prefix of whole chunks was kept as {}, never at the film's own name; it is not the take's film and it is not recorded",
                film.get("partial").and_then(Value::as_str).unwrap_or_default()
            );
            return self.account(lt::PARTIAL, false, &format!("{reason}{spool_note}"), film, sidecar_v);
        }
        let mut why = trouble.as_ref().map_or_else(|| format!("the film was written but iris could not read it as a decodable mp4 ({container_error})"), |t| t.1.clone());
        if headless != 0 {
            why.push_str(&format!("; the {headless} byte(s) that reached the part file were an mp4 header with no frame in it, which is not a film, so it was removed and nothing is kept"));
        }
        self.account(lt::FAILED, false, &format!("{why}{spool_note}"), film, sidecar_v)
    }

    /// `Camera._learn_bank`: take the compositor's own account of its caps from the edge bank read at the finish.
    fn learn_bank(&mut self, live_bank: Option<&Value>) {
        let Some(bank) = live_bank else { return };
        if let Some(Value::Int(made)) = bank.get("produced") {
            if *made >= 0 {
                self.produced = self.produced.max(*made);
            }
        }
        match bank.get("capped").and_then(Value::as_str) {
            Some("spool-cap") if self.inpage_cap.is_none() => self.inpage_cap = Some("spool-cap"),
            Some("wall-cap") if self.inpage_cap.is_none() => self.inpage_cap = Some("wall-cap"),
            _ => {}
        }
    }

    /// `live_timeline.timeline` for this take's calls, then the film, the idle gaps and the server-busy block (`Camera._timeline`).
    #[allow(clippy::too_many_arguments)]
    fn timeline(&self, detail: &Value, container: Option<&mp4::Film>, film_bank: Option<&Value>, written: i64, stamp_bank: Option<&Value>, trace: Option<Vec<Value>>, trace_why: Option<String>, trace_capped: bool, live_bank: Option<&Value>) -> Value {
        use crate::timeline_schema::{IDLE_MIN_SECONDS, SERVER_BUSY_MIN_SECONDS};
        let core = self.shared.lock();
        // THE EDGE MARKS JOIN THE COMPOSITOR'S EVENTS: `tab-switch` and `viewport` rows are read by the same builder as the shield and the dialog, which gives them their precedence and keeps the page
        // gaps ordered and apart.
        let merged: Option<Value> = match (film_bank, live_bank.and_then(|b| b.get("marks"))) {
            (Some(fb @ Value::Dict(_)), Some(Value::List(marks))) => {
                let mut fb = fb.clone();
                let mut events: Vec<Value> = match fb.get("events") {
                    Some(Value::List(e)) => e.clone(),
                    _ => Vec::new(),
                };
                events.extend(marks.iter().filter(|m| matches!(m, Value::List(_))).cloned());
                let capped = crate::act::truthy(fb.get("events_capped").unwrap_or(&Value::Null)) || crate::act::truthy(live_bank.and_then(|b| b.get("marks_capped")).unwrap_or(&Value::Null));
                fb.insert("events", Value::List(events));
                fb.insert("events_capped", Value::Bool(capped));
                Some(fb)
            }
            _ => None,
        };
        let film_bank = merged.as_ref().or(film_bank);
        let span = detail.get("recorder_span_seconds").cloned().unwrap_or(Value::Null);
        let span_f = num(Some(&span));
        // A FILM THE COMPOSITOR STOPPED AT A CAP ends at `capped_at`: a stamp or a cursor sample banked after it describes a stretch that is NOT in the film
        let stop_ms = live_bank.and_then(|b| num(b.get("capped_at"))).filter(|m| *m >= 0.0);
        let stamp_bank: Option<Value> = stamp_bank.map(|bank| match (bank, stop_ms) {
            (Value::List(rows), Some(stop)) => Value::List(rows.iter().filter(|r| !matches!(r, Value::List(r) if r.len() > 2 && num(r.get(2)).is_some_and(|t| t > stop))).cloned().collect()),
            (other, _) => other.clone(),
        });
        let trace: Option<Vec<Value>> = trace.map(|rows| match stop_ms {
            Some(stop) => rows.into_iter().filter(|r| !matches!(r, Value::List(r) if !r.is_empty() && num(r.first()).is_some_and(|t| t > stop))).collect(),
            None => rows,
        });
        let (banked, decoded) = film_timeline::bank_rows(stamp_bank.as_ref());
        let have_bank = stamp_bank.is_some();
        // the ledger of every step the calls logged, one row each, and the stamps each call sent, joined by the step's number (a batch's act steps each to their own gate's window: `live_timeline`)
        let ledger_row = |st: &CallStep| {
            let verb = crate::act::vocab::ACT_VERBS.contains(&st.action.as_str()).then(|| st.action.clone());
            // `step_facts`: the row's kind is the word `act` for an act verb (the verb is its own key), else the action as a word
            let kind = verb.as_ref().map(|_| "act".to_string()).or_else(|| word(&st.action, 64));
            Value::dict(vec![
                ("n".into(), Value::Int(st.n)),
                ("kind".into(), kind.map_or(Value::Null, Value::Str)),
                ("verb".into(), verb.as_deref().and_then(|v| word(v, 64)).map_or(Value::Null, Value::Str)),
                ("state".into(), Value::Str(st.state.clone().unwrap_or_else(|| "logged".to_string()))),
            ])
        };
        let assembled = live_timeline::assemble(&core.calls, &banked, &decoded, &ledger_row);
        let live_timeline::Assembly { ledger, owners, sent, frames, rows_bank, approx } = assembled;
        let facts = Facts {
            frame: Some(self.frame),
            frames,
            trace,
            trace_why,
            trace_capped,
            film_origin_ms: film_bank.and_then(|b| num(b.get("origin"))),
            ..Facts::default()
        };
        let bank_out = have_bank.then(|| Value::List(rows_bank));
        let why = (!have_bank).then_some("the compositor could not be read for its stamps");
        let mut tl = film_timeline::timeline(&ledger, &sent, bank_out.as_ref(), why, &facts);
        // THE STAMP JITTER is over EVERY stamp the take sent, the calls that logged no step included (a row only knows its own), a batch's gate stamps too
        let jitter = live_timeline::jitter(&core.calls, have_bank.then_some(&banked));
        if let Some(Value::Dict(items)) = tl.get("clock").cloned().map(|mut c| {
            c.insert("stamp_jitter_s", jitter);
            c
        }) {
            tl.insert("clock", Value::Dict(items));
        }
        // each row is one a live call logged. The names are swept with what the camera read of the session's typed credentials, and carried at all only when that is known to be all of them
        let sweep: Option<&[String]> = self.spec.secrets.as_ref().and_then(|_| self.typed.sweep());
        if let Value::Dict(items) = &mut tl {
            if let Some((_, Value::List(rows))) = items.iter_mut().find(|(k, _)| k == "steps") {
                for (row, (ci, si)) in rows.iter_mut().zip(&owners) {
                    let call = &core.calls[*ci];
                    let st = &call.steps[*si];
                    row.insert("source", s("live"));
                    row.insert("call", Value::Int(call.c));
                    row.insert("tool", word(&call.tool, 64).map_or(Value::Null, Value::Str));
                    row.insert("ref", st.reference.as_deref().and_then(|r| word(r, 16)).map_or(Value::Null, Value::Str));
                    row.insert("role", st.role.as_deref().and_then(|r| word(r, 64)).map_or(Value::Null, Value::Str));
                    // the accessible NAME: swept of every credential typed in the session, then escaped and bounded; absent when the camera cannot ask what was typed (I-5)
                    row.insert("name", scrub_name(sweep, st.name.as_deref()).map_or(Value::Null, Value::Str));
                    row.insert("sensitive", Value::Bool(st.sensitive));
                }
            }
        }
        // each act row's `target` from the GATE's box, the steps of a shared window and the clicks they cannot place (`live_timeline.timeline`'s second half); a call's own window and ratio first, the camera's at the finish after
        let finish_window = self.browser.upgrade().and_then(|b| b.emulated().window).or(Some(self.frame));
        let finish_dpr = Some(self.browser.upgrade().and_then(|b| b.emulated().dpr).unwrap_or(1.0));
        live_timeline::finish(&mut tl, &core.calls, &owners, &approx, Some(self.frame), finish_window, finish_dpr);
        tl.insert("source", s("live"));
        tl.insert("derived_from", s(LIVE_DERIVED_FROM));
        tl.insert(
            "steps_calls",
            Value::dict(vec![("calls".into(), int(core.calls.len())), ("dropped".into(), int(core.calls_dropped)), ("stamps_sent".into(), Value::Int(core.stamps_sent)), ("stamps_failed".into(), Value::Int(core.stamps_failed))]),
        );
        let kept_hash = if detail.get("kept").and_then(Value::as_str).is_some_and(|k| !k.is_empty()) { detail.get("sha256").cloned().filter(|h| !matches!(h, Value::Null)) } else { None };
        tl.insert(
            "film",
            Value::dict(vec![
                ("seconds".into(), span.clone()),
                ("mime_type".into(), detail.get("recorder_mime_type").cloned().unwrap_or(Value::Null)),
                ("mime_type_requested".into(), s(MIME)),
                ("sha256".into(), kept_hash.clone().unwrap_or(Value::Null)),
                ("bytes".into(), if kept_hash.is_some() { Value::Int(written) } else { Value::Null }),
                ("reason".into(), if kept_hash.is_some() { Value::Null } else { s("no film was kept at the film's own name (the take's state says what became of it)") }),
            ]),
        );
        if let Value::Dict(items) = crate::timeline_film::film_gap_block(film_bank, span_f) {
            for (k, v) in items {
                tl.insert(&k, v);
            }
        }
        // THE IDLE GAPS: the complement of the call spans, from the stamps the compositor banked. Listed only beside a gap list that was read
        if let Some(Value::List(film_gaps)) = tl.get("film_gaps").cloned() {
            let spans: Vec<(Option<f64>, Option<f64>)> = if have_bank {
                core.calls.iter().map(|c| (banked.get(&(c.c, "start".to_string())).map(|a| a / 1000.0), banked.get(&(c.c, "end".to_string())).map(|z| z / 1000.0))).collect()
            } else {
                Vec::new()
            };
            let mut spans = spans;
            let mut overflow: Vec<(f64, f64)> = Vec::new();
            if have_bank && core.calls_dropped > 0 {
                let began = core.first_dropped.and_then(|c| banked.get(&(c, "start".to_string())).map(|a| a / 1000.0));
                let known: Vec<f64> = spans.iter().filter_map(|(_, z)| *z).collect();
                spans.push((began, None));
                let start = began.unwrap_or_else(|| known.iter().copied().fold(0.0, f64::max));
                if span_f.is_some_and(|sp| sp > start) {
                    overflow.push((py_round(start, 3), py_round(span_f.unwrap_or(start), 3)));
                }
            }
            let (idle, idle_capped) = if have_bank { idle_gaps(&spans, span_f) } else { (Vec::new(), false) };
            let bank_built = live_bank.and_then(|b| b.get("busy")).is_some_and(|b| matches!(b, Value::List(_)));
            // with the edge bank UNREADABLE and other calls noted, nothing can be placed, so no idle gap is listed at all and the list says so
            let no_bank = !bank_built && self.busy_calls > 0;
            let idle: Vec<(f64, f64)> = if no_bank { Vec::new() } else { idle };
            let mut all: Vec<Value> = film_gaps;
            all.extend(idle.iter().map(|(a, z)| gap_value(*a, *z, "idle")));
            all.extend(overflow.iter().map(|(a, z)| gap_value(*a, *z, "overflow")));
            all.sort_by(|a, b| {
                let key = |g: &Value| (num(g.get("t0")).unwrap_or(0.0), num(g.get("t1")).unwrap_or(0.0));
                key(a).partial_cmp(&key(b)).unwrap_or(std::cmp::Ordering::Equal)
            });
            for gap in &mut all {
                tag_details(gap, &core);
            }
            tl.insert("film_gaps", Value::List(all));
            tl.insert(
                "server_busy_gaps",
                Value::dict(vec![
                    ("floor_s".into(), Value::Float(SERVER_BUSY_MIN_SECONDS)),
                    ("listed".into(), Value::Int(0)),
                    ("capped".into(), Value::Bool(live_bank.and_then(|b| b.get("busy_capped")).is_some_and(|c| crate::act::truthy(c)))),
                    ("built".into(), Value::Bool(bank_built)),
                    ("calls".into(), Value::Int(self.busy_calls)),
                    (
                        "basis".into(),
                        s(if bank_built {
                            "no stretch is marked: this server reads the take's frames on a thread of its own, so a call on another session or a session-less tool never stops the film; `calls` counts them and the take's `server_busy` block holds their real seconds. The `idle` gaps are not cut around them"
                        } else {
                            "the compositor's edge bank could not be read, so none is listed"
                        }),
                    ),
                ]),
            );
            let capped_before = crate::act::truthy(tl.get("film_gaps_capped").unwrap_or(&Value::Null));
            tl.insert("film_gaps_capped", Value::Bool(capped_before || idle_capped));
            let basis = if have_bank && !no_bank {
                let mut b = "the complement of the tool calls' spans on the compositor's clock, from the stamps it banked; a stretch beside a call whose stamp was not banked is not listed".to_string();
                if core.calls_dropped > 0 {
                    b.push_str(&format!("; the {} call(s) past the list bound are not listed, so the film from the first of them on is one `overflow` gap and is NOT idle time", core.calls_dropped));
                }
                b
            } else if no_bank {
                format!("the compositor's edge bank could not be read and {} call(s) of other sessions ran, whose stretches could not be placed in the film, so no stretch is provably idle and none is listed", self.busy_calls)
            } else {
                "the stamp bank could not be read, so none is listed".to_string()
            };
            tl.insert(
                "idle_gaps",
                Value::dict(vec![
                    ("floor_s".into(), Value::Float(IDLE_MIN_SECONDS)),
                    ("listed".into(), int(idle.len())),
                    ("capped".into(), Value::Bool(idle_capped)),
                    ("built".into(), Value::Bool(have_bank && !no_bank)),
                    ("calls_unlisted".into(), int(core.calls_dropped)),
                    ("basis".into(), s(&basis)),
                ]),
            );
        }
        if let Some(mut clock) = tl.get("clock").cloned() {
            clock.insert("span_check", crate::timeline_film::span_check(span_f, container));
            tl.insert("clock", clock);
        }
        tl
    }

    #[allow(clippy::too_many_arguments)]
    fn write_sidecar(&self, door: &Door, kept: Option<&str>, detail: &Value, container: Option<&mp4::Film>, timeline: &Value, report: &crate::relay::Report, cause: &str, film_word: &str, film_reason: Option<&str>) -> (Option<String>, Option<String>) {
        if detail.get("write_error").is_some_and(|w| !matches!(w, Value::Null)) {
            return (None, Some("the film itself could not be written".to_string()));
        }
        let shown = |p: &str| lt::shown_path(door, p);
        let partial = detail.get("partial").and_then(Value::as_str).filter(|p| !p.is_empty());
        let mut file_block: Vec<(String, Value)> = Vec::new();
        if let Value::Dict(items) = detail {
            for (k, v) in items {
                if k != "kept" && k != "partial" {
                    file_block.push((k.clone(), v.clone()));
                }
            }
        }
        file_block.push(("kept".into(), kept.map_or(Value::Null, |k| Value::Str(shown(k)))));
        file_block.push(("partial".into(), partial.map_or(Value::Null, |p| Value::Str(shown(p)))));
        let f = |x: Option<f64>| x.map_or(Value::Null, Value::Float);
        let core = self.shared.lock();
        let wall = py_round(self.began.elapsed().as_secs_f64(), 3);
        let payload = Value::dict(vec![
            ("iris_version".into(), s(crate::baseline::PYTHON_IRIS_VERSION)),
            ("source".into(), s("live")),
            ("session".into(), Value::Null),
            ("recorded_at_unix".into(), Value::Float(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64()))),
            ("clock".into(), clock_block()),
            ("timeline".into(), timeline.clone()),
            (
                "take".into(),
                Value::dict(vec![
                    ("ended_by".into(), s(cause)),
                    ("wall_seconds".into(), Value::Float(wall)),
                    ("frame".into(), Value::dict(vec![("width".into(), Value::Int(self.frame.0)), ("height".into(), Value::Int(self.frame.1))])),
                    ("chunked".into(), Value::Bool(true)),
                    ("out".into(), s(&shown(&self.spec.out))),
                    ("named_by".into(), s(if self.spec.defaulted { "default" } else { "caller" })),
                    ("outside_root".into(), Value::Bool(self.spec.outside_root)),
                    ("film_state".into(), s(film_word)),
                    ("film_reason".into(), film_reason.map_or(Value::Null, |r| Value::Str(scrub(door, r)))),
                    ("show_typing".into(), Value::Bool(self.spec.show_typing)),
                    (
                        "shield".into(),
                        Value::dict(vec![
                            ("text".into(), s(SHIELD_TEXT)),
                            ("margin_s".into(), Value::Float(SHIELD_MARGIN_S)),
                            ("rule".into(), s(if shield::PRECISE && self.spec.show_typing { "precise" } else { "coarse" })),
                            ("show_typing".into(), Value::Bool(self.spec.show_typing)),
                            ("text_capable_calls".into(), Value::Int(core.shielded_calls)),
                            ("raised".into(), Value::Int(core.raises)),
                            ("sticky_set".into(), Value::Int(core.sticky_set)),
                            ("sticky_at_end".into(), Value::Bool(core.sticky())),
                            ("gate_sticks".into(), Value::Int(core.gate_sticks)),
                            ("value_sticks".into(), Value::Int(core.value_sticks)),
                            ("released".into(), Value::Int(core.released)),
                            ("rechecks".into(), Value::Int(core.rechecks)),
                            ("rechecks_failed".into(), Value::Int(core.rechecks_failed)),
                        ]),
                    ),
                    ("spool".into(), Value::dict(vec![("chunks".into(), Value::Int(self.spool.parts)), ("lost".into(), Value::Bool(self.spool.lost())), ("cap_skips".into(), Value::Int(0))])),
                    ("viewport_overrides".into(), Value::Int(0)),
                    (
                        "viewport".into(),
                        Value::dict(vec![
                            ("reference".into(), Self::reference_of(&core)),
                            ("spans".into(), Value::List(core.vp_spans.iter().map(span_value).collect())),
                            ("capped".into(), Value::Bool(core.vp_capped)),
                            ("frames_dropped".into(), Value::Int(self.tap.viewport_dropped())),
                            ("rule".into(), s("a frame whose viewport differs from the first frame's is dropped (acked, counted), never stretched into the film's size; the stretch is a `viewport` film gap")),
                        ]),
                    ),
                    (
                        "follow".into(),
                        Value::dict(vec![
                            ("switches".into(), Value::List(core.follows.iter().map(follow_value).collect())),
                            ("capped".into(), Value::Bool(core.follows_capped)),
                            ("stale_dropped".into(), Value::Int(self.tap.stale_dropped())),
                            ("rule".into(), s("a tab switch is FOLLOWED: the screencast restarts on the new page, the compositor, the spool and the clock continue, and the shield is the film's, not the tab's")),
                        ]),
                    ),
                    ("popups_not_filmed".into(), self.browser.upgrade().and_then(|b| self.tap.popups_not_filmed(&b)).map_or(Value::Null, Value::Int)),
                    (
                        "server_busy".into(),
                        Value::dict(vec![("calls".into(), Value::Int(self.busy_calls)), ("host_seconds".into(), Value::Float(py_round(self.busy_host_total(), 3))), ("marks_failed".into(), Value::Int(0))]),
                    ),
                    (
                        "caps".into(),
                        Value::dict(vec![
                            ("wall_s".into(), Value::Float(self.wall_cap_s)),
                            ("wall_ceiling_s".into(), Value::Float(lt::WALL_CAP_S)),
                            ("spool_bytes".into(), Value::Int(i64::try_from(self.spool_cap).unwrap_or(i64::MAX))),
                            ("spool_ceiling_bytes".into(), Value::Int(i64::try_from(lt::SPOOL_CAP_BYTES).unwrap_or(i64::MAX))),
                            ("min_free_bytes".into(), Value::Int(i64::try_from(lt::MIN_FREE_BYTES).unwrap_or(i64::MAX))),
                            ("enforced_in_page".into(), Value::Bool(true)),
                            ("produced_bytes".into(), Value::Int(self.produced)),
                            ("in_page".into(), some_s(self.inpage_cap)),
                            ("in_call".into(), self.tap.capped().map_or(Value::Null, |x| s(x))),
                            ("bound".into(), s("the film stops at the cap, plus one fragment of MediaRecorder's output, whatever the server is doing (the compositor is a page of its own); the TAKE ends at the next boundary, so the caps bound the take at the cap plus the longest call that reads no frames from this take's session")),
                        ]),
                    ),
                    ("dialogs_marked".into(), Value::Int(core.dialogs_marked)),
                    ("deliberately_absent".into(), Value::List(LIVE_ABSENT.iter().map(|x| s(x)).collect())),
                ]),
            ),
            (
                "film".into(),
                Value::dict(vec![
                    ("seconds".into(), detail.get("recorder_span_seconds").cloned().unwrap_or(Value::Null)),
                    ("relay_span_seconds".into(), Value::Float(report.span_seconds)),
                    ("frames_relayed".into(), Value::Int(report.frames)),
                    ("frames_forwarded".into(), write_take::arrived(detail).map_or(Value::Null, Value::Int)),
                    ("frames_pushed".into(), Value::Int(report.pushed)),
                    ("frames_dropped".into(), Value::Int(report.dropped_frames)),
                    ("shielded_frames".into(), Value::Int(report.shielded_frames)),
                    ("why_shielded".into(), s("frames relayed while a call that can type was in flight, and for a second after it, are ACKED and DROPPED, never forwarded; after a credential field was typed into they stay dropped until a new top-frame DOCUMENT arrives in a later call (a #-link, pushState and replaceState never lift it), so a value the page renders in plain text never reached the file")),
                    ("relay_fps_mean_measured".into(), f(report.fps_mean)),
                    ("gap_seconds_p50".into(), f(report.gap_seconds_p50)),
                    ("gap_seconds_max".into(), f(report.gap_seconds_max)),
                    ("dark_stretches_seconds".into(), Value::List(report.dark_stretches.iter().map(|g| Value::Float(*g)).collect())),
                    ("fps_nominal_claimed".into(), Value::Null),
                ]),
            ),
            ("file".into(), Value::dict(file_block)),
            ("container".into(), write_take::container_summary(container)),
            (
                "pointer".into(),
                Value::dict(vec![
                    ("drawn".into(), Value::Bool(true)),
                    ("style".into(), s(CURSOR_STYLE)),
                    ("invented_origin".into(), Value::Bool(false)),
                    ("note".into(), s("the cursor is the SESSION pointer's own positions (a humanized act's glide and every mouse verb's landing), drawn by the compositor; a pointer nothing has moved is not drawn; the camera never asks for humanize or touch")),
                ]),
            ),
        ]);
        let (where_, lost) = match kept {
            Some(k) => (k.to_string(), false),
            None => (self.spec.out.clone(), true),
        };
        let escaped = if kept.is_some() { detail.get("escaped") == Some(&Value::Bool(true)) } else { self.spec.outside_root };
        match write_take::store_sidecar(door, &where_, &payload, escaped, lost) {
            Ok(path) => (Some(path), None),
            Err(why) => (None, Some(why)),
        }
    }
}

/// One viewport span as the sidecar lists it (`Camera.vp_spans`).
fn span_value(sp: &shield::Span) -> Value {
    let whole = |x: f64| if x.fract() == 0.0 && x.abs() < 1e15 { Value::Int(x as i64) } else { Value::Float(x) };
    Value::dict(vec![
        ("width".into(), whole(sp.width)),
        ("height".into(), whole(sp.height)),
        ("reference".into(), Value::List(vec![Value::Float(sp.reference.0), Value::Float(sp.reference.1)])),
        ("window".into(), sp.window.map_or(Value::Null, |(w, h)| Value::List(vec![Value::Int(w), Value::Int(h)]))),
        ("dpr".into(), sp.dpr.map_or(Value::Null, Value::Float)),
        ("frames_dropped".into(), Value::Int(sp.frames_dropped)),
    ])
}

/// One tab switch followed, as the sidecar lists it (`Camera.follows` without its private keys).
fn follow_value(f: &shield::Follow) -> Value {
    Value::dict(vec![
        ("n".into(), int(f.n)),
        ("target".into(), f.target.as_deref().map_or(Value::Null, s)),
        ("at_s".into(), Value::Float(f.at_s)),
        ("first_frame_s".into(), f.first_frame_s.map_or(Value::Null, Value::Float)),
    ])
}

/// `_tag_details`: give a `tab-switch` and a `viewport` gap the small facts its tag points at (the switch's target, the span's size and dpr), so a reader of `film_gaps` does not have to join two
/// lists. A tag that points at nothing is left as it is.
fn tag_details(gap: &mut Value, core: &Core) {
    let Some(Value::Int(n)) = gap.get("n").cloned() else { return };
    let Ok(n) = usize::try_from(n) else { return };
    match gap.get("why").and_then(Value::as_str) {
        Some("viewport") => {
            if let Some(span) = core.vp_spans.get(n) {
                let whole = |x: f64| if x.fract() == 0.0 && x.abs() < 1e15 { Value::Int(x as i64) } else { Value::Float(x) };
                gap.insert("viewport", Value::dict(vec![("width".into(), whole(span.width)), ("height".into(), whole(span.height)), ("dpr".into(), span.dpr.map_or(Value::Null, Value::Float))]));
            }
        }
        Some("tab-switch") => {
            if let Some(f) = core.follows.get(n) {
                gap.insert("switch", Value::dict(vec![("target".into(), f.target.as_deref().map_or(Value::Null, s))]));
            }
        }
        _ => {}
    }
}

fn clock_block() -> Value {
    let one = |basis: &str, origin: &str, fields: &[&str]| {
        Value::dict(vec![("basis".into(), s(basis)), ("origin".into(), s(origin)), ("unit".into(), s("seconds")), ("fields".into(), Value::List(fields.iter().map(|x| s(x)).collect()))])
    };
    Value::dict(vec![
        ("film_time".into(), one("compositor", "MediaRecorder.start() in the compositor document (__iris.t0)", &["timeline.film.seconds", "film.seconds", "file.recorder_span_seconds"])),
        ("host_monotonic".into(), one("iris's own time.monotonic()", "arbitrary (only differences mean anything)", &["film.relay_span_seconds", "film.gap_seconds_max", "take.wall_seconds"])),
        ("wall".into(), one("the wall clock", "1970-01-01T00:00:00Z", &["recorded_at_unix"])),
    ])
}

/// How long a stopping take waits for the frame of a shield that has just come down, and how long it then holds the film on it.
pub(crate) const LIFT_PATIENCE: Duration = Duration::from_secs(2);
pub(crate) const LIFT_HOLD: Duration = Duration::from_secs(1);

/// The shield's own timer: the margin after a call, the lift by a fresh document and nothing else, checked every 20 ms for as long as the camera lives (it holds only a `Weak` of the shield's core).
pub(crate) fn spawn_timer(shared: std::sync::Weak<Shared>, stop: Arc<AtomicBool>) -> Option<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("iris-shield".to_string())
        .spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(20));
                let Some(sh) = shared.upgrade() else { break };
                let _ = sh.guarded(|c, env| c.tick_shield(env));
            }
        })
        .ok()
}

impl Camera for LiveCamera {
    fn status_block(&self) -> Value {
        self.status()
    }

    fn call_begin(&mut self, name: &str, args: &Value) -> bool {
        if self.status != "recording" {
            return false;
        }
        self.tap.set_in_call(true);
        // what this call types is unread until a read that holds the session's state (a name is not written while that is so)
        self.typed.call_opens();
        // a bookkeeping failure counts the call as one the shield covered: the shield is up (`guarded` raised it) and nothing is dropped from the take
        self.shared.guarded(|c, env| c.call_begin(env, name, args)).unwrap_or(true)
    }

    fn call_end(&mut self, row: &CallRow, result: Option<&Value>, steps: &[Step]) {
        self.tap.set_in_call(false);
        if self.status != "recording" {
            return;
        }
        // THE SESSION'S TYPED CREDENTIALS, read while the server surely still holds them: the call has just run, and its handle is in the table until a close takes it out. The finish may come
        // after the state was pruned (M-1), and a name is swept with what was read here as well as with what the finish finds
        self.read_typed();
        // the WORDS of the steps this call logged (n, verb, state, ref, locator role and name, sensitive) and nothing else: a step's `value` and every other key stay in the ledger
        // `steps` is ALREADY the call's own slice (`Registry::end_call` cuts `steps_before..steps_after` out of the session's ledger): slicing it again by the ledger's absolute indices left every call after
        // the first with no step, so no live row, no target and no stamp-joined step reached the timeline
        let _ = row;
        let words: Vec<CallStep> = steps
            .iter()
            .map(|st| {
                let field = |k: &str| st.fields.iter().find(|(key, _)| key == k).map(|(_, v)| v);
                let locator = field("locator");
                CallStep {
                    n: i64::try_from(st.n).unwrap_or(i64::MAX),
                    action: st.action.clone(),
                    state: field("state").and_then(Value::as_str).and_then(|v| word(v, 64)),
                    reference: field("ref").and_then(Value::as_str).map(str::to_string),
                    role: locator.and_then(|l| l.get("role")).and_then(Value::as_str).map(str::to_string),
                    name: locator.and_then(|l| l.get("name")).and_then(Value::as_str).map(str::to_string),
                    sensitive: field("sensitive").is_some_and(crate::act::truthy),
                }
            })
            .collect();
        let _ = self.shared.guarded(|c, env| c.call_end(env, row.shield, result, words));
    }

    fn busy_begin(&mut self, _name: &str) {
        if self.status != "recording" {
            return;
        }
        self.busy_calls += 1;
        self.shared.lock().other_call(true);
        if self.busy_depth == 0 {
            self.busy_t0 = Some(Instant::now());
        }
        self.busy_depth += 1;
    }

    fn busy_end(&mut self) {
        if self.busy_depth == 0 {
            return;
        }
        self.shared.lock().other_call(false);
        self.busy_depth -= 1;
        if self.busy_depth == 0 {
            if let Some(t0) = self.busy_t0.take() {
                self.busy_host_s += t0.elapsed().as_secs_f64();
            }
        }
    }

    fn tick(&mut self) {
        if self.status != "recording" {
            return;
        }
        let _ = self.shared.guarded(|c, env| c.tick(env));
        // the spool's own cap: a frame read after it is a cap met inside a call (the take ends at the boundary)
        if u64::try_from(self.produced.max(self.spool.written)).unwrap_or(0) >= self.spool_cap {
            self.tap.set_spool_hit();
        }
        let Some(b) = self.browser.upgrade() else { return };
        let comp = Scratch::view(&b, &self.target_id, &self.session, COMPOSITOR_TIMEOUT_S);
        let door_env = Self::door_env();
        let door = Door::new(&door_env);
        let began = self.began;
        let mut now = move || began.elapsed().as_secs_f64();
        let deadline = now() + 2.0;
        self.spool.service(&door, &comp, &mut now, deadline);
    }

    fn next_due(&self) -> Option<f64> {
        (self.status == "recording").then_some(crate::spool::SPOOL_EVERY_SECONDS)
    }

    fn cap_reached(&mut self, spool_cap: u64, min_free: u64) -> Option<(String, String)> {
        if self.status != "recording" {
            return None;
        }
        let made = self.produced.max(self.spool.written);
        if self.inpage_cap == Some("wall-cap") {
            return Some(("wall-cap".to_string(), wall_cap_words(self.wall_cap_s)));
        }
        if self.inpage_cap == Some("spool-cap") || u64::try_from(made).unwrap_or(0) >= spool_cap {
            return Some(("spool-cap".to_string(), spool_cap_words(spool_cap, made)));
        }
        let due = self.disk_at.is_none_or(|t| t.elapsed().as_secs_f64() >= DISK_CHECK_S);
        if due {
            self.disk_at = Some(Instant::now());
            let dir = std::path::Path::new(&self.spec.out).parent().map(std::path::Path::to_path_buf).unwrap_or_default();
            if let Some(free) = free_bytes(&dir) {
                if free < min_free {
                    return Some(("disk-low".to_string(), format!("The disk under the film has {free} bytes free, under the {min_free} the take keeps, so it ENDED here and its film was finished as far as it had gone (the state above says what that film is)")));
                }
            }
        }
        None
    }

    fn inpage_cap(&self) -> Option<&'static str> {
        self.inpage_cap
    }

    fn pointer_watchers(&self) -> Option<PointerWatchers> {
        if self.status != "recording" {
            return None;
        }
        let (a, b) = (Arc::clone(&self.shared), Arc::clone(&self.shared));
        Some(PointerWatchers {
            cursor: Arc::new(move |p| {
                let _ = a.guarded(|c, env| c.on_pointer(env, p));
            }),
            landing: Arc::new(move |p| {
                let _ = b.guarded(|c, env| c.on_landing(env, p));
            }),
        })
    }

    fn before_stop(&mut self) {
        if self.status == "recording" {
            self.relay.finish_lift(LIFT_PATIENCE, LIFT_HOLD);
        }
    }

    fn finish(&mut self, cause: &str) -> FilmResult {
        if let Some(done) = &self.finished {
            return done.clone();
        }
        // no observer touches the shield or the sidecar's lists from here on
        self.unwatch();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.finish_inner(cause))).unwrap_or_else(|_| {
            self.account(lt::FAILED, false, "the camera failed while finishing the film (panic); nothing is claimed", Value::Null, Value::Null)
        });
        self.status = "finished";
        self.finished = Some(result.clone());
        result
    }

    fn abandon(&mut self) {
        if matches!(self.status, "finished" | "abandoned") {
            return;
        }
        self.status = "abandoned";
        self.unwatch();
        let door_env = Self::door_env();
        let door = Door::new(&door_env);
        let kept = self.spool.keep_prefix(&door);
        self.spool.discard();
        if let Some(b) = self.browser.upgrade() {
            self.relay.stop(&b);
            Scratch::view(&b, &self.target_id, &self.session, COMPOSITOR_TIMEOUT_S).close();
        }
        if let Some(k) = kept {
            eprintln!("iris mcp: live take was abandoned (its session is gone); the {} chunk(s) already on disk are kept as a PARTIAL prefix at {}, not a finished film", self.spool.parts, lt::shown_path(&door, &k));
        }
    }
}

impl Drop for LiveCamera {
    /// A camera dropped without a finish (a start that lost the race for the server, a take whose session is gone) leaves nothing open: the compositor's target is closed and the relay ends.
    fn drop(&mut self) {
        if !matches!(self.status, "finished" | "abandoned") {
            self.abandon();
        }
    }
}

/// `live_take.WALL_CAP_WORDS % wall_cap()` (`%g`: a whole number prints without a point).
#[must_use]
pub fn wall_cap_words(wall_cap_s: f64) -> String {
    let shown = if wall_cap_s.fract() == 0.0 && wall_cap_s.abs() < 1e15 { format!("{}", wall_cap_s as i64) } else { format!("{wall_cap_s}") };
    format!("The take reached its wall cap of {shown} s, so it ENDED here and its film was finished as far as it had gone (the state above says what that film is). Start a new take to go on")
}

/// `Camera._spool_note`: the sentence a take that LOST its spool owes. Its film is whole at the end if the stop succeeds, but a kill in the stretch after the loss would have left only the
/// prefix, and an EOF or a signal end has to pull it all at once. Empty for a spool that did not give up.
#[must_use]
pub fn spool_note(spool: &Spool) -> String {
    if !spool.lost() {
        return String::new();
    }
    format!(
        "; the spool was lost after chunk {} ({} pulls in a row failed), so everything after it stayed in the compositor until the end: a kill in that stretch would have left only the prefix",
        spool.parts,
        crate::spool::SPOOL_STRIKES
    )
}

/// `live_take.SPOOL_CAP_WORDS % (cap, made)`.
#[must_use]
pub fn spool_cap_words(cap: u64, made: i64) -> String {
    format!("The take's film reached its spool cap of {cap} bytes ({made} made; the compositor stops the film at the cap, and a fragment is the unit, so it can run over by one), so it ENDED here and its film was finished as far as it had gone (the state above says what that film is). Start a new take to go on")
}

/// Free bytes on the filesystem under `dir`, or `None` when it cannot be asked (a filesystem that cannot be asked is no cap).
fn free_bytes(dir: &std::path::Path) -> Option<u64> {
    let mut probe = dir.to_path_buf();
    while !probe.as_os_str().is_empty() && !probe.exists() {
        probe = probe.parent()?.to_path_buf();
    }
    if probe.as_os_str().is_empty() {
        probe = std::path::PathBuf::from(".");
    }
    let c = std::ffi::CString::new(probe.to_string_lossy().as_bytes()).ok()?;
    // SAFETY: zeroed `statvfs` and a NUL-terminated path, both live across the call.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &raw mut st) } != 0 {
        return None;
    }
    Some(u64::from(st.f_bavail).saturating_mul(u64::from(st.f_frsize)))
}

/// What a start builds: the pump and the camera over one session's browser and page, or the camera's failure in fixed words.
pub struct Built {
    pub pump: Box<LivePump>,
    pub camera: Option<LiveCamera>,
    pub camera_failed: Option<String>,
}

impl Built {
    /// A take with a pump and NO camera (the frames are counted and dropped; nothing is filmed or written).
    #[must_use]
    pub fn logging(b: &Arc<Browser>, page_session: &str) -> Built {
        let tap = Arc::new(TapShared::default());
        let pump = if page_session.is_empty() { LivePump::not_started(tap, "the pump could not start (no page session): the take LOGS calls but receives no frames") } else { LivePump::start(b, tap, page_session, None) };
        Built { pump: Box::new(pump), camera: None, camera_failed: None }
    }
}

/// Build the take's pump and camera over a live browser and its page's session (`LiveTake.pump_start` and `_camera_prepare`). Never fails the take: a camera that cannot start leaves a take that
/// LOGS and says why in words that never include the page or a path.
#[must_use]
pub fn build(b: &Arc<Browser>, page_session: &str, spec: CameraSpec) -> Built {
    let tap = Arc::new(TapShared::default());
    tap.set_page_session(page_session);
    if page_session.is_empty() {
        return Built { pump: Box::new(LivePump::not_started(tap, "the pump could not start (no page session): the take LOGS calls but receives no frames")), camera: None, camera_failed: None };
    }
    match LiveCamera::prepare(b, Arc::clone(&tap), spec) {
        Ok(camera) => {
            let relay = camera.relay();
            let pump = LivePump::start(b, tap, page_session, Some(relay));
            Built { pump: Box::new(pump), camera: Some(camera), camera_failed: None }
        }
        Err(why) => {
            let pump = LivePump::start(b, tap, page_session, None);
            Built { pump: Box::new(pump), camera: None, camera_failed: Some(crate::live_registry::camera_failed_words(&why)) }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dict(pairs: Vec<(&str, Value)>) -> Value {
        Value::dict(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
    }

    fn held(values: &[&str]) -> TypedRead {
        TypedRead::Held(values.iter().map(|v| (*v).to_string()).collect())
    }

    /// M-1: the camera's copy of what the session typed is what a name is swept with once the server's state is gone.
    #[test]
    fn what_the_camera_read_as_a_call_ended_still_sweeps_a_name_when_the_state_has_gone() {
        let mut hold = TypedHold::default();
        hold.call_opens();
        hold.read(held(&["hunter2-canary"]));
        // the reaper's prune lands: the finish finds nothing, and no call is running
        hold.read(TypedRead::Absent);
        let sweep = hold.sweep().expect("every call ended, so the sweep is whole");
        assert_eq!(sweep, ["hunter2-canary".to_string()]);
        assert_eq!(scrub_name(Some(sweep), Some("Sign in as hunter2-canary")).as_deref(), Some("Sign in as [redacted]"));
        // a name with no credential in it is the page's name, escaped and bounded
        assert_eq!(scrub_name(Some(sweep), Some("Sign in")).as_deref(), Some("Sign in"));
    }

    /// Fail closed: a credential that may be missing from the sweep means no name at all, never a name written unswept.
    #[test]
    fn a_name_is_withheld_when_a_call_began_that_no_read_that_held_the_state_has_followed() {
        // a state that never was, with a call begun and ended: nothing could have been typed
        let mut never = TypedHold::default();
        never.call_opens();
        never.read(TypedRead::Absent);
        assert_eq!(never.sweep(), Some(&[][..]));
        assert_eq!(scrub_name(never.sweep(), Some("Sign in")).as_deref(), Some("Sign in"));
        // a state that went (it was held once), with a call open: what it typed is in no read
        let mut gone = TypedHold::default();
        gone.read(held(&["a-canary"]));
        gone.call_opens();
        gone.read(TypedRead::Absent);
        assert_eq!(gone.sweep(), None);
        assert_eq!(scrub_name(gone.sweep(), Some("Sign in as a-canary")), None, "no name is carried");
        // a state in use by a call (`Busy`) is not read, so the call's typing is not known either
        let mut busy = TypedHold::default();
        busy.call_opens();
        busy.read(TypedRead::Busy);
        assert_eq!(busy.sweep(), None);
        // and a later read that holds the state closes the gap: it carries everything typed so far
        busy.read(held(&["b-canary"]));
        assert_eq!(busy.sweep(), Some(&["b-canary".to_string()][..]));
        // a camera with no way to ask carries no name (I-5), as ever
        assert_eq!(scrub_name(None, Some("Sign in")), None);
    }

    /// review round 1, unverified 1: a read that found the state IN USE (`Busy`) found that it exists, so a later `Absent` is a state that went and not one that never was. Treating it as
    /// "never existed" cleared the gap and swept a name with a list that lacked whatever the busy stretch typed.
    #[test]
    fn a_busy_read_proves_the_state_exists_so_a_later_absent_is_a_state_that_went() {
        let mut hold = TypedHold::default();
        hold.call_opens();
        hold.read(TypedRead::Busy);
        hold.read(TypedRead::Absent);
        assert_eq!(hold.sweep(), None, "what the busy call typed is in no read, and the state is gone: no name is carried");
        assert_eq!(scrub_name(hold.sweep(), Some("Sign in")), None);
        // and a read that holds the state afterwards closes the gap, as before
        hold.read(held(&["c-canary"]));
        assert_eq!(hold.sweep(), Some(&["c-canary".to_string()][..]));
    }

    #[test]
    fn the_camera_keeps_each_credential_once_and_never_an_empty_one() {
        let mut hold = TypedHold::default();
        hold.read(held(&["x-canary", "", "x-canary"]));
        hold.read(held(&["x-canary", "y-canary"]));
        assert_eq!(hold.values, ["x-canary".to_string(), "y-canary".to_string()]);
    }

    #[test]
    fn the_shield_covers_every_call_that_can_type_and_fails_closed_when_it_cannot_tell() {
        let act = |verb: Value| dict(vec![("verb", verb)]);
        assert!(!text_capable("iris_act", &act(Value::Str("click".into()))));
        assert!(text_capable("iris_act", &act(Value::Str("type".into()))));
        assert!(text_capable("iris_act", &act(Value::Str("dialog".into()))), "the dialog verb's `text` answers a prompt");
        assert!(text_capable("iris_act", &act(Value::Null)), "no verb: cannot tell, so shielded");
        assert!(text_capable("iris_act", &Value::Str("not a dict".into())));
        assert!(text_capable("iris_act", &dict(vec![("verb", Value::Str("click".into())), ("text", Value::Str("x".into()))])), "a prompt's text is typed");
        let batch = dict(vec![("steps", Value::List(vec![act(Value::Str("click".into())), act(Value::Str("press".into()))]))]);
        assert!(text_capable("iris_act", &batch), "one typing step shields the batch");
        assert!(!text_capable("iris_flow", &dict(vec![("action", Value::Str("save".into()))])));
        assert!(text_capable("iris_flow", &dict(vec![("action", Value::Str("run".into()))])));
        for quiet in ["iris_pause", "iris_observe", "iris_wait", "iris_tabs", "iris_close", "iris_record_stop"] {
            assert!(!text_capable(quiet, &Value::Null), "{quiet}");
        }
        assert!(text_capable("iris_a_tool_a_later_build_adds", &Value::Null), "an unknown tool is shielded");
    }

    #[test]
    fn idle_gaps_are_the_complement_of_the_call_spans_and_never_guess_beside_an_unbanked_stamp() {
        let spans = [(Some(0.3), Some(1.0)), (Some(2.0), Some(2.5))];
        let (gaps, capped) = idle_gaps(&spans, Some(3.0));
        assert_eq!(gaps, vec![(0.0, 0.3), (1.0, 2.0), (2.5, 3.0)]);
        assert!(!capped);
        // a stretch under the floor is inside the stamps' jitter
        assert!(idle_gaps(&[(Some(0.05), Some(0.9))], Some(0.95)).0.is_empty());
        // a call whose start was not banked: the stretch before it is UNKNOWN, so no gap is listed there
        assert_eq!(idle_gaps(&[(None, Some(1.0)), (Some(2.0), Some(2.5))], Some(3.0)).0, vec![(1.0, 2.0), (2.5, 3.0)]);
        // a call with no end (the film ended inside it) ends the list
        assert_eq!(idle_gaps(&[(Some(1.0), None)], Some(3.0)).0, vec![(0.0, 1.0)]);
        assert!(idle_gaps(&spans, None).0.is_empty());
    }

    #[test]
    fn an_empty_gap_list_sums_to_the_integer_zero_as_the_frozen_answer_does() {
        assert_eq!(gap_seconds(&[]), Value::Int(0));
        let g = gap_value(1.0, 1.5, "idle");
        assert_eq!(gap_seconds(&[&g]), Value::Float(0.5));
    }

    #[test]
    fn the_finish_bound_is_the_frozen_table() {
        assert_eq!(finish_bound("stop"), 20.0);
        assert_eq!(finish_bound("close"), 20.0);
        assert_eq!(finish_bound("reap"), 5.0);
        assert_eq!(finish_bound("page-gone"), 10.0);
        assert_eq!(finish_bound("eof"), 1.5, "an end nobody waits on stays short");
    }

    #[test]
    fn the_cap_sentences_are_the_frozen_words() {
        assert_eq!(wall_cap_words(1800.0), "The take reached its wall cap of 1800 s, so it ENDED here and its film was finished as far as it had gone (the state above says what that film is). Start a new take to go on");
        assert!(wall_cap_words(0.5).contains("wall cap of 0.5 s"));
        assert!(spool_cap_words(3000, 3500).starts_with("The take's film reached its spool cap of 3000 bytes (3500 made;"));
    }

    #[test]
    fn the_live_banks_are_filled_the_way_the_frozen_template_fills_them() {
        let js = live_js();
        assert!(js.contains("if (now - since < 250)") && js.contains("L.busy.length >= 256"), "{js}");
        assert!(!js.contains("%("), "no hole is left unfilled");
        assert_eq!(even(1281, 16, 7680), 1280);
        assert_eq!(even(5, 16, 7680), 16);
    }
}
