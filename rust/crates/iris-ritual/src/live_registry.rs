//! The live take's REGISTRY: one take per server and one per session, its log of calls, the finished logs kept for the next stop, and the answer a take gives
//! (`iris/live_take.py`: `_TAKE`, `_FINISHED`, `LiveTake.block`, `start`, `stop`, `end_for`, `_end_early`, `begin_call`, `end_call`; P8-46 stage 2).
//!
//! WHAT IS HERE AND WHAT IS NOT. This module is the lifecycle and the LOG, with the pump and the camera behind two traits ([`Pump`], [`Camera`]) so the registry, the refusals and
//! the answer are judged with hand-written fakes against the frozen answers. The real pump (a frame tap per page session) and the real camera (over `relay`, `Spool` and `write_take`)
//! implement them in the stages that follow; until one is handed to [`Registry::start`] a take is a LOG that films nothing, which the frozen module also is (`camera_failed`).
//!
//! D-17 (the owner, 2026-12-09): the frozen answer describes a single-threaded server that reads frames only between calls. The Rust server reads them on a thread, so a [`Pump`] reports
//! what it MEASURES in the FIXED shape: every key and name is kept, no deferral queue exists (nothing deferred, replayed or capped, `frozen_s` 0.0), and a [`Camera`]'s `server_busy`
//! counts the calls on other sessions that ran during the take and their real seconds. This module never fills such a field in itself: it asks the pump and the camera.
//!
//! WHAT IT KEEPS FROM THE FROZEN MODULE: the take is bound to the SESSION it recorded (the session's `token`, never the id string: a recycled id under a new handle is not the session
//! that was recorded); a take never has a verdict (`verdict` is null on every path); a finished log is handed ONCE, to the next stop or close of that session; a take whose log cannot
//! be built is `unverified:live-take-lost` and never "nobody was recording" (null).

use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use iris_state::outpath::Door;
use iris_verdict::{text, Value};

use crate::live_take as lt;
use crate::sessions::Step;

/// Memory and answer bounds: a drive past `MAX_CALLS` keeps counting (`calls_total`) but stops listing, and an answer lists at most `ROWS_MAX` of each so the MCP guard never turns it
/// into a preview that drops the state.
pub const MAX_CALLS: usize = 2000;
pub const ROWS_MAX: usize = 60;
/// The most raw bytes the frozen deferral queue held before it froze the frames. The Rust pump has no queue, but the key and the number stay in the answer (D-17: every key kept).
pub const DEFER_CAP_BYTES: u64 = 4 << 20;
/// How long a stop waits for Chrome's answer to `Page.stopScreencast` (explicit stop, and on a close).
pub const STOP_WAIT_STOP: Duration = Duration::from_millis(400);
pub const STOP_WAIT_END: Duration = Duration::from_millis(250);
/// The most finished logs a server keeps for sessions that have not been handed theirs.
pub const FINISHED_MAX: usize = 8;

/// What every ending says about the product, after the camera's own account.
pub const ENDING_NOTE: &str = "This is a LOG of calls and steps and, when a camera ran, the account of its film; it is not a verdict, and a recording is never evidence";

/// The tab-follow and cap sentences (`live_take.FOLLOW_FAILED` and the rest), used by the stages that end a take by itself.
pub const FOLLOW_FAILED: &str = "The session switched to another tab and the take could not follow it ({}), so the take ENDED here: the film so far is finished and kept. Start a new take on the new tab";
pub const PAGE_GONE: &str = "The session has no page to drive now, so the take ENDED here: the film so far is finished and kept";

/// The take's frame pump, as the registry sees it. A real one owns the screencast of the session's page; the registry only starts it (the caller built it), stops it, and reads its report.
pub trait Pump: Send {
    /// Stop the screencast, waiting at most `wait` for Chrome's answer, and settle the report's `status`. Idempotent; never fails the caller (a stop that fails says so in the report).
    fn stop(&mut self, wait: Duration);
    /// The pump's account in the frozen shape (`FrameTap.report` plus `popups_opened` and `popups_not_filmed`), carrying the TRUE values of D-17: `frames`, `follow`, `deferral`
    /// (`cap_bytes` is the one given), `stop_sent`, `stop_confirmed`, `viewport_overrides`, `not_filmed`. Its `status` is never `starting` or `running` once stopped.
    fn report(&self, cap_bytes: u64) -> Value;
    /// The frames this pump relayed between calls (`pump.frames.between_calls`): what the answer's `frames_between_calls` repeats.
    fn frames_between_calls(&self) -> Option<i64>;
    /// The pump no longer hands frames to the camera's relay (the camera is about to finish the film).
    fn detach_relay(&mut self);
    /// Why the pump could not follow a tab switch (`tap.follow_failed`): the take then ENDS, named.
    fn follow_failed(&self) -> Option<String> {
        None
    }
    /// The cap a reader met INSIDE a call (`tap.capped`): the take ENDS at the next boundary.
    fn capped(&self) -> Option<&'static str> {
        None
    }
}

/// How the camera finished: what `Camera.finish(cause)` returns (the frozen dict). `state` is `recorded`, `unverified:live-take-partial` or `unverified:live-take-failed`.
#[derive(Clone, Debug)]
pub struct FilmResult {
    pub state: String,
    pub reason: String,
    pub filmed: bool,
    pub film: Value,
    pub sidecar: Value,
    pub camera: Value,
}

impl FilmResult {
    /// The answer of a camera that failed while finishing: `filmed` false, no film, a fixed reason that names the failure's kind and nothing the camera held.
    #[must_use]
    pub fn failed_while_finishing(kind: &str) -> FilmResult {
        FilmResult {
            state: lt::FAILED.to_string(),
            reason: format!("the camera failed while finishing the film ({}); nothing is claimed", word(Some(kind)).unwrap_or_default()),
            filmed: false,
            film: Value::Null,
            sidecar: Value::Null,
            camera: Value::Null,
        }
    }
}

/// One call row, as the log lists it and the camera reads it.
#[derive(Clone, Debug, PartialEq)]
pub struct CallRow {
    pub tool: String,
    pub start: f64,
    pub end: Option<f64>,
    pub steps_before: usize,
    pub steps_after: usize,
    /// The camera raised the shield BEFORE this call was dispatched (`row["shield"] = True`).
    pub shield: bool,
}

/// What a camera gives the session's pointer (`pointer.watch = self._on_pointer`): the cursor, told every point the hand is at, and the landing, told only where it arrives (a click's ripple).
#[derive(Clone)]
pub struct PointerWatchers {
    pub cursor: std::sync::Arc<dyn Fn((f64, f64)) + Send + Sync>,
    pub landing: std::sync::Arc<dyn Fn((f64, f64)) + Send + Sync>,
}

/// The take's film-maker (`live_film.Camera`, duck typed in the frozen module). Every method must be cheap and never panic into a call: the registry runs them under its one lock.
pub trait Camera: Send {
    /// How the camera is running, in the frozen `camera` block shape (`status_block`), for a take that has not finished.
    fn status_block(&self) -> Value;
    /// The shield goes up BEFORE a call that can type is dispatched, for the call's own arguments (read, never kept). True when it went up.
    fn call_begin(&mut self, name: &str, args: &Value) -> bool;
    /// The call's result is read once: did it type into a credential field, did the page navigate.
    fn call_end(&mut self, row: &CallRow, result: Option<&Value>, steps: &[Step]);
    /// A call on ANOTHER session ran during the take (D-17: counted with its real seconds; no film gap is marked).
    fn busy_begin(&mut self, name: &str);
    fn busy_end(&mut self);
    /// The camera's timers (the shield's lowering after its margin, the spool): a still page sends no frame to wake anything.
    fn tick(&mut self);
    /// Seconds until the camera's next timer.
    fn next_due(&self) -> Option<f64>;
    /// The cap the camera reached, with its words (`spool-cap`, `disk-low`), or `None`.
    fn cap_reached(&mut self, spool_cap: u64, min_free: u64) -> Option<(String, String)>;
    /// A cap the compositor met INSIDE a call (`wall-cap` or `spool-cap`).
    fn inpage_cap(&self) -> Option<&'static str>;
    /// The watchers the session's pointer is given while this camera records (`None`: it draws nothing).
    fn pointer_watchers(&self) -> Option<PointerWatchers> {
        None
    }
    /// Called while the screencast still runs, before it is stopped: a shield that has just come down gets its frame of the page.
    fn before_stop(&mut self) {}
    /// Finish the film inside the bound `cause` allows. Never panics; the registry calls it at most once.
    fn finish(&mut self, cause: &str) -> FilmResult;
    /// Drop the camera without a film (a take whose session is gone). Quiet.
    fn abandon(&mut self);
}

/// A state or verb word, escaped and bounded (`live_take._word`).
#[must_use]
pub fn word(value: Option<&str>) -> Option<String> {
    value.map(|v| text::printable(v, Some(64)).into_string())
}

/// `round(x, 3)`.
fn round3(x: f64) -> f64 {
    (x * 1000.0).round() / 1000.0
}

/// The sentence a camera that could not start leaves (`live_take._camera_prepare`): fixed words, never the page's or a path.
#[must_use]
pub fn camera_failed_words(why: &str) -> String {
    format!("the camera could not start ({}), so this take LOGS calls and films nothing", word(Some(why)).unwrap_or_default())
}

/// What the caller hands [`Registry::start`], all of it built and judged already (the switch, the arguments, the session, the out path).
pub struct StartSpec {
    pub sid: String,
    /// The session's token: the object the take is bound to.
    pub token: u64,
    /// The path the film will be written to, as the out door resolved it, or `None`.
    pub out: Option<String>,
    pub outside_root: bool,
    /// `len(sess.steps)` now.
    pub started_at_step: usize,
    pub pump: Option<Box<dyn Pump>>,
    pub camera: Option<Box<dyn Camera>>,
    /// Why a camera that was asked for could not start (already worded by [`camera_failed_words`]).
    pub camera_failed: Option<String>,
}

struct Take {
    serial: u64,
    sid: String,
    token: u64,
    out: Option<String>,
    outside_root: bool,
    started_at_step: usize,
    t0: Instant,
    calls: Vec<CallRow>,
    calls_total: usize,
    live: bool,
    pump: Option<Box<dyn Pump>>,
    camera: Option<Box<dyn Camera>>,
    camera_failed: Option<String>,
    film_result: Option<FilmResult>,
    /// Calls of the take's own session between their begin and their end: a cap or a failed follow ends the take at the BOUNDARY, never inside one (the frozen server's one thread could not).
    inflight: usize,
}

impl Take {
    /// `LiveTake.pump_stop`.
    fn pump_stop(&mut self, wait: Duration) {
        if let Some(p) = self.pump.as_mut() {
            p.stop(wait);
        }
    }

    /// `LiveTake.wrap_up`: THE ONE END of a take: stop the screencast (waiting at most `wait`), then let the camera finish the film. Idempotent.
    fn wrap_up(&mut self, cause: &str, wait: Duration) {
        // only a stop that has time to wait: a blocked page or a signal asks for no frame
        if let Some(cam) = self.camera.as_mut().filter(|_| !wait.is_zero() && self.film_result.is_none()) {
            cam.before_stop();
        }
        self.pump_stop(wait);
        let cam = self.camera.take();
        if let (Some(mut cam), None) = (cam, &self.film_result) {
            if let Some(p) = self.pump.as_mut() {
                p.detach_relay();
            }
            self.film_result = Some(if crate::seam::forced_is("live_take.finish=camera-fails") {
                // the frozen forced case renames the camera's finish call to one it does not have (an `AttributeError`)
                FilmResult::failed_while_finishing("AttributeError")
            } else {
                cam.finish(cause)
            });
        }
    }

    /// `LiveTake.block`: the take as a result dict: its steps since the start, and each call's span.
    fn block(&self, door: &Door, steps: &[Step], state: &str, ended_by: Option<&str>, reason: Option<&str>) -> Value {
        let mut state = state.to_string();
        let mut reason = reason.map(str::to_string);
        let rows: Vec<Value> = steps
            .iter()
            .skip(self.started_at_step)
            .map(|st| {
                let state_word = st.fields.iter().find(|(k, _)| k == "state").and_then(|(_, v)| v.as_str());
                Value::Dict(vec![
                    ("n".into(), Value::Int(i64::try_from(st.n).unwrap_or(i64::MAX))),
                    ("action".into(), word(Some(&st.action)).map_or(Value::Null, Value::Str)),
                    ("state".into(), word(state_word).map_or(Value::Null, Value::Str)),
                ])
            })
            .collect();
        let steps_total = rows.len();
        let calls: Vec<Value> = self
            .calls
            .iter()
            .enumerate()
            .map(|(i, c)| {
                let range = if c.steps_after > c.steps_before { Value::List(vec![Value::Int(i64::try_from(c.steps_before + 1).unwrap_or(i64::MAX)), Value::Int(i64::try_from(c.steps_after).unwrap_or(i64::MAX))]) } else { Value::Null };
                Value::Dict(vec![
                    ("call".into(), Value::Int(i64::try_from(i + 1).unwrap_or(i64::MAX))),
                    ("tool".into(), Value::Str(c.tool.clone())),
                    ("start".into(), Value::Float(c.start)),
                    ("end".into(), c.end.map_or(Value::Null, Value::Float)),
                    ("step_range".into(), range),
                ])
            })
            .collect();
        let pump = self.pump.as_ref().map(|p| p.report(DEFER_CAP_BYTES));
        let mut extra: Vec<(&str, Value)> = Vec::new();
        if let Some(fr) = &self.film_result {
            // the camera's account decides the state and `filmed`: a take is `recorded` / `filmed` only when a decodable film was written, and the caller's wording is kept after the camera's
            state = fr.state.clone();
            reason = Some(match reason {
                Some(r) if !r.is_empty() => format!("{}. {r}", fr.reason),
                _ => fr.reason.clone(),
            });
            extra.push(("filmed", Value::Bool(fr.filmed)));
            extra.push(("film", fr.film.clone()));
            extra.push(("sidecar", fr.sidecar.clone()));
            extra.push(("camera", fr.camera.clone()));
        } else if let Some(failed) = &self.camera_failed {
            reason = Some(match reason {
                Some(r) if !r.is_empty() => format!("{failed}. {r}"),
                _ => failed.clone(),
            });
            extra.push(("camera", Value::Dict(vec![("status".into(), Value::Str("not-started".into())), ("reason".into(), Value::Str(failed.clone()))])));
        } else if let Some(cam) = &self.camera {
            extra.push(("camera", cam.status_block()));
        }
        let truncated = steps_total > ROWS_MAX || self.calls_total > ROWS_MAX;
        let mut out = lt::result(&state, Some(&self.sid), reason.as_deref());
        out.insert("ended_by", ended_by.map_or(Value::Null, |e| Value::Str(e.to_string())));
        out.insert("out", self.out.as_ref().map_or(Value::Null, |o| Value::Str(lt::shown_path(door, o))));
        out.insert("outside_root", Value::Bool(self.outside_root));
        out.insert("started_at_step", Value::Int(i64::try_from(self.started_at_step).unwrap_or(i64::MAX)));
        out.insert("seconds", Value::Float(round3(self.t0.elapsed().as_secs_f64())));
        out.insert("steps", Value::List(rows.into_iter().take(ROWS_MAX).collect()));
        out.insert("steps_total", Value::Int(i64::try_from(steps_total).unwrap_or(i64::MAX)));
        out.insert("calls", Value::List(calls.into_iter().take(ROWS_MAX).collect()));
        out.insert("calls_total", Value::Int(i64::try_from(self.calls_total).unwrap_or(i64::MAX)));
        out.insert("truncated", Value::Bool(truncated));
        out.insert("frames_between_calls", self.pump.as_ref().and_then(|p| p.frames_between_calls()).map_or(Value::Null, Value::Int));
        out.insert("pump", pump.unwrap_or(Value::Null));
        for (k, v) in extra {
            out.insert(k, v);
        }
        iris_verdict::arms::stamp(&mut out);
        out
    }
}

/// `(session, token)`: the take a finished log waits for.
type Owner = (String, u64);

#[derive(Default)]
struct Inner {
    take: Option<Take>,
    finished: Vec<(Owner, Value)>,
    serial: u64,
}

/// What `begin_call` hands back for `end_call`.
pub struct CallHandle {
    serial: u64,
    /// A call on another session or a session-less tool: only the camera's busy hook is told.
    other: bool,
    row: CallRow,
    index: Option<usize>,
}

/// A noted call, closed on EVERY exit (`mcp_server._call` ends it in a `finally`): [`CallScope::finish`] is the ordinary end, with the tool's answer, and a call that unwinds (the server
/// catches a panic in a verb and answers -32603) is ended by the drop with no answer, so the take's `inflight` goes back to 0 and the caps (`service`, the boundary check) can end it
/// again. The drop never panics: it runs while another panic unwinds, where a second one aborts the process.
pub struct CallScope<'r> {
    registry: &'r Registry,
    handle: Option<CallHandle>,
    steps_of: Box<dyn Fn() -> Vec<Step> + 'r>,
}

impl CallScope<'_> {
    /// The call returned: close it with its answer and the session's steps as they are now.
    pub fn finish(mut self, result: Option<&Value>) {
        if let Some(handle) = self.handle.take() {
            let steps = (self.steps_of)();
            self.registry.end_call(Some(handle), result, &steps);
        }
    }
}

impl Drop for CallScope<'_> {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let steps = (self.steps_of)();
                self.registry.end_call(Some(handle), None, &steps);
            }));
        }
    }
}

/// The one registry of a server (`_TAKE` and `_FINISHED`): one take, and the finished logs of takes that ended themselves.
#[derive(Default)]
pub struct Registry {
    inner: Mutex<Inner>,
}

fn say(line: &str) {
    eprintln!("{}", if line.starts_with("iris mcp: ") { line.to_string() } else { format!("iris mcp: {line}") });
}

fn filmed_words(block: &Value) -> String {
    let film = block.get("film");
    if block.get("filmed") == Some(&Value::Bool(true)) {
        if let Some(f) = film.filter(|f| matches!(f, Value::Dict(_))) {
            let path = f.get("path").and_then(Value::as_str).unwrap_or_default();
            let bytes = match f.get("bytes") {
                Some(Value::Int(b)) => b.to_string(),
                _ => "None".to_string(),
            };
            return format!("film written: {}, {bytes} byte(s)", text::printable(path, Some(160)).into_string());
        }
    }
    if let Some(partial) = film.and_then(|f| f.get("partial")).and_then(Value::as_str) {
        return format!("a PARTIAL prefix was kept: {}, not a finished film", text::printable(partial, Some(160)).into_string());
    }
    "nothing was filmed".to_string()
}

/// `live_take._lost`: the close result's `live_take` for a take that existed and whose log could not be built. Fixed text: nothing a failing code path was holding is in it.
fn lost(sid: &str, cause: &str) -> Value {
    let mut out = lt::result(
        lt::LOST,
        word(Some(sid)).as_deref(),
        Some("the live take existed but its log could not be built, so it is lost; nothing was filmed, and this is not a verdict and not the same as no take"),
    );
    out.insert("ended_by", word(Some(cause)).map_or(Value::Null, Value::Str));
    iris_verdict::arms::stamp(&mut out);
    out
}

impl Registry {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Is a take running? One lock and one read: the hook a call pays when nobody records.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.lock().take.is_some()
    }

    /// The session a take is bound to, `(id, token)`, or `None`.
    #[must_use]
    pub fn active(&self) -> Option<(String, u64)> {
        self.lock().take.as_ref().map(|t| (t.sid.clone(), t.token))
    }

    /// `_drop_if_stale`: forget a take whose session is no longer the handle `live(sid)` returns (a close that went through `end_for` already ended it; this is the net under one that did
    /// not, because a take nothing can stop must not block the server for good). `live` maps a session id to the token of the live session under it.
    fn drop_if_stale(inner: &mut Inner, live: &dyn Fn(&str) -> Option<u64>) {
        if inner.take.as_ref().is_some_and(|t| live(&t.sid) != Some(t.token)) {
            if let Some(mut take) = inner.take.take() {
                take.live = false;
                take.pump_stop(Duration::ZERO);
                if let Some(mut cam) = take.camera.take() {
                    cam.abandon();
                }
            }
        }
    }

    /// `_finished_prune`: forget the logs of sessions that are no longer the handle `live(sid)` returns.
    fn finished_prune(inner: &mut Inner, live: &dyn Fn(&str) -> Option<u64>) {
        inner.finished.retain(|((sid, token), _)| live(sid) == Some(*token));
    }

    fn finished_pop(inner: &mut Inner, owner: &Owner) -> Option<Value> {
        let i = inner.finished.iter().position(|(o, _)| o == owner)?;
        Some(inner.finished.remove(i).1)
    }

    /// `_finished_put`: keep a finished log with its session until it is delivered. At most [`FINISHED_MAX`] are kept; the oldest is evicted LOUDLY (one stderr line), never silently.
    fn finished_put(inner: &mut Inner, owner: Owner, block: Value) {
        let _ = Self::finished_pop(inner, &owner);
        inner.finished.push((owner, block));
        while inner.finished.len() > FINISHED_MAX {
            let ((sid, _), lost_block) = inner.finished.remove(0);
            say(&format!(
                "live take log evicted: session {} ended by {} and its log was never delivered, and {FINISHED_MAX} other undelivered logs are kept, so the oldest is dropped (a film it wrote stays where it was written)",
                word(Some(&sid)).unwrap_or_default(),
                word(lost_block.get("ended_by").and_then(Value::as_str)).unwrap_or_else(|| "None".into())
            ));
        }
    }

    /// `refusal_for_start`: `(state, reason)` when a take cannot start on this session now, else `None`.
    pub fn refusal_for_start(&self, sid: &str, token: u64, live: &dyn Fn(&str) -> Option<u64>) -> Option<(String, String)> {
        let mut inner = self.lock();
        Self::drop_if_stale(&mut inner, live);
        Self::finished_prune(&mut inner, live);
        let take = inner.take.as_ref()?;
        if take.token == token && take.sid == sid {
            Some((lt::RUNNING.to_string(), format!("session {} already has a live take; stop it with iris_record_stop first", take.sid)))
        } else {
            Some((lt::ELSEWHERE.to_string(), "this server already records another session; there is one live take per server, so stop that one (iris_record_stop) first".to_string()))
        }
    }

    /// `start`: begin a take (the caller has judged the flag, the session, the refusals above and the out path, and built the pump and the camera). Returns the `take-started` block.
    /// Neither a pump nor a camera that failed ever refuses the take.
    pub fn start(&self, spec: StartSpec, door: &Door, steps: &[Step]) -> Value {
        let inner = self.lock();
        Self::start_in(inner, spec, door, steps)
    }

    /// [`Registry::start`] for a caller that built a camera BEFORE it knew the server was free (this server judges the refusals, builds the camera, then starts, and a second start can pass the
    /// refusal in between): the check and the start are one lock, and the spec goes back untouched when a take already runs, so its camera is dropped by the caller and no target is left open.
    ///
    /// # Errors
    /// The spec, when a take is already running.
    pub fn start_if_free(&self, spec: StartSpec, door: &Door, steps: &[Step]) -> Result<Value, StartSpec> {
        let inner = self.lock();
        if inner.take.is_some() {
            return Err(spec);
        }
        Ok(Self::start_in(inner, spec, door, steps))
    }

    fn start_in(mut inner: std::sync::MutexGuard<'_, Inner>, spec: StartSpec, door: &Door, steps: &[Step]) -> Value {
        let owner = (spec.sid.clone(), spec.token);
        let _ = Self::finished_pop(&mut inner, &owner); // this session's own old log goes with its new take; another's stays
        inner.serial += 1;
        let take = Take {
            serial: inner.serial,
            sid: spec.sid,
            token: spec.token,
            out: spec.out,
            outside_root: spec.outside_root,
            started_at_step: spec.started_at_step,
            t0: Instant::now(),
            calls: Vec::new(),
            calls_total: 0,
            live: true,
            pump: spec.pump,
            camera: spec.camera,
            camera_failed: spec.camera_failed,
            film_result: None,
            inflight: 0,
        };
        let filming = take.camera.is_some() && take.camera_failed.is_none();
        let said = if filming {
            format!(
                "a live take is FILMING session {} from step {}: the page's frames are relayed into a compositor and the film is appended to a part file as the take runs; each call's span is logged. \
                 Typing (any text-capable call) is SHIELDED: frames are dropped, a card is filmed instead. It ends at iris_record_stop, iris_close, the idle reap, stdin EOF or SIGTERM, and `recorded` is a reading, never a pass",
                take.sid, take.started_at_step
            )
        } else {
            let lead = take.camera_failed.as_ref().map_or_else(|| "this take has no camera; the screencast's frames are counted and dropped; ".to_string(), |f| format!("{f}; "));
            format!(
                "a live take is logging calls on session {} from step {}. NOTHING IS FILMED: {lead}no file is written and no frame is kept; each call's span is logged. It ends at iris_record_stop, iris_close, the idle reap, stdin EOF or SIGTERM",
                take.sid, take.started_at_step
            )
        };
        let block = take.block(door, steps, lt::STARTED, None, Some(&said));
        inner.take = Some(take);
        block
    }

    /// `stop`: end the take on this session at the caller's request. `None` when it is not the recorded session and no finished log waits for it.
    pub fn stop(&self, sid: &str, token: u64, live: &dyn Fn(&str) -> Option<u64>, door: &Door, steps: &[Step]) -> Option<Value> {
        let mut inner = self.lock();
        Self::drop_if_stale(&mut inner, live);
        Self::finished_prune(&mut inner, live);
        let owner = (sid.to_string(), token);
        if !inner.take.as_ref().is_some_and(|t| t.token == token && t.sid == sid) {
            return Self::finished_pop(&mut inner, &owner);
        }
        let mut take = inner.take.take()?;
        take.live = false;
        let wait = if take.pump.is_none() { Duration::ZERO } else { STOP_WAIT_STOP };
        take.wrap_up("stop", wait);
        Some(take.block(door, steps, lt::LOGGED, Some("stop"), Some(&format!("The live take ended at iris_record_stop. {ENDING_NOTE}"))))
    }

    /// `end_for`: the one hook `Host::close` calls with the session it is about to close, BEFORE its browser goes. Returns the finished take as a block (`live_take` on the close result) when
    /// the session was being recorded, else the finished log it left (handed once), else `None`. NEVER panics: closing a session must not fail on a log's account. A take whose log cannot be
    /// built is NOT `None` (that reads as "nobody was recording"): it is a `LOST` block naming the cause, and one stderr line says so. A cause other than an explicit close (a reap, stdin EOF,
    /// a signal) is also said on stderr, because those paths have no caller reading the close result.
    pub fn end_for(&self, sid: &str, token: u64, cause: &str, door: &Door, steps: &[Step]) -> Option<Value> {
        let mut inner = self.lock();
        let owner = (sid.to_string(), token);
        if !inner.take.as_ref().is_some_and(|t| t.token == token && t.sid == sid) {
            return Self::finished_pop(&mut inner, &owner);
        }
        let mut take = inner.take.take()?;
        let built = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<(Value, i64), &'static str> {
            take.live = false;
            take.wrap_up(cause, STOP_WAIT_END);
            let block = take.block(door, steps, lt::LOGGED, Some(cause), Some(&format!("The live take ended because the session was closed ({cause}). {ENDING_NOTE}")));
            // the frozen forced case reads a key the finished log does not have, after the log was built (a `KeyError`)
            if crate::seam::forced_is("live_take.end_for=log-unbuildable") {
                return Err("KeyError");
            }
            let total = block.get("steps_total").and_then(|v| if let Value::Int(i) = v { Some(*i) } else { None }).unwrap_or(0);
            Ok((block, total))
        }));
        let built = match built {
            Ok(Ok(done)) => Ok(done),
            Ok(Err(kind)) => Err(kind),
            Err(_) => Err("panic"),
        };
        match built {
            Ok((block, steps_total)) => {
                if cause != "close" {
                    say(&format!("live take on session {} ended by {cause} ({} call(s), {steps_total} step(s) logged; {})", take.sid, take.calls_total, filmed_words(&block)));
                }
                Some(block)
            }
            Err(kind) => {
                say(&format!("live take lost: session {}, ended by {}, its log could not be built ({kind}); nothing was filmed", word(Some(&take.sid)).unwrap_or_default(), word(Some(cause)).unwrap_or_default()));
                Some(lost(&take.sid, cause))
            }
        }
    }

    /// `_end_early`: a take ends ITSELF (a cap, a switch it could not follow): the pump stops (waiting at most `wait`), one stderr line says so, and the finished log waits for the next
    /// stop or close of its session. Never panics.
    pub fn end_early(&self, serial_of: u64, cause: &str, reason: &str, wait: Duration, door: &Door, steps: &[Step]) {
        let mut inner = self.lock();
        Self::end_early_in(&mut inner, serial_of, cause, reason, wait, door, steps);
    }

    fn end_early_in(inner: &mut Inner, serial_of: u64, cause: &str, reason: &str, wait: Duration, door: &Door, steps: &[Step]) {
        if inner.take.as_ref().map(|t| t.serial) != Some(serial_of) {
            return;
        }
        // A CALL OF THE TAKE'S OWN SESSION IS RUNNING: it passed `begin_call` after `service` looked (that look and this lock are two locks, and the session's steps are asked for between them).
        // A take is never cut inside a call (`end_call` ends it at the boundary, the cap still true), and finishing it HERE would wait on the session's state, which that call holds while it
        // waits for this registry: a hang of the whole server, whose reaper is the service thread (P8-46 security audit L-1).
        if inner.take.as_ref().is_some_and(|t| t.inflight > 0) {
            return;
        }
        let Some(mut take) = inner.take.take() else { return };
        take.live = false;
        take.wrap_up(cause, wait);
        let block = take.block(door, steps, lt::LOGGED, Some(cause), Some(&format!("{reason}. {ENDING_NOTE}")));
        say(&format!(
            "live take on session {} ended by {cause} ({} call(s), {} step(s) logged; {}); iris_record_stop returns its log",
            take.sid,
            take.calls_total,
            block.get("steps_total").and_then(|v| if let Value::Int(i) = v { Some(*i) } else { None }).unwrap_or(0),
            filmed_words(&block)
        ));
        Self::finished_put(inner, (take.sid.clone(), take.token), block);
    }

    /// `_check_page` and `_check_caps`: why this take must END now, with the wait its pump is given. A follow the pump could not make ends it (`tab-switch-failed`), then the wall cap from the
    /// start, then the camera's own (the spool's bytes, the disk's free space), then a cap a reader met INSIDE a call that the camera did not word. `None` while it may go on.
    fn must_end(take: &mut Take, page: bool) -> Option<(String, String, Duration)> {
        if page {
            if let Some(failed) = take.pump.as_ref().and_then(|p| p.follow_failed()) {
                return Some(("tab-switch-failed".to_string(), FOLLOW_FAILED.replacen("{}", &text::printable(&failed, Some(200)).into_string(), 1), Duration::ZERO));
            }
        }
        let env = iris_state::dirs::ProcessEnv;
        let wall = lt::wall_cap(&env);
        if take.t0.elapsed().as_secs_f64() >= wall {
            return Some(("wall-cap".to_string(), crate::live_film::wall_cap_words(wall), STOP_WAIT_STOP));
        }
        if let Some((cause, reason)) = take.camera.as_mut().and_then(|cam| cam.cap_reached(lt::spool_cap(&env), lt::MIN_FREE_BYTES)) {
            return Some((cause, reason, STOP_WAIT_STOP));
        }
        // A cap a reader met INSIDE a call that the camera does not word (a take with no camera, or one that did not know yet)
        let met = take.pump.as_ref().and_then(|p| p.capped())?;
        let reason = if met == "wall-cap" { crate::live_film::wall_cap_words(wall) } else { crate::live_film::spool_cap_words(lt::spool_cap(&env), 0) };
        Some((met.to_string(), reason, STOP_WAIT_STOP))
    }

    /// The server's timer (`live_take.service` and `_check_caps`, P8-46): the camera's timers run (the spool pulls the chunks the compositor has produced, so a take cut short leaves a prefix on
    /// disk) and the caps are asked. A cap ENDS the take the way the frozen one does: the film is finished as far as it had gone and the log waits for the next stop or close of its session.
    /// `steps_of` gives a session's steps, or `None` while it is busy in a call (a long call must never stop this timer: the compositor stops the FILM at a cap by itself, and the take ends at the
    /// next tick after the call). True while a take records, so the next tick is the fast one.
    pub fn service(&self, steps_of: &dyn Fn(&str) -> Option<Vec<Step>>, door: &Door) -> bool {
        let (serial, sid, cause, reason, wait) = {
            let mut inner = self.lock();
            let Some(take) = inner.take.as_mut().filter(|t| t.live) else { return false };
            if let Some(cam) = take.camera.as_mut() {
                cam.tick();
            }
            if take.inflight > 0 {
                // a call of the take's own session is running: the take ends at its END (a long call is never cut), and the compositor has stopped the FILM at a cap by itself
                return true;
            }
            let Some((cause, reason, wait)) = Self::must_end(take, true) else { return true };
            (take.serial, take.sid.clone(), cause, reason, wait)
        };
        if let Some(steps) = steps_of(&sid) {
            self.end_early(serial, &cause, &reason, wait, door, &steps);
        }
        true
    }

    /// The pointer watchers of the take on session `sid` (bound to `token`), or `None` when that session is not being filmed: the front binds them to the session's pointer before a verb runs.
    #[must_use]
    pub fn pointer_watchers(&self, sid: &str, token: u64) -> Option<PointerWatchers> {
        let inner = self.lock();
        let take = inner.take.as_ref().filter(|t| t.live && t.token == token && t.sid == sid)?;
        take.camera.as_ref()?.pointer_watchers()
    }

    /// The serial of the take now running, for [`Registry::end_early`].
    #[must_use]
    pub fn serial(&self) -> Option<u64> {
        self.lock().take.as_ref().map(|t| t.serial)
    }

    /// `begin_call`: note the start of a tool call. `session` is `(id, token)` for a call that carries a session, `steps_len` that session's `len(steps)` now (`0` when it has none).
    /// A call on ANOTHER session or a session-less tool tells a camera it ran (D-17: counted, never a gap); a call of the take's own session is logged and, with a camera, is where the
    /// SHIELD goes up BEFORE the call is dispatched. Never panics. `None` when nothing was noted (no take, or one of the two tools themselves).
    pub fn begin_call(&self, name: &str, session: Option<(&str, u64)>, steps_len: usize, args: &Value) -> Option<CallHandle> {
        let mut inner = self.lock();
        let take = inner.take.as_mut()?;
        let own = session.is_some_and(|(sid, token)| take.token == token && take.sid == sid);
        if lt::OWN_TOOLS.contains(&name) {
            return None;
        }
        if !own {
            let running = take.live;
            let cam = take.camera.as_mut().filter(|_| running)?;
            cam.busy_begin(name);
            return Some(CallHandle { serial: take.serial, other: true, row: CallRow { tool: name.to_string(), start: 0.0, end: None, steps_before: 0, steps_after: 0, shield: false }, index: None });
        }
        let mut row = CallRow { tool: name.to_string(), start: round3(take.t0.elapsed().as_secs_f64()), end: None, steps_before: steps_len, steps_after: steps_len, shield: false };
        take.calls_total += 1;
        let index = if take.calls.len() < MAX_CALLS {
            take.calls.push(row.clone());
            Some(take.calls.len() - 1)
        } else {
            None
        };
        if take.live {
            take.inflight += 1;
            if let Some(cam) = take.camera.as_mut() {
                if cam.call_begin(name, args) {
                    row.shield = true;
                    if let Some(i) = index {
                        take.calls[i].shield = true;
                    }
                }
            }
        }
        Some(CallHandle { serial: take.serial, other: false, row, index })
    }

    /// The scope of a call `begin_call` noted: it ends the call on every exit, a panic included ([`CallScope`]). `steps_of` is the session's steps now, asked when the call ends.
    pub fn scope<'r>(&'r self, handle: CallHandle, steps_of: impl Fn() -> Vec<Step> + 'r) -> CallScope<'r> {
        CallScope { registry: self, handle: Some(handle), steps_of: Box::new(steps_of) }
    }

    /// `end_call`: note the end of the call `begin_call` returned a handle for. A take that ended meanwhile (the call was the close) leaves its row open, which is honest: the call ended the
    /// take. `result` is the tool's answer, read by the camera for the one thing the shield needs of it; `steps` is the session's steps now. Never panics.
    pub fn end_call(&self, handle: Option<CallHandle>, result: Option<&Value>, steps: &[Step]) {
        let Some(h) = handle else { return };
        let mut inner = self.lock();
        let Some(take) = inner.take.as_mut().filter(|t| t.serial == h.serial) else { return };
        if h.other {
            if take.live {
                if let Some(cam) = take.camera.as_mut() {
                    cam.busy_end();
                }
            }
            return;
        }
        if !take.live {
            return;
        }
        if let Some(i) = h.index {
            if take.calls[i].end.is_some() {
                return;
            }
        }
        take.inflight = take.inflight.saturating_sub(1);
        let mut row = h.row;
        row.end = Some(round3(take.t0.elapsed().as_secs_f64()));
        row.steps_after = steps.len();
        if let Some(i) = h.index {
            take.calls[i].end = row.end;
            take.calls[i].steps_after = row.steps_after;
        }
        if let Some(cam) = take.camera.as_mut() {
            cam.call_end(&row, result, steps.get(row.steps_before..row.steps_after).unwrap_or(&[]));
        }
        // THE BOUNDARY: a follow the pump could not make, then a cap (the wall cap, the camera's, or one a reader met inside this call) ends the take HERE, the call closed first
        if take.inflight == 0 {
            if let Some((cause, reason, wait)) = Self::must_end(take, true) {
                let serial = take.serial;
                let door_env = iris_state::dirs::ProcessEnv;
                Self::end_early_in(&mut inner, serial, &cause, &reason, wait, &Door::new(&door_env), steps);
            }
        }
    }

    /// Forget any take without a word (a test's tidy-up; never a runtime path).
    pub fn discard(&self) {
        let mut inner = self.lock();
        inner.take = None;
        inner.finished.clear();
    }

    /// How many finished logs wait to be handed over.
    #[must_use]
    pub fn finished_len(&self) -> usize {
        self.lock().finished.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_state::dirs::Env;
    use std::sync::Arc;

    struct NoEnv;
    impl Env for NoEnv {
        fn get(&self, _: &str) -> Option<String> {
            None
        }
    }

    static NO_ENV: NoEnv = NoEnv;

    fn door() -> Door<'static> {
        Door::new(&NO_ENV)
    }

    fn step(n: usize, action: &str, state: &str) -> Step {
        Step { n, action: action.to_string(), at: 0.0, url: None, fields: vec![("state".to_string(), Value::Str(state.to_string()))] }
    }

    #[derive(Default)]
    struct Seen {
        events: Vec<String>,
    }

    struct FakePump(Arc<Mutex<Seen>>);
    impl Pump for FakePump {
        fn stop(&mut self, wait: Duration) {
            self.0.lock().unwrap().events.push(format!("pump.stop {}ms", wait.as_millis()));
        }
        fn report(&self, cap: u64) -> Value {
            // the TRUE values of D-17, in the frozen shape
            Value::Dict(vec![
                ("status".into(), Value::Str("stopped".into())),
                ("deferral".into(), Value::Dict(vec![("cap_bytes".into(), Value::Int(i64::try_from(cap).unwrap())), ("events_queued".into(), Value::Int(0)), ("events_replayed".into(), Value::Int(0)), ("deferral_capped".into(), Value::Bool(false)), ("capped_now".into(), Value::Bool(false)), ("frozen_s".into(), Value::Float(0.0))])),
                ("frames".into(), Value::Dict(vec![("between_calls".into(), Value::Int(7)), ("during_calls".into(), Value::Int(3))])),
            ])
        }
        fn frames_between_calls(&self) -> Option<i64> {
            Some(7)
        }
        fn detach_relay(&mut self) {
            self.0.lock().unwrap().events.push("pump.detach".into());
        }
    }

    struct FakeCamera(Arc<Mutex<Seen>>);
    impl Camera for FakeCamera {
        fn status_block(&self) -> Value {
            Value::Dict(vec![("status".into(), Value::Str("recording".into()))])
        }
        fn call_begin(&mut self, name: &str, _args: &Value) -> bool {
            self.0.lock().unwrap().events.push(format!("begin {name}"));
            name == "iris_type"
        }
        fn call_end(&mut self, row: &CallRow, _result: Option<&Value>, steps: &[Step]) {
            self.0.lock().unwrap().events.push(format!("end {} steps={}", row.tool, steps.len()));
        }
        fn busy_begin(&mut self, name: &str) {
            self.0.lock().unwrap().events.push(format!("busy {name}"));
        }
        fn busy_end(&mut self) {
            self.0.lock().unwrap().events.push("busy-end".into());
        }
        fn tick(&mut self) {}
        fn next_due(&self) -> Option<f64> {
            None
        }
        fn cap_reached(&mut self, _: u64, _: u64) -> Option<(String, String)> {
            None
        }
        fn inpage_cap(&self) -> Option<&'static str> {
            None
        }
        fn finish(&mut self, cause: &str) -> FilmResult {
            self.0.lock().unwrap().events.push(format!("finish {cause}"));
            FilmResult { state: lt::RECORDED.into(), reason: "a film was written".into(), filmed: true, film: Value::Dict(vec![("path".into(), Value::Str("s1/take-1.mp4".into())), ("bytes".into(), Value::Int(1234))]), sidecar: Value::Str("s1/take-1.mp4.json".into()), camera: Value::Dict(vec![("status".into(), Value::Str("finished".into()))]) }
        }
        fn abandon(&mut self) {
            self.0.lock().unwrap().events.push("abandon".into());
        }
    }

    fn spec(sid: &str, token: u64, seen: &Arc<Mutex<Seen>>, camera: bool) -> StartSpec {
        StartSpec {
            sid: sid.to_string(),
            token,
            out: Some("/nowhere/film.mp4".to_string()),
            outside_root: true,
            started_at_step: 1,
            pump: Some(Box::new(FakePump(Arc::clone(seen)))),
            camera: camera.then(|| Box::new(FakeCamera(Arc::clone(seen))) as Box<dyn Camera>),
            camera_failed: None,
        }
    }

    fn s(v: &Value, k: &str) -> String {
        v.get(k).and_then(Value::as_str).unwrap_or("<none>").to_string()
    }

    fn live_of(map: &'static [(&'static str, u64)]) -> impl Fn(&str) -> Option<u64> {
        move |sid| map.iter().find(|(k, _)| *k == sid).map(|(_, t)| *t)
    }

    /// The `take-started` block of the frozen module, hand-written from the golden of `bt-lfs-a-second-session-cannot-stop-the-first-takes-film`: every key of the result, the
    /// state, the wording, `steps` empty, `verdict` null.
    #[test]
    fn a_started_take_answers_the_frozen_shape() {
        let reg = Registry::default();
        let seen = Arc::new(Mutex::new(Seen::default()));
        let steps = vec![step(1, "open", "opened")];
        let b = reg.start(spec("s1", 11, &seen, true), &door(), &steps);
        let keys: Vec<&str> = if let Value::Dict(items) = &b { items.iter().map(|(k, _)| k.as_str()).collect() } else { vec![] };
        for k in lt::RESULT_KEYS.iter().chain(lt::CAMERA_KEYS.iter()) {
            assert!(keys.contains(k), "{k} is on every answer");
        }
        assert_eq!(s(&b, "state"), "take-started");
        assert_eq!(b.get("arm"), Some(&Value::Null), "a reading carries no arm (arms.OK_STATES)");
        assert_eq!(b.get("verdict"), Some(&Value::Null));
        assert_eq!(b.get("filmed"), Some(&Value::Bool(false)));
        assert_eq!(b.get("ended_by"), Some(&Value::Null));
        assert_eq!(b.get("started_at_step"), Some(&Value::Int(1)));
        assert_eq!(b.get("steps"), Some(&Value::List(vec![])));
        assert_eq!(b.get("steps_total"), Some(&Value::Int(0)));
        assert_eq!(b.get("calls_total"), Some(&Value::Int(0)));
        assert_eq!(b.get("truncated"), Some(&Value::Bool(false)));
        assert_eq!(b.get("outside_root"), Some(&Value::Bool(true)));
        assert_eq!(s(&b, "out"), "/nowhere/film.mp4");
        assert_eq!(b.get("frames_between_calls"), Some(&Value::Int(7)));
        assert_eq!(b.get("camera").and_then(|c| c.get("status")).and_then(Value::as_str), Some("recording"), "an unfinished take shows the camera's live status");
        assert!(s(&b, "reason").starts_with("a live take is FILMING session s1 from step 1: the page's frames are relayed into a compositor and the film is appended to a part file as the take runs; each call's span is logged."));
        assert!(s(&b, "reason").ends_with("and `recorded` is a reading, never a pass"));
    }

    #[test]
    fn a_take_with_no_camera_says_nothing_is_filmed_and_a_failed_camera_says_why() {
        let reg = Registry::default();
        let seen = Arc::new(Mutex::new(Seen::default()));
        let b = reg.start(spec("s1", 1, &seen, false), &door(), &[]);
        assert_eq!(s(&b, "reason"), "a live take is logging calls on session s1 from step 1. NOTHING IS FILMED: this take has no camera; the screencast's frames are counted and dropped; no file is written and no frame is kept; each call's span is logged. It ends at iris_record_stop, iris_close, the idle reap, stdin EOF or SIGTERM");
        reg.discard();
        let mut failing = spec("s1", 1, &seen, false);
        failing.camera_failed = Some(camera_failed_words("NoCompositor"));
        let b = reg.start(failing, &door(), &[]);
        assert!(s(&b, "reason").contains("NOTHING IS FILMED: the camera could not start (NoCompositor), so this take LOGS calls and films nothing; no file is written"), "{}", s(&b, "reason"));
        assert_eq!(b.get("camera").and_then(|c| c.get("status")).and_then(Value::as_str), Some("not-started"));
    }

    #[test]
    fn one_take_per_session_and_one_per_server_and_a_stale_take_is_forgotten() {
        let reg = Registry::default();
        let seen = Arc::new(Mutex::new(Seen::default()));
        let live = live_of(&[("s1", 11), ("s2", 22)]);
        assert_eq!(reg.refusal_for_start("s1", 11, &live), None, "nothing runs");
        reg.start(spec("s1", 11, &seen, true), &door(), &[]);
        let (state, why) = reg.refusal_for_start("s1", 11, &live).unwrap();
        assert_eq!((state.as_str(), why.as_str()), (lt::RUNNING, "session s1 already has a live take; stop it with iris_record_stop first"));
        let (state, why) = reg.refusal_for_start("s2", 22, &live).unwrap();
        assert_eq!(state, lt::ELSEWHERE);
        assert_eq!(why, "this server already records another session; there is one live take per server, so stop that one (iris_record_stop) first");
        // the SAME id under a new handle is not the session that was recorded
        let (state, _) = reg.refusal_for_start("s1", 99, &live).unwrap();
        assert_eq!(state, lt::ELSEWHERE);
        // the recorded session is gone: the net forgets the take, abandons its camera, and the start is allowed
        let gone = live_of(&[("s2", 22)]);
        assert_eq!(reg.refusal_for_start("s2", 22, &gone), None);
        assert!(!reg.is_active());
        let events = seen.lock().unwrap().events.clone();
        assert!(events.contains(&"abandon".to_string()) && events.contains(&"pump.stop 0ms".to_string()), "{events:?}");
    }

    #[test]
    fn a_stop_logs_the_calls_and_steps_and_takes_the_camera_account() {
        let reg = Registry::default();
        let seen = Arc::new(Mutex::new(Seen::default()));
        let live = live_of(&[("s1", 11), ("s2", 22)]);
        let mut steps = vec![step(1, "open", "opened")];
        reg.start(spec("s1", 11, &seen, true), &door(), &steps);
        // a call of the take's own session: two steps, the shield for a call that types
        let h = reg.begin_call("iris_type", Some(("s1", 11)), steps.len(), &Value::Null);
        steps.push(step(2, "pause", "paused"));
        steps.push(step(3, "pause", "paused"));
        reg.end_call(h, None, &steps);
        // a call of no step
        let h = reg.begin_call("iris_pause", Some(("s1", 11)), steps.len(), &Value::Null);
        reg.end_call(h, None, &steps);
        // the two tools themselves are never part of a take
        assert!(reg.begin_call("iris_record_stop", Some(("s1", 11)), steps.len(), &Value::Null).is_none());
        // another session's call is the camera's busy mark
        let h = reg.begin_call("iris_look", Some(("s2", 22)), 0, &Value::Null);
        assert!(h.is_some());
        reg.end_call(h, None, &[]);
        let b = reg.stop("s1", 11, &live, &door(), &steps).expect("the take's block");
        assert_eq!((s(&b, "state").as_str(), s(&b, "ended_by").as_str()), ("recorded", "stop"), "the camera's state decides");
        assert_eq!(b.get("filmed"), Some(&Value::Bool(true)));
        assert_eq!(s(&b, "reason"), format!("a film was written. The live take ended at iris_record_stop. {ENDING_NOTE}"));
        assert_eq!(b.get("steps_total"), Some(&Value::Int(2)), "the steps since the start (step 1 was before it)");
        assert_eq!(b.get("calls_total"), Some(&Value::Int(2)));
        let Some(Value::List(calls)) = b.get("calls") else { panic!("calls") };
        assert_eq!(calls[0].get("step_range"), Some(&Value::List(vec![Value::Int(2), Value::Int(3)])));
        assert_eq!(calls[1].get("step_range"), Some(&Value::Null));
        assert_eq!(calls[0].get("tool").and_then(Value::as_str), Some("iris_type"));
        assert_eq!(calls[0].get("call"), Some(&Value::Int(1)));
        // the row keys of the frozen golden (`call`, `end`, `start`, `step_range`, `tool`) and the step rows' (`action`, `arm`, `n`, `state`), nothing more
        let keys_of = |v: &Value| -> Vec<String> {
            let Value::Dict(items) = v else { return vec![] };
            let mut k: Vec<String> = items.iter().map(|(k, _)| k.clone()).collect();
            k.sort();
            k
        };
        assert_eq!(keys_of(&calls[0]), ["call", "end", "start", "step_range", "tool"]);
        let Some(Value::List(rows)) = b.get("steps") else { panic!("steps") };
        assert_eq!(keys_of(&rows[0]), ["action", "arm", "n", "state"], "`arms.stamp` gives a row with a `state` an `arm`, null for a reading (the golden's step rows carry it)");
        assert_eq!(rows[0].get("arm"), Some(&Value::Null));
        assert_eq!(rows[0].get("state").and_then(Value::as_str), Some("paused"));
        let events = seen.lock().unwrap().events.clone();
        assert_eq!(events, ["begin iris_type", "end iris_type steps=2", "begin iris_pause", "end iris_pause steps=0", "busy iris_look", "busy-end", "pump.stop 400ms", "pump.detach", "finish stop"]);
        // handed once: a second stop finds nothing, and no take runs
        assert!(reg.stop("s1", 11, &live, &door(), &steps).is_none());
        assert!(!reg.is_active());
    }

    #[test]
    fn a_stop_from_another_session_finds_no_take_and_leaves_the_take_alone() {
        let reg = Registry::default();
        let seen = Arc::new(Mutex::new(Seen::default()));
        let live = live_of(&[("s1", 11), ("s2", 22)]);
        reg.start(spec("s1", 11, &seen, true), &door(), &[]);
        assert!(reg.stop("s2", 22, &live, &door(), &[]).is_none());
        assert!(reg.is_active(), "the first take's film is not stopped by a second session");
    }

    #[test]
    fn a_close_hands_over_the_take_before_the_browser_goes_and_says_the_cause() {
        let reg = Registry::default();
        let seen = Arc::new(Mutex::new(Seen::default()));
        reg.start(spec("s1", 11, &seen, true), &door(), &[]);
        let b = reg.end_for("s1", 11, "close", &door(), &[]).unwrap();
        assert_eq!((s(&b, "state").as_str(), s(&b, "ended_by").as_str()), ("recorded", "close"));
        assert!(s(&b, "reason").contains("The live take ended because the session was closed (close)."), "{}", s(&b, "reason"));
        assert_eq!(seen.lock().unwrap().events.last().map(String::as_str), Some("finish close"));
        assert!(reg.end_for("s1", 11, "close", &door(), &[]).is_none(), "a session nobody recorded is null");
        // another session's close never ends the take
        reg.start(spec("s1", 11, &seen, true), &door(), &[]);
        assert!(reg.end_for("s2", 22, "close", &door(), &[]).is_none());
        assert!(reg.is_active());
        // the wait of an end is the short one
        seen.lock().unwrap().events.clear();
        reg.end_for("s1", 11, "eof", &door(), &[]);
        assert_eq!(seen.lock().unwrap().events[0], "pump.stop 250ms");
    }

    #[test]
    fn a_take_that_ended_itself_hands_its_log_once_to_its_session_and_the_oldest_is_evicted_loudly() {
        let reg = Registry::default();
        let seen = Arc::new(Mutex::new(Seen::default()));
        let live = live_of(&[("s1", 11), ("s2", 22)]);
        reg.start(spec("s1", 11, &seen, true), &door(), &[]);
        let serial = reg.serial().unwrap();
        reg.end_early(serial, "wall-cap", "The take reached its wall cap of 1 s, so it ENDED here", STOP_WAIT_STOP, &door(), &[]);
        assert!(!reg.is_active());
        assert_eq!(reg.finished_len(), 1);
        // a start ELSEWHERE does not clear it, and another session's stop does not get it
        reg.start(spec("s2", 22, &seen, true), &door(), &[]);
        assert_eq!(reg.finished_len(), 1);
        assert!(reg.stop("s2", 22, &live, &door(), &[]).is_some());
        let b = reg.stop("s1", 11, &live, &door(), &[]).expect("its own finished log");
        assert_eq!((s(&b, "state").as_str(), s(&b, "ended_by").as_str()), ("recorded", "wall-cap"));
        assert!(reg.stop("s1", 11, &live, &door(), &[]).is_none(), "handed once");
        // a stale serial is ignored
        reg.end_early(serial, "wall-cap", "x", Duration::ZERO, &door(), &[]);
        assert_eq!(reg.finished_len(), 0);
        // at most FINISHED_MAX are kept
        for i in 0..(FINISHED_MAX + 2) {
            let sid = format!("t{i}");
            reg.start(spec(&sid, 100 + i as u64, &seen, true), &door(), &[]);
            let serial = reg.serial().unwrap();
            reg.end_early(serial, "wall-cap", "x", Duration::ZERO, &door(), &[]);
        }
        assert_eq!(reg.finished_len(), FINISHED_MAX);
    }

    /// A camera whose cap is met at every tick and whose finish waits for a lock the way the real one waits for the session's state (`typed_secrets`): the stand-in for the lock order of
    /// the hang (`act_held` holds the state lock and asks the registry for the pointer watchers, while the finish holds the registry lock and wants the state).
    struct CappedCamera {
        seen: Arc<Mutex<Seen>>,
        state: Arc<Mutex<()>>,
        /// Told the moment the finish starts (the registry lock is held by then), so the act can ask for the registry at exactly the wrong time.
        entered: std::sync::mpsc::Sender<()>,
    }
    impl Camera for CappedCamera {
        fn status_block(&self) -> Value {
            Value::Dict(vec![("status".into(), Value::Str("recording".into()))])
        }
        fn call_begin(&mut self, _name: &str, _args: &Value) -> bool {
            false
        }
        fn call_end(&mut self, _row: &CallRow, _result: Option<&Value>, _steps: &[Step]) {}
        fn busy_begin(&mut self, _name: &str) {}
        fn busy_end(&mut self) {}
        fn tick(&mut self) {}
        fn next_due(&self) -> Option<f64> {
            None
        }
        fn cap_reached(&mut self, _: u64, _: u64) -> Option<(String, String)> {
            Some(("spool-cap".into(), "the spool cap was reached".into()))
        }
        fn inpage_cap(&self) -> Option<&'static str> {
            None
        }
        fn finish(&mut self, cause: &str) -> FilmResult {
            self.seen.lock().unwrap().events.push(format!("finish {cause}"));
            let _ = self.entered.send(());
            let _held = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            FilmResult { state: lt::RECORDED.into(), reason: "a film was written".into(), filmed: true, film: Value::Null, sidecar: Value::Null, camera: Value::Null }
        }
        fn abandon(&mut self) {}
    }

    /// L-1 of the P8-46 security audit: `service` decides a cap under the registry lock, DROPS it to ask for the session's steps, and takes it again in `end_early`. A call of the take's own
    /// session that passed `begin_call` in that window used to be cut anyway, and the finish then waited on the state lock that call holds while that call waited on the registry lock: the server
    /// hung (the reaper thread is the service thread). The take must go on to the call's END, where the cap ends it, and the whole run must not wait on anything.
    #[test]
    fn a_cap_decided_at_a_tick_never_ends_a_take_a_call_began_in_since_and_the_server_does_not_hang() {
        let reg = Arc::new(Registry::default());
        let seen = Arc::new(Mutex::new(Seen::default()));
        let state = Arc::new(Mutex::new(()));
        let mut sp = spec("s1", 11, &seen, false);
        let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
        let entered_rx = Arc::new(Mutex::new(entered_rx));
        sp.camera = Some(Box::new(CappedCamera { seen: Arc::clone(&seen), state: Arc::clone(&state), entered: entered_tx }));
        reg.start(sp, &door(), &[]);
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let (held_tx, held_rx) = std::sync::mpsc::channel::<()>();
        let (the_call, the_act) = (Arc::new(Mutex::new(None)), Arc::new(Mutex::new(None)));
        let service = {
            let (reg, state, the_call, the_act) = (Arc::clone(&reg), Arc::clone(&state), Arc::clone(&the_call), Arc::clone(&the_act));
            std::thread::spawn(move || {
                let steps_of = |_sid: &str| -> Option<Vec<Step>> {
                    // THE WINDOW: the registry lock is not held here. An act on the take's session passes `begin_call`, takes the session's state and asks for the pointer watchers
                    *the_call.lock().unwrap() = reg.begin_call("iris_act", Some(("s1", 11)), 0, &Value::Null);
                    let (reg2, state2, held, entered) = (Arc::clone(&reg), Arc::clone(&state), held_tx.clone(), Arc::clone(&entered_rx));
                    *the_act.lock().unwrap() = Some(std::thread::spawn(move || {
                        let _state = state2.lock().unwrap_or_else(PoisonError::into_inner);
                        held.send(()).unwrap();
                        // the act asks the registry for the pointer watchers only once the finish holds the registry (a take that is not finished never signals, and the wait ends)
                        let _ = entered.lock().unwrap().recv_timeout(Duration::from_millis(400));
                        let _ = reg2.pointer_watchers("s1", 11);
                    }));
                    held_rx.recv().unwrap();
                    Some(Vec::new())
                };
                let busy = reg.service(&steps_of, &door());
                done_tx.send(busy).unwrap();
            })
        };
        let answered = done_rx.recv_timeout(Duration::from_secs(5));
        assert_eq!(answered, Ok(true), "the service tick hung: it finished a take whose call holds the state lock and waits for the registry");
        service.join().unwrap();
        assert!(reg.is_active(), "a call began in the window, so the take runs on to that call's end");
        assert!(!seen.lock().unwrap().events.iter().any(|e| e.starts_with("finish")), "{:?}", seen.lock().unwrap().events);
        if let Some(act) = the_act.lock().unwrap().take() {
            act.join().unwrap();
        }
        // the call ends: the cap ends the take HERE, the call closed first
        let call = the_call.lock().unwrap().take();
        reg.end_call(call, None, &[]);
        assert!(!reg.is_active());
        assert_eq!(reg.finished_len(), 1, "the take ended itself at the call's end and its log waits for the stop");
    }

    /// The frozen server closes a noted call in a `finally`: a verb that panics (the server catches it) still ends its call, with no answer, so the camera is told it ended and the take's
    /// `inflight` is back to 0 (a call left open disarmed every cap). The ordinary end carries the answer and the steps as they are.
    #[test]
    fn a_noted_call_is_closed_on_every_exit_a_panic_included() {
        let reg = Registry::default();
        let seen = Arc::new(Mutex::new(Seen::default()));
        reg.start(spec("s1", 11, &seen, true), &door(), &[]);
        let handle = reg.begin_call("iris_pause", Some(("s1", 11)), 0, &Value::Null).expect("noted");
        let scope = reg.scope(handle, Vec::new);
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _held = scope;
            panic!("a verb panics");
        }));
        assert!(unwound.is_err());
        assert!(seen.lock().unwrap().events.contains(&"end iris_pause steps=0".to_string()), "{:?}", seen.lock().unwrap().events);
        // closed once: the row has its end, and a stop afterwards still lists exactly one call
        let live = live_of(&[("s1", 11)]);
        let b = reg.stop("s1", 11, &live, &door(), &[]).expect("the log");
        assert_eq!(b.get("calls_total"), Some(&Value::Int(1)));
        let Some(Value::List(calls)) = b.get("calls") else { panic!("calls") };
        assert!(!matches!(calls[0].get("end"), Some(Value::Null) | None), "the panicked call has an end: {:?}", calls[0]);
        // the ordinary exit ends the call once, with its steps
        reg.discard();
        seen.lock().unwrap().events.clear();
        reg.start(spec("s1", 11, &seen, true), &door(), &[]);
        let handle = reg.begin_call("iris_pause", Some(("s1", 11)), 0, &Value::Null).expect("noted");
        let steps = vec![step(1, "pause", "paused")];
        reg.scope(handle, move || steps.clone()).finish(None);
        let ends = seen.lock().unwrap().events.iter().filter(|e| e.starts_with("end ")).count();
        assert_eq!(ends, 1, "{:?}", seen.lock().unwrap().events);
    }

    #[test]
    fn a_log_past_the_row_bound_keeps_counting_and_says_truncated() {
        let reg = Registry::default();
        let seen = Arc::new(Mutex::new(Seen::default()));
        let mut sp = spec("s1", 11, &seen, false);
        sp.pump = None;
        reg.start(sp, &door(), &[]);
        for _ in 0..(ROWS_MAX + 5) {
            let h = reg.begin_call("iris_pause", Some(("s1", 11)), 0, &Value::Null);
            reg.end_call(h, None, &[]);
        }
        let live = live_of(&[("s1", 11)]);
        let b = reg.stop("s1", 11, &live, &door(), &[]).unwrap();
        let Some(Value::List(calls)) = b.get("calls") else { panic!() };
        assert_eq!(calls.len(), ROWS_MAX);
        assert_eq!(b.get("calls_total"), Some(&Value::Int(i64::try_from(ROWS_MAX + 5).unwrap())));
        assert_eq!(b.get("truncated"), Some(&Value::Bool(true)));
        assert_eq!(b.get("frames_between_calls"), Some(&Value::Null), "no pump, no frame count");
        assert_eq!(b.get("pump"), Some(&Value::Null));
        assert_eq!(s(&b, "state"), "logged", "a take with no camera is a log");
    }

    #[test]
    fn a_camera_that_fails_while_finishing_is_a_fixed_failure_that_claims_no_film() {
        let fr = FilmResult::failed_while_finishing("AttributeError");
        assert_eq!(fr.state, "unverified:live-take-failed");
        assert_eq!(fr.reason, "the camera failed while finishing the film (AttributeError); nothing is claimed");
        assert!(!fr.filmed && fr.film == Value::Null && fr.sidecar == Value::Null && fr.camera == Value::Null);
    }

    #[test]
    fn the_lost_block_is_a_fixed_reading_that_is_neither_null_nor_logged() {
        let b = lost("s1", "close");
        assert_eq!((s(&b, "state").as_str(), s(&b, "ended_by").as_str(), s(&b, "arm").as_str()), ("unverified:live-take-lost", "close", "unverified:live-take-lost"));
        assert_eq!(b.get("filmed"), Some(&Value::Bool(false)));
        assert!(s(&b, "reason").starts_with("the live take existed but its log could not be built, so it is lost"));
    }

    #[test]
    fn a_step_word_is_escaped_and_bounded() {
        assert_eq!(word(Some("ok\u{1}")).as_deref(), Some("ok\\x01"));
        assert_eq!(word(Some(&"a".repeat(100))), Some(format!("{}...(+36 chars)", "a".repeat(64))), "the frozen text.printable(limit=64)");
        assert_eq!(word(None), None);
    }
}
