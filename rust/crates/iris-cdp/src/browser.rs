//! The browser as an actor's handle: launch on the pipe, the raw `call` door, typed commands, the ordered log, attach, navigate.
//!
//! A [`Browser`] OWNS its Chrome: dropping it ends the child (`iris_proc::supervise::Supervised`) and joins the reader. It is `Send`
//! and `Sync`: a session (a later row) is the actor that owns one and serialises its callers; here every method takes `&self` and
//! the only shared mutable thing is the core's one lock.
//!
//! **No reattach (T-25).** `--remote-debugging-pipe` ties Chrome's life to whoever holds the pipe. Nothing in this crate can
//! find a running Chrome and talk to it: there is no port, no socket name, no WebSocket URL, and a Chrome whose pipe was closed
//! exits by itself. A session is real only inside the process that holds this value.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use iris_os::pipe::Pipes;
use iris_os::spawn::Command;
use iris_proc::supervise::{Spec, Supervised, Supervisor};

use crate::codec::{self, Value};
use crate::actor::{self, DialogPolicy, DialogRecord, PendingDialog, Shared, Writer};
use crate::deadline::Deadline;
use crate::error::CdpError;
use crate::launch::{self, LaunchError, LaunchOptions};
use crate::log::{Cursor, Read, Stamped};
use crate::{generated, Command as CdpCommand};

/// What `Browser.getVersion` said, read once at launch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionInfo {
    pub product: String,
    pub protocol_version: String,
    pub revision: String,
    pub user_agent: String,
    pub js_version: String,
}

/// The page iris drives: a flattened session on one target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Page {
    pub session: String,
    pub target_id: String,
}

/// What the child gets besides its arguments.
enum Surroundings {
    /// iris's own environment and working directory, with the caller's variables over them.
    Inherited,
    /// Only the caller's variables, in this working directory, and what it may not execute.
    Only(std::path::PathBuf, Option<iris_proc::confine::Confinement>),
}

/// A live browser.
pub struct Browser {
    pub(crate) shared: Arc<Shared>,
    child: Option<Supervised>,
    reader: Mutex<Option<JoinHandle<()>>>,
    version: Option<VersionInfo>,
    emulated: Mutex<Emulated>,
}

/// What iris has told this browser to look like, kept on the browser the way the frozen Python keeps `b.window`, `b.dpr`, `b.device` and the viewport
/// records on its `Browser` (P8-33): every pixel reader divides by these (`effect.scale_of`), and a baseline stamp reads them. The emulation module of
/// `iris-ritual` is the only writer; the transport never reads them.
///
/// `window` and `dpr` start as the LAUNCH values (the caller sets them once the browser is up), become the device's under `apply_device` and the override's
/// under a per-call viewport, and go back when either is taken out.
#[derive(Clone, Debug, Default)]
pub struct Emulated {
    /// `b.window`: the CSS size iris believes the page is at.
    pub window: Option<(i64, i64)>,
    /// `b.dpr`.
    pub dpr: Option<f64>,
    /// `b.device`: the name of the table's device applied, or `None`.
    pub device: Option<String>,
    /// `b._device_launch`: the launch window and ratio, kept once for the clear.
    pub device_launch: Option<(Option<(i64, i64)>, Option<f64>)>,
    /// `b._device_record`: the `device` block, so a reader that cannot run under a device can say so in `checks_skipped`.
    pub device_record: Option<Value>,
    /// `b.binary`: the browser's path as launched, which a baseline's environment stamp names (`browser_build`).
    pub binary: Option<String>,
    /// `b.swiftshader`: whether the software GL flags were on at launch (a baseline's environment stamp says so).
    pub swiftshader: bool,
    /// `b._viewport_record`: a per-call override in force.
    pub viewport_live: Option<ViewportHold>,
    /// `b._viewport_stale`: one that could not be cleared and is retried before the next call.
    pub viewport_stale: Option<ViewportHold>,
    /// `b.opening_window`: the window every step before the first tab switch ran in (kept once, P8-37).
    pub opening_window: Option<(i64, i64)>,
}

/// What a per-call viewport keeps so it can be taken back out: the size the browser came FROM (kept before the override is sent), the CDP session it was
/// sent on (an override goes with its tab), and the device kind it must be put back to.
#[derive(Clone, Debug, PartialEq)]
pub struct ViewportHold {
    pub id: u64,
    pub prior_window: (i64, i64),
    pub prior_dpr: f64,
    pub session: String,
    pub device: Option<String>,
    pub restore_error: Option<String>,
}

/// While alive, a `beforeunload` is read as iris's own (accepted), because iris started the navigation it would cancel.
pub struct OwnNavigation<'a>(&'a Shared);

impl Drop for OwnNavigation<'_> {
    fn drop(&mut self) {
        self.0.nav_depth.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The page-level methods a held dialog blocks (a call with a session, other than the answer itself).
fn page_level(session: Option<&str>, method: &str) -> bool {
    session.is_some() && method != "Page.handleJavaScriptDialog"
}

impl Browser {
    /// Launch `opts.exe` on the pipe and wait for it to answer `Browser.getVersion` (named [`LaunchError::NotUp`] if it does not).
    /// Nothing is left running on an error.
    pub fn launch(opts: &LaunchOptions) -> Result<Browser, LaunchError> {
        if !opts.exe.exists() {
            return Err(LaunchError::NoBrowser(opts.exe.clone()));
        }
        let args = opts.args()?;
        let mut b = Browser::open_pipe_env(&opts.exe, args, &opts.env, opts.dialogs, opts.trace_sent)?;
        let got = b.command(None, &generated::browser::GetVersion {}, Deadline::after(opts.up_within)).map_err(|e| LaunchError::NotUp(e.to_string()))?;
        b.version = Some(VersionInfo { product: got.product, protocol_version: got.protocol_version, revision: got.revision, user_agent: got.user_agent, js_version: got.js_version });
        Ok(b)
    }

    /// Spawn `program` with `args` and the pipe pair on its descriptors 3 and 4, with no handshake. The door [`Browser::launch`]
    /// uses, and the one a test uses with a stand-in child that never answers. `args` go through the same refusal of a port, a socket
    /// or a one-shot flag (`launch::refuse_forbidden`) as a real launch line.
    pub fn open_pipe(program: &std::path::Path, args: Vec<String>, dialogs: DialogPolicy, trace: bool) -> Result<Browser, LaunchError> {
        Browser::open_pipe_env(program, args, &[], dialogs, trace)
    }

    /// [`Browser::open_pipe`] with `env` set on the child over the environment it inherits: each `(name, value)` replaces the inherited variable of that
    /// name. The one caller that needs it is a pinned sandbox run (D-14), whose browser gets a private `HOME` that holds its own certificate store.
    pub fn open_pipe_env(program: &std::path::Path, args: Vec<String>, env: &[(String, String)], dialogs: DialogPolicy, trace: bool) -> Result<Browser, LaunchError> {
        Browser::spawn_on_pipe(program, args, env, Surroundings::Inherited, dialogs, trace)
    }

    /// [`Browser::open_pipe`] for an app iris launches into a throwaway instance: the child's environment is EXACTLY `env` (nothing of iris's own is inherited)
    /// and its working directory is `cwd`. `confinement` is what the app and everything it starts may not execute.
    pub fn open_pipe_isolated(
        program: &std::path::Path,
        args: Vec<String>,
        env: &[(String, String)],
        cwd: &std::path::Path,
        dialogs: DialogPolicy,
        confinement: Option<iris_proc::confine::Confinement>,
    ) -> Result<Browser, LaunchError> {
        Browser::spawn_on_pipe(program, args, env, Surroundings::Only(cwd.to_path_buf(), confinement), dialogs, false)
    }

    fn spawn_on_pipe(program: &std::path::Path, args: Vec<String>, env: &[(String, String)], around: Surroundings, dialogs: DialogPolicy, trace: bool) -> Result<Browser, LaunchError> {
        launch::refuse_forbidden(&args)?;
        let env = env.to_vec();
        let pipes = Pipes::make().map_err(|e| LaunchError::Spawn(format!("the pipes: {e}")))?;
        let grant = pipes.child.grant();
        let supervisor = Supervisor::global().map_err(|e| LaunchError::Spawn(e.to_string()))?;
        let rest = args;
        let spawned = supervisor.spawn(Spec::browser(program).keeping(grant.keep_fds()), move |cmd: &mut Command| {
            cmd.args(&rest);
            if let Surroundings::Only(cwd, confinement) = &around {
                cmd.env_clear().current_dir(cwd);
                if let Some(c) = confinement {
                    c.apply(cmd);
                }
            }
            for (name, value) in &env {
                cmd.env(name, value);
            }
            // SAFETY: `pipes` is held until `spawn` has returned (it is taken apart below it).
            unsafe {
                grant.add_to(cmd);
            }
        });
        let Pipes { reservation, child, parent } = pipes;
        // the browser's ends and the reservation close here, spawn succeeded or not: from now Chrome's exit is the reader's EOF
        drop(child);
        drop(reservation);
        let child = spawned.map_err(|e| LaunchError::Spawn(e.to_string()))?;
        let shared = Arc::new(Shared::new(Writer::new(parent.write, trace), dialogs));
        let reader_shared = Arc::clone(&shared);
        let read = parent.read;
        let reader = std::thread::Builder::new()
            .name("iris-cdp-reader".to_string())
            .spawn(move || actor::reader_main(reader_shared, read))
            .map_err(|e| LaunchError::Spawn(format!("the reader task: {e}")))?;
        Ok(Browser { shared, child: Some(child), reader: Mutex::new(Some(reader)), version: None, emulated: Mutex::new(Emulated::default()) })
    }

    /// What iris has told this browser to look like (P8-33). Held only for the length of one read or write: never across a call.
    pub fn emulated(&self) -> std::sync::MutexGuard<'_, Emulated> {
        self.emulated.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[must_use]
    pub fn version(&self) -> Option<&VersionInfo> {
        self.version.as_ref()
    }

    #[must_use]
    pub fn pid(&self) -> u32 {
        self.child.as_ref().map_or(0, Supervised::pid)
    }

    /// The start time of the browser process as `iris-proc` read it when the child was spawned (field 22 of `stat`: the second half of its `(pid, start time)` identity), `None` when it could not be read.
    #[must_use]
    pub fn starttime(&self) -> Option<u64> {
        self.child.as_ref().and_then(|c| c.identity().starttime)
    }

    /// Is the browser process still running? A read of the held pidfd, never a signal.
    #[must_use]
    pub fn is_running(&self) -> bool {
        self.child.as_ref().is_some_and(|c| c.is_running().unwrap_or(true))
    }

    /// Wait up to the deadline for the browser process to exit (not to be reaped). `true` when it has.
    #[must_use]
    pub fn wait_exit(&self, deadline: Deadline) -> bool {
        self.child.as_ref().is_none_or(|c| c.wait_exit(deadline.remaining()).unwrap_or(false))
    }

    /// Close this side of the pipe and nothing else: no signal is sent. A Chrome on `--remote-debugging-pipe` exits when its pipe
    /// does (T-25), which is what a test then observes with [`Browser::wait_exit`].
    pub fn close_pipe(&self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        self.shared.writer.close();
        self.shared.cv.notify_all();
    }

    /// Every message text this browser was sent, when launched with `trace_sent`.
    #[must_use]
    pub fn sent(&self) -> Vec<String> {
        self.shared.writer.sent()
    }

    // -- the raw door and the typed door ------------------------------------------------------------------------------

    /// THE RAW DOOR: `method` with `params`, on `session` (`None` for a browser-level call such as `Target.*`), answered by the
    /// `result` object or an error. Bounded by `deadline`; a quiet pipe is [`CdpError::Timeout`] inside it.
    ///
    /// It refuses the methods that would run in the PAGE's world without naming one (I-7): `Runtime.evaluate` with no `contextId`,
    /// `Runtime.callFunctionOn` with no `objectId` or `executionContextId`, `DOM.resolveNode` with no `executionContextId`,
    /// `Page.addScriptToEvaluateOnNewDocument` with no `worldName`, `Runtime.addBinding` with no context name. The one way into the
    /// page's world is [`Browser::page_world`], whose call sites are listed and pinned.
    pub fn call(&self, session: Option<&str>, method: &str, params: Value, deadline: Deadline) -> Result<Value, CdpError> {
        crate::worlds::check_world_rule(method, &params)?;
        self.call_unchecked(session, method, params, deadline)
    }

    pub(crate) fn call_unchecked(&self, session: Option<&str>, method: &str, params: Value, deadline: Deadline) -> Result<Value, CdpError> {
        let id = self.shared.next_id.fetch_add(1, Ordering::SeqCst);
        self.call_numbered(id, session, method, params, deadline)
    }

    /// [`Browser::call_unchecked`] with the id chosen by the caller, who needs it BEFORE the message is sent (a capture registers its
    /// start's id so the reader can see that call's reply arrive in order).
    pub(crate) fn call_numbered(&self, id: u64, session: Option<&str>, method: &str, params: Value, deadline: Deadline) -> Result<Value, CdpError> {
        let started = Instant::now();
        let shared = &*self.shared;
        let level = page_level(session, method);
        {
            let st = shared.lock();
            if let Some(why) = &st.closed {
                return Err(CdpError::Closed(why.clone()));
            }
            if level {
                if let Some(d) = &st.pending_dialog {
                    return Err(CdpError::DialogOpen { kind: d.kind.clone(), message: d.message.clone() });
                }
            }
        }
        let bytes = actor::encode_message(id, session, method, params)?;
        shared.writer.send(&bytes, deadline).map_err(|e| match e {
            CdpError::Timeout { what, malformed, missed, .. } => CdpError::Timeout { what: format!("{method}: {what}"), waited: started.elapsed(), malformed, missed },
            other => other,
        })?;
        let mut st = shared.lock();
        loop {
            if let Some(reply) = st.responses.remove(&id) {
                return reply.result.map_err(|e| match e {
                    actor::ReplyError::Remote(code, message) => CdpError::Remote { method: method.to_string(), code, message },
                    actor::ReplyError::Unreadable(why) => CdpError::Unreadable { method: method.to_string(), why },
                });
            }
            if let Some(why) = &st.closed {
                return Err(CdpError::Closed(why.clone()));
            }
            if level {
                if let Some(d) = &st.pending_dialog {
                    let err = CdpError::DialogOpen { kind: d.kind.clone(), message: d.message.clone() };
                    st.ignored.insert(id);
                    return Err(err);
                }
            }
            let left = deadline.remaining();
            if left.is_zero() {
                if st.ignored.len() > 50_000 {
                    st.ignored.clear();
                }
                st.ignored.insert(id);
                return Err(CdpError::Timeout { what: format!("{method} (id={id})"), waited: started.elapsed(), malformed: st.malformed, missed: 0 });
            }
            st = shared.cv.wait_timeout(st, left).unwrap_or_else(std::sync::PoisonError::into_inner).0;
        }
    }

    /// Send and do not wait: for the answer to a dialog, the stop of a stream, `Browser.close`. The reply is dropped on arrival.
    pub fn send_no_wait(&self, session: Option<&str>, method: &str, params: Value) -> Result<(), CdpError> {
        crate::worlds::check_world_rule(method, &params)?;
        self.shared.send_ignored(session, method, params, Deadline::after(Duration::from_secs(2))).map(|_| ())
    }

    /// Hand every `Page.screencastFrame` the reader sees to `sink` (the take's relay), or stop (`None`). `Browser.stream_to` and `stream_off`.
    pub fn set_frame_sink(&self, sink: Option<std::sync::Arc<dyn crate::FrameSink>>) {
        self.shared.lock().frame_sink = sink;
    }

    /// Install a live take's observer of top-frame commits (`Browser.set_nav_watch`); `None` removes whatever is installed.
    pub fn set_nav_watch(&self, watch: Option<Arc<dyn crate::NavWatch>>) {
        let mut st = self.shared.lock();
        if watch.is_none() {
            st.nav_kinds.clear();
        }
        st.nav_watch = watch;
    }

    /// `clear_nav_watch(watch)`: remove `watch` only if it is still the one installed (a later take's is left alone).
    pub fn clear_nav_watch(&self, watch: &Arc<dyn crate::NavWatch>) {
        let mut st = self.shared.lock();
        if st.nav_watch.as_ref().is_some_and(|w| same_watch(w, watch)) {
            st.nav_watch = None;
            st.nav_kinds.clear();
        }
    }

    /// `nav_kind(loader)`: how the document `loader` was reached (`differentDocument`, `reload`, `historyDifferentDocument`, `type:<restored>`...), or `None` when this browser did not see it start.
    #[must_use]
    pub fn nav_kind(&self, loader: &str) -> Option<String> {
        self.shared.lock().nav_kinds.iter().find(|(l, _)| l == loader).map(|(_, k)| k.clone())
    }

    /// [`Browser::nav_kind`] as a handle an observer can keep: it borrows nothing and keeps no browser alive.
    #[must_use]
    pub fn nav_kinds(&self) -> Box<dyn Fn(&str) -> Option<String> + Send + Sync> {
        let shared = Arc::downgrade(&self.shared);
        Box::new(move |loader| shared.upgrade()?.lock().nav_kinds.iter().find(|(l, _)| l == loader).map(|(_, k)| k.clone()))
    }

    /// `nav_entry(session, timeout)`: the id of the navigation-history ENTRY the page on `session` is on now, or `None` when it could not be read (a dialog-blocked renderer, a session already gone, a
    /// malformed answer, no answer in time). The entry is the identity of a document in history: a back or forward navigation makes a NEW loader for an old entry, so a loader id cannot say "this is the
    /// page I typed in" and the entry can. A caller that gets `None` must treat it as "could be anything".
    #[must_use]
    pub fn nav_entry(&self, session: &str, timeout: Duration) -> Option<i64> {
        let got = self.call(Some(session), "Page.getNavigationHistory", codec::dict(vec![]), Deadline::after(timeout)).ok()?;
        let Some(Value::Int(index)) = got.get("currentIndex") else { return None };
        let Some(Value::List(entries)) = got.get("entries") else { return None };
        let entry = entries.get(usize::try_from(*index).ok()?)?;
        match entry.get("id") {
            Some(Value::Int(id)) => Some(*id),
            _ => None,
        }
    }

    /// Install a live take's observer of a tab switch (`Browser.set_switch_watch`); `None` removes it.
    pub fn set_switch_watch(&self, watch: Option<Arc<dyn crate::SwitchWatch>>) {
        self.shared.lock().switch_watch = watch;
    }

    /// Remove the switch observer only if it is still `watch`.
    pub fn clear_switch_watch(&self, watch: &Arc<dyn crate::SwitchWatch>) {
        let mut st = self.shared.lock();
        if st.switch_watch.as_ref().is_some_and(|w| same_watch(w, watch)) {
            st.switch_watch = None;
        }
    }

    /// Install the observer of the verbs' gate and focus readings (`Browser.set_gate_watch`); `None` removes it.
    pub fn set_gate_watch(&self, watch: Option<Arc<dyn crate::GateWatch>>) {
        self.shared.lock().gate_watch = watch;
    }

    /// Remove the gate observer only if it is still `watch`.
    pub fn clear_gate_watch(&self, watch: &Arc<dyn crate::GateWatch>) {
        let mut st = self.shared.lock();
        if st.gate_watch.as_ref().is_some_and(|w| same_watch(w, watch)) {
            st.gate_watch = None;
        }
    }

    /// `browser.note_gate(b, info)`: tell the gate observer (a live take's camera) what a verb's gate or focus reading found. NOTHING COMES BACK AND NOTHING IS SENT: the observer cannot change what the
    /// verb does, a browser with no observer ignores the call, and a panic in an observer is swallowed (a camera is never allowed to fail a verb).
    pub fn note_gate(&self, info: &Value) {
        let watch = self.shared.lock().gate_watch.clone();
        if let Some(w) = watch {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| w.note(info)));
        }
    }

    /// `browser.gate_wants(b, kind)`: does the observer ask the verb to take the extra reading `kind`? False for a browser with no observer and for anything that panics: with no one asking, the page is
    /// sent nothing.
    #[must_use]
    pub fn gate_wants(&self, kind: &str) -> bool {
        let watch = self.shared.lock().gate_watch.clone();
        watch.is_some_and(|w| std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| w.wants(kind))).unwrap_or(false))
    }

    /// A handle for a live take's frame tap to QUEUE `Page.stopScreencast` from the reader's thread (see [`StopHandle`]).
    #[must_use]
    pub fn stop_handle(&self) -> StopHandle {
        StopHandle { shared: std::sync::Arc::clone(&self.shared) }
    }

    /// A handle to stop and start a screencast again without waiting on anything (see [`RestartHandle`]).
    #[must_use]
    pub fn restart_handle(&self) -> RestartHandle {
        RestartHandle { shared: std::sync::Arc::downgrade(&self.shared) }
    }

    /// A clonable handle that sends to ONE scratch target, `session`, without awaiting a reply (the take's relay thread keeps one): see [`ScratchSender`]. The session is named here, once, by the site that
    /// minted the compositor's scratch; every send of the handle goes to it, so no later call can aim the page-world-shaped `Runtime.evaluate` at another session. A caller of this is a site in
    /// [`crate::worlds::SCRATCH_SENDER_SITES`] (pinned by `tests/worlds_sites.rs`).
    #[must_use]
    pub fn scratch_sender(&self, session: &str) -> ScratchSender {
        ScratchSender { shared: std::sync::Arc::clone(&self.shared), session: session.to_string() }
    }

    /// A generated command, typed in and typed out. Goes through [`Browser::call`], so the same refusals apply.
    pub fn command<C: CdpCommand>(&self, session: Option<&str>, cmd: &C, deadline: Deadline) -> Result<C::Returns, CdpError> {
        let value = self.call(session, C::METHOD, cmd.params(), deadline)?;
        Ok(C::decode(&value)?)
    }

    // -- the ordered log ----------------------------------------------------------------------------------------------

    /// The end of the log: a read from it sees only what arrives from now.
    #[must_use]
    pub fn cursor(&self) -> Cursor {
        self.shared.lock().log.end()
    }

    /// `Browser.clear_events()`: start the evidence buffer over. From now on the first [`crate::log::MAX_ENTRIES`] events (bar `Target.*`) are kept in
    /// arrival order and the overflow is counted ([`Browser::evidence`]).
    pub fn evidence_arm(&self) {
        self.shared.lock().evidence = Some(crate::actor::Evidence::default());
    }

    /// `Browser.events()` and `dropped_event_count()`: the events kept since [`Browser::evidence_arm`], oldest first, and how many arrived past the
    /// cap. Empty and 0 when nothing was armed.
    #[must_use]
    pub fn evidence(&self) -> (Vec<std::sync::Arc<crate::log::EventData>>, u64) {
        self.shared.lock().evidence.as_ref().map_or((Vec::new(), 0), |e| (e.events.clone(), e.dropped))
    }

    /// A wait switched the Network domain on for itself (`Browser._network_borrowed`): until it is given back the `Network.*` events are not evidence.
    pub fn set_network_borrowed(&self, on: bool) {
        self.shared.lock().network_borrowed = on;
    }

    /// `Browser.note_network_on`: `netwatch.arm` turned the Network domain on for the run's own evidence (a verify's watch, a one-shot's watch). Until a page switch forgets it, a load
    /// timeout names the requests still in flight ([`crate::stall`]); a domain enabled any other way (the sandbox pin's certificate read) does not make it.
    pub fn note_network_on(&self) {
        self.shared.lock().network_noted = true;
    }

    /// Has [`Browser::note_network_on`] been told since the last page switch.
    #[must_use]
    pub fn network_noted(&self) -> bool {
        self.shared.lock().network_noted
    }

    /// Is the Network domain borrowed by a wait.
    #[must_use]
    pub fn network_borrowed(&self) -> bool {
        self.shared.lock().network_borrowed
    }

    /// Everything stamped at or after `from`, in order.
    #[must_use]
    pub fn read_since(&self, from: Cursor) -> Read {
        self.shared.lock().log.since(from)
    }

    /// Entries the log has evicted since the start (counted, never silent).
    #[must_use]
    pub fn log_dropped(&self) -> u64 {
        self.shared.lock().log.dropped()
    }

    /// Messages the reader could not read as JSON or as a CDP message.
    #[must_use]
    pub fn malformed(&self) -> u64 {
        self.shared.lock().malformed
    }

    /// `(received, acked)` screencast frames since launch. They are equal on a healthy connection.
    #[must_use]
    pub fn frame_counts(&self) -> (u64, u64) {
        let received = self.shared.lock().frames_received;
        (received, self.shared.writer.acked())
    }

    /// Is a message being written to the pipe right now (the writer's gate is held)? A read-only look for tests that must start behind a blocked write.
    #[doc(hidden)]
    #[must_use]
    pub fn writer_held(&self) -> bool {
        self.shared.writer.held()
    }

    /// Control messages (frame acks, dialog answers) that could not be written because the stream was closed or torn first.
    #[must_use]
    pub fn control_dropped(&self) -> u64 {
        self.shared.writer.control_dropped()
    }

    /// Wait for the first entry at or after `from` that `pred` accepts. The wait ends at the deadline with a named timeout.
    pub fn wait_for(&self, from: Cursor, deadline: Deadline, what: &str, mut pred: impl FnMut(&Stamped) -> bool) -> Result<Stamped, CdpError> {
        let started = Instant::now();
        let mut at = from;
        let mut missed = 0;
        let mut st = self.shared.lock();
        loop {
            let read = st.log.since(at);
            missed += read.missed;
            for e in &read.entries {
                if pred(e) {
                    return Ok(e.clone());
                }
            }
            at = read.next;
            if let Some(why) = &st.closed {
                return Err(CdpError::Closed(why.clone()));
            }
            let left = deadline.remaining();
            if left.is_zero() {
                return Err(CdpError::Timeout { what: what.to_string(), waited: started.elapsed(), malformed: st.malformed, missed });
            }
            st = self.shared.cv.wait_timeout(st, left).unwrap_or_else(std::sync::PoisonError::into_inner).0;
        }
    }

    // -- dialogs ------------------------------------------------------------------------------------------------------

    /// The dialog a `Hold` session has not answered.
    #[must_use]
    pub fn pending_dialog(&self) -> Option<PendingDialog> {
        self.shared.lock().pending_dialog.clone()
    }

    /// The dialogs the page raised (newest 50) and how many there were in all.
    #[must_use]
    pub fn dialog_log(&self) -> (Vec<DialogRecord>, u64) {
        let st = self.shared.lock();
        (st.dialog_log.iter().cloned().collect(), st.dialog_total)
    }

    /// `Browser.clear_dialogs()`: forget the dialogs seen so far, a clean slate for whoever starts caring about them again (`arm_console` calls it: a sweep reuses one browser across
    /// routes, and route k's dialog must not become route k+1's evidence, and a sign-in page's must not become the route's). A dialog still OPEN is never touched.
    pub fn clear_dialogs(&self) {
        self.shared.lock().dialog_log.clear();
    }

    /// The values typed into credential fields on this browser. A dialog message the page raises from now on is recorded without them, and the ones already held are rewritten, so every
    /// reader of one (the step, the refusal while it is open, the log, the error a blocked call raises) is given the same words.
    pub fn set_page_secrets(&self, secrets: &[String]) {
        let mut st = self.shared.lock();
        st.page_secrets = secrets.iter().filter(|s| !s.is_empty()).cloned().collect();
        let held = st.pending_dialog.as_ref().map(|d| st.page_text(&d.message));
        if let (Some(d), Some(m)) = (st.pending_dialog.as_mut(), held) {
            d.message = m;
        }
        let logged: Vec<String> = st.dialog_log.iter().map(|e| st.page_text(&e.message)).collect();
        for (entry, message) in st.dialog_log.iter_mut().zip(logged) {
            entry.message = message;
        }
    }

    /// The values [`Browser::set_page_secrets`] was last given, for a caller that scrubs a page's words itself.
    #[must_use]
    pub fn page_secrets(&self) -> Vec<String> {
        self.shared.lock().page_secrets.clone()
    }

    /// `text` that the PAGE wrote, without the values typed on this browser, leading runs of them included (`withhold::scrub_page`). For a title, a console record or a background tab's
    /// dialog message; never for iris's own words, an address, a path or an element's name.
    #[must_use]
    pub fn page_text(&self, text: &str) -> String {
        self.shared.lock().page_text(text)
    }

    /// Rewrite the page's own text in the dialog log IN PLACE (`signin._scrub_dialogs`): `scrub` is applied to every `message` and `url`. A page builds the message of an `alert` from
    /// what it holds, so a sign-in that typed a credential removes it from the log where the verdict's `dialogs` and the `unverified:dialog` sentence read it.
    pub fn scrub_dialog_log(&self, scrub: &dyn Fn(&str) -> String) {
        let mut st = self.shared.lock();
        for entry in st.dialog_log.iter_mut() {
            entry.message = scrub(&entry.message);
            entry.url = scrub(&entry.url);
        }
        if let Some(held) = st.pending_dialog.as_mut() {
            held.message = scrub(&held.message);
        }
    }

    /// Answer the held dialog. Clears the hold only if it is still the one that was answered (a confirm whose answer raises another
    /// can have its opening read before the reply, and an unconditional clear would erase the new hold).
    pub fn answer_dialog(&self, accept: bool, deadline: Deadline) -> Result<(), CdpError> {
        self.answer_dialog_with(accept, None, deadline)
    }

    /// The policy this browser answers dialogs by (`Browser.dialog_mode`).
    #[must_use]
    pub fn dialog_policy(&self) -> DialogPolicy {
        self.shared.policy
    }

    /// [`Browser::answer_dialog`] with the text a PROMPT takes (`promptText`, sent only on an accept). The text is the caller's string and is never recorded.
    pub fn answer_dialog_with(&self, accept: bool, text: Option<&str>, deadline: Deadline) -> Result<(), CdpError> {
        let held = self.pending_dialog().ok_or_else(|| CdpError::Refused("no dialog is held".into()))?;
        let mut pairs = vec![("accept", Value::Bool(accept))];
        if let (true, Some(t)) = (accept, text) {
            pairs.push(("promptText", Value::Str(t.to_string())));
        }
        let params = codec::dict(pairs);
        let sent = self.call_unchecked(held.session.as_deref(), "Page.handleJavaScriptDialog", params, deadline);
        let mut st = self.shared.lock();
        if st.pending_dialog.as_ref().is_some_and(|d| d.seq == held.seq) {
            st.pending_dialog = None;
        }
        // THE LOG ENTRY SAYS WHAT BECAME OF IT (`Browser.answer_dialog` of the frozen Python sets `entry["answer"]`): a held dialog stays `held` in the log only until somebody answers it
        if sent.is_ok() {
            if let Some(entry) = st.dialog_log.iter_mut().find(|r| r.seq == held.seq) {
                entry.answered = Some(accept);
            }
        }
        drop(st);
        sent.map(|_| ())
    }

    /// Mark a navigation iris itself starts: a `beforeunload` it raises is accepted rather than dismissed (T-11).
    #[must_use]
    pub fn own_navigation(&self) -> OwnNavigation<'_> {
        self.shared.nav_depth.fetch_add(1, Ordering::SeqCst);
        OwnNavigation(&self.shared)
    }

    // -- attach and navigate ------------------------------------------------------------------------------------------

    /// Attach to the first page target with a flattened session, and turn `Page` and `Runtime` on for it.
    pub fn attach_page(&self, deadline: Deadline) -> Result<Page, CdpError> {
        use generated::target;
        let targets = self.command(None, &target::GetTargets { filter: None }, deadline)?;
        let info = targets.target_infos.iter().find(|t| t.type_ == "page").ok_or_else(|| CdpError::Refused("the browser has no page target".into()))?;
        self.attach_target(&info.target_id, deadline)
    }

    /// Attach to `target_id` with a flattened session, and turn `Page` and `Runtime` on for it.
    ///
    /// **`Page` is what makes a tab's dialog visible (T-10).** Headless Chrome answers the dialog a BACKGROUND tab raises by itself (a confirm is
    /// `false`, a prompt `null`) unless a session with the Page domain on is attached when it fires, so a tab iris watches needs this attach
    /// before the page's own script runs and not after: a session that never enabled `Page` sees no dialog, answers none and holds none.
    pub fn attach_target(&self, target_id: &str, deadline: Deadline) -> Result<Page, CdpError> {
        use generated::{page, runtime, target};
        let attached = self.command(None, &target::AttachToTarget { target_id: target_id.to_string(), flatten: Some(true) }, deadline)?;
        let session = attached.session_id;
        self.command(Some(&session), &page::Enable { enable_file_chooser_opened_event: None }, deadline)?;
        self.command(Some(&session), &runtime::Enable {}, deadline)?;
        Ok(Page { session, target_id: target_id.to_string() })
    }

    /// `Page.navigate`, then wait until the NEW document is complete, and say what was committed.
    ///
    /// `Page.navigate` answers on COMMIT, 1 to 3 ms (T-02), so nothing is evaluated on the strength of its answer. And its answer
    /// arrives BEFORE the lifecycle events it describes (T-03), so "was a document committed" is read from the loader's life in the
    /// ordered log (`frameStartedNavigating`, `frameNavigated`, `frameStoppedLoading`), never from what was or was not seen at the
    /// moment of the response. Readiness is `document.readyState` in iris's own world, polled until the deadline:
    /// a page whose subresource never answers is [`CdpError::NotReady`], a named state, never a pass (T-01).
    pub fn navigate(&self, page: &Page, url: &str, deadline: Deadline) -> Result<Navigated, CdpError> {
        self.navigate_with(page, url, deadline, &mut |_| Ok(()))
    }

    /// [`Browser::navigate`] with a look at the moment of the commit: `on_commit` runs once, as soon as `Page.navigate` has answered (what it says is the
    /// document just committed, or the error document of a refused connection, `error_text` set) and BEFORE the wait for the document to complete, so what it
    /// reads of the browser is as close to the document's own connection as a caller can get (D-14 reads the connection's certificate there). An `Err` from it
    /// is this call's answer and nothing more is waited for. It is not called when the command itself failed.
    pub fn navigate_with(&self, page: &Page, url: &str, deadline: Deadline, on_commit: &mut dyn FnMut(&Navigated) -> Result<(), CdpError>) -> Result<Navigated, CdpError> {
        use generated::page as pg;
        let _own = self.own_navigation();
        let r = self.command(Some(&page.session), &pg::Navigate { url: url.to_string(), referrer: None, transition_type: None, frame_id: None, referrer_policy: None }, deadline)?;
        on_commit(&Navigated { frame_id: r.frame_id.clone(), loader_id: r.loader_id.clone(), error_text: r.error_text.clone() })?;
        let Some(loader) = r.loader_id.clone() else {
            return match r.error_text {
                Some(e) => Err(CdpError::NoDocument { kind: "cancelled", detail: format!("{e} with no loader id") }),
                None => Ok(Navigated { frame_id: r.frame_id, loader_id: None, error_text: None }),
            };
        };
        if let Some(e) = &r.error_text {
            // An errorText is NOT "no document": a refused connection and an unresolvable host both set one and COMMIT
            // chrome-error://chromewebdata/, a document the arms judge. What is final is a STOP with no COMMIT for this loader.
            match self.await_loader(&loader, deadline.capped(NAV_DECISION)) {
                LoaderFate::StoppedWithoutCommit if r.is_download == Some(true) => return Err(CdpError::NoDocument { kind: "download", detail: e.clone() }),
                LoaderFate::StoppedWithoutCommit => return Err(CdpError::NoDocument { kind: "stopped", detail: e.clone() }),
                LoaderFate::Committed => {}
                // Chrome SAID it is a download, which a commit cannot contradict; the lifecycle events are only the corroboration and
                // never arrived. Reading on would poll `readyState` of the document still standing, which is `complete` about the OLD
                // page and says nothing about the url asked for (`iris/browser.py` `_navigate`, the same rule).
                LoaderFate::Undecided if r.is_download == Some(true) => return Err(CdpError::NoDocument { kind: "download", detail: e.clone() }),
                LoaderFate::Undecided => {}
            }
        }
        self.await_complete(page, &r.frame_id, deadline)?;
        Ok(Navigated { frame_id: r.frame_id, loader_id: Some(loader), error_text: r.error_text })
    }

    /// `Browser.begin_navigation(url)`: send `Page.navigate` WITHOUT waiting, and keep its reply for [`Browser::navigation_outcome`].
    ///
    /// A film that has to span a LOAD cannot block on one (a blocking wait would hold the film's own window, and the film starts first and navigates from inside it), and a raw
    /// send that threw the reply away was how a take of a PDF filmed `about:blank` and called it `recorded` (E8). The reply is left where every other reply is put and the id is
    /// remembered here, so nothing about WHEN the caller looks changes what it finds.
    ///
    /// # Errors
    /// The message could not be written (the pipe is gone), or the method is one the page-world rule refuses.
    pub fn begin_navigation(&self, page: &Page, url: &str) -> Result<(), CdpError> {
        let params = codec::dict(vec![("url", Value::Str(url.to_string()))]);
        crate::worlds::check_world_rule("Page.navigate", &params)?;
        let id = self.shared.next_id.fetch_add(1, Ordering::SeqCst);
        let bytes = actor::encode_message(id, Some(&page.session), "Page.navigate", params)?;
        // remembered BEFORE the write: the reply can be read the instant the message is out
        self.shared.lock().pending_nav = Some(id);
        if let Err(e) = self.shared.writer.send(&bytes, Deadline::after(Duration::from_secs(2))) {
            self.shared.lock().pending_nav = None;
            return Err(e);
        }
        Ok(())
    }

    /// [`Browser::begin_navigation`] that waits for its OWN reply (the commit, 1 to 3 ms on a local server) and shows it to `on_commit` before it returns, so a caller that must read
    /// something of the connection as the document commits (D-14's leaf check, for the film of `iris learn`) does it at the same instant [`Browser::navigate_with`] does and NOT after the
    /// film's window has run. The reply is LEFT where [`Browser::begin_navigation`] leaves it, so [`Browser::navigation_outcome`] reads it afterwards exactly as for a send that did not wait.
    /// What is not done here is the wait for the document to complete: the film runs on, which is what it is for.
    ///
    /// An `Err` from `on_commit` is this call's answer and nothing more is waited for. A reply that is the browser's error object, a browser that went away and a reply that did not come
    /// within `wait` are errors too (the message may have been sent: a caller that reads the page afterwards reads a document nothing has judged).
    ///
    /// # Errors
    /// The message could not be written, the method is one the page-world rule refuses, the reply was an error or did not come in time, or `on_commit` refused.
    pub fn begin_navigation_with(&self, page: &Page, url: &str, wait: Deadline, on_commit: &mut dyn FnMut(&Navigated) -> Result<(), CdpError>) -> Result<(), CdpError> {
        let started = Instant::now();
        self.begin_navigation(page, url)?;
        let id = self.shared.lock().pending_nav.ok_or_else(|| CdpError::Refused("the navigation that was just sent is not recorded".into()))?;
        let navigated = {
            let mut st = self.shared.lock();
            loop {
                if let Some(reply) = st.responses.get(&id) {
                    break match &reply.result {
                        Ok(result) => {
                            let text = |k: &str| result.get(k).and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string);
                            Navigated { frame_id: text("frameId").unwrap_or_default(), loader_id: text("loaderId"), error_text: text("errorText") }
                        }
                        Err(actor::ReplyError::Remote(code, message)) => return Err(CdpError::Remote { method: "Page.navigate".to_string(), code: *code, message: message.clone() }),
                        Err(actor::ReplyError::Unreadable(why)) => return Err(CdpError::Unreadable { method: "Page.navigate".to_string(), why: why.clone() }),
                    };
                }
                if let Some(why) = &st.closed {
                    return Err(CdpError::Closed(why.clone()));
                }
                let left = wait.remaining();
                if left.is_zero() {
                    return Err(CdpError::Timeout { what: format!("Page.navigate (id={id})"), waited: started.elapsed(), malformed: st.malformed, missed: 0 });
                }
                st = self.shared.cv.wait_timeout(st, left).unwrap_or_else(std::sync::PoisonError::into_inner).0;
            }
        };
        on_commit(&navigated)
    }

    /// `Browser.navigation_outcome()`: what the navigation [`Browser::begin_navigation`] sent produced, as the no-document error a [`Browser::navigate`] would have raised, or `None`.
    ///
    /// `None` means "no document is NOT established": the navigation produced one, or its reply has not been read yet, or the lifecycle has not decided. A caller that must refuse
    /// acts only on a `Some`, so an undecided navigation behaves exactly as it did before this existed rather than being refused on a guess. An `errorText` is never the answer
    /// by itself: a refused connection and an unresolvable host both set one and COMMIT Chrome's own error page, which is a document.
    #[must_use]
    pub fn navigation_outcome(&self) -> Option<CdpError> {
        let st = self.shared.lock();
        let id = st.pending_nav?;
        let reply = st.responses.get(&id)?;
        let Ok(result) = &reply.result else { return None };
        let error_text = result.get("errorText").and_then(Value::as_str).filter(|e| !e.is_empty())?;
        let is_download = matches!(result.get("isDownload"), Some(Value::Bool(true)));
        let loader = result.get("loaderId").and_then(Value::as_str).filter(|l| !l.is_empty());
        let Some(loader) = loader else {
            return Some(CdpError::NoDocument { kind: "cancelled", detail: format!("{error_text} with no loader id") });
        };
        let fate = st.loaders.get(loader).copied().unwrap_or_default();
        if fate.committed {
            return None;
        }
        if fate.stopped {
            return Some(CdpError::NoDocument { kind: if is_download { "download" } else { "stopped" }, detail: error_text.to_string() });
        }
        // undecided: the lifecycle has not said, and only Chrome's own word that it is a download decides it before then
        is_download.then(|| CdpError::NoDocument { kind: "download", detail: error_text.to_string() })
    }

    fn await_loader(&self, loader: &str, deadline: Deadline) -> LoaderFate {
        let mut st = self.shared.lock();
        loop {
            let l = st.loaders.get(loader).copied().unwrap_or_default();
            if l.committed {
                return LoaderFate::Committed;
            }
            if l.stopped {
                return LoaderFate::StoppedWithoutCommit;
            }
            let left = deadline.remaining();
            if left.is_zero() {
                return LoaderFate::Undecided;
            }
            st = self.shared.cv.wait_timeout(st, left).unwrap_or_else(std::sync::PoisonError::into_inner).0;
        }
    }

    /// The top frame the browser names NOW (`Page.getFrameTree`), as the frozen Python reads it before it creates its world (`browser.py`
    /// `_top_frame_id`): the frame `Page.navigate` named can be swapped by a cross-process navigation, so the world is made in the frame the
    /// tree names. A timeout is the browser's own silence and is returned as it is (never rounded into "the page is slow"); a tree with no
    /// frame id is `WorldUnavailable`.
    ///
    /// THE ANSWER IS REMEMBERED (`Browser._top_frame`): the tree is asked ONCE per page and again only after the top frame navigated (its
    /// `Page.frameNavigated` replaces the remembered id) or when [`Browser::forget_top_frame`] is called. Asking before every probe was one more
    /// question than the Python asks, and a browser that stopped answering `Page.getFrameTree` made every later probe wait out its own deadline.
    pub fn top_frame(&self, session: &str, deadline: Deadline) -> Result<String, CdpError> {
        if let Some(id) = self.shared.lock().top_frames.get(session).cloned() {
            return Ok(id);
        }
        let tree = self.call(Some(session), "Page.getFrameTree", codec::dict(vec![]), deadline)?;
        let id = tree
            .get("frameTree")
            .and_then(|t| t.get("frame"))
            .and_then(|f| f.get("id"))
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
            .map(str::to_string)
            .ok_or_else(|| CdpError::WorldUnavailable("the browser named no top frame, so iris has no world to look from".to_string()))?;
        self.shared.lock().top_frames.insert(session.to_string(), id.clone());
        Ok(id)
    }

    /// `_top_frame_id(fresh=True)`: forget the remembered top frame of `session`, so the next [`Browser::top_frame`] asks the tree again.
    pub fn forget_top_frame(&self, session: &str) {
        self.shared.lock().top_frames.remove(session);
    }

    /// `Browser._stall_note`: empty unless the Network domain was armed for evidence ([`Browser::note_network_on`]).
    fn stall_note(&self) -> String {
        if self.network_noted() {
            crate::stall::stall_note(&self.evidence().0)
        } else {
            String::new()
        }
    }

    fn await_complete(&self, page: &Page, frame_hint: &str, deadline: Deadline) -> Result<(), CdpError> {
        let started = Instant::now();
        let mut last = String::from(UNREAD);
        let mut no_world_since: Option<Instant> = None;
        let frame_owned = self.top_frame(&page.session, floored(deadline)).or_else(|e| if matches!(e, CdpError::Timeout { .. }) { Err(e) } else { Ok(frame_hint.to_string()) })?;
        let frame_id = frame_owned.as_str();
        loop {
            // the Python's first test of each turn (`remaining <= 0`): a deadline that has passed is a document that kept answering something
            // other than `complete` (`LoadTimeout`); a call made past it would only report its own timeout
            if deadline.expired() {
                return Err(CdpError::NotReady { last_state: last, waited: started.elapsed(), stalled: self.stall_note() });
            }
            match self.world(&page.session, frame_id, floored(deadline)) {
                Ok(world) => {
                    no_world_since = None;
                    let left = deadline.remaining();
                    match self.probe_with(&world, "document.readyState", false, floored(deadline)) {
                        Ok(Value::Str(s)) => {
                            if s == "complete" {
                                return Ok(());
                            }
                            last = s;
                        }
                        Ok(other) => last = format!("{other:?}"),
                        // a redirect destroys the context under the poll: retried until the deadline
                        Err(CdpError::Remote { message, .. }) if retriable(&message) => {}
                        // the load's own clock cut this poll: the document has been answering, and a slow box's answer did not fit in what was left, so it is the load
                        // that ran out (the check below says so, with the stall note), not a page that stopped answering
                        Err(CdpError::Timeout { .. }) if left < LAST_POLL_GRACE && last != UNREAD => {}
                        // a probe the page does not answer is a BUSY PAGE and stays the timeout it is (the Python re-raises a `CdpTimeout` from the poll:
                        // `_navigate`'s `except BrowserError` re-raises it, "A TIMEOUT IS A BUSY PAGE, NOT A MISSING WORLD"); `NotReady` is only the
                        // deadline passing while the document keeps answering something other than `complete`, or cutting its last poll (the arm above)
                        Err(e) => return Err(e),
                    }
                }
                // a frame mid-commit has no world for milliseconds; past the grace it is a refusal, not a wait out of the deadline
                Err(CdpError::WorldUnavailable(why)) => {
                    let since = *no_world_since.get_or_insert_with(Instant::now);
                    if since.elapsed() > WORLD_GRACE {
                        return Err(CdpError::WorldUnavailable(why));
                    }
                }
                // the same for a world the busy page never made: the browser's silence, in its own words
                Err(e) => return Err(e),
            }
            if deadline.expired() {
                return Err(CdpError::NotReady { last_state: last, waited: started.elapsed(), stalled: self.stall_note() });
            }
            std::thread::sleep(READY_POLL.min(deadline.remaining()));
        }
    }
}

/// The `last_state` of a document that has not yet answered the readyState poll.
const UNREAD: &str = "(unread)";

/// A readyState poll that goes out with less than this of the load's deadline left, after the document has already answered, is cut by the deadline and its silence says nothing about
/// the page: it is `NotReady`, not a CDP timeout. A page that stops answering with more than this left is still the timeout it is (a busy page).
const LAST_POLL_GRACE: Duration = Duration::from_millis(500);

/// The least a call of the readyState poll is given (`max(0.05, remaining)` in `browser.py` `probe` and `world_context`). A call that goes out with
/// 1 to 3 ms left would otherwise time out on a page that is answering, and a slow subresource would read as a CDP timeout instead of the
/// document's own `NotReady`; the Python never cuts a call below 50 ms.
const CALL_FLOOR: Duration = Duration::from_millis(50);

fn floored(deadline: Deadline) -> Deadline {
    if deadline.remaining() < CALL_FLOOR { Deadline::after(CALL_FLOOR) } else { deadline }
}

/// How long `Page.navigate` waits for the lifecycle to say what became of a loader whose answer carried an `errorText`.
pub const NAV_DECISION: Duration = Duration::from_secs(2);
/// How long a frame mid-commit may have no isolated world before that is called unavailable.
pub const WORLD_GRACE: Duration = Duration::from_secs(2);
const READY_POLL: Duration = Duration::from_millis(50);

fn retriable(message: &str) -> bool {
    ["Execution context was destroyed", "Cannot find context", "Inspected target navigated or closed"].iter().any(|m| message.contains(m))
}

enum LoaderFate {
    Committed,
    StoppedWithoutCommit,
    Undecided,
}

/// What a navigation came to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Navigated {
    pub frame_id: String,
    /// `None` for a same-document navigation.
    pub loader_id: Option<String>,
    /// Set for a refused connection and the like, which COMMIT an error document the arms judge.
    pub error_text: Option<String>,
}

impl Drop for Browser {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        // end the child first (SIGTERM to its group, a bounded grace, SIGKILL), then the reader sees EOF or the stop flag
        if let Some(mut child) = self.child.take() {
            let _ = child.terminate(Duration::from_secs(2));
        }
        self.shared.writer.close();
        self.shared.cv.notify_all();
        if let Some(h) = self.reader.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take() {
            let _ = h.join();
        }
    }
}

/// The write half the take's relay uses (P8-44 stage 4): `send_no_wait` to the SCRATCH document's session, from any thread.
///
/// `Runtime.evaluate` with no `contextId` runs in a document's main world, which the raw door refuses for a page (I-7). This is not a page: the session is the one iris created for a blank
/// target of its own (`visual::Scratch`, the compositor), where no page script ever ran, and it is the `send_no_wait("Runtime.evaluate", ..., session_id=comp.session_id)` of the frozen
/// Python's `_Relay`, `_Stamps` and `_Direction`. It is the one place the rule is stepped around, it names a method and a session and nothing else, and **it is bound to one session when it is
/// minted** ([`Browser::scratch_sender`]): a send takes no session, so a caller cannot hand it a page's. The minting sites are a closed list ([`crate::worlds::SCRATCH_SENDER_SITES`]) that a
/// test scans for, as it does for the page-world door (P8-44 security audit, INFO-1).
#[derive(Clone)]
pub struct ScratchSender {
    shared: std::sync::Arc<crate::actor::Shared>,
    session: String,
}

impl ScratchSender {
    /// `Runtime.evaluate` of `expression` in the scratch session's own world, sent and not awaited.
    ///
    /// # Errors
    /// The pipe is closed or the write did not finish inside `deadline`.
    pub fn evaluate(&self, expression: &str, deadline: Deadline) -> Result<(), CdpError> {
        let params = crate::codec::dict(vec![("expression", Value::Str(expression.to_string()))]);
        self.shared.send_ignored(Some(&self.session), "Runtime.evaluate", params, deadline).map(|_| ())
    }

    /// `HeapProfiler.collectGarbage` on the scratch session, sent and not awaited (the relay asks about once a second, P7-33).
    ///
    /// # Errors
    /// The pipe is closed or the write did not finish inside `deadline`.
    pub fn collect_garbage(&self, deadline: Deadline) -> Result<(), CdpError> {
        self.shared.send_ignored(Some(&self.session), "HeapProfiler.collectGarbage", crate::codec::dict(vec![]), deadline).map(|_| ())
    }
}

/// Are these two the same installed observer (the same allocation)?
fn same_watch<T: ?Sized>(a: &Arc<T>, b: &Arc<T>) -> bool {
    std::ptr::eq(Arc::as_ptr(a).cast::<()>(), Arc::as_ptr(b).cast::<()>())
}

/// What a take's relay holds to get a FRESH frame: a screencast is change-driven, so a page that stands still sends nothing more, and only a new screencast's first frame shows what is on it now.
/// It only queues (the writer thread writes), so it is safe under any lock and on any thread, and it keeps no browser alive.
#[derive(Clone)]
pub struct RestartHandle {
    shared: std::sync::Weak<crate::actor::Shared>,
}

impl RestartHandle {
    /// Queue `Page.stopScreencast` then `Page.startScreencast` (with `start` as its parameters) on `session`. `stopped` runs on the reader's thread when Chrome's answer to the stop is read: every
    /// frame the reader saw before it belongs to the screencast that was stopped, every frame after it was taken after this call. False when nothing could be queued (`stopped` never runs).
    pub fn restart_screencast(&self, session: &str, start: Value, stopped: Box<dyn FnOnce() + Send>) -> bool {
        let Some(shared) = self.shared.upgrade() else { return false };
        if !shared.queue_fenced(Some(session), "Page.stopScreencast", codec::dict(vec![]), stopped) {
            return false;
        }
        shared.queue_control(Some(session), "Page.startScreencast", start, false);
        true
    }
}

/// A clonable handle a live take's frame tap holds to QUEUE `Page.stopScreencast` from the reader's thread (the cap it meets inside a call): it only queues (the writer thread writes it), never waits and
/// never blocks, so it is safe where the reader may not write. It holds the shared state and not the [`Browser`], so dropping the last `Browser` never happens on the reader's thread.
#[derive(Clone)]
pub struct StopHandle {
    shared: std::sync::Arc<crate::actor::Shared>,
}

impl StopHandle {
    /// Queue a `Page.stopScreencast` on `session`; its reply is dropped on arrival.
    pub fn queue_stop_screencast(&self, session: &str) {
        self.shared.queue_control(Some(session), "Page.stopScreencast", codec::dict(vec![]), false);
    }
}
