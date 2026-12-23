//! The stdio server: the reader, a task per call, the reaper's thread, the stamp and the shutdown.
//!
//! **The shape (SPEC "MCP concurrency and cancellation").** One thread reads stdin, as the frozen server's one thread did, but it never runs a tool: a
//! `tools/call` becomes a task on its own thread, so the reader is always free to answer `ping`, to hear `notifications/cancelled` and to see a signal. Calls on one
//! session go through that session's gate in arrival order ([`crate::gate`]); calls on different sessions run in parallel. The reaper runs on a thread of its own.
//!
//! **Cancellation** is a flag the reader sets and the call's thread reads through `iris_cdp::cancel_scope`: every deadline the call asks then runs out at once, so
//! the call returns through the code's own refusals and the session it held is left as a timed-out call leaves it. A cancelled call is never answered (the client
//! stopped waiting, and the frozen server dropped a call that was still queued the same way).
//!
//! **Fault isolation.** A call that panics answers `-32603` naming the type and never its message (the message is where a credential travels), writes one line to
//! stderr with the place, and the server and every session it holds go on (`_call`'s contract, P6-16).
//!
//! **Shutdown.** Stdin EOF lets the calls in flight finish and answer (the Python answered every queued line first); a signal cancels every call and answers
//! nothing more. Either way the backend then closes every session this process holds, and the exit code is 128 plus the signal, or 0.
//!
//! **The stamp (C-17).** One line, `rust` or `python`, per answered `tools/call`, written BEFORE the reply is, so a harness that has the reply has the line.

use std::ffi::OsString;
use std::io::Write;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use iris_verdict::{userinfo, Value};

use crate::backend::{Backend, Cause, Done, Failure, Who};
use crate::digest;
use crate::gate::Gates;
use crate::protocol::{self, CallReq, Handled, Line, INTERNAL_ERROR};
use crate::stop::Stop;
use crate::table::{check_call, table, Table};
use crate::wire;

/// How the server is run.
#[derive(Clone, Debug)]
pub struct Options {
    /// The reaper's period (`TICK`, 5 s).
    pub tick: Duration,
    /// The downloads service's period while a download may be running (`downloads.SERVICE_FAST`).
    pub service_fast: Duration,
    /// The most calls in flight; the next is refused by name (a flood must not become a thread per line).
    pub max_inflight: usize,
    /// The file `IRIS_IMPL_LOG` names, or `None`.
    pub impl_log: Option<OsString>,
    /// Route SIGTERM and SIGHUP to the stop (the process's own server does; a test's does not).
    pub install_signals: bool,
    /// How long a stop waits for cancelled calls to come back before it closes the sessions anyway.
    pub drain: Duration,
    /// How long a SIGTERM or SIGHUP waits for the calls already running (the frozen handler only sets a flag, so a call in flight always finished and answered).
    pub grace: Duration,
    /// After a SIGINT has closed the sessions, die BY the signal (the frozen server's `KeyboardInterrupt` leaves the interpreter, which kills itself with SIGINT: the shell
    /// reads 130, a parent reads "signalled", and a line of `KeyboardInterrupt` is the last thing on stderr). Only the process's own server asks.
    pub die_by_sigint: bool,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            tick: Duration::from_secs(5),
            service_fast: Duration::from_millis(500),
            max_inflight: 64,
            impl_log: None,
            install_signals: false,
            drain: Duration::from_millis(1500),
            grace: Duration::from_secs(120),
            die_by_sigint: false,
        }
    }
}

thread_local! {
    /// Set on a call's thread: the panic hook then prints the place of a panic and never its message.
    static IN_CALL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Install the process's panic hook once: on a call's thread it prints `iris mcp: internal error: panic at <file>:<line>` (a message can hold a credential), on any
/// other thread it is the previous hook.
fn install_panic_hook() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if IN_CALL.with(std::cell::Cell::get) {
                let place = info.location().map_or_else(|| "unknown".to_string(), |l| format!("{}:{}", l.file().rsplit('/').next().unwrap_or("?"), l.line()));
                eprintln!("iris mcp: internal error: panic at {place}");
            } else {
                previous(info);
            }
        }));
    });
}

struct Shared<'a> {
    backend: &'a dyn Backend,
    table: &'static Table,
    gates: Gates,
    out: Mutex<Box<dyn Write + Send>>,
    inflight: Mutex<Vec<(Value, Arc<AtomicBool>)>>,
    idle: Condvar,
    inflight_n: AtomicUsize,
    stopping: AtomicBool,
    /// A SIGTERM or SIGHUP landed: a call already running finishes and answers, one that has not started never does.
    draining: AtomicBool,
    broken: AtomicBool,
    opts: Options,
    max_chars: usize,
    stop: Stop,
}

fn tool_error(reason: &str) -> Value {
    let reason = &userinfo::mask_text(reason);
    Value::dict(vec![
        ("content".to_string(), Value::List(vec![Value::dict(vec![("type".to_string(), Value::Str("text".to_string())), ("text".to_string(), Value::Str(reason.to_string()))])])),
        ("isError".to_string(), Value::Bool(true)),
    ])
}

fn tool_ok(text: String) -> Value {
    Value::dict(vec![("content".to_string(), Value::List(vec![Value::dict(vec![("type".to_string(), Value::Str("text".to_string())), ("text".to_string(), Value::Str(text))])]))])
}

/// A call that passed the table's checks and holds its place in its session's queue.
struct Prepared<'t> {
    checked: crate::table::Checked<'t>,
    reservation: Option<crate::gate::Reserved>,
    name: String,
    /// The urls of this call that hold a password, so an answer quoting one back quotes it masked.
    quoted: userinfo::Quoted,
}

/// What one call came to.
enum Outcome {
    /// A tool result (a payload, or an `isError` refusal).
    Result(Value),
    /// A JSON-RPC error object: an unplanned fault (`RpcError`), which carries no `resultType` in either era.
    Rpc(Value),
    /// Cancelled: nothing is answered.
    Cancelled,
}

impl Shared<'_> {
    fn stamp(&self, who: Who) {
        let Some(path) = self.opts.impl_log.as_ref().filter(|p| !p.is_empty()) else { return };
        let mut options = std::fs::OpenOptions::new();
        options.append(true).create(true);
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        if let Ok(mut file) = options.open(path) {
            let _ = file.write_all(format!("{}\n", who.word()).as_bytes());
        }
    }

    /// Write one reply line. A closed stdout ends the server cleanly (exit 0), as the Python's `_send` returning False did.
    fn send(&self, v: &Value) {
        if self.stopping.load(Ordering::SeqCst) || self.broken.load(Ordering::SeqCst) {
            return;
        }
        let line = wire::dumps(v);
        let mut out = self.out.lock().unwrap_or_else(PoisonError::into_inner);
        if out.write_all(line.as_bytes()).and_then(|()| out.write_all(b"\n")).and_then(|()| out.flush()).is_err() {
            self.broken.store(true, Ordering::SeqCst);
            drop(out);
            self.stop.wake();
        }
    }

    /// Check a call against the table (the reader does this, before the call has a thread) and take its place in its session's queue. `Err` is the answer, a
    /// refusal that needs no thread.
    fn prepare(&self, params: &Value) -> Result<Prepared<'static>, Value> {
        // a url this call hands iris, quoted back by an error or a sentence, is quoted masked
        let quoted = userinfo::Quoted::of_value(params);
        let checked = match check_call(self.table, params) {
            Ok(c) => c,
            Err(sentence) => return Err(tool_error(&quoted.apply(&sentence))),
        };
        // the ticket is taken HERE, in the order the lines arrived: threads reach a gate in any order
        let reservation = self.backend.session_key(checked.tool, &checked.args).map(|k| self.gates.reserve(&k));
        let name = match params.get("name") {
            Some(Value::Str(n)) => n.clone(),
            _ => "tools/call".to_string(),
        };
        Ok(Prepared { checked, reservation, name, quoted })
    }

    fn execute(&self, prepared: Prepared<'_>, cancel: &Arc<AtomicBool>) -> (Outcome, Who) {
        let Prepared { checked, reservation, name, quoted } = prepared;
        let turn = match reservation {
            Some(r) => match r.enter(cancel) {
                Some(t) => Some(t),
                None => return (Outcome::Cancelled, Who::Rust),
            },
            None => None,
        };
        if self.draining.load(Ordering::SeqCst) {
            // the signal landed before this call started: the frozen loop would never have read its line
            drop(turn);
            return (Outcome::Cancelled, Who::Rust);
        }
        IN_CALL.with(|c| c.set(true));
        let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            iris_cdp::cancel_scope(cancel, || self.backend.call(checked.tool, &checked.args, cancel))
        }));
        IN_CALL.with(|c| c.set(false));
        drop(turn);
        if cancel.load(Ordering::SeqCst) {
            return (Outcome::Cancelled, Who::Rust);
        }
        let done = match ran {
            Ok(d) => d,
            Err(_) => Done { payload: Err(Failure::Internal { exc: "panic".to_string() }), who: Who::Rust },
        };
        let outcome = match done.payload {
            // sealed as the document it is, BEFORE it is written as text and capped
            Ok(payload) => Outcome::Result(tool_ok(digest::result_text(quoted.seal_value(&payload), self.max_chars))),
            Err(Failure::Refusal(reason)) => Outcome::Result(tool_error(&quoted.apply(&reason))),
            Err(Failure::Expected { exc, detail }) => Outcome::Result(tool_error(&quoted.apply(&format!("{name} failed: {exc}: {detail}")))),
            Err(Failure::Internal { exc }) => Outcome::Rpc(Value::dict(vec![
                ("code".to_string(), Value::Int(INTERNAL_ERROR)),
                (
                    "message".to_string(),
                    Value::Str(format!(
                        "internal error: {name} raised {exc}. iris does not return the exception's detail (it can carry a credential); the session and the server are still running"
                    )),
                ),
            ])),
        };
        (outcome, done.who)
    }

    /// Run one prepared call to its envelope (and its stamp). `None` for a cancelled call.
    fn run_call(&self, req: &CallReq, prepared: Result<Prepared<'_>, Value>, cancel: &Arc<AtomicBool>) -> Option<Value> {
        let (outcome, who) = match prepared {
            Ok(p) => self.execute(p, cancel),
            Err(refusal) => (Outcome::Result(refusal), Who::Rust),
        };
        let envelope = match outcome {
            Outcome::Cancelled => return None,
            Outcome::Result(result) => protocol::reply(&req.id, result, req.modern),
            Outcome::Rpc(error) => Value::dict(vec![("jsonrpc".to_string(), Value::Str("2.0".to_string())), ("id".to_string(), req.id.clone()), ("error".to_string(), error)]),
        };
        self.stamp(who);
        Some(envelope)
    }

    fn begin(&self, id: &Value) -> Option<Arc<AtomicBool>> {
        let mut list = self.inflight.lock().unwrap_or_else(PoisonError::into_inner);
        if list.len() >= self.opts.max_inflight {
            return None;
        }
        let flag = Arc::new(AtomicBool::new(false));
        list.push((id.clone(), Arc::clone(&flag)));
        self.inflight_n.store(list.len(), Ordering::SeqCst);
        Some(flag)
    }

    fn finish(&self, flag: &Arc<AtomicBool>) {
        let mut list = self.inflight.lock().unwrap_or_else(PoisonError::into_inner);
        list.retain(|(_, f)| !Arc::ptr_eq(f, flag));
        self.inflight_n.store(list.len(), Ordering::SeqCst);
        drop(list);
        self.idle.notify_all();
    }

    fn cancel(&self, id: &Value) {
        for (rid, flag) in self.inflight.lock().unwrap_or_else(PoisonError::into_inner).iter() {
            if rid == id {
                flag.store(true, Ordering::SeqCst);
            }
        }
    }

    fn cancel_all(&self) {
        for (_, flag) in self.inflight.lock().unwrap_or_else(PoisonError::into_inner).iter() {
            flag.store(true, Ordering::SeqCst);
        }
    }

    /// Wait until no call is in flight, or `until` says to stop waiting.
    fn wait_idle(&self, until: &dyn Fn() -> bool) {
        let mut list = self.inflight.lock().unwrap_or_else(PoisonError::into_inner);
        while !list.is_empty() && !until() {
            let (g, _) = self.idle.wait_timeout(list, Duration::from_millis(25)).unwrap_or_else(PoisonError::into_inner);
            list = g;
        }
    }
}

/// Read until EOF, a stop, or a closed stdout. Returns the cause and `None`, or `Some(code)` when the input could not be read at all.
fn read_loop<'scope, 'env>(sh: &'env Shared<'env>, scope: &'scope std::thread::Scope<'scope, 'env>, fd: RawFd) -> Result<(), i32> {
    let mut buf: Vec<u8> = Vec::new();
    let mut scanned = 0usize;
    let mut chunk = vec![0u8; 65536];
    let wake = sh.stop.fileno();
    loop {
        if sh.stop.requested() || sh.broken.load(Ordering::SeqCst) {
            return Ok(());
        }
        let mut fds = [libc::pollfd { fd, events: libc::POLLIN, revents: 0 }, libc::pollfd { fd: wake, events: libc::POLLIN, revents: 0 }];
        // SAFETY: `poll` over two descriptors in a local array, no timeout.
        let n = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
        if n < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(1);
        }
        if fds[1].revents != 0 {
            sh.stop.drain();
            continue;
        }
        if fds[0].revents == 0 {
            continue;
        }
        // SAFETY: reading into a buffer this function owns.
        let got = unsafe { libc::read(fd, chunk.as_mut_ptr().cast(), chunk.len()) };
        if got < 0 {
            let kind = std::io::Error::last_os_error().kind();
            if matches!(kind, std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock) {
                continue;
            }
            return Err(1);
        }
        if got == 0 {
            // an unterminated last line at EOF is still a request
            if !buf.iter().all(u8::is_ascii_whitespace) {
                let tail = std::mem::take(&mut buf);
                dispatch(sh, scope, &tail);
            }
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..usize::try_from(got).unwrap_or(0)]);
        while let Some(i) = buf[scanned..].iter().position(|b| *b == b'\n') {
            let end = scanned + i;
            let line: Vec<u8> = buf.drain(..=end).take(end).collect();
            scanned = 0;
            dispatch(sh, scope, &line);
        }
        scanned = buf.len();
    }
}

fn trimmed(raw: &[u8]) -> &[u8] {
    let start = raw.iter().position(|b| !b.is_ascii_whitespace()).unwrap_or(raw.len());
    let end = raw.iter().rposition(|b| !b.is_ascii_whitespace()).map_or(start, |p| p + 1);
    &raw[start..end]
}

/// One line from the reader: a cancel, or a message to answer.
fn dispatch<'scope, 'env>(sh: &'env Shared<'env>, scope: &'scope std::thread::Scope<'scope, 'env>, raw: &[u8]) {
    let line = trimmed(raw);
    if line.is_empty() {
        return;
    }
    if line.windows(23).any(|w| w == b"notifications/cancelled") {
        if let Ok(msg) = wire::parse_line(line) {
            if let Some(id) = protocol::cancel_target(&msg) {
                sh.cancel(&id);
                return;
            }
        }
    }
    match protocol::answer_line(line, sh.table) {
        Line::Nothing => {}
        Line::Reply(v) => sh.send(&v),
        Line::One(Handled::Nothing) => {}
        Line::One(Handled::Reply(v)) => sh.send(&v),
        Line::One(Handled::CallRefused(v)) => {
            sh.stamp(Who::Rust);
            sh.send(&v);
        }
        Line::One(Handled::Call(req)) => spawn_call(sh, scope, req),
        Line::Batch(items) => {
            // a batch is answered as one list, each member by its own id; a call inside it runs in order on a task of its own, so the reader stays free
            let flag = sh.begin(&Value::Null);
            scope.spawn(move || {
                let mut replies = Vec::new();
                for item in items {
                    match item {
                        Handled::Nothing => {}
                        Handled::Reply(v) => replies.push(v),
                        Handled::CallRefused(v) => {
                            sh.stamp(Who::Rust);
                            replies.push(v);
                        }
                        Handled::Call(req) => {
                            let member = Arc::new(AtomicBool::new(false));
                            let prepared = sh.prepare(&req.params);
                            if let Some(v) = sh.run_call(&req, prepared, &member) {
                                replies.push(v);
                            }
                        }
                    }
                }
                if !replies.is_empty() {
                    sh.send(&Value::List(replies));
                }
                if let Some(f) = flag {
                    sh.finish(&f);
                }
            });
        }
    }
}

fn spawn_call<'scope, 'env>(sh: &'env Shared<'env>, scope: &'scope std::thread::Scope<'scope, 'env>, req: CallReq) {
    let Some(flag) = sh.begin(&req.id) else {
        // refused by name, answered and stamped like any call
        sh.stamp(Who::Rust);
        let refusal = tool_error(&format!("iris mcp has {} calls in flight, its limit; send this one again when one has answered", sh.opts.max_inflight));
        sh.send(&protocol::reply(&req.id, refusal, req.modern));
        return;
    };
    // the checks and the ticket on the reader, the work on a thread
    let prepared = sh.prepare(&req.params);
    scope.spawn(move || {
        if let Some(envelope) = sh.run_call(&req, prepared, &flag) {
            sh.send(&envelope);
        }
        sh.finish(&flag);
    });
}

/// The reaper and the downloads service, on a thread of their own. Returns when `quit` is set.
fn ticker(sh: &Shared<'_>, quit: &(Mutex<bool>, Condvar)) {
    let mut next_tick = Instant::now() + sh.opts.tick;
    let mut next_service = Instant::now() + sh.opts.tick;
    loop {
        let wake = next_tick.min(next_service);
        {
            let mut done = quit.0.lock().unwrap_or_else(PoisonError::into_inner);
            while !*done && Instant::now() < wake {
                let (g, _) = quit.1.wait_timeout(done, wake.saturating_duration_since(Instant::now())).unwrap_or_else(PoisonError::into_inner);
                done = g;
            }
            if *done {
                return;
            }
        }
        if Instant::now() >= next_tick {
            // a reaper that panics must never end the server
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| sh.backend.tick())).is_err() {
                eprintln!("iris mcp: internal error: the reaper panicked");
            }
            next_tick = Instant::now() + sh.opts.tick;
        }
        if Instant::now() >= next_service {
            let busy = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| sh.backend.service())).unwrap_or(false);
            next_service = Instant::now() + if busy { sh.opts.service_fast } else { sh.opts.tick };
        }
    }
}

/// Serve `input` (a descriptor) until EOF or a stop, answering on `out`. Returns the process's exit code: 0, 1 when the input cannot be read, or 128 plus the
/// signal that stopped it. Every session the backend holds is closed before it returns.
pub fn serve(backend: &dyn Backend, input: RawFd, out: Box<dyn Write + Send>, opts: &Options) -> i32 {
    install_panic_hook();
    let Ok(stop) = Stop::new() else {
        eprintln!("iris mcp: could not make the stop pipe");
        return 1;
    };
    let shared = Shared {
        backend,
        table: table(),
        gates: Gates::default(),
        out: Mutex::new(out),
        inflight: Mutex::new(Vec::new()),
        idle: Condvar::new(),
        inflight_n: AtomicUsize::new(0),
        stopping: AtomicBool::new(false),
        draining: AtomicBool::new(false),
        broken: AtomicBool::new(false),
        opts: opts.clone(),
        max_chars: digest::cap_chars(),
        stop,
    };
    let handlers = opts.install_signals.then(|| shared.stop.install());
    let quit = (Mutex::new(false), Condvar::new());
    let mut code = 0;
    std::thread::scope(|scope| {
        let sh = &shared;
        let tick_quit = &quit;
        let ticker_thread = scope.spawn(move || ticker(sh, tick_quit));
        let read = read_loop(sh, scope, input);
        let stopped_by_signal = sh.stop.requested();
        if let Err(c) = read {
            code = c;
        }
        // THE ORDER. A signal cancels every call and answers nothing more; EOF lets the calls in flight finish and answer (the frozen server answered every
        // queued line first), unless a signal arrives while it waits.
        let graceful = |sig: i32| sig == libc::SIGTERM || sig == libc::SIGHUP;
        if stopped_by_signal && graceful(sh.stop.signum()) {
            // SIGTERM and SIGHUP: the handler only set a flag, so the call in flight finishes and is answered; nothing that had not started runs
            sh.draining.store(true, Ordering::SeqCst);
            let until = Instant::now() + sh.opts.grace;
            sh.wait_idle(&|| Instant::now() >= until || sh.broken.load(Ordering::SeqCst));
            sh.stopping.store(true, Ordering::SeqCst);
            sh.cancel_all();
            let until = Instant::now() + sh.opts.drain;
            sh.wait_idle(&|| Instant::now() >= until);
        } else if stopped_by_signal {
            // SIGINT: a `KeyboardInterrupt` out of the loop, the call in flight is interrupted and answers nothing
            sh.stopping.store(true, Ordering::SeqCst);
            sh.cancel_all();
            let until = Instant::now() + sh.opts.drain;
            sh.wait_idle(&|| Instant::now() >= until);
        } else {
            sh.wait_idle(&|| sh.stop.requested() || sh.broken.load(Ordering::SeqCst));
            if sh.stop.requested() || sh.broken.load(Ordering::SeqCst) {
                sh.stopping.store(true, Ordering::SeqCst);
                sh.cancel_all();
                let until = Instant::now() + sh.opts.drain;
                sh.wait_idle(&|| Instant::now() >= until);
            }
        }
        *quit.0.lock().unwrap_or_else(PoisonError::into_inner) = true;
        quit.1.notify_all();
        let _ = ticker_thread.join();
        let cause = match sh.stop.signum() {
            0 => Cause::Eof,
            s if s == libc::SIGTERM => Cause::Sigterm,
            s if s == libc::SIGHUP => Cause::Sighup,
            s if s == libc::SIGINT => Cause::Sigint,
            _ => Cause::Signal,
        };
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| sh.backend.shutdown(cause))).is_err() {
            eprintln!("iris mcp: internal error: closing the sessions panicked");
        }
        sh.stopping.store(true, Ordering::SeqCst);
    });
    let signum = shared.stop.signum();
    if signum == libc::SIGINT && opts.die_by_sigint {
        // the sessions are closed and nothing is left to say: put the disposition back and take the signal, as the interpreter does after an unhandled `KeyboardInterrupt`
        drop(handlers);
        eprintln!("KeyboardInterrupt");
        // SAFETY: the default disposition for SIGINT, then the signal to this thread; if it somehow survives, the exit code below is the shell's own reading of it.
        unsafe {
            libc::signal(libc::SIGINT, libc::SIG_DFL);
            libc::raise(libc::SIGINT);
        }
    }
    match signum {
        0 => code,
        s => 128 + s,
    }
}
