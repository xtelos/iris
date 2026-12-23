//! The MCP server's tools, over the front's own verbs (P8-40).
//!
//! `iris-mcp` owns the protocol, the scheduling and the stamp; this module owns what a tool DOES. A tool that the frozen server builds an argv for
//! ([`argv`]) is run the way the frozen server runs it: the argv is parsed with the real parser (here [`crate::argparse`]), and the verb runs in this
//! process, not in a child. [`route::decide`] is the one place that chooses who answers: `Native` is the payload (stamped `rust`), and `Python` is the
//! frozen `bin/iris` run as a child with stdin closed and stdout captured (stamped `python`, C-17), for a verb the table still sends there.
//!
//! A tool whose verb needs a session this process holds (the session block, the reads and the acts of a held session) is not served yet: it answers a
//! named refusal. The stage plan in `docs/phase8/SESSION-MAP.md` (P8-40) says which stage brings each.

pub mod acting;
pub mod argv;
pub mod held;
pub mod live;
pub mod shared;

use std::ffi::{OsStr, OsString};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use iris_mcp::{Backend, Done, Failure, Options, Tool, Who};
use iris_script::credentials;
use iris_script::pyjson::{self, LoadError};
use iris_script::signin as script_signin;
use iris_state::dirs::{Platform, ProcessEnv};
use iris_verdict::{text, Value};

use crate::argparse::{self, Kind};
use crate::handoff::{PythonLauncher, RealPython};
use crate::route::{self, Decision, Handler, Route, Table};

use argv::{Plan, ToolErr};

/// `_TOOL_ERROR_LIMIT`: the longest tool-error line `_call` returns.
const TOOL_ERROR_LIMIT: usize = 2000;

/// The exception classes `mcp_server._call` answers as a tool error: `except (ValueError, TypeError, KeyError, AttributeError, OSError, browser.BrowserError)`, with the subclasses a
/// verb raises (`CdpTimeout` and `DialogOpen` are `BrowserError`s, `JSONDecodeError` a `ValueError`).
const EXPECTED_EXCEPTIONS: [&str; 9] = ["ValueError", "TypeError", "KeyError", "AttributeError", "OSError", "BrowserError", "CdpTimeout", "DialogOpen", "JSONDecodeError"];

/// `_call`'s except arm: `<tool> failed: <Type>: <detail>`, the detail scrubbed of every configured password, escaped and bounded.
fn expected_with(exc: &str, detail: &str, configured: &[credentials::Secret]) -> Failure {
    let scrubbed = script_signin::scrub_known(detail, false, configured);
    Failure::Expected { exc: exc.to_string(), detail: text::printable(&scrubbed, Some(TOOL_ERROR_LIMIT)).into_string() }
}

/// `_call` for an exception a verb raised: a class in its tuple is a tool error naming the type and the message (scrubbed of every configured password, escaped, bounded); any
/// other `Exception` is the -32603 that names the type and nothing of the message (it is where a credential would travel).
fn failure_of(raised: &held::Raised, configured: &[credentials::Secret]) -> Failure {
    if EXPECTED_EXCEPTIONS.contains(&raised.exc) {
        expected_with(raised.exc, &raised.detail, configured)
    } else {
        Failure::Internal { exc: raised.exc.to_string() }
    }
}

/// A call's lease on its session's record, ended on EVERY exit: the frozen server ends it in a `finally` (`mcp_server._call`), so a call that unwinds (the server catches a panic and
/// answers -32603) must not leave the session leased, which keeps the box-wide reaper off it for the whole lease bound (900 s).
struct CallLease<'h> {
    host: &'h iris_ritual::sessions::Host<'static>,
    sid: String,
}

impl<'h> CallLease<'h> {
    /// The lease on `sid`, when this process holds the session and the lease landed.
    fn take(host: &'h iris_ritual::sessions::Host<'static>, sid: &str) -> Option<CallLease<'h>> {
        host.lease(sid).then(|| CallLease { host, sid: sid.to_string() })
    }
}

impl Drop for CallLease<'_> {
    fn drop(&mut self) {
        self.host.end_call(&self.sid);
    }
}

/// What the tool does with the payload the verb printed.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Post {
    /// The payload as it is.
    Plain,
    /// `_escaped`: every string, keys included, through `text.printable` (the listings).
    Escaped,
    /// `_sessions`: the rows, optionally only mine, with their count and whether the registry is persisted, then escaped.
    Sessions { mine: bool },
    /// `digest.carry_timeline` (`iris_record`): the timeline whole when it fits, else a summary that says it was cut.
    CarryTimeline,
}

/// What a tool's planning came to: an argv to run, or an answer built before any argv exists.
enum Planned {
    Argv(Vec<String>),
    Answer(Value),
}

/// The tools of this server that run a verb of the front.
pub struct FrontBackend {
    table: Table,
    python: Mutex<RealPython>,
}

impl FrontBackend {
    #[must_use]
    pub fn new(table: Table, python: RealPython) -> FrontBackend {
        FrontBackend { table, python: Mutex::new(python) }
    }

    /// `_call`'s except arm: `<tool> failed: <Type>: <detail>`, the detail scrubbed of every configured password, escaped and bounded.
    fn expected(&self, exc: &str, detail: &str) -> Failure {
        expected_with(exc, detail, &credentials::passwords(Platform::current(), &ProcessEnv))
    }

    /// What an exception a verb raised and nothing caught becomes (`_call`): a tool error for a class its `except` lists, the type alone for any other.
    fn raised(&self, raised: &held::Raised) -> Failure {
        failure_of(raised, &credentials::passwords(Platform::current(), &ProcessEnv))
    }

    fn plan(&self, name: &str, args: &Value) -> Option<(Result<Planned, ToolErr>, Post)> {
        let argv_of = |plan: Plan| plan.map(Planned::Argv);
        let built = |b: argv::Built| b.map(|inner| match inner {
            Ok(argv) => Planned::Argv(argv),
            Err(answer) => Planned::Answer(answer),
        });
        Some(match name {
            // the session block runs only inside the server, where the one host is
            "iris_open" if shared::is_server() => (argv_of(argv::open(args)), Post::Plain),
            "iris_close" if shared::is_server() => {
                // THE SESSION ID IS SHAPE-CHECKED BEFORE ANY ARGV EXISTS (P7-16, LOW-1): it is the bare positional of `session close`, so `--everyone` would parse as the flag
                match argv::truthy_arg(args, "session").and_then(argv::sid_problem) {
                    Some(why) => (Ok(Planned::Answer(iris_ritual::sessions::res("refused:session-id", None, None, &why, vec![]))), Post::Plain),
                    None => (argv_of(argv::close(args)), Post::Plain),
                }
            }
            "iris_sessions" if shared::is_server() => (argv_of(argv::sessions(args)), Post::Sessions { mine: argv::is_true(args, "mine") }),
            // the reading verbs of a session: one-shot forms on `decide`, held forms over the session this process holds (`held`)
            "iris_observe" => (argv_of(argv::observe(args)), Post::Plain),
            "iris_look" => (argv_of(argv::look(args)), Post::Plain),
            "iris_measure" => (argv_of(argv::measure(args)), Post::Plain),
            "iris_check" => (argv_of(argv::check(args)), Post::Plain),
            "iris_wait" => (argv_of(argv::wait(args)), Post::Plain),
            "iris_pause" => (argv_of(argv::pause(args)), Post::Plain),
            "iris_tabs" => (argv_of(argv::tabs(args)), Post::Plain),
            // the acting tools: over a session this process holds (`acting`); the registry's refusal for every other name
            "iris_act" => (argv_of(argv::act(args)), Post::Plain),
            "iris_upload" => (argv_of(argv::upload(args)), Post::Plain),
            "iris_flow" => (argv_of(argv::flow(args)), Post::Plain),
            "iris_baseline" => (built(argv::baseline(args)), Post::Plain),
            "iris_snap" => (built(argv::snap(args)), Post::Plain),
            _ => return self.plan_cli(name, args).map(|(p, post)| (p.map(Planned::Argv), post)),
        })
    }

    fn plan_cli(&self, name: &str, args: &Value) -> Option<(Plan, Post)> {
        Some(match name {
            "iris_doctor" => (argv::doctor(args), Post::Plain),
            "iris_ports" => (argv::ports(args), Post::Plain),
            "iris_shoot" => (argv::shoot(args), Post::Plain),
            "iris_prove" => (argv::prove(args), Post::Plain),
            "iris_sweep" => (argv::sweep(args), Post::Plain),
            "iris_verify" => (argv::verify(args), Post::Plain),
            // P8-44 stage 7: the take. `route::decide` hands it to `record_cli`, which answers every take itself (since P8-48c stage 4 nothing of the verb goes to the frozen Python; only a conformance table that names one sends it there, as a child)
            "iris_record" => (argv::record(args), Post::CarryTimeline),
            "iris_serve" => (argv::serve(args), Post::Plain),
            "iris_down" => (argv::down(args), Post::Plain),
            "iris_flow_validate" => (argv::flow_validate(args), Post::Escaped),
            "iris_profiles" => (argv::profiles(args), Post::Escaped),
            _ => return None,
        })
    }

    /// `bitrate` is the raw value an `iris_record` call carries (the frozen server sets it on the parsed namespace, never in the argv): the native take reads it as it is, and a run that goes to the
    /// Python as a child is handed the float it comes to (`record_cli::child_bitrate`) with the frozen server's own note put back in the answer.
    fn run(&self, argv: &[String], bitrate: Option<&Value>, cancel: &Arc<AtomicBool>) -> Result<(Value, Who), Failure> {
        let parsed = argparse::parse(argv);
        match parsed.kind {
            Kind::Ok => {}
            Kind::Error { prog, message } => {
                // `_ns`: argparse's exit becomes a ValueError carrying what it printed, newlines folded
                let said = route::parse_failure_text(prog, &message);
                let flat = said.trim().replace('\n', " ");
                return Err(self.expected("ValueError", &format!("bad arguments: {}", if flat.is_empty() { "rejected" } else { &flat })));
            }
            // an argv this module builds never asks for help and never stops at a group: a fault, never a payload
            Kind::Help | Kind::Version | Kind::GroupUsage { .. } => return Err(Failure::Internal { exc: "SystemExit".to_string() }),
        }
        // A SESSION THIS PROCESS HOLDS is read over its own browser and its own ref table (the CLI forms, below, are the registry's refusal for every other name)
        if let Some(shared) = shared::get() {
            if let Some(sid) = held::live_target(&shared.host, &parsed) {
                return match held::answer(&shared.host, &parsed, sid) {
                    Ok(value) => self.load(&crate::doctor::render_flat(value, true)).map(|v| (v, Who::Rust)),
                    // an empty type is the named refusal of a call with no native path, never an exception
                    Err(raised) if raised.exc.is_empty() => Err(Failure::Refusal(raised.detail)),
                    Err(raised) => Err(self.raised(&raised)),
                };
            }
        }
        // a configuration location that cannot be named as text (D-21b): a tool error that names the location, for `iris_open` and for every other tool whose verb reads it (the CLI prints the
        // same words on stderr, and `route::decide` refuses with them first; over a tool the stdout would be empty, which would read as a decode error)
        if let Some(said) = route::without_config_location(&parsed, &self.table, &ProcessEnv) {
            return Err(self.expected("OSError", &said));
        }
        // `look` of a repo that resolves, with no route: the frozen server's `_call` answers the `AttributeError` its `cmd_look` raises as a TOOL ERROR (`iris_look failed: AttributeError: ...`), so the answer
        // here is a tool error too, with the true sentence (P8-48c review F1; `conformance/ALLOWED-DIFFERENCES.md`, `a-traceback-is-a-named-refusal`). Never a normal result
        // ONLY where the table says the front answers `look`: a conformance table that keeps `look` on the Python (`look=python`, `*=python`) goes to the child, which answers the traceback itself and is
        // stamped `python`, as `without_config_location` above acts only for a native entry
        if parsed.path == "look" && matches!(self.table.get("look"), Some(Route::Native { .. })) {
            if let Some(said) = crate::look_cli::mcp_refusal(&parsed) {
                return Err(Failure::Refusal(said));
            }
        }
        let os: Vec<OsString> = argv.iter().map(OsString::from).collect();
        let held_bitrate = crate::record_cli::BitrateAsk::hold(bitrate.cloned());
        let decided = route::decide(&os, &self.table);
        drop(held_bitrate);
        match decided {
            Decision::Native(answer) => {
                if !answer.stderr.is_empty() {
                    // the Python server's handler wrote to its own stderr, which is not the protocol's channel
                    let _ = std::io::stderr().write_all(answer.stderr.as_bytes());
                }
                self.load(&answer.stdout).map(|v| (v, Who::Rust))
            }
            Decision::Python(_) => {
                let mut os = os;
                // P8-44 review F2: the child has only an argv, whose `--bitrate` is a float, so the value is handed as the float the frozen server's `recorder.record` would treat it as, and the note
                // the child prints for it is put back as the frozen server's own (`record_cli::child_bitrate`)
                let mut put_back = None;
                if let Some(v) = bitrate {
                    let (arg, note) = crate::record_cli::child_bitrate(v);
                    os.push(OsString::from(format!("--bitrate={arg}")));
                    put_back = note;
                }
                self.child(&os, cancel).and_then(|out| self.load(&out)).map(|mut v| {
                    if let Some((child, frozen)) = &put_back {
                        crate::record_cli::put_back_note(&mut v, child, frozen);
                    }
                    (v, Who::Python)
                })
            }
        }
    }

    /// `json.loads(buf.getvalue())`.
    fn load(&self, stdout: &str) -> Result<Value, Failure> {
        match pyjson::loads_text(stdout.as_bytes()) {
            Ok(v) => Ok(v),
            Err(LoadError::Message(m)) => Err(self.expected("JSONDecodeError", &m)),
            Err(LoadError::Recursion) => Err(Failure::Internal { exc: "RecursionError".to_string() }),
        }
    }

    /// The frozen Python as a child: stdin closed, stdout captured, killed when the call is cancelled. Its stderr is the server's own.
    fn child(&self, args: &[OsString], cancel: &Arc<AtomicBool>) -> Result<String, Failure> {
        let path = {
            let mut python = self.python.lock().unwrap_or_else(PoisonError::into_inner);
            if python.path().is_none() {
                if let Err(message) = python.prepare() {
                    return Err(self.expected("OSError", &message));
                }
            }
            python.path().map(std::path::Path::to_path_buf)
        };
        let Some(path) = path else { return Err(self.expected("OSError", "iris: the Python fallback was not prepared")) };
        let mut child = match Command::new(&path).args(args).stdin(Stdio::null()).stdout(Stdio::piped()).spawn() {
            Ok(c) => c,
            Err(e) => return Err(self.expected("OSError", &format!("iris: could not run the Python fallback at {}: {e}", path.display()))),
        };
        let Some(mut pipe) = child.stdout.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Failure::Internal { exc: "OSError".to_string() });
        };
        let reader = std::thread::spawn(move || {
            let mut bytes = Vec::new();
            let _ = pipe.read_to_end(&mut bytes);
            bytes
        });
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) => {
                    if cancel.load(Ordering::SeqCst) {
                        // a pid this process spawned and still holds: the child handle, never a name or a listing
                        let _ = child.kill();
                        let _ = child.wait();
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
            }
        }
        let bytes = reader.join().unwrap_or_default();
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }
}

impl FrontBackend {
    /// `_call` for a live-take tool: the lease the frozen `_call` takes (never with the switch off, never for a read-only tool), the tool, and what the server kept of a session that
    /// went while it ran dropped with it.
    fn live_call(&self, tool: &Tool, args: &Value) -> Done {
        let held = shared::get().map(|s| &s.host);
        let sid = args.get("session").and_then(Value::as_str).map(str::to_string);
        let lease = match (&held, &sid) {
            (Some(host), Some(sid)) if !tool.read_only && !live::inert(&tool.name) => CallLease::take(host, sid),
            _ => None,
        };
        let done = live::call(self, &tool.name, args);
        drop(lease);
        if let Some(host) = held {
            shared::prune(&host.live_ids());
        }
        done
    }

    fn post(&self, post: Post, value: Value) -> Value {
        match post {
            Post::Plain => value,
            Post::CarryTimeline => iris_mcp::digest::carry_timeline(value, iris_mcp::digest::TIMELINE_BUDGET, iris_mcp::digest::cap_chars()),
            Post::Escaped => argv::escaped(&value),
            Post::Sessions { mine } => {
                let mut out = value;
                let rows: Vec<Value> = match out.get("sessions") {
                    Some(Value::List(rows)) => rows.clone(),
                    _ => Vec::new(),
                };
                let rows: Vec<Value> = if mine { rows.into_iter().filter(|r| r.get("mine") == Some(&Value::Bool(true))).collect() } else { rows };
                out.insert("count", Value::Int(i64::try_from(rows.len()).unwrap_or(i64::MAX)));
                out.insert("sessions", Value::List(rows));
                out.insert("persisted", Value::Bool(shared::get().is_some_and(|s| s.host.view_state().0)));
                argv::escaped(&out)
            }
        }
    }
}

impl Backend for FrontBackend {
    /// The reaper, on the server's own timer (never inside a tool call, P7-18).
    fn tick(&self) {
        if let Some(s) = shared::get() {
            let _ = s.host.reap_expired();
            shared::prune(&s.host.live_ids());
        }
    }

    /// The live take's timers (P8-46): the spool's pulls, on the server's own timer, so a still page that sends no frame still has its film read out of the compositor. True while a take records.
    fn service(&self) -> bool {
        shared::get().is_some_and(|s| {
            let door = iris_state::outpath::Door::new(&iris_state::dirs::ProcessEnv);
            s.host.takes().service(&|sid| s.host.try_with_session(sid, |sess| sess.steps.clone()), &door)
        })
    }

    /// `session.close_own(cause=...)`: every session this process holds, after the last call returned.
    fn shutdown(&self, cause: iris_mcp::Cause) {
        if let Some(s) = shared::get() {
            let _ = s.host.close_own(cause.word());
        }
    }

    fn call(&self, tool: &Tool, args: &Value, cancel: &Arc<AtomicBool>) -> Done {
        // THE LIVE TAKE (P8-46): its two tools are not argv-shaped, so they answer here, before any plan
        if live::handles(&tool.name) {
            return self.live_call(tool, args);
        }
        let Some((plan, post)) = self.plan(&tool.name, args) else {
            return Done::refused(format!(
                "{} is not served by the Rust MCP server yet: it needs a session this server holds, or a verb this server does not answer yet. refused:not-native",
                tool.name
            ));
        };
        let argv = match plan {
            Ok(Planned::Argv(a)) => a,
            Ok(Planned::Answer(v)) => return Done::rust(v),
            Err(ToolErr { exc, detail }) => return Done { payload: Err(self.expected(exc, &detail)), who: Who::Rust },
        };
        // THE CALL LEASE: a session-carrying call holds a lease on its record while it runs, so the box-wide reaper cannot close the browser mid-call because the idle deadline
        // ran out. Never for a tool that claims `readOnlyHint` (the lease is a write), and only for a session this process holds.
        let held = shared::get().map(|s| &s.host);
        let sid = args.get("session").and_then(Value::as_str).map(str::to_string);
        let lease = match (&held, &sid) {
            (Some(host), Some(sid)) if !tool.read_only => CallLease::take(host, sid),
            _ => None,
        };
        let bitrate = if tool.name == "iris_record" { argv::bitrate_of(args) } else { None };
        // THE LIVE TAKE'S CALL LOG (`mcp_server._call`: `begin_call` before the verb, `end_call` in a `finally`): a server where nobody records pays one lock and one read. The scope closes the
        // call on EVERY exit, so a verb that panics (the server catches it and answers -32603) cannot leave the take's `inflight` above 0, which would disarm every cap for good.
        let noted = held.filter(|h| h.takes().is_active()).and_then(|host| {
            let own = sid.as_deref().and_then(|s| host.token_of(s).map(|t| (s, t)));
            let steps_len = own.and_then(|(s, _)| host.with_session(s, |x| x.steps.len())).unwrap_or(0);
            let steps_of = {
                let sid = sid.clone();
                move || sid.as_deref().and_then(|s| host.with_session(s, |x| x.steps.clone())).unwrap_or_default()
            };
            host.takes().begin_call(&tool.name, own, steps_len, args).map(|h| host.takes().scope(h, steps_of))
        });
        // the seam of the P8-40 lease test and of the live take's: a panic inside a call that holds a lease, after the call was noted and before the verb runs
        if lease.is_some() && iris_ritual::seam::panic_in_call(&tool.name) {
            panic!("conformance seam: a panic in a call that holds a lease");
        }
        let ran = self.run(&argv, bitrate.as_ref(), cancel);
        if let Some(scope) = noted {
            scope.finish(ran.as_ref().ok().map(|(v, _)| v));
        }
        // the lease ends as soon as the verb has (the idle window starts from NOW); a panic in the verb ends it through the guard's drop on the way out
        drop(lease);
        // what the server kept of a session this call closed, or that went while it ran, goes with it
        if let Some(host) = held {
            shared::prune(&host.live_ids());
        }
        match ran {
            Ok((value, who)) => Done { payload: Ok(self.post(post, value)), who },
            Err(failure) => Done { payload: Err(failure), who: Who::Rust },
        }
    }
}

/// Does `iris <args>` run the server loop under `table`? A clean parse of `mcp` whose argv is UTF-8 and whose entry is the native server. The one place the question is asked: [`intercept`]
/// serves on it, and the conformance build's resolve door ([`crate::explain`]) answers `native` on it without serving.
#[must_use]
pub fn serves(args: &[OsString], table: &Table) -> bool {
    // the argv as the front reads it (`route::read_argv`, P8-48c): an argument that is not UTF-8 is decoded as the Python decodes it, so what is answered below it is the router's
    // (`iris mcp \xff` is the usage error `unrecognized arguments`, exact), and a decoded argv never serves
    let argv = route::read_argv(args);
    let parsed = route::parse_argv(&argv);
    parsed.path == "mcp" && parsed.kind == Kind::Ok && argv.first_not_utf8.is_none() && matches!(table.get("mcp"), Some(Route::Native { handler: Handler::Mcp, .. }))
}

/// `iris mcp`: serve on stdin and stdout when the table says this entry is native. `None` when it is not this invocation (any other verb, a usage error, `-h`, a
/// table that keeps `mcp` on the Python): the caller goes on to the ordinary routing.
pub fn intercept(args: &[OsString], table: &Table, impl_log: Option<&OsStr>, python: RealPython) -> Option<i32> {
    if !serves(args, table) {
        return None;
    }
    // `cli.main` reaps once on the way in, and then the server never reaps inside a call (P7-18)
    crate::verbs::reap();
    crate::doctor::ENTRY_REAP.store(false, Ordering::SeqCst);
    // THIS process is the holder for everything the tools go on to open (`procs.declare_holder_kind("iris mcp")`): one host, whose upload roots are the human's own list
    let shared = match shared::install(table.browser_discovery()) {
        Ok(s) => s,
        Err(message) => {
            eprintln!("{message}");
            return Some(1);
        }
    };
    for note in &shared.upload_notes {
        eprintln!("iris mcp: {note}");
    }
    // THE HUMAN'S SWITCH of the live take and its two caps, read once from the server's own environment (`live_take.load_flag`), never from a tool argument
    iris_ritual::live_take::load_flag(&ProcessEnv);
    let backend = FrontBackend::new(table.clone(), python);
    let options = Options { impl_log: impl_log.map(OsStr::to_os_string), install_signals: true, die_by_sigint: true, ..Options::default() };
    let stdin = std::io::stdin();
    Some(iris_mcp::serve(&backend, stdin.as_raw_fd(), Box::new(std::io::stdout()), &options))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::time::Instant;

    fn tool(name: &str) -> &'static Tool {
        iris_mcp::table().get(name).unwrap_or_else(|| panic!("{name} is in the table"))
    }

    fn args(json: &str) -> Value {
        pyjson::loads_text(json.as_bytes()).unwrap()
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("iris-front-mcp-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn fake_python(dir: &std::path::Path, body: &str) -> RealPython {
        let path = dir.join("iris");
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        RealPython::new(Some(path))
    }

    fn flag() -> Arc<AtomicBool> {
        Arc::new(AtomicBool::new(false))
    }

    #[test]
    fn intercept_serves_only_a_clean_parse_of_mcp_and_reads_the_argv_the_router_reads() {
        // P8-48c stage 2: the same decoded argv as `route::decide`. Every argv here is NOT a server: a usage error, `-h`, another verb, and an argument that is not UTF-8 (which decodes to the
        // stand-in of a lone surrogate and is `unrecognized arguments` for a verb that takes none). None of them reaches `serve`, so the call returns at once
        use std::os::unix::ffi::OsStringExt;
        let table = crate::route::Table::shipped();
        let not_utf8 = OsString::from_vec(vec![0xff]);
        for argv in [
            vec![OsString::from("mcp"), not_utf8.clone()],
            vec![OsString::from("mcp"), OsString::from("--bogus")],
            vec![OsString::from("mcp"), OsString::from("-h")],
            vec![OsString::from("doctor")],
            vec![not_utf8],
            vec![],
        ] {
            assert_eq!(intercept(&argv, &table, None, RealPython::new(None)), None, "{argv:?}");
        }
    }

    #[test]
    fn a_live_take_tool_with_the_switch_off_answers_off_and_looks_at_nothing() {
        // the human's switch is judged BEFORE the arguments and the session: a call with a malformed argument, or on a session nobody holds, is the same `refused:live-recording-off`
        struct Unset;
        impl iris_state::dirs::Env for Unset {
            fn get(&self, _name: &str) -> Option<String> {
                None
            }
        }
        iris_ritual::live_take::load_flag(&Unset);
        let b = FrontBackend::new(Table::shipped(), RealPython::new(None));
        for (name, json) in [("iris_record_start", r#"{"session":"s1"}"#), ("iris_record_stop", r#"{"session":7,"enable":true}"#), ("iris_record_start", r#"{}"#)] {
            let done = b.call(tool(name), &args(json), &flag());
            let Ok(answer) = &done.payload else { panic!("an answer, not an error: {done:?}") };
            assert_eq!(answer.get("state").and_then(Value::as_str), Some("refused:live-recording-off"), "{name} {json}");
            assert_eq!(done.who, Who::Rust);
        }
    }

    #[test]
    fn a_parse_failure_is_a_value_error_that_carries_argparses_text_on_one_line() {
        let b = FrontBackend::new(Table::shipped(), RealPython::new(None));
        let done = b.call(tool("iris_ports"), &args(r#"{"port":"nan"}"#), &flag());
        let Err(Failure::Expected { exc, detail }) = done.payload else { panic!("a parse failure is an expected exception") };
        assert_eq!(exc, "ValueError");
        assert!(detail.starts_with("bad arguments: usage: iris ports [-h]"), "{detail}");
        assert!(detail.ends_with("iris ports: error: argument port: invalid int value: 'nan'"), "{detail}");
        assert!(!detail.contains("\\n"), "the newlines are folded into spaces: {detail}");
    }

    #[test]
    fn an_exception_that_escapes_a_verb_is_answered_as_call_answers_it_scrubbed_escaped_and_bounded() {
        let canary = "fk5d2a71-9be0c3-pw";
        let configured = vec![credentials::Secret::new(canary.to_string())];
        // a class `_call` lists: a tool error with the type and the message, the configured password gone, the control characters escaped, the whole bounded
        let loud = format!("'{canary}' \u{1b}[31m{}", "x".repeat(5000));
        let Failure::Expected { exc, detail } = failure_of(&held::Raised { exc: "KeyError", detail: loud }, &configured) else { panic!("a listed class is a tool error") };
        assert_eq!(exc, "KeyError");
        assert!(!detail.contains(canary), "the configured password reached the detail: {detail}");
        assert!(!detail.contains('\u{1b}'), "a control character stood in the detail: {detail:?}");
        // `text.printable(limit=2000)` keeps 2000 characters and says how many it cut: the bound is the limit plus that notice, never the 5000 it was given
        assert!(detail.chars().count() < TOOL_ERROR_LIMIT + 100, "the detail is bounded: {} characters, ending {:?}", detail.chars().count(), detail.chars().rev().take(30).collect::<String>());
        for listed in ["ValueError", "BrowserError", "CdpTimeout", "DialogOpen", "OSError"] {
            assert!(matches!(failure_of(&held::Raised { exc: listed, detail: String::new() }, &configured), Failure::Expected { .. }), "{listed} is in `_call`'s tuple");
        }
        // a class it does not list is the -32603 that names the type and NOTHING of the message
        for unlisted in ["_Refusal", "_Covered", "_UnknownKey", "_ReleaseFailed", "KeyboardInterrupt", "RuntimeError"] {
            let failure = failure_of(&held::Raised { exc: unlisted, detail: format!("a message holding {canary}") }, &configured);
            assert!(matches!(&failure, Failure::Internal { exc } if exc == unlisted), "{unlisted} is not in `_call`'s tuple: {failure:?}");
        }
    }

    #[test]
    fn a_flag_shaped_positional_is_refused_before_any_argv_exists() {
        let b = FrontBackend::new(Table::shipped(), RealPython::new(None));
        let done = b.call(tool("iris_down"), &args(r#"{"repo":"--sessions"}"#), &flag());
        let Err(Failure::Expected { exc, detail }) = done.payload else { panic!("an expected exception") };
        assert_eq!((exc.as_str(), detail.as_str()), ("ValueError", "repo must not start with '-': it would be read as a flag, not a value (got --sessions)"));
    }

    /// The shipped table with `sweep` handed back to the Python (P8-42 ported it): no tool of the 28 is left on a Python-routed verb in the shipped table, so the child path is
    /// exercised through the one entry a test can set.
    fn sweep_on_python() -> Table {
        let mut t = Table::shipped();
        assert!(t.set("sweep", crate::route::Route::Python));
        t
    }

    #[test]
    fn a_verb_the_table_keeps_on_python_runs_as_a_child_and_is_stamped_python() {
        let dir = scratch("child");
        let b = FrontBackend::new(sweep_on_python(), fake_python(&dir, r#"echo "{\"state\": \"proven\", \"argv\": \"$*\"}""#));
        let done = b.call(tool("iris_sweep"), &args(r#"{"repo":"x"}"#), &flag());
        assert_eq!(done.who, Who::Python);
        let Ok(Value::Dict(_)) = &done.payload else { panic!("{done:?}") };
        let payload = done.payload.unwrap();
        assert_eq!(payload.get("state").and_then(Value::as_str), Some("proven"));
        assert_eq!(payload.get("argv").and_then(Value::as_str), Some("sweep x --json"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// P8-48c review L3: the native refusal of a `look` with a repo and no route follows the table like the config-location guard does. Under a table that keeps `look` on the Python the child answers
    /// (whatever it answers) and the stamp says `python`; the shipped table's own answer is `tests/no_python.rs` (stamped `rust`), and the two together are `tests/mcp_seams.rs`.
    #[test]
    fn a_look_the_table_keeps_on_python_is_the_childs_answer_and_not_the_native_refusal() {
        let dir = scratch("look-python");
        let mut table = Table::shipped();
        assert!(table.set("look", crate::route::Route::Python));
        let b = FrontBackend::new(table, fake_python(&dir, r#"echo "{\"state\": \"looked\", \"argv\": \"$*\"}""#));
        let done = b.call(tool("iris_look"), &args(r#"{"repo":"demo"}"#), &flag());
        assert_eq!(done.who, Who::Python, "{done:?}");
        let payload = done.payload.unwrap_or_else(|f| panic!("the child's answer, not a refusal: {f:?}"));
        assert_eq!(payload.get("state").and_then(Value::as_str), Some("looked"));
        assert!(payload.get("argv").and_then(Value::as_str).is_some_and(|a| a.starts_with("look ") && a.contains("--repo=demo")), "{payload:?}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_child_that_prints_no_json_is_a_decode_error_and_a_cancelled_one_is_killed() {
        let dir = scratch("cancel");
        let b = FrontBackend::new(sweep_on_python(), fake_python(&dir, "true"));
        let done = b.call(tool("iris_sweep"), &args(r#"{"repo":"x"}"#), &flag());
        assert!(matches!(&done.payload, Err(Failure::Expected { exc, .. }) if exc == "JSONDecodeError"), "{done:?}");
        let slow = FrontBackend::new(sweep_on_python(), fake_python(&dir, "exec sleep 30"));
        let cancel = flag();
        let c2 = Arc::clone(&cancel);
        let flipper = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            c2.store(true, Ordering::SeqCst);
        });
        let started = Instant::now();
        let _ = slow.call(tool("iris_sweep"), &args(r#"{"repo":"x"}"#), &cancel);
        flipper.join().unwrap();
        assert!(started.elapsed() < Duration::from_secs(5), "the cancelled child was killed, not waited for: {:?}", started.elapsed());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
