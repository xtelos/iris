//! The test binary of P8-17 (a `[[bin]]`: an integration test finds a binary through `CARGO_BIN_EXE_<name>`, and cannot find an
//! example under a toolchain that splits `build-dir` from `target`): the Rust reaper behind the argv of the Python doors the forged-record setups of P8-09 attack.
//!
//! `conformance/tools/iris-state-doors_replay.py` runs a case's own setup (the private root, the canary directory, the live
//! stranger process, the forged registry) against THIS binary in place of `bin/iris`, and judges only what the cases prove for
//! a containment rule: the registry after the door, every canary file, and every stranger still alive with its identity.
//!
//! ```text
//! iris-state-doors sessions [--json]            the reaper at the entry, then the listing count
//! iris-state-doors session list [--json]        the same
//! iris-state-doors session close SID [--json]   close one session
//! iris-state-doors down --sessions [--json]     close every recorded session
//! iris-state-doors down REPO [--json]           stop a recorded dev server
//! iris-state-doors observe|shoot|session open   under an armed IRIS_TEST_CLOCK: refused:test-clock (and nothing else)
//! ```
//!
//! IT REFUSES TO RUN UNLESS THE ENVIRONMENT IS A PRIVATE ROOT (`testclock::private_root`, less the two artifact variables):
//! a reaper that deletes directories and signals processes must never be one command away from the box's own state. Since P8-18 it
//! DOES signal (`Logged`: the real `ProcSignals`, which sends only to a confirmed identity through a held pidfd), and it logs every
//! request on stderr first.

use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use iris_state::contain::TempRoot;
use iris_state::dirs::{self, Env, Platform, ProcessEnv};
use iris_state::doors::{Answer, Doors};
use iris_state::identity::LinuxProc;
use iris_state::json::dumps_indent2;
use iris_state::signals::ProcSignals;
use iris_state::teardown::{SignalError, Signals, Target};
use iris_state::testclock;
use iris_verdict::Value;

/// The process environment without the two variables the case suite sets deliberately OUTSIDE the private root (to prove the
/// clock reads the real time then): they decide the clock, not whether this binary may touch the state.
struct SandboxEnv(ProcessEnv);

impl Env for SandboxEnv {
    fn get(&self, name: &str) -> Option<String> {
        if name == "IRIS_ARTIFACT_ROOT" || name == "IRIS_GRADUATION_KEY" { None } else { self.0.get(name) }
    }
}

/// The signaller of this binary: the REAL one (`iris_state::signals::ProcSignals`, P8-18: a pidfd, the identity read again through it,
/// then the signal), and it says so on stderr before it sends. The replay driver FAILS a case whose stderr carries the line: a forged
/// record that reaches a signal is a defect whether or not a stranger was hit, and no case of the replay has a record that should be
/// signalled (the tests of `tests/real_signals.rs` run this binary against one that should).
struct Logged(ProcSignals);

impl Signals for Logged {
    fn term(&self, pid: u32, group: Option<u32>) -> Result<(), SignalError> {
        eprintln!("iris-state-doors: SIGNAL REQUESTED term pid={pid} group={group:?}");
        self.0.term(pid, group)
    }

    fn kill(&self, pid: u32, group: Option<u32>) -> Result<(), SignalError> {
        eprintln!("iris-state-doors: SIGNAL REQUESTED kill pid={pid} group={group:?}");
        self.0.kill(pid, group)
    }

    fn term_confirmed(&self, target: &Target) -> Result<(), SignalError> {
        eprintln!("iris-state-doors: SIGNAL REQUESTED term pid={} group={:?}", target.pid, target.group);
        self.0.term_confirmed(target)
    }

    fn kill_confirmed(&self, target: &Target) -> Result<(), SignalError> {
        eprintln!("iris-state-doors: SIGNAL REQUESTED kill pid={} group={:?}", target.pid, target.group);
        self.0.kill_confirmed(target)
    }

    fn release(&self, target: &Target) {
        self.0.release(target);
    }
}

fn string(s: &str) -> Value {
    Value::Str(s.to_string())
}

fn print(pairs: Vec<(&str, Value)>) {
    println!("{}", dumps_indent2(&Value::dict(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect::<Vec<_>>())));
}

fn answer_pairs(a: &Answer) -> Vec<(&'static str, Value)> {
    let mut out = vec![("state", string(&a.state)), ("reason", string(&a.reason))];
    if let Some(n) = &a.note {
        out.push(("note", string(n)));
    }
    out
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).filter(|a| a != "--json").collect();
    let env = ProcessEnv;
    if testclock::sandbox_root(&SandboxEnv(ProcessEnv)).is_none() {
        eprintln!("iris-state-doors: refused: the environment is not one private root (IRIS_SESSIONS, IRIS_STATE, HOME, TMPDIR, XDG_CONFIG_HOME and XDG_STATE_HOME inside one directory that is not the box's own state, and TMPDIR an existing directory), and this binary reaps and deletes");
        return ExitCode::from(2);
    }
    let platform = Platform::current();
    let (Ok(sessions), Ok(servers)) = (dirs::sessions_file(platform, &env), dirs::servers_file(platform, &env)) else {
        eprintln!("iris-state-doors: refused: no state location (a variable is set but not UTF-8, or there is no home)");
        return ExitCode::from(2);
    };
    // The temp root is decided as the Python decides it and must BE the private TMPDIR: any other answer (an unwritable TMPDIR
    // sending the probe to TEMP, TMP or the box's /tmp) would judge profile directories against a place that is not the sandbox.
    let private_tmp = env.get("TMPDIR").map(|t| iris_state::contain::normpath(&t));
    let tmp = match dirs::temp_dir(&env) {
        Ok(d) if Some(&d) == private_tmp.as_ref() => TempRoot::new(&d),
        Ok(other) => {
            eprintln!("iris-state-doors: refused: the temp root is {other}, not the private TMPDIR");
            return ExitCode::from(2);
        }
        Err(e) => {
            eprintln!("iris-state-doors: refused: no temp root can be decided ({e:?})");
            return ExitCode::from(2);
        }
    };
    let Some(tmp) = tmp else {
        eprintln!("iris-state-doors: refused: the temp root is not an absolute path");
        return ExitCode::from(2);
    };
    let clock = testclock::arm(&env);
    let real_now = || SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64());
    let now = || clock.as_ref().map_or_else(real_now, testclock::Clock::time);
    let procs = LinuxProc::default();
    let signals = Logged(ProcSignals::new());
    let doors = Doors::new(sessions, servers, tmp, &procs, &signals, &now);
    // Every entrypoint reaps on the way past (`cli.main`), after the arguments parsed.
    let reaped = doors.reap_expired();
    if let Some(note) = doors.sweep_note() {
        // the orphan sweep is bounded; a run that did not look at everything says so (never silently stops short)
        eprintln!("iris-state-doors: {note}");
    }
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["sessions"] | ["session", "list"] => {
            print(vec![("count", Value::Int(doors.count() as i64)), ("reaped", Value::Int(reaped.len() as i64))]);
            ExitCode::SUCCESS
        }
        ["session", "close", sid] => {
            let a = doors.close_session(sid);
            print(answer_pairs(&a));
            ExitCode::from(u8::from(!a.is_gone()))
        }
        ["down", "--sessions"] => {
            let results = doors.close_all_everyone();
            let (state, reason, closed) = Doors::down_sessions_summary(&results);
            print(vec![("state", string(&state)), ("reason", string(&reason)), ("sessions_closed", Value::Int(closed as i64))]);
            ExitCode::from(u8::from(state != "closed"))
        }
        ["down", repo] => {
            let a = doors.servers_stop(repo);
            print(answer_pairs(&a));
            ExitCode::from(u8::from(!a.is_gone()))
        }
        ["observe", ..] | ["shoot", ..] | ["session", "open", ..] => {
            if clock.is_some() {
                print(vec![("state", string(testclock::REFUSED)), ("reason", string(&testclock::refusal("start a browser")))]);
                ExitCode::from(1)
            } else {
                print(vec![("state", string("unsupported")), ("reason", string("this test binary has no browser door"))]);
                ExitCode::from(3)
            }
        }
        _ => {
            print(vec![("state", string("unsupported")), ("reason", string("this test binary answers only the doors named in its header"))]);
            ExitCode::from(3)
        }
    }
}
