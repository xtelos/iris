//! The test binary of P8-18's SIGKILL acceptance: it opens a "browser" the way a Rust session opens one (a profile directory, a
//! supervised child spawned from the dedicated thread, a registry record) and STOPS at a named phase, so a test can kill it with
//! SIGKILL at a window it can show was reached (no sleep, no race): a phase is announced on stdout and the process then blocks
//! reading stdin, which the test holds open and never writes.
//!
//! ```text
//! iris-spawn-harness <root> <program> <phase> [detached]
//!   root    a private directory: its `tmp/` is the temp root, its `sessions.json` the registry
//!   program  the file to run as the browser (a copy of `iris-canary` named `chrome-headless-shell`)
//!   phase    profile   after the profile directory exists, before the fork       (prints `profile <dir>`)
//!            pre-exec  in the child between fork and exec, parent blocked in spawn (prints `pre-exec <child pid>` FROM THE CHILD)
//!            spawned   spawn returned, nothing recorded                            (prints `spawned <pid> <start>`)
//!            recorded  the registry record is written                              (prints `recorded`)
//!            done      commit and exit normally                                    (prints `done`)
//! ```
//!
//! It refuses to run unless `root` is under the system temp directory and named `iris-*`: a harness that creates directories and
//! starts processes must never be one command away from the box's own state.

use std::fs::File;
use std::io::{Read, Write};
use std::mem::ManuallyDrop;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use iris_proc::profile::Launch;
use iris_proc::supervise::{Spec, Supervisor};
use iris_state::contain::TempRoot;
use iris_state::identity::LinuxProc;
use iris_state::doors::Doors;
use iris_state::signals::ProcSignals;
use iris_verdict::Value;

fn say(line: &str) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
}

/// Block until killed. The test holds our stdin open and never writes; an EOF means the test is gone, so we go too.
fn block() -> ! {
    let mut b = [0u8; 1];
    loop {
        match std::io::stdin().read(&mut b) {
            Ok(0) | Err(_) => std::process::exit(3),
            Ok(_) => {}
        }
    }
}

/// The child between fork and exec: say its pid on the inherited stdout, then block on a pipe it holds both ends of (so it can never
/// see an end of file). Only async-signal-safe calls: `write` and `read` on raw descriptors, a stack buffer, no allocation.
fn gate(gate_read: i32) -> std::io::Result<()> {
    let mut digits = [0u8; 16];
    let mut n = std::process::id();
    let mut at = digits.len();
    loop {
        at -= 1;
        digits[at] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    // SAFETY: descriptors 1 and `gate_read` are open in the child (inherited across fork); `ManuallyDrop` never closes them.
    let mut out = ManuallyDrop::new(unsafe { File::from_raw_fd(1) });
    let _ = out.write_all(b"pre-exec ");
    let _ = out.write_all(&digits[at..]);
    let _ = out.write_all(b"\n");
    let mut gate = ManuallyDrop::new(unsafe { File::from_raw_fd(gate_read) });
    let mut b = [0u8; 1];
    let _ = gate.read(&mut b);
    Ok(())
}

fn record(program: &str, pid: u32, start: u64, dir: &Path, root: &Path, tmp: &TempRoot) {
    let sessions = root.join("sessions.json");
    let servers = root.join("servers.json");
    let procs = LinuxProc::default();
    let now = || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64());
    let signals = ProcSignals::new();
    let doors = Doors::new(sessions, servers, tmp.clone(), &procs, &signals, &now);
    let exe = std::fs::read_link(format!("/proc/{pid}/exe")).map_or_else(|_| program.to_string(), |p| p.to_string_lossy().into_owned());
    let rec = Value::dict(vec![
        ("pid".to_string(), Value::Int(i64::from(pid))),
        ("pgid".to_string(), Value::Int(i64::from(pid))),
        ("exe".to_string(), Value::Str(exe)),
        ("starttime".to_string(), Value::Int(start as i64)),
        ("url".to_string(), Value::Str("http://localhost:1/".to_string())),
        ("user_data_dir".to_string(), Value::Str(dir.to_string_lossy().into_owned())),
        ("artifact_dir".to_string(), Value::Str(root.join("artifacts/s1").to_string_lossy().into_owned())),
        ("opened_at".to_string(), Value::Float(1.0)),
        ("deadline".to_string(), Value::Float(9_999_999_999.0)),
        ("ttl".to_string(), Value::Int(600)),
        ("holder".to_string(), Value::Null),
    ]);
    let result = doors.sessions().update(|data| data.insert("s1", rec.clone()));
    assert!(result.persisted, "the record was not written: {:?}", result.fallback);
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (root, program, phase, detached) = match args.as_slice() {
        [root, program, phase] => (root, program, phase, false),
        [root, program, phase, flag] if flag == "detached" => (root, program, phase, true),
        _ => {
            eprintln!("usage: iris-spawn-harness <root> <program> <phase> [detached]");
            return ExitCode::from(2);
        }
    };
    let root = PathBuf::from(root);
    let named_ok = root.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("iris-")) && root.starts_with(std::env::temp_dir());
    if !named_ok {
        eprintln!("iris-spawn-harness: refused: the root must be a directory named iris-* under the system temp directory");
        return ExitCode::from(2);
    }
    let tmp_dir = root.join("tmp");
    std::fs::create_dir_all(&tmp_dir).expect("tmp");
    std::fs::create_dir_all(root.join("state")).expect("state");
    let Some(tmp) = TempRoot::new(&tmp_dir.to_string_lossy()) else { return ExitCode::from(2) };
    let supervisor = Supervisor::global().expect("the spawn thread");
    let (gate_r, _gate_w) = std::io::pipe().expect("a pipe");
    let gate_fd = gate_r.as_raw_fd();
    let (phase_c, program_c) = (phase.clone(), program.clone());
    // `detached` is the NEGATIVE CONTROL of the sweep test: a child with no parent-death signal, which must be seen to survive
    let spec = if detached { Spec::dev_server(program) } else { Spec::browser(program) };
    let begun = Launch::begin(supervisor, &tmp_dir, spec, move |cmd: &mut Command, dir: &Path| {
        // this closure runs on the spawn thread, after the directory exists and before the fork
        say(&format!("profile {}", dir.display()));
        if phase_c == "profile" {
            block();
        }
        cmd.arg0(format!("{program_c} --user-data-dir={}", dir.display()));
        if phase_c == "pre-exec" {
            cmd.stdout(Stdio::inherit());
            // SAFETY: `gate` calls only `write` and `read` on raw descriptors, with a stack buffer.
            unsafe {
                cmd.pre_exec(move || gate(gate_fd));
            }
        }
    });
    let launch = match begun {
        Ok(l) => l,
        Err(e) => {
            eprintln!("iris-spawn-harness: {e}");
            return ExitCode::from(1);
        }
    };
    let pid = launch.pid();
    let start = launch.identity().and_then(|i| i.starttime).unwrap_or(0);
    say(&format!("spawned {pid} {start}"));
    if phase == "spawned" {
        block();
    }
    record(program, pid, start, launch.profile_path(), &root, &tmp);
    say("recorded");
    if phase == "recorded" {
        block();
    }
    // the record is written: the guard and the directory belong to the caller now (here, to nobody: the process exits)
    let (_child, _dir) = launch.commit();
    say("done");
    ExitCode::SUCCESS
}
