//! The bounded child (`_run`, `_env`, `_limits`, `_killpg`, `_slurp`, `_size`, `_reason_of` of the frozen `iris/ffmpeg.py`), on [`iris_proc::supervise::Spec::tool`].
//!
//! WHAT THE CHILD IS. A direct `execve` of the recorded absolute path (never `execvp`, which runs a file the kernel cannot execute through `/bin/sh`: a mode-755 text file is a spawn error with its
//! errno, the Python's `spawn-failed`); its own session and group; killed by the kernel when iris dies; `SIGXFSZ` back to its default (a parent that ignored it would otherwise hand `SIG_IGN` down and
//! a write past the cap would fail with `EFBIG` where the Python's child is killed); `RLIMIT_FSIZE` as the hard bound on what it may write (its output AND its two logs: the limit is per file, never a
//! sum over the directory), no core file, and (D-20a) a memory limit `RLIMIT_DATA` of [`Bounds::data_bytes`], each the smaller of the inherited hard limit and the cap; every descriptor above 2 close-on-exec; stdin the null device; and exactly the six variables of
//! [`child_env`], nothing of the caller's (`LD_PRELOAD` and a token in the shell both stop here). The working directory is the private one. stdout and stderr are `O_EXCL` FILES in it (so no pipe can fill
//! and no reader thread exists).
//!
//! HOW IT ENDS. The wait is a poll of the held pidfd in turns of 10 ms, and each turn checks the log sizes and the deadline, in the Python's order: exited, over a bound, timed out. Whatever the
//! reason, the WHOLE GROUP is then SIGKILLed while the leader is still UNREAPED (an unreaped leader, a zombie included, keeps its pid allocated, so the number cannot have been reused and the signal
//! cannot reach a stranger), and only then is the leader reaped. So a child that exits normally and leaves a grandchild behind loses the grandchild too, as the Python's `_killpg` after `waitid(WNOWAIT)`
//! does. A status is the Python's `returncode`: the exit code, or `-N` for a death by signal `N` (a write past the cap is `-25`).
//!
//! WHAT CANNOT HAPPEN HERE. The Python has two states more, `unconfirmed` (it outlived the timeout and iris could not confirm the pid was still its own, so it did NOT signal it) and `unknown` (somebody
//! else reaped it). Neither exists: the leader is a child iris holds unreaped behind a pidfd, so the identity of what is signalled is held, not re-derived from `/proc` (`(exe, starttime)` is read
//! at spawn for the record, never to decide a kill). The one lookalike is [`RunState::Unknown`], a pidfd poll that failed: the group is taken all the same.
//!
//! STATED, NOT SOLVED (the Python's, unchanged): ffmpeg is not sandboxed; a child that calls `setsid` escapes the group; the cap is per file; the memory limit counts private writable memory and not the file-backed pages of a mapped media file.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{ExitStatus, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use iris_proc::supervise::{Limits, Spec, SpawnError, Supervisor};

use super::Bounds;
use crate::cut::util::printable;
use crate::pyos;

/// The names of the six variables a child sees, in the Python's order (`_env`).
pub const ENV_NAMES: [&str; 6] = ["PATH", "HOME", "TMPDIR", "LC_ALL", "NO_COLOR", "AV_LOG_FORCE_NOCOLOR"];

/// `_env(work)`: what the child sees, and all it sees. Nothing of the caller's: not a token, not `LD_PRELOAD`.
#[must_use]
pub fn child_env(work: &Path) -> [(&'static str, OsString); 6] {
    [
        ("PATH", "/usr/bin:/bin".into()),
        ("HOME", work.as_os_str().to_owned()),
        ("TMPDIR", work.as_os_str().to_owned()),
        ("LC_ALL", "C".into()),
        ("NO_COLOR", "1".into()),
        ("AV_LOG_FORCE_NOCOLOR", "1".into()),
    ]
}

/// How a run ended (`state` of the Python's result). A name is what a sentence says (`state_name`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunState {
    /// The leader exited by itself (a signal death counts): read `status`.
    Exited,
    /// It outlived the deadline and its group was taken.
    Timeout,
    /// A log grew past its bound and the group was taken.
    OverCap,
    /// It could not be started (or its log files could not be made): read `error` and `errno`.
    SpawnFailed,
    /// A wait on the held pidfd failed, so nothing is known about how it ended; the group was taken.
    Unknown,
}

impl RunState {
    /// The Python's `state` string.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            RunState::Exited => "exited",
            RunState::Timeout => "timeout",
            RunState::OverCap => "over-cap",
            RunState::SpawnFailed => "spawn-failed",
            RunState::Unknown => "unknown",
        }
    }
}

/// `{state, status, stdout, stderr, error}` of `_run`, plus the errno of a spawn failure.
#[derive(Clone, Debug)]
pub struct Run {
    pub state: RunState,
    /// The Python's `returncode` when [`RunState::Exited`]: the exit code, or `-N` for signal `N`. `None` otherwise.
    pub status: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// `could not be executed: <class>` or `could not prepare a log file: <class>`, as the Python says it.
    pub error: Option<String>,
    /// The errno behind a spawn failure (`ENOEXEC` for a text file with the execute bit), when there was one.
    pub errno: Option<i32>,
}

impl Run {
    fn failed(error: String, errno: Option<i32>) -> Run {
        Run { state: RunState::SpawnFailed, status: None, stdout: Vec::new(), stderr: Vec::new(), error: Some(error), errno }
    }
}

/// The Python's `returncode` of a status: the exit code, or `-N` after signal `N`.
#[must_use]
pub fn returncode(status: ExitStatus) -> i32 {
    status.code().or_else(|| status.signal().map(|s| -s)).unwrap_or(0)
}

/// `_size`: a log's size, 0 for one that is not there.
fn size(path: &Path) -> u64 {
    fs::symlink_metadata(path).map_or(0, |m| m.len())
}

/// `_slurp`: up to `cap` bytes of a log, through a no-follow descriptor, empty on any error.
fn slurp(path: &Path, cap: u64) -> Vec<u8> {
    let Ok(file) = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(path) else { return Vec::new() };
    let mut out = Vec::new();
    let _ = file.take(cap).read_to_end(&mut out);
    out
}

/// A deadline `seconds` from now; a value that is not a finite, non-negative number of seconds is already due (the Python's `monotonic() + timeout` with such a value would be a different bug).
fn deadline_in(seconds: f64) -> Instant {
    let span = Duration::try_from_secs_f64(seconds.max(0.0)).unwrap_or(Duration::from_secs(60 * 60 * 24 * 365));
    Instant::now().checked_add(span).unwrap_or_else(|| Instant::now() + Duration::from_secs(60 * 60 * 24 * 365))
}

static COUNTER: AtomicU32 = AtomicU32::new(0);

/// `_run`: run `argv` (`argv[0]` is the ABSOLUTE path of the binary, recorded by `locate`) bounded, in `work`. Never panics, never leaves a process behind.
///
/// `stdout_cap` is how much stdout may reach its file before the child is stopped and how much is kept; `fsize_cap` is the `RLIMIT_FSIZE` (per file, the two logs and the output alike); the log bound
/// for stderr is `bounds.log_cap`. `timeout_s` is the wall clock.
pub fn run(bounds: &Bounds, argv: &[String], work: &Path, timeout_s: f64, stdout_cap: u64, fsize_cap: u64) -> Run {
    let Some(program) = argv.first() else { return Run::failed("could not be executed: ValueError".to_string(), None) };
    let n = COUNTER.fetch_add(1, Ordering::Relaxed) + 1;
    let out_path = work.join(format!("stdout.{n}.log"));
    let err_path = work.join(format!("stderr.{n}.log"));
    let make = |path: &Path| OpenOptions::new().write(true).create_new(true).mode(0o600).open(path);
    let (out_file, err_file): (File, File) = match (make(&out_path), make(&err_path)) {
        (Ok(o), Ok(e)) => (o, e),
        (Err(e), _) | (_, Err(e)) => return Run::failed(format!("could not prepare a log file: {}", pyos::class_of_error(&e)), e.raw_os_error()),
    };
    let spec = Spec::tool(program, Limits::capped(fsize_cap).with_data(bounds.data_bytes));
    let args: Vec<String> = argv[1..].to_vec();
    let cwd = work.to_path_buf();
    let env = child_env(work);
    let spawned = match Supervisor::global() {
        Ok(sup) => sup.spawn(spec, move |c| {
            c.args(args).current_dir(cwd).stdin(Stdio::null()).stdout(Stdio::from(out_file)).stderr(Stdio::from(err_file));
            for (k, v) in env {
                c.env(k, v);
            }
        }),
        Err(e) => Err(e),
    };
    let mut child = match spawned {
        Ok(c) => c,
        Err(SpawnError::Spawn(e)) => return Run::failed(format!("could not be executed: {}", pyos::class_of_error(&e)), e.raw_os_error()),
        // the child could not be held or isolated, and was killed and reaped; the Python has no such case, and its nearest word for a child that did not start properly is this one
        Err(other) => return Run::failed(format!("could not be executed: {other}"), None),
    };
    let deadline = deadline_in(timeout_s);
    let state = loop {
        match child.wait_exit(Duration::from_millis(10)) {
            Ok(true) => break RunState::Exited,
            Ok(false) => {}
            Err(_) => break RunState::Unknown,
        }
        if size(&err_path) > bounds.log_cap || size(&out_path) > stdout_cap {
            break RunState::OverCap;
        }
        if Instant::now() >= deadline {
            break RunState::Timeout;
        }
    };
    // The whole group, while the leader is unreaped (a zombie leader keeps the number), then the leader is reaped and its status read.
    let status = child.kill().ok().and_then(|exit| exit.status);
    let status = if state == RunState::Exited { status.map(returncode) } else { None };
    Run { state, status, stdout: slurp(&out_path, stdout_cap), stderr: slurp(&err_path, bounds.log_cap), error: None, errno: None }
}

/// `str.splitlines()`: split at `\n`, `\r`, `\r\n`, `\v`, `\f`, `\x1c`, `\x1d`, `\x1e`, `\x85`, ` ` and ` `, dropping the break.
#[must_use]
pub fn splitlines(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut chars = s.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if matches!(c, '\n' | '\r' | '\x0b' | '\x0c' | '\x1c' | '\x1d' | '\x1e' | '\u{85}' | '\u{2028}' | '\u{2029}') {
            out.push(&s[start..i]);
            start = i + c.len_utf8();
            if c == '\r' && chars.peek().is_some_and(|(_, n)| *n == '\n') {
                chars.next();
                start += 1;
            }
        }
    }
    if start < s.len() {
        out.push(&s[start..]);
    }
    out
}

/// `str.strip()`: Unicode white space off both ends.
#[must_use]
pub fn strip(s: &str) -> &str {
    s.trim_matches(iris_verdict::pystr::is_space)
}

/// `_reason_of`: one bounded, escaped sentence out of a child's stderr (it can hold paths and metadata): its last non-empty line, or the empty string.
#[must_use]
pub fn reason_of(bounds: &Bounds, stderr: &[u8]) -> String {
    let tail = &stderr[stderr.len().saturating_sub(4096)..];
    let raw = String::from_utf8_lossy(tail);
    let raw = strip(&raw);
    let lines: Vec<&str> = splitlines(raw).into_iter().map(strip).filter(|l| !l.is_empty()).collect();
    lines.last().map_or_else(String::new, |l| printable(l, bounds.reason_limit))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_status_is_the_exit_code_or_minus_the_signal() {
        assert_eq!(returncode(ExitStatus::from_raw(3 << 8)), 3);
        assert_eq!(returncode(ExitStatus::from_raw(0)), 0);
        assert_eq!(returncode(ExitStatus::from_raw(libc::SIGXFSZ)), -25);
        assert_eq!(returncode(ExitStatus::from_raw(libc::SIGKILL)), -9);
    }

    #[test]
    fn splitlines_breaks_where_python_does() {
        assert_eq!(splitlines("a\nb\r\nc\rd\x0be\x0cf\x1cg\u{85}h\u{2028}i\u{2029}j"), ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j"]);
        assert_eq!(splitlines("a\n"), ["a"]);
        assert_eq!(splitlines("a\n\nb"), ["a", "", "b"]);
        assert_eq!(splitlines(""), Vec::<&str>::new());
        assert_eq!(splitlines("\r\n"), [""]);
    }

    #[test]
    fn the_reason_is_the_last_nonempty_line_bounded() {
        let b = Bounds::default();
        assert_eq!(reason_of(&b, b"first\nsecond problem\n\n   \n"), "second problem");
        assert_eq!(reason_of(&b, b""), "");
        assert_eq!(reason_of(&b, b"\n\n"), "");
        let long = format!("{}\n", "x".repeat(5000));
        assert!(reason_of(&b, long.as_bytes()).chars().count() <= b.reason_limit + 40);
    }
}
