//! `paths.probe_shell`: actually RUN the browser with `--version` and report what happened (Unix; the Windows form is P8-25's).
//!
//! A path that exists is not a browser that runs: a binary whose shared libraries are gone execs, is refused by the loader and
//! exits 127, and a path check calls it ready. `--version` catches that, takes a few milliseconds, and WRITES NOTHING (measured
//! for the Python: with `HOME`, `TMPDIR` and both XDG directories pointed at empty directories no file was created, which is what
//! lets `iris doctor` keep its `readOnlyHint`; `rust/crates/iris/tests/doctor_native.rs` repeats it for the doctor that runs this probe, and the conformance case
//! `bt-ro-cli-doctor-real` does it with the real browser).
//!
//! The wait is on the PROCESS and never on its pipes (a binary that prints a version, exits and leaves a child holding stdout
//! would otherwise be reported hung), stdin is `/dev/null` (over MCP the parent's stdin is the transport), the probe gets its own
//! process group and the group is taken whole while the leader is still a zombie (so its pid cannot have been reused), the
//! output held is capped at 64 KiB, and exit 0 without a version line is not a pass.
//!
//! Never panics and never leaves a process behind.

use std::time::{Duration, Instant};

/// What the probe found. `state` is `ok`, `will-not-run` or `unprobed`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Probe {
    pub state: &'static str,
    pub exit_status: Option<i32>,
    pub version: Option<String>,
    pub error: Option<String>,
}

/// `paths.SHELL_PROBE_TIMEOUT`.
pub const TIMEOUT: Duration = Duration::from_secs(10);
const OUTPUT_CAP: usize = 64 * 1024;

fn is_py_space(c: char) -> bool {
    iris_state_is_space(c)
}

// `str.isspace`: the characters Python's `strip()` removes. Written out (and tested) so this crate needs nothing for it.
fn iris_state_is_space(c: char) -> bool {
    matches!(
        c,
        '\u{09}'..='\u{0d}' | '\u{1c}'..='\u{1f}' | ' ' | '\u{85}' | '\u{a0}' | '\u{1680}' | '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}'
    )
}

/// `paths._first_line`: one line out of a binary's output, decoded as UTF-8 with replacement, stripped, cut at 300 characters.
#[must_use]
pub fn first_line(raw: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(raw);
    let text = text.trim_matches(is_py_space);
    if text.is_empty() {
        return None;
    }
    // `str.splitlines()[0]`: up to the first line boundary Python knows
    let end = text
        .char_indices()
        .find(|&(_, c)| matches!(c, '\n' | '\r' | '\u{0b}' | '\u{0c}' | '\u{1c}' | '\u{1d}' | '\u{1e}' | '\u{85}' | '\u{2028}' | '\u{2029}'))
        .map_or(text.len(), |(i, _)| i);
    let line = text[..end].trim_matches(is_py_space);
    if line.chars().count() <= 300 {
        Some(line.to_string())
    } else {
        let cut: String = line.chars().take(300).collect();
        Some(format!("{cut}..."))
    }
}

/// Run `path --version`. `armed_clock` is the test clock seam (C-30): armed, nothing is spawned.
#[cfg(unix)]
#[must_use]
pub fn probe_shell(path: &std::ffi::OsStr, timeout: Duration, armed_clock: Option<&str>) -> Probe {
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::process::{Command, Stdio};

    if let Some(refusal) = armed_clock {
        return Probe { state: "unprobed", exit_status: None, version: None, error: Some(refusal.to_string()) };
    }
    let spawned = Command::new(path).arg("--version").stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).process_group(0).spawn();
    let mut child = match spawned {
        Ok(c) => c,
        Err(e) => {
            return Probe {
                state: "will-not-run",
                exit_status: None,
                version: None,
                error: Some(format!("could not be executed: {}", os_error_text(&e, &crate::discover::lossy_os(path)))),
            };
        }
    };
    let pid = child.id();
    let result = (|| {
        let status = exited_without_reaping(pid, timeout);
        if status == Wait::Unknown {
            return Probe {
                state: "unprobed",
                exit_status: None,
                version: None,
                error: Some(format!(
                    "could not read an exit status for pid {pid} (something else reaped it), so iris did not signal its process group either; a survivor may have leaked"
                )),
            };
        }
        kill_group(pid);
        let out = drain(child.stdout.as_ref().map(std::os::fd::AsRawFd::as_raw_fd));
        let err = drain(child.stderr.as_ref().map(std::os::fd::AsRawFd::as_raw_fd));
        let waited = wait_up_to(&mut child, Duration::from_secs(5));
        if status == Wait::Running {
            return Probe {
                state: "will-not-run",
                exit_status: None,
                version: None,
                error: Some(format!("did not answer --version within {}s", g_format(timeout.as_secs_f64()))),
            };
        }
        let code = waited.map(|s| s.code().unwrap_or_else(|| -s.signal().unwrap_or(0)));
        match code {
            Some(c) if c != 0 => Probe {
                state: "will-not-run",
                exit_status: Some(c),
                version: None,
                error: Some(first_line(&err).or_else(|| first_line(&out)).unwrap_or_else(|| format!("exited {c} and said nothing"))),
            },
            Some(c) => match first_line(&out).or_else(|| first_line(&err)) {
                None => Probe {
                    state: "will-not-run",
                    exit_status: Some(c),
                    version: None,
                    error: Some("exited 0 without printing a version, so it is not a browser iris can identify".to_string()),
                },
                Some(v) => Probe { state: "ok", exit_status: Some(c), version: Some(v), error: None },
            },
            // it could not be reaped in five seconds after its group was killed: it is not a browser that answers
            None => Probe { state: "will-not-run", exit_status: None, version: None, error: Some("did not exit after its process group was killed".to_string()) },
        }
    })();
    drop(child.stdout.take());
    drop(child.stderr.take());
    result
}

#[cfg(not(unix))]
#[must_use]
pub fn probe_shell(_path: &std::ffi::OsStr, _timeout: Duration, _armed_clock: Option<&str>) -> Probe {
    Probe { state: "unprobed", exit_status: None, version: None, error: Some("the probe is not available on this platform yet".to_string()) }
}

/// `%g` of a number of seconds, as Python prints `10.0` there (`10`).
fn g_format(x: f64) -> String {
    if x.fract() == 0.0 { format!("{}", x as i64) } else { format!("{x}") }
}

/// `str(OSError)` for the errors a failed exec gives: `[Errno 13] Permission denied: '/path'`.
#[cfg(unix)]
fn os_error_text(e: &std::io::Error, path: &str) -> String {
    match e.raw_os_error() {
        Some(n) => {
            // SAFETY: `strerror` returns a pointer to a NUL-terminated string valid until the next call on this thread; copied at once.
            let text = unsafe {
                let p = libc::strerror(n);
                if p.is_null() { String::new() } else { std::ffi::CStr::from_ptr(p).to_string_lossy().into_owned() }
            };
            format!("[Errno {n}] {text}: {}", iris_verdict::pystr::str_repr(path))
        }
        None => e.to_string(),
    }
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wait {
    Exited,
    Running,
    Unknown,
}

/// Has the probe finished? Waits up to `timeout` and does NOT reap it: a zombie leader keeps its pid allocated, and its pid is the
/// number `kill_group` signals as a process group.
#[cfg(unix)]
fn exited_without_reaping(pid: u32, timeout: Duration) -> Wait {
    let deadline = Instant::now() + timeout;
    loop {
        // SAFETY: `siginfo_t` is plain data that `waitid` fills; zeroed is a valid initial value.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // SAFETY: the pointer is to a live `siginfo_t`; the options only observe the child.
        let r = unsafe { libc::waitid(libc::P_PID, pid, &mut info, libc::WEXITED | libc::WNOHANG | libc::WNOWAIT) };
        if r != 0 {
            return Wait::Unknown;
        }
        // SAFETY: reading `si_pid` of a filled siginfo; zero means no child changed state.
        if unsafe { info.si_pid() } != 0 {
            return Wait::Exited;
        }
        if Instant::now() >= deadline {
            return Wait::Running;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[cfg(unix)]
fn kill_group(pid: u32) {
    // the one place a group is signalled is `iris-os`'s `sys.rs` (the census test in `iris-proc/tests/census.rs` says so); the leader is still a
    // zombie (or a running child we spawned a moment ago), so the group number is ours
    let _ = iris_proc::sys::kill_group(pid, iris_proc::sys::Sig::Kill);
}

/// Read what is already in a pipe without ever blocking on it, at most 64 KiB.
#[cfg(unix)]
fn drain(fd: Option<i32>) -> Vec<u8> {
    let Some(fd) = fd else { return Vec::new() };
    let mut out = Vec::new();
    let mut buf = [0u8; 65536];
    while out.len() < OUTPUT_CAP {
        let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        // SAFETY: one valid pollfd, zero timeout.
        let ready = unsafe { libc::poll(&mut pfd, 1, 0) };
        if ready <= 0 || pfd.revents & (libc::POLLIN | libc::POLLHUP) == 0 {
            break;
        }
        let want = buf.len().min(OUTPUT_CAP - out.len());
        // SAFETY: `buf` holds at least `want` bytes and `fd` is an open pipe end owned by the caller.
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), want) };
        if n <= 0 {
            break;
        }
        out.extend_from_slice(&buf[..n as usize]);
    }
    out
}

#[cfg(unix)]
fn wait_up_to(child: &mut std::process::Child, limit: Duration) -> Option<std::process::ExitStatus> {
    let deadline = Instant::now() + limit;
    loop {
        match child.try_wait() {
            Ok(Some(s)) => return Some(s),
            Ok(None) => {}
            Err(_) => return None,
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_line_is_stripped_cut_and_never_empty() {
        assert_eq!(first_line(b"  Google Chrome 1\nmore\n"), Some("Google Chrome 1".to_string()));
        assert_eq!(first_line(b"   \n  "), None);
        assert_eq!(first_line(b""), None);
        let long = "x".repeat(400);
        let got = first_line(long.as_bytes()).unwrap();
        assert_eq!(got.chars().count(), 303);
        assert!(got.ends_with("..."));
        assert_eq!(first_line(b"a\xffb"), Some("a\u{fffd}b".to_string()));
    }

    #[cfg(unix)]
    #[test]
    fn a_missing_binary_is_will_not_run_with_the_pythons_errno_text() {
        let p = probe_shell(std::ffi::OsStr::new("/nonexistent/iris-probe-test"), TIMEOUT, None);
        assert_eq!(p.state, "will-not-run");
        assert_eq!(p.error.as_deref(), Some("could not be executed: [Errno 2] No such file or directory: '/nonexistent/iris-probe-test'"));
    }

    /// P8-48 stage 5, the lead its plan named (coordinator question 7): "`Command` ends in `execvp`, which on `ENOEXEC` runs the file through `/bin/sh`, so an `IRIS_CHROME` that is a mode-755 TEXT file
    /// may be run as a shell script where the frozen `Popen` fails with `[Errno 8] Exec format error`". MEASURED, the lead does not hold for this probe: with no `pre_exec` and a plain `process_group`,
    /// `std` spawns through `posix_spawn`, which does not fall back to a shell (glibc's `posix_spawnp` does not either, measured through the front with a bare-name override on a PATH entry), so this
    /// test was GREEN on the code as it stood and nothing in `probe_shell` was changed for it. It is kept as the pin: the file is an exec-format refusal and no shell is ever started to run it.
    ///
    /// The CONTROL beside it is what makes the pin worth anything: the same file through a `Command` with a no-op `pre_exec` (which keeps `std` off `posix_spawn`, as every supervised spawn is) IS run
    /// by the shell, so a probe that ever grew a `pre_exec` (a `setsid` like the Python's `start_new_session`, say) would turn this test red.
    #[cfg(unix)]
    #[test]
    fn a_mode_755_text_file_is_an_exec_format_error_and_is_never_run_by_a_shell() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::process::CommandExt;
        let dir = std::env::temp_dir().join(format!("iris-probe-enoexec-{}-{:x}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos()));
        std::fs::create_dir_all(&dir).unwrap();
        let marker = dir.join("a-shell-ran-this");
        let script = dir.join("not-a-program");
        // no `#!` line: only a shell would read this, and it would print a version and leave a mark
        std::fs::write(&script, format!("touch '{}'\necho 'Chrome 1.0'\n", marker.display())).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let p = probe_shell(script.as_os_str(), TIMEOUT, None);
        let ran = marker.exists();
        // the control (glibc's `execvp` falls back to `/bin/sh` on ENOEXEC; nothing else does)
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        {
            let mut control = std::process::Command::new(&script);
            // SAFETY: the closure does nothing at all; it only exists to take `std` off `posix_spawn`.
            unsafe {
                control.pre_exec(|| Ok(()));
            }
            let status = control.arg("--version").stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status();
            assert!(status.is_ok_and(|s| s.success()) && marker.exists(), "the control must show the shell fallback, or the pin below proves nothing");
            let _ = std::fs::remove_file(&marker);
        }
        let _ = std::fs::remove_dir_all(&dir);
        assert!(!ran, "a shell was started to run a file the kernel cannot execute");
        assert_eq!(p.state, "will-not-run", "{p:?}");
        assert_eq!(p.error.as_deref(), Some(format!("could not be executed: [Errno 8] Exec format error: '{}'", script.display()).as_str()), "{p:?}");
    }

    #[cfg(unix)]
    #[test]
    fn an_armed_clock_spawns_nothing() {
        let p = probe_shell(std::ffi::OsStr::new("/bin/true"), TIMEOUT, Some("refused:test-clock: armed"));
        assert_eq!((p.state, p.error.as_deref()), ("unprobed", Some("refused:test-clock: armed")));
    }
}
