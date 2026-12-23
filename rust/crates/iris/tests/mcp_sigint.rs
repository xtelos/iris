//! `iris mcp` and SIGINT (P8-40): the frozen server lets the signal raise `KeyboardInterrupt` out of its loop, `run`'s `finally` closes the sessions it holds, and the
//! interpreter then kills itself with the signal. Measured on the frozen Python (2026-12-08, `bin/iris mcp` with a `ping` answered, then SIGINT): nothing more on stdout,
//! `KeyboardInterrupt` as the last line of a traceback on stderr, and the process ended BY signal 2 (the shell reads 130). The Rust server does the same, through the SHIPPED front
//! and its shipped table (since the D-16 switch, P8-46: no `IRIS_ROUTE_TABLE`, and no conformance build, which would read one).
#![cfg(unix)]

mod support;

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use support::{base_env, tree, with};

/// The shipped front (built WITHOUT the `conformance` feature, so exactly what a release build is): since the D-16 switch (P8-46) `iris mcp` is the Rust server in it,
/// with no routing table named.
fn front() -> PathBuf {
    assert!(!iris_front::CONFORMANCE_BUILD, "this test judges the shipped build: run `cargo test` without --features conformance");
    PathBuf::from(env!("CARGO_BIN_EXE_iris"))
}

#[test]
fn a_sigint_ends_the_server_by_the_signal_after_it_answered_and_says_keyboard_interrupt() {
    let t = tree("mcp-sigint", &front());
    let home = t.root.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let mut env = base_env(&t);
    for (k, v) in [
        ("HOME", home.clone().into_os_string()),
        ("XDG_CONFIG_HOME", home.join("c").into_os_string()),
        ("XDG_STATE_HOME", home.join("s").into_os_string()),
        ("XDG_CACHE_HOME", home.join("k").into_os_string()),
        ("TMPDIR", t.root.clone().into_os_string()),
        ("IRIS_SESSIONS", t.root.join("sessions.json").into_os_string()),
        ("IRIS_STATE", t.root.join("state").into_os_string()),
        ("IRIS_IMPL_LOG", t.log.clone().into_os_string()),
    ] {
        env = with(env, k, v);
    }
    let mut command = Command::new(&t.front);
    command.arg("mcp").current_dir(&t.cwd).env_clear().stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    for (k, v) in &env {
        command.env(k, v);
    }
    let mut child = support::spawn(&mut command);
    let pid = child.id();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    stdin.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n").unwrap();
    stdin.flush().unwrap();
    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();
    assert_eq!(line, "{\"jsonrpc\": \"2.0\", \"id\": 1, \"result\": {}}\n", "the server answered a ping before the signal");
    // THE PID IS THE ONE THIS TEST SPAWNED AND HOLDS, signalled through a pidfd opened while the child is unwaited (so the pid cannot
    // have been reused), never a plain `kill(pid)`: `iris-proc/tests/census.rs` allows that only in `iris-os/src/linux/sys.rs`, and its
    // `Sig` has no SIGINT on purpose.
    // SAFETY: two raw syscalls on an int pid of this test's own unwaited child and the fd they return, closed below.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, libc::pid_t::try_from(pid).unwrap(), 0) };
    assert!(fd >= 0, "pidfd_open of the server this test spawned");
    let fd = i32::try_from(fd).unwrap();
    // SAFETY: `fd` is the pidfd just opened; a null siginfo sends a plain SIGINT.
    let sent = unsafe { libc::syscall(libc::SYS_pidfd_send_signal, fd, libc::SIGINT, std::ptr::null::<libc::siginfo_t>(), 0) };
    // SAFETY: `fd` is ours and closed once.
    unsafe { libc::close(fd) };
    assert_eq!(sent, 0, "pidfd_send_signal SIGINT");
    let status = child.wait().unwrap();
    assert_eq!(status.signal(), Some(libc::SIGINT), "the process ended BY SIGINT, as the interpreter does after an unhandled KeyboardInterrupt: {status:?}");
    let mut rest = String::new();
    stdout.read_to_string(&mut rest).unwrap();
    assert_eq!(rest, "", "nothing more is said on stdout");
    let mut err = String::new();
    child.stderr.take().unwrap().read_to_string(&mut err).unwrap();
    assert!(err.trim_end().ends_with("KeyboardInterrupt"), "the last line of stderr is the exception's name: {err:?}");
    assert_eq!(std::fs::read_to_string(&t.log).unwrap_or_default(), "", "a ping is no tool call and leaves no stamp");
}
