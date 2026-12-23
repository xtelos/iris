//! The interrupt scope (P8-32 round 2): a SIGINT runs the registered cleanups latest first and ends the process BY the signal, the thread that was running the
//! work never gets ahead of them, a second SIGINT ends the process at once, and outside a scope nothing is registered.
//!
//! A scenario ends the process it runs in, so each one is a child: the test re-runs this binary with `--exact <its own name>` and an environment variable
//! that makes the body run instead of the assertions. The child writes what happened to a file in a directory the parent made, and the parent reads the
//! file and how the child ended.
#![cfg(target_os = "linux")]

use std::io::Write;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use iris_proc::interrupt::{self, Scope};

const CHILD: &str = "IRIS_INTERRUPT_TEST_CHILD";
const DIR: &str = "IRIS_INTERRUPT_TEST_DIR";

fn is_child(name: &str) -> bool {
    std::env::var(CHILD).as_deref() == Ok(name)
}

fn note(what: &str) {
    let dir = std::env::var(DIR).expect("the child has a directory");
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open(Path::new(&dir).join("log")).unwrap();
    writeln!(f, "{what}").unwrap();
}

fn interrupt_self() {
    // SAFETY: `raise` takes one integer and signals the calling thread (its handler runs on this thread: the one that writes the byte).
    unsafe {
        libc::raise(libc::SIGINT);
    }
}

/// Run scenario `name` in a child of this binary; its exit and the lines it wrote, and how long it took.
fn run_child(name: &str) -> (std::process::ExitStatus, Vec<String>, Duration) {
    let (status, log, took) = run_child_on(name);
    (status.expect("the child ended"), log, took)
}

/// Point THIS process's stdout and stderr at a pipe with no room left in it and nobody reading it: any write blocks for good (the descriptor has `O_NONBLOCK`
/// cleared, and the read end stays open so a write is never an `EPIPE`). What a terminal that stopped scrolling, or a harness that reads a child's output
/// only after it ends, looks like to a process. Done inside the child, after the test harness has printed its own lines.
fn stdio_to_a_full_pipe() {
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: `pipe2` writes two descriptors into an array with room for both; `fcntl`, `write` and `dup2` act on descriptors this function made or the
    // process's own 1 and 2; the read end is deliberately leaked (it must stay open for the life of the process).
    unsafe {
        assert_eq!(libc::pipe2(fds.as_mut_ptr(), 0), 0);
        let flags = libc::fcntl(fds[1], libc::F_GETFL);
        libc::fcntl(fds[1], libc::F_SETFL, flags | libc::O_NONBLOCK);
        let chunk = [b'x'; 4096];
        loop {
            let n = libc::write(fds[1], chunk.as_ptr().cast(), chunk.len());
            if n < 0 {
                assert_eq!(std::io::Error::last_os_error().kind(), std::io::ErrorKind::WouldBlock);
                break;
            }
        }
        libc::fcntl(fds[1], libc::F_SETFL, flags);
        libc::dup2(fds[1], 1);
        libc::dup2(fds[1], 2);
    }
}

/// [`run_child`] with a bound: a child still running after 8 s is killed (it is this test's own child) and its status is `None`.
fn run_child_on(name: &str) -> (Option<std::process::ExitStatus>, Vec<String>, Duration) {
    run_child_with(name, libc::SIG_DFL)
}

/// [`run_child_on`] for a child that STARTS with SIGINT set to `disposition` (`SIG_DFL`, the shape every other test here is written for, or `SIG_IGN`, a caller that
/// ignored the interrupt before it ran iris: a shell's background job, `nohup`). The parent's own disposition is never what the child inherits, so a test run from a
/// background job reads the same as one run from a terminal.
fn run_child_with(name: &str, disposition: libc::sighandler_t) -> (Option<std::process::ExitStatus>, Vec<String>, Duration) {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let dir: PathBuf = std::env::temp_dir().join(format!("iris-interrupt-{}-{}", std::process::id(), NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst)));
    std::fs::create_dir_all(&dir).unwrap();
    let started = Instant::now();
    let mut child = Command::new(std::env::current_exe().unwrap());
    child
        .args([name, "--exact", "--nocapture", "--test-threads=1"])
        .env(CHILD, name)
        .env(DIR, &dir)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    // SAFETY: `signal` is async-signal-safe and runs between fork and exec in the child; it touches nothing of the parent's.
    unsafe {
        child.pre_exec(move || {
            libc::signal(libc::SIGINT, disposition);
            Ok(())
        });
    }
    let mut child = child.spawn().expect("run the child");
    let status = loop {
        if let Some(s) = child.try_wait().expect("wait") {
            break Some(s);
        }
        if started.elapsed() > Duration::from_secs(8) {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let took = started.elapsed();
    let log = std::fs::read_to_string(dir.join("log")).unwrap_or_default().lines().map(str::to_string).collect();
    let _ = std::fs::remove_dir_all(&dir);
    (status, log, took)
}

fn wait_for_line(want: &str) {
    let dir = std::env::var(DIR).unwrap();
    let end = Instant::now() + Duration::from_secs(10);
    while Instant::now() < end {
        if std::fs::read_to_string(Path::new(&dir).join("log")).unwrap_or_default().lines().any(|l| l == want) {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    panic!("the child never wrote {want}");
}

#[test]
fn cleanups_run_latest_first_and_the_process_ends_by_the_signal() {
    if is_child("cleanups_run_latest_first_and_the_process_ends_by_the_signal") {
        let _scope = Scope::install().expect("install");
        let _first = interrupt::register(|| note("first-registered"));
        let _second = interrupt::register(|| note("second-registered"));
        interrupt_self();
        std::thread::sleep(Duration::from_secs(20));
        note("the working thread went on");
        return;
    }
    let (status, log, _) = run_child("cleanups_run_latest_first_and_the_process_ends_by_the_signal");
    assert_eq!(status.signal(), Some(libc::SIGINT), "ended by the interrupt itself, not by an exit code: {status:?}");
    assert_eq!(log, vec!["second-registered", "first-registered"], "latest first: a browser is registered after the directory it uses");
}

#[test]
fn a_cleanup_dropped_before_the_interrupt_does_not_run() {
    if is_child("a_cleanup_dropped_before_the_interrupt_does_not_run") {
        let _scope = Scope::install().expect("install");
        let gone = interrupt::register(|| note("dropped-one"));
        let _kept = interrupt::register(|| note("kept-one"));
        drop(gone);
        interrupt_self();
        std::thread::sleep(Duration::from_secs(20));
        return;
    }
    let (status, log, _) = run_child("a_cleanup_dropped_before_the_interrupt_does_not_run");
    assert_eq!(status.signal(), Some(libc::SIGINT));
    assert_eq!(log, vec!["kept-one"]);
}

#[test]
fn the_working_thread_cannot_get_ahead_of_a_cleanup_that_is_running() {
    if is_child("the_working_thread_cannot_get_ahead_of_a_cleanup_that_is_running") {
        let scope = Scope::install().expect("install");
        let held = interrupt::register(|| {
            note("cleanup-started");
            std::thread::sleep(Duration::from_millis(1500));
            note("cleanup-finished");
        });
        interrupt_self();
        wait_for_line("cleanup-started");
        // the work is over and it tries to finish normally, as a verify does after a capture that failed because the interrupt killed its browser
        drop(held);
        note("the cleanup handle was dropped and the thread went on");
        drop(scope);
        note("the scope was dropped and the thread went on");
        std::process::exit(7);
    }
    let (status, log, took) = run_child("the_working_thread_cannot_get_ahead_of_a_cleanup_that_is_running");
    assert_eq!(status.signal(), Some(libc::SIGINT), "ended by the interrupt, never by the exit code the working thread would have chosen: {status:?} {log:?}");
    assert_eq!(log, vec!["cleanup-started", "cleanup-finished"], "the cleanup ran to its end, and the working thread did nothing after the interrupt");
    assert!(took >= Duration::from_millis(1500), "the process ended only after the cleanup did: {took:?}");
}

#[test]
fn a_scope_dropped_after_an_interrupt_parks_its_thread() {
    if is_child("a_scope_dropped_after_an_interrupt_parks_its_thread") {
        let scope = Scope::install().expect("install");
        let _job = interrupt::register(|| {
            std::thread::sleep(Duration::from_millis(500));
            note("cleanup-finished");
        });
        interrupt_self();
        wait_until_in_progress();
        drop(scope);
        note("the thread went on past the scope");
        std::process::exit(9);
    }
    let (status, log, _) = run_child("a_scope_dropped_after_an_interrupt_parks_its_thread");
    assert_eq!(status.signal(), Some(libc::SIGINT), "{status:?} {log:?}");
    assert_eq!(log, vec!["cleanup-finished"]);
}

fn wait_until_in_progress() {
    let end = Instant::now() + Duration::from_secs(10);
    while !interrupt::in_progress() && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(interrupt::in_progress());
}

#[test]
fn a_cleanup_registered_after_the_interrupt_parks_its_thread_and_still_runs() {
    // P8-48 review round 2, LOW-1: `register` once found the interrupt taken, pushed its job on a list the cleanup thread had already taken, and RETURNED, so the thread went on to make the
    // thing the job takes back and the process ended with it in place. Now the thread parks in `register` and the cleanup thread, which takes the list again until it is empty, runs the job.
    if is_child("a_cleanup_registered_after_the_interrupt_parks_its_thread_and_still_runs") {
        let _scope = Scope::install().expect("install");
        let _slow = interrupt::register(|| {
            note("slow-started");
            std::thread::sleep(Duration::from_millis(500));
            note("slow-finished");
        });
        interrupt_self();
        // the cleanup thread has TAKEN the list and is inside the slow job: a job registered now misses that first take
        wait_for_line("slow-started");
        let _late = interrupt::register(|| note("late-job-ran"));
        note("register returned and the thread went on");
        std::process::exit(11);
    }
    let (status, log, _) = run_child("a_cleanup_registered_after_the_interrupt_parks_its_thread_and_still_runs");
    assert_eq!(status.signal(), Some(libc::SIGINT), "{status:?} {log:?}");
    assert_eq!(log, vec!["slow-started", "slow-finished", "late-job-ran"], "the late job ran before the process ended, and the registering thread never went on");
}

#[test]
fn a_job_that_registers_on_the_cleanup_thread_gets_an_inert_cleanup_and_the_exit_is_not_held() {
    // a job may call code that registers (a stop that spawns, a directory it makes): on the thread that ends the process a registration that parked would hang the exit for good
    if is_child("a_job_that_registers_on_the_cleanup_thread_gets_an_inert_cleanup_and_the_exit_is_not_held") {
        let _scope = Scope::install().expect("install");
        let _job = interrupt::register(|| {
            let inner = interrupt::register(|| note("inner-ran"));
            note("the job went on past register");
            drop(inner);
            note("the job went on past the drop");
        });
        interrupt_self();
        std::thread::sleep(Duration::from_secs(20));
        return;
    }
    let (status, log, took) = run_child("a_job_that_registers_on_the_cleanup_thread_gets_an_inert_cleanup_and_the_exit_is_not_held");
    assert_eq!(status.signal(), Some(libc::SIGINT), "{status:?} {log:?}");
    assert_eq!(log, vec!["the job went on past register", "the job went on past the drop"]);
    assert!(took < Duration::from_secs(5), "{took:?}");
}

#[test]
fn a_second_interrupt_while_the_cleanup_runs_ends_the_process_at_once() {
    if is_child("a_second_interrupt_while_the_cleanup_runs_ends_the_process_at_once") {
        let _scope = Scope::install().expect("install");
        let _slow = interrupt::register(|| {
            note("slow-started");
            std::thread::sleep(Duration::from_secs(8));
            note("slow-finished");
        });
        interrupt_self();
        wait_for_line("slow-started");
        interrupt_self();
        std::thread::sleep(Duration::from_secs(20));
        return;
    }
    let (status, log, took) = run_child("a_second_interrupt_while_the_cleanup_runs_ends_the_process_at_once");
    assert_eq!(status.signal(), Some(libc::SIGINT), "{status:?} {log:?}");
    assert_eq!(log, vec!["slow-started"], "the second interrupt did not wait for the cleanup");
    assert!(took < Duration::from_secs(5), "{took:?}");
}

#[test]
fn a_job_that_panics_does_not_stop_the_jobs_registered_before_it() {
    if is_child("a_job_that_panics_does_not_stop_the_jobs_registered_before_it") {
        let _scope = Scope::install().expect("install");
        let _early = interrupt::register(|| note("early-job"));
        let _bad = interrupt::register(|| panic!("a cleanup that fails"));
        interrupt_self();
        std::thread::sleep(Duration::from_secs(20));
        return;
    }
    let (status, log, _) = run_child("a_job_that_panics_does_not_stop_the_jobs_registered_before_it");
    assert_eq!(status.signal(), Some(libc::SIGINT));
    assert_eq!(log, vec!["early-job"]);
}

#[test]
fn outside_a_scope_nothing_is_registered_and_dropping_a_cleanup_is_free() {
    if std::env::var(CHILD).is_ok() {
        return;
    }
    // this process has no scope: the job is dropped, never run, and no thread is parked
    let ran = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = ran.clone();
    let cleanup = interrupt::register(move || flag.store(true, std::sync::atomic::Ordering::SeqCst));
    drop(cleanup);
    assert!(!ran.load(std::sync::atomic::Ordering::SeqCst));
    assert!(!interrupt::in_progress());
}

/// A cleanup must never wait on stdio: a job that prints, and a job that panics (the default hook writes to stderr), run after the child pointed stdout and
/// stderr both at a pipe that is full and unread. A write there blocks for good, so a cleanup thread that wrote would never end the process (the one unexplained hang of
/// round 2). The watcher points both descriptors at /dev/null before the first job runs.
#[test]
fn a_cleanup_that_prints_or_panics_cannot_hang_the_exit_on_a_full_pipe() {
    const NAME: &str = "a_cleanup_that_prints_or_panics_cannot_hang_the_exit_on_a_full_pipe";
    if is_child(NAME) {
        let _scope = Scope::install().expect("install");
        stdio_to_a_full_pipe();
        let _printing = interrupt::register(|| {
            note("printing-job");
            eprintln!("a cleanup that prints to stderr");
            println!("and to stdout");
            note("printing-job-went-on");
        });
        let _failing = interrupt::register(|| panic!("a cleanup that fails"));
        interrupt_self();
        std::thread::sleep(Duration::from_secs(20));
        return;
    }
    let (status, log, took) = run_child_on(NAME);
    let status = status.unwrap_or_else(|| panic!("the process never ended: a cleanup waited on a full stdout or stderr ({log:?}, {took:?})"));
    assert_eq!(status.signal(), Some(libc::SIGINT), "{status:?} {log:?}");
    assert_eq!(log, vec!["printing-job", "printing-job-went-on"], "the panicking job ran first and the printing job still ran to its end");
}

/// What SIGINT is set to right now (`SIG_DFL`, `SIG_IGN`, or a handler's address).
fn sigint_disposition() -> libc::sighandler_t {
    // SAFETY: `sigaction` with a null new action only reads the current one into a zeroed struct that has room for it.
    unsafe {
        let mut old: libc::sigaction = std::mem::zeroed();
        assert_eq!(libc::sigaction(libc::SIGINT, std::ptr::null(), &raw mut old), 0);
        old.sa_sigaction
    }
}

/// P8-32 round 4: a caller that ignored SIGINT before it ran iris (a shell's background job, `nohup`) keeps the interrupt ignored: the frozen Python only turns
/// SIGINT into a `KeyboardInterrupt` when its disposition is the default, so it ignores the signal and finishes (exit 0). A scope that installed its handler
/// anyway made the Rust die BY the signal, and run the browser and server teardown for an interrupt the caller had said it did not want.
#[test]
fn a_caller_that_ignored_sigint_keeps_it_ignored_and_the_run_finishes() {
    const NAME: &str = "a_caller_that_ignored_sigint_keeps_it_ignored_and_the_run_finishes";
    if is_child(NAME) {
        assert_eq!(sigint_disposition(), libc::SIG_IGN, "the premise: the child started with SIGINT ignored");
        let scope = Scope::install().expect("install");
        let _job = interrupt::register(|| note("a-cleanup-ran"));
        if sigint_disposition() == libc::SIG_IGN {
            note("ignored-inside-the-scope");
        }
        interrupt_self();
        std::thread::sleep(Duration::from_millis(300));
        note("the-working-thread-went-on");
        drop(scope);
        if sigint_disposition() == libc::SIG_IGN {
            note("ignored-after-the-scope");
        }
        return;
    }
    let (status, log, _) = run_child_with(NAME, libc::SIG_IGN);
    let status = status.expect("the child ended on its own");
    assert!(status.success(), "the run finishes as the Python's does, not by the signal: {status:?} {log:?}");
    assert_eq!(log, vec!["ignored-inside-the-scope", "the-working-thread-went-on", "ignored-after-the-scope"], "no cleanup ran, and the disposition was never touched");
}

/// The other shape, pinned beside it: SIGINT at its default is taken (a handler inside the scope) and put back at the scope's end.
#[test]
fn a_default_sigint_is_taken_by_the_scope_and_put_back() {
    const NAME: &str = "a_default_sigint_is_taken_by_the_scope_and_put_back";
    if is_child(NAME) {
        assert_eq!(sigint_disposition(), libc::SIG_DFL, "the premise: the child started with the default");
        let scope = Scope::install().expect("install");
        let inside = sigint_disposition();
        if inside != libc::SIG_DFL && inside != libc::SIG_IGN {
            note("a-handler-inside-the-scope");
        }
        drop(scope);
        if sigint_disposition() == libc::SIG_DFL {
            note("default-after-the-scope");
        }
        return;
    }
    let (status, log, _) = run_child_with(NAME, libc::SIG_DFL);
    assert!(status.expect("the child ended").success());
    assert_eq!(log, vec!["a-handler-inside-the-scope", "default-after-the-scope"]);
}
