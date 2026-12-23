//! P8-48 review MED-1 / audit LOW-3, at the writer: an operator's interrupt while `Door::write_out_atomic` writes leaves nothing of the call in the caller's directory.
//!
//! The writer is shared: `iris media remux` and `iris cut` write their film with `no_replace` (a `link(2)` claim), the sidecars, `record`'s stills and `iris learn --write` replace
//! or claim by name, and every one of them runs under an `iris_proc::interrupt::Scope` that ends the process BY the signal. The frozen Python's `finally` unlinks the temp on a
//! `KeyboardInterrupt`; the Rust writer registered nothing, so the temp (`.iris-<hex>.tmp`, up to the whole film) stayed. Each case below runs the writer for 200 MiB in a CHILD that
//! holds a scope (this test binary, re-run with the name of the child test and a directory), sends SIGINT as the temp appears (delays spread over the write and the sync), and
//! requires the directory to hold no `.iris-*` afterwards, in both modes of the writer.
//!
//! Round 2 (LOW-1): the cases above send the signal only AFTER the temp exists. The two below send it BEFORE: one with the interrupt already taken when the writer is called (a
//! sleeping job keeps the process alive through the cleanup for 30 ms, and the old writer made a temp and was filling its 200 MiB when the process ended), and one sweeping the instant the signal lands over the
//! writer's own first microseconds.
#![cfg(unix)]

use std::collections::HashMap;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use iris_state::outpath::Door;

const DIR: &str = "IRIS_TEST_OUTPATH_CHILD_DIR";
const MODE: &str = "IRIS_TEST_OUTPATH_CHILD_NO_REPLACE";

/// Not a test of its own: the child the next test runs. Without the directory in the environment it does nothing.
#[test]
fn interrupt_child() {
    let Some(dir) = std::env::var_os(DIR) else { return };
    let no_replace = std::env::var(MODE).as_deref() == Ok("1");
    let _scope = iris_proc::interrupt::Scope::install().expect("a scope");
    let data = vec![0x5a_u8; 200 * 1024 * 1024];
    let env: HashMap<String, String> = HashMap::new();
    let door = Door::new(&env);
    let target = Path::new(&dir).join("film.mp4");
    let _ = door.write_out_atomic(&target.to_string_lossy(), &data, true, &[], no_replace);
    // an interrupt that lands after the move still ends the process by the signal; one that does not land ends it here
}

fn temps_in(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir).map(|rd| rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with(".iris-")).collect()).unwrap_or_default()
}

fn run_many(no_replace: bool, runs: u64) -> (u64, u64, Vec<(u64, Vec<String>)>) {
    let base = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("interrupt-{}-{}", std::process::id(), u8::from(no_replace)));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let exe = std::env::current_exe().unwrap();
    let (mut interrupted, mut at_temp) = (0, 0);
    let mut leaks = Vec::new();
    for i in 0..runs {
        let dir = base.join(format!("run{i}"));
        std::fs::create_dir_all(&dir).unwrap();
        let mut child = Command::new(&exe)
            .args(["--exact", "interrupt_child", "--nocapture", "--test-threads=1"])
            .env(DIR, &dir)
            .env(MODE, if no_replace { "1" } else { "0" })
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let end = Instant::now() + Duration::from_secs(60);
        let mut seen = false;
        while Instant::now() < end && child.try_wait().unwrap().is_none() {
            if !temps_in(&dir).is_empty() {
                seen = true;
                break;
            }
            std::thread::sleep(Duration::from_micros(200));
        }
        at_temp += u64::from(seen);
        std::thread::sleep(Duration::from_millis(i * 6));
        if child.try_wait().unwrap().is_none() {
            // the pid is the one this test spawned and still holds (unwaited), so it cannot have been reused
            assert!(Command::new("kill").args(["-INT", &child.id().to_string()]).status().unwrap().success());
        }
        let status = child.wait().unwrap();
        interrupted += u64::from(status.signal() == Some(libc::SIGINT));
        let left = temps_in(&dir);
        if !left.is_empty() {
            leaks.push((i, left));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
    let _ = std::fs::remove_dir_all(&base);
    (interrupted, at_temp, leaks)
}

/// One mode of the writer (`no_replace`: the `link(2)` claim; otherwise the replacing move), 15 runs. The two modes are two tests, so nextest runs them beside each other.
fn a_large_atomic_write_interrupted(no_replace: bool) {
    const RUNS: u64 = 15;
    let (interrupted, at_temp, leaks) = run_many(no_replace, RUNS);
    eprintln!("no_replace={no_replace}: {RUNS} runs, {at_temp} signalled with the temp in place, {interrupted} ended by SIGINT, {} left a temp: {leaks:?}", leaks.len());
    assert_eq!(interrupted, RUNS, "no_replace={no_replace}: every run was cut short by the interrupt");
    assert!(leaks.is_empty(), "no_replace={no_replace}: a temp file was left behind: {leaks:?}");
}

#[test]
fn an_interrupt_during_a_large_atomic_write_leaves_no_temp_file_with_no_replace() {
    a_large_atomic_write_interrupted(true);
}

#[test]
fn an_interrupt_during_a_large_atomic_write_leaves_no_temp_file_with_replace() {
    a_large_atomic_write_interrupted(false);
}

const DELAY: &str = "IRIS_TEST_OUTPATH_CHILD_DELAY_US";

/// Not a test of its own: the child the next two tests run. A job that sleeps keeps the process alive through the cleanup (a browser's teardown, in the product). With `DELAY` unset the
/// interrupt is taken and seen BEFORE the writer is called; with it, a thread takes it that many microseconds after the writer starts.
#[test]
fn early_interrupt_child() {
    let Some(dir) = std::env::var_os(DIR) else { return };
    if std::env::var_os("IRIS_TEST_OUTPATH_EARLY").is_none() {
        return;
    }
    let no_replace = std::env::var(MODE).as_deref() == Ok("1");
    let _scope = iris_proc::interrupt::Scope::install().expect("a scope");
    let _teardown = iris_proc::interrupt::register(|| std::thread::sleep(Duration::from_millis(30)));
    let data = vec![0x5a_u8; 200 * 1024 * 1024];
    let env: HashMap<String, String> = HashMap::new();
    let door = Door::new(&env);
    let target = Path::new(&dir).join("film.mp4");
    match std::env::var(DELAY).ok().and_then(|d| d.parse::<u64>().ok()) {
        None => {
            // SAFETY: `raise` takes one integer.
            unsafe { libc::raise(libc::SIGINT) };
            while !iris_proc::interrupt::in_progress() {
                std::thread::sleep(Duration::from_micros(100));
            }
        }
        Some(us) => {
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_micros(us));
                // SAFETY: `raise` takes one integer.
                unsafe { libc::raise(libc::SIGINT) };
            });
        }
    }
    let _ = door.write_out_atomic(&target.to_string_lossy(), &data, true, &[], no_replace);
    // a writer that went on past the interrupt reaches here and ends the process by an exit code, which the parent counts as "not ended by the signal"
    std::process::exit(3);
}

/// Run the early child `runs` times (`delays`: the microseconds after which the signal is taken, or `None` for already taken before the call). Returns (ended by SIGINT, left a temp, details).
fn run_early(no_replace: bool, delays: &[Option<u64>]) -> (u64, u64, Vec<(usize, Vec<String>)>) {
    let base = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("early-{}-{}", std::process::id(), u8::from(no_replace)));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let exe = std::env::current_exe().unwrap();
    let (mut interrupted, mut leaked) = (0, 0);
    let mut leaks = Vec::new();
    for (i, delay) in delays.iter().enumerate() {
        let dir = base.join(format!("run{i}"));
        std::fs::create_dir_all(&dir).unwrap();
        let mut cmd = Command::new(&exe);
        cmd.args(["--exact", "early_interrupt_child", "--nocapture", "--test-threads=1"])
            .env(DIR, &dir)
            .env("IRIS_TEST_OUTPATH_EARLY", "1")
            .env(MODE, if no_replace { "1" } else { "0" })
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some(us) = delay {
            cmd.env(DELAY, us.to_string());
        }
        let status = cmd.spawn().unwrap().wait().unwrap();
        interrupted += u64::from(status.signal() == Some(libc::SIGINT));
        let left = temps_in(&dir);
        if !left.is_empty() {
            leaked += 1;
            leaks.push((i, left));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
    let _ = std::fs::remove_dir_all(&base);
    (interrupted, leaked, leaks)
}

/// One mode of the writer, 10 runs with the interrupt already taken when the writer is called.
fn a_writer_called_after_the_interrupt(no_replace: bool) {
    const RUNS: usize = 10;
    let (interrupted, leaked, leaks) = run_early(no_replace, &[None; RUNS]);
    eprintln!("no_replace={no_replace}: {RUNS} runs with the interrupt already taken, {interrupted} ended by SIGINT, {leaked} left a temp: {leaks:?}");
    assert_eq!(interrupted, RUNS as u64, "no_replace={no_replace}: the writer never went on past the interrupt");
    assert_eq!(leaked, 0, "no_replace={no_replace}: a temp file was left behind: {leaks:?}");
}

#[test]
fn a_writer_called_after_the_interrupt_was_taken_makes_no_file_with_no_replace() {
    a_writer_called_after_the_interrupt(true);
}

#[test]
fn a_writer_called_after_the_interrupt_was_taken_makes_no_file_with_replace() {
    a_writer_called_after_the_interrupt(false);
}

/// One mode of the writer and one third of its 60 runs, the signal taken 0, 25, 50, ... 1475 microseconds after the writer starts: the writer's own path work, the register and the open sit in this span.
/// The 60 delays are `i * 25` for `i` in `0..60`; part `k` takes the `i` with `i % 3 == k`, so the three parts of a mode make every one of the 60 runs once (nextest runs each test as its own process).
fn an_interrupt_swept_over_the_writers_first_steps(no_replace: bool, part: u64) {
    let delays: Vec<Option<u64>> = (0..60).filter(|i| i % 3 == part).map(|i| Some(i * 25)).collect();
    assert_eq!(delays.len(), 20, "a third of the sixty");
    let (interrupted, leaked, leaks) = run_early(no_replace, &delays);
    eprintln!("no_replace={no_replace}: {} runs (part {part} of 3) swept over the writer's first steps, {interrupted} ended by SIGINT, {leaked} left a temp: {leaks:?}", delays.len());
    assert_eq!(interrupted, delays.len() as u64, "no_replace={no_replace}: every run was cut short by the interrupt");
    assert_eq!(leaked, 0, "no_replace={no_replace}: a temp file was left behind: {leaks:?}");
}

#[test]
fn an_interrupt_that_lands_just_before_or_during_the_writers_first_steps_leaves_no_temp_file_with_no_replace_part_0() {
    an_interrupt_swept_over_the_writers_first_steps(true, 0);
}

#[test]
fn an_interrupt_that_lands_just_before_or_during_the_writers_first_steps_leaves_no_temp_file_with_no_replace_part_1() {
    an_interrupt_swept_over_the_writers_first_steps(true, 1);
}

#[test]
fn an_interrupt_that_lands_just_before_or_during_the_writers_first_steps_leaves_no_temp_file_with_no_replace_part_2() {
    an_interrupt_swept_over_the_writers_first_steps(true, 2);
}

#[test]
fn an_interrupt_that_lands_just_before_or_during_the_writers_first_steps_leaves_no_temp_file_with_replace_part_0() {
    an_interrupt_swept_over_the_writers_first_steps(false, 0);
}

#[test]
fn an_interrupt_that_lands_just_before_or_during_the_writers_first_steps_leaves_no_temp_file_with_replace_part_1() {
    an_interrupt_swept_over_the_writers_first_steps(false, 1);
}

#[test]
fn an_interrupt_that_lands_just_before_or_during_the_writers_first_steps_leaves_no_temp_file_with_replace_part_2() {
    an_interrupt_swept_over_the_writers_first_steps(false, 2);
}
