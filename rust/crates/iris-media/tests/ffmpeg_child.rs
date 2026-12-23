//! P8-48 stage 1: the bounded `ffmpeg` child (`iris_media::ffmpeg::child::run`), on stand-in programs. No real ffmpeg is needed or run.
//!
//! What each case holds is the frozen `_run`'s contract: the whole GROUP is taken down while the leader is unreaped (on a timeout, on a log bound and ALSO after a normal exit that leaves a
//! grandchild), a status is the Python's `returncode`, a log is bounded, and the child sees exactly six variables. A grandchild is found by the pid its own script wrote, and is checked by identity
//! (`/proc/<pid>/stat`, start time), never by name; nothing is signalled by number except through `iris_proc::tree::kill_if_exe`'s pin, and only for the control that has to clean up after itself.

mod procs_support;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use iris_media::ffmpeg::child::{child_env, run, RunState, ENV_NAMES};
use iris_media::ffmpeg::Bounds;
use iris_proc::snapshot;

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!("iris-ffchild-{tag}-{}-{}", std::process::id(), NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        Scratch(dir.canonicalize().unwrap())
    }
    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
    /// A stand-in program: `#!/bin/sh` and the body, mode 755.
    fn program(&self, name: &str, body: &str) -> String {
        let path = self.path(name);
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path.to_string_lossy().into_owned()
    }
    fn work(&self) -> PathBuf {
        let w = self.path("work");
        fs::create_dir_all(&w).unwrap();
        w
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const MB: u64 = 1024 * 1024;

fn go(argv: &[String], work: &Path, timeout: f64) -> iris_media::ffmpeg::child::Run {
    run(&Bounds::default(), argv, work, timeout, 8 * MB, 64 * MB)
}

fn read_pid(path: &Path) -> Option<u32> {
    fs::read_to_string(path).ok()?.trim().parse().ok()
}

/// Is `pid` a process that is running right now (a zombie is not)?
fn running(pid: u32) -> bool {
    snapshot::read(pid).is_some_and(|s| s.is_running())
}

fn wait_until(what: &str, seconds: u64, mut f: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(seconds);
    while !f() {
        assert!(Instant::now() < end, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn a_timeout_takes_the_leader_and_its_grandchild() {
    let dir = Scratch::new("timeout");
    let work = dir.work();
    let program = dir.program("hang", "echo $$ > \"$PWD/leader\"\nsleep 600 &\necho $! > \"$PWD/grandchild\"\nwait");
    let (w, p) = (work.clone(), program.clone());
    let runner = std::thread::spawn(move || go(&[p], &w, 2.0));
    // while it runs, BOTH are alive and in the leader's own group: the case below is not about a process that never started
    wait_until("the stand-in started its grandchild", 10, || read_pid(&work.join("grandchild")).is_some() && read_pid(&work.join("leader")).is_some());
    let (leader, grandchild) = (read_pid(&work.join("leader")).unwrap(), read_pid(&work.join("grandchild")).unwrap());
    wait_until("both are running", 5, || running(leader) && running(grandchild));
    assert_eq!(snapshot::read(grandchild).unwrap().pgid, leader, "the grandchild is in the leader's group");
    let started = Instant::now();
    let done = runner.join().unwrap();
    assert!(started.elapsed() < Duration::from_secs(10), "the bound ended the run");
    assert_eq!(done.state, RunState::Timeout, "{done:?}");
    assert_eq!(done.status, None, "a timed-out run has no status, as the Python's");
    assert!(!running(leader), "the leader is gone and reaped");
    wait_until("the grandchild was taken with its group", 10, || !running(grandchild));
}

/// D-20a (2): the child has a memory limit, and a program that asks for more than it fails to get it. The numbers behind the default (1.5 GiB, the ruling of 2026-12-13) are in `Bounds::data_bytes`.
#[test]
fn the_child_has_a_memory_limit_and_a_program_that_wants_more_does_not_get_it() {
    let dir = Scratch::new("data");
    let work = dir.work();
    // the limit is set before the program runs: `/proc/self/limits` of the child says so, in the default bounds and in a lowered one
    let shows = dir.program("limits", "grep 'Max data size' /proc/self/limits");
    let default = go(&[shows.clone()], &work, 30.0);
    let said = String::from_utf8_lossy(&default.stdout).into_owned();
    let bytes = (Bounds::default().data_bytes).to_string();
    assert!(said.split_whitespace().collect::<Vec<_>>().windows(2).any(|w| w == [bytes.as_str(), bytes.as_str()]) || said.contains(&bytes), "the default limit is 1.5 GiB (1536 MiB), soft and hard: {said:?}");
    let lowered = Bounds { data_bytes: 128 * MB, ..Bounds::default() };
    let low = run(&lowered, &[shows], &work, 30.0, 8 * MB, 64 * MB);
    assert!(String::from_utf8_lossy(&low.stdout).contains(&(128 * MB).to_string()), "{:?}", String::from_utf8_lossy(&low.stdout));
    assert_eq!(Bounds::default().data_bytes, 1536 * MB, "the default is the ruled 1.5 GiB");
    // a program that zero-fills 300 MiB: it succeeds under the default and fails under 128 MiB, by its own allocation error (a status, not a signal from iris)
    let hungry = dir.program("hungry", "exec /usr/bin/python3 -c 'b = bytearray(300 << 20); print(len(b))'");
    let fine = go(&[hungry.clone()], &work, 60.0);
    assert_eq!((fine.state, fine.status), (RunState::Exited, Some(0)), "{fine:?} {}", String::from_utf8_lossy(&fine.stderr));
    let refused = run(&lowered, &[hungry], &work, 60.0, 8 * MB, 64 * MB);
    assert_eq!(refused.state, RunState::Exited, "{refused:?}");
    assert_ne!(refused.status, Some(0), "the allocation was refused: {refused:?}");
    assert!(String::from_utf8_lossy(&refused.stderr).contains("MemoryError"), "{}", String::from_utf8_lossy(&refused.stderr));
    // and under the DEFAULT, a program that asks for more than 1.5 GiB (1700 MiB, untouched pages) fails to get it, while 1400 MiB (inside) succeeds
    let over = dir.program("over", "exec /usr/bin/python3 -c 'b = bytearray(1700 << 20); print(len(b))'");
    let refused = go(&[over], &work, 60.0);
    assert_eq!(refused.state, RunState::Exited, "{refused:?}");
    assert_ne!(refused.status, Some(0), "the default limit refused 1700 MiB: {refused:?}");
    assert!(String::from_utf8_lossy(&refused.stderr).contains("MemoryError"), "{}", String::from_utf8_lossy(&refused.stderr));
    let inside = dir.program("inside", "exec /usr/bin/python3 -c 'b = bytearray(1400 << 20); print(len(b))'");
    let fine = go(&[inside], &work, 60.0);
    assert_eq!((fine.state, fine.status), (RunState::Exited, Some(0)), "1400 MiB is inside the default: {fine:?} {}", String::from_utf8_lossy(&fine.stderr));
}

#[test]
fn a_normal_exit_that_leaves_a_grandchild_loses_the_grandchild_too() {
    let dir = Scratch::new("exit");
    let work = dir.work();
    let program = dir.program("leaves", "sleep 600 &\necho $! > \"$PWD/grandchild\"\nexit 0");
    let done = go(&[program.clone()], &work, 30.0);
    assert_eq!(done.state, RunState::Exited, "{done:?}");
    assert_eq!(done.status, Some(0));
    let grandchild = read_pid(&work.join("grandchild")).expect("the stand-in wrote its grandchild's pid");
    wait_until("the grandchild was taken after the leader exited", 10, || !running(grandchild));
    // THE CONTROL: the same program under plain `std` leaves its grandchild running, so the assertion above is what `run` did and not what the program does by itself
    let control = Scratch::new("exit-control");
    let cwork = control.work();
    let cprogram = control.program("leaves", "sleep 600 &\necho $! > \"$PWD/grandchild\"\nexit 0");
    let status = std::process::Command::new(&cprogram).current_dir(&cwork).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status().unwrap();
    assert!(status.success());
    let survivor = read_pid(&cwork.join("grandchild")).expect("the control's grandchild");
    // the grandchild is a fork of the shell until it execs `sleep`, and the cleanup below names the binary the process RUNS: a read made in the instant between the fork and the exec records the shell's
    // binary, and the kill then finds another binary and signals nothing (one red in a free-group run beside 1700 other tests, and a `sleep 600` left behind). Wait, bounded, for it to be the sleeper.
    let shell = std::fs::canonicalize("/bin/sh").expect("the shell the stand-in runs under");
    wait_until("the control's grandchild is the sleeper and no longer a fork of the shell", 10, || {
        snapshot::read(survivor).is_some_and(|s| s.exe.as_deref().is_some_and(|e| Path::new(e) != shell))
    });
    let seen = snapshot::read(survivor).expect("the control's grandchild is a process");
    assert!(seen.is_running(), "without `run` the grandchild outlives its leader");
    // the control cleans up after itself, by the identity it recorded and the binary it runs
    let exe = seen.exe.clone().expect("its exe");
    assert_eq!(procs_support::kill_recorded(survivor, seen.starttime, Path::new(&exe)), 1);
}

#[test]
fn noisy_stderr_stops_at_the_log_bound() {
    let dir = Scratch::new("noisy");
    let work = dir.work();
    let mut bounds = Bounds::default();
    bounds.log_cap = 64 * 1024;
    let program = dir.program("noisy", "sleep 600 &\necho $! > \"$PWD/grandchild\"\nhead -c 300000 /dev/zero >&2\nwait");
    let started = Instant::now();
    let done = run(&bounds, &[program], &work, 60.0, 8 * MB, 64 * MB);
    assert!(started.elapsed() < Duration::from_secs(30), "the log bound ended it, not the clock");
    assert_eq!(done.state, RunState::OverCap, "{:?} {}", done.state, done.stderr.len());
    assert_eq!(done.stderr.len() as u64, bounds.log_cap, "what is kept is the bound, not what was written");
    let grandchild = read_pid(&work.join("grandchild")).unwrap();
    wait_until("the group was taken", 10, || !running(grandchild));
}

#[test]
fn a_noisy_stdout_stops_at_its_own_bound() {
    let dir = Scratch::new("noisy-out");
    let work = dir.work();
    let program = dir.program("noisy", "head -c 300000 /dev/zero\nsleep 600");
    let done = run(&Bounds::default(), &[program], &work, 60.0, 64 * 1024, 64 * MB);
    assert_eq!(done.state, RunState::OverCap, "{:?}", done.state);
    assert_eq!(done.stdout.len(), 64 * 1024);
}

#[test]
fn the_status_is_the_pythons_returncode() {
    let dir = Scratch::new("status");
    let work = dir.work();
    let cases: [(&str, &str, i32); 3] = [("three", "exit 3", 3), ("zero", "exit 0", 0), ("killed", "kill -9 $$\nsleep 5", -9)];
    for (name, body, want) in cases {
        let done = go(&[dir.program(name, body)], &work, 30.0);
        assert_eq!((done.state, done.status), (RunState::Exited, Some(want)), "{name}: {done:?}");
    }
    let done = go(&[dir.program("talks", "echo out\necho err >&2")], &work, 30.0);
    assert_eq!((done.stdout.as_slice(), done.stderr.as_slice()), (b"out\n".as_slice(), b"err\n".as_slice()));
}

#[test]
fn a_write_past_the_cap_is_minus_25_and_the_file_is_at_most_the_cap() {
    let dir = Scratch::new("cap");
    let work = dir.work();
    let cap = 64 * 1024;
    let target = work.join("big");
    let argv: Vec<String> = ["/usr/bin/dd".to_string(), "if=/dev/zero".into(), format!("of={}", target.display()), "bs=4096".into(), "count=1000".into()].to_vec();
    let done = run(&Bounds::default(), &argv, &work, 30.0, 8 * MB, cap);
    assert_eq!((done.state, done.status), (RunState::Exited, Some(-25)), "{done:?}");
    let len = fs::metadata(&target).unwrap().len();
    assert!(len > 0 && len <= cap, "{len} against {cap}");
}

#[test]
fn a_timeout_is_a_timeout_even_for_a_leader_with_nothing_to_say() {
    let dir = Scratch::new("quiet");
    let started = Instant::now();
    let done = go(&["/usr/bin/sleep".into(), "600".into()], &dir.work(), 0.3);
    assert_eq!((done.state, done.status), (RunState::Timeout, None));
    assert!(started.elapsed() < Duration::from_secs(10));
}

#[test]
fn a_spawn_failure_is_the_pythons_spawn_failed_with_its_errno() {
    let dir = Scratch::new("spawn");
    let work = dir.work();
    // a text file with the execute bit and no `#!` line: the kernel says ENOEXEC and no shell is started
    let marker = dir.path("shell-ran");
    let text = dir.path("textfile");
    fs::write(&text, format!("echo ran > {}\n", marker.display())).unwrap();
    fs::set_permissions(&text, fs::Permissions::from_mode(0o755)).unwrap();
    let done = go(&[text.to_string_lossy().into_owned()], &work, 30.0);
    assert_eq!((done.state, done.errno), (RunState::SpawnFailed, Some(libc::ENOEXEC)), "{done:?}");
    assert_eq!(done.error.as_deref(), Some("could not be executed: OSError"), "CPython names ENOEXEC a plain OSError");
    assert!(!marker.exists(), "no shell ran it");
    let missing = go(&[dir.path("missing").to_string_lossy().into_owned()], &work, 30.0);
    assert_eq!((missing.state, missing.errno, missing.error.as_deref()), (RunState::SpawnFailed, Some(libc::ENOENT), Some("could not be executed: FileNotFoundError")));
    let plain = dir.path("plain");
    fs::write(&plain, "x").unwrap();
    let denied = go(&[plain.to_string_lossy().into_owned()], &work, 30.0);
    assert_eq!((denied.state, denied.errno, denied.error.as_deref()), (RunState::SpawnFailed, Some(libc::EACCES), Some("could not be executed: PermissionError")));
    for r in [&done, &missing, &denied] {
        assert_eq!((r.status, r.stdout.len(), r.stderr.len()), (None, 0, 0));
    }
    // a relative path is never searched for or resolved against anything
    let relative = go(&["ffmpeg".into()], &work, 30.0);
    assert_eq!(relative.state, RunState::SpawnFailed, "{relative:?}");
}

#[test]
fn a_log_that_cannot_be_made_is_a_spawn_failure_naming_the_class() {
    let dir = Scratch::new("nolog");
    let gone = dir.path("no-such-directory");
    let done = go(&["/usr/bin/true".into()], &gone, 30.0);
    assert_eq!(done.state, RunState::SpawnFailed);
    assert_eq!(done.error.as_deref(), Some("could not prepare a log file: FileNotFoundError"), "{done:?}");
}

#[test]
fn the_logs_are_private_files_in_the_work_directory_and_a_second_run_never_reuses_them() {
    let dir = Scratch::new("logs");
    let work = dir.work();
    let program = dir.program("talks", "echo hi");
    go(&[program.clone()], &work, 30.0);
    go(&[program], &work, 30.0);
    let mut names: Vec<String> = fs::read_dir(&work).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
    names.sort();
    assert_eq!(names.len(), 4, "{names:?}");
    assert!(names.iter().all(|n| n.starts_with("stdout.") || n.starts_with("stderr.")) && names.iter().all(|n| n.ends_with(".log")), "{names:?}");
    for n in &names {
        let mode = fs::metadata(work.join(n)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode & 0o077, 0, "{n} is {mode:o}: private to the user");
    }
}

#[test]
fn stdin_is_the_null_device_and_the_working_directory_is_the_private_one() {
    let dir = Scratch::new("stdio");
    let work = dir.work();
    let program = dir.program("looks", "readlink /proc/$$/fd/0 > \"$PWD/stdin\"\npwd -P > \"$PWD/cwd\"");
    let done = go(&[program], &work, 30.0);
    assert_eq!((done.state, done.status), (RunState::Exited, Some(0)), "{done:?}");
    assert_eq!(fs::read_to_string(work.join("stdin")).unwrap().trim(), "/dev/null");
    assert_eq!(fs::read_to_string(work.join("cwd")).unwrap().trim(), work.to_string_lossy());
}

#[test]
fn the_environment_is_the_six_fixed_names_and_a_variable_planted_in_the_parent_is_not_among_them() {
    const INNER: &str = "IRIS_FFCHILD_ENV_INNER";
    if std::env::var_os(INNER).is_some() {
        // the helper process: its OWN environment carries a preload, a token, a home and a path, all of which must stop here
        assert_eq!(std::env::var("LD_PRELOAD").as_deref(), Ok("libm.so.6"), "the plant is in this process");
        assert!(std::env::var_os("IRIS_TOKEN_PLANT").is_some());
        let dir = Scratch::new("env");
        let work = dir.work();
        let program = dir.program("env", "tr '\\0' '\\n' < /proc/$$/environ | sort > \"$PWD/env.out\"");
        let done = go(&[program], &work, 30.0);
        assert_eq!((done.state, done.status), (RunState::Exited, Some(0)), "{done:?}");
        let mut got: Vec<String> = fs::read_to_string(work.join("env.out")).unwrap().lines().map(str::to_string).collect();
        got.sort();
        let mut want: Vec<String> = child_env(&work).iter().map(|(k, v)| format!("{k}={}", v.to_string_lossy())).collect();
        want.sort();
        assert_eq!(got, want);
        assert_eq!(got.len(), 6);
        let names: Vec<&str> = got.iter().map(|l| l.split('=').next().unwrap()).collect();
        let mut expect = ENV_NAMES.to_vec();
        expect.sort_unstable();
        assert_eq!(names, expect);
        assert!(got.contains(&"PATH=/usr/bin:/bin".to_string()) && got.contains(&"LC_ALL=C".to_string()) && got.contains(&format!("HOME={}", work.display())) && got.contains(&format!("TMPDIR={}", work.display())));
        return;
    }
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "the_environment_is_the_six_fixed_names_and_a_variable_planted_in_the_parent_is_not_among_them", "--nocapture", "--test-threads=1"])
        .env(INNER, "1")
        .env("LD_PRELOAD", "libm.so.6")
        .env("IRIS_TOKEN_PLANT", "hunter2")
        .env("HOME", "/planted/home")
        .output()
        .unwrap();
    let said = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success(), "{said}");
    assert!(said.contains("1 passed"), "the helper must really have run: {said}");
}
