//! A tool child (P8-48 stage 1, `Spec::tool`): its file-size cap, its signal disposition, its direct `execve`, and the proof that a browser or a dev server gets none of it.
//!
//! Every process here is one the test started itself, nothing is signalled by pid and nothing is looked up by name. The parent of every case IGNORES `SIGXFSZ` (set once, below): the frozen Python restores it
//! to its default in its child (CPython's `restore_signals`) and `std` does not, so a tool child that did not reset it would run on past its cap, and each case here would then fail.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Once;
use std::time::Duration;

use iris_proc::supervise::{Limits, Spec, SpawnError, Supervisor};

/// The parent ignores `SIGXFSZ` for the whole of this test binary.
fn ignore_sigxfsz_here() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        // SAFETY: `signal` with a valid signal number and `SIG_IGN`; no memory is touched.
        let r = unsafe { libc::signal(libc::SIGXFSZ, libc::SIG_IGN) };
        assert_ne!(r, libc::SIG_ERR, "could not ignore SIGXFSZ here");
    });
}

/// A private directory removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!("iris-limits-{tag}-{}-{}", std::process::id(), NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
        fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }
    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// What a spawned child came to: the raw wait status, read after the whole group was taken.
struct Done {
    status: std::process::ExitStatus,
}

impl Done {
    fn signal(&self) -> Option<i32> {
        self.status.signal()
    }
    fn code(&self) -> Option<i32> {
        self.status.code()
    }
}

/// Spawn `spec` in `dir` with stdout to `dir/<out>` and `args`, wait for the leader, take its group and reap.
fn run(spec: Spec, dir: &Path, out: &str, args: Vec<String>) -> Result<Done, SpawnError> {
    ignore_sigxfsz_here();
    let file = fs::File::create(dir.join(out)).unwrap();
    let cwd = dir.to_path_buf();
    let mut child = Supervisor::global().unwrap().spawn(spec, move |c| {
        c.args(args).current_dir(cwd).stdin(Stdio::null()).stdout(Stdio::from(file)).stderr(Stdio::null());
    })?;
    assert!(child.wait_exit(Duration::from_secs(20)).unwrap(), "the child did not finish");
    let exit = child.kill().unwrap();
    Ok(Done { status: exit.status.expect("a status") })
}

fn dd_args(of: &Path, blocks: u32) -> Vec<String> {
    vec!["if=/dev/zero".into(), format!("of={}", of.display()), "bs=4096".into(), format!("count={blocks}")]
}

const CAP: u64 = 64 * 1024;

#[test]
fn a_child_that_writes_past_the_cap_dies_by_sigxfsz_and_the_file_is_at_most_the_cap() {
    let dir = Scratch::new("cap");
    let target = dir.path("big");
    let done = run(Spec::tool("/usr/bin/dd", Limits::capped(CAP)), &dir.0, "out", dd_args(&target, 1000)).expect("spawn dd");
    assert_eq!(done.signal(), Some(libc::SIGXFSZ), "the Python reports this as -25: {:?}", done.status);
    let len = fs::metadata(&target).unwrap().len();
    assert!(len > 0 && len <= CAP, "the file is {len} bytes, the cap {CAP}");
}

#[test]
fn the_same_child_under_a_browser_spec_is_not_capped() {
    // the control of the case above: without it the cap case could pass because dd never wrote that much
    let dir = Scratch::new("nocap");
    let target = dir.path("big");
    let done = run(Spec::browser("/usr/bin/dd"), &dir.0, "out", dd_args(&target, 200)).expect("spawn dd");
    assert_eq!(done.code(), Some(0), "{:?}", done.status);
    assert_eq!(fs::metadata(&target).unwrap().len(), 200 * 4096, "a browser's children carry no file-size limit");
}

#[test]
fn a_child_that_ignores_sigxfsz_itself_still_cannot_pass_the_cap() {
    // the leader is a shell that ignores the signal and then BECOMES dd (the disposition survives exec): the write fails with EFBIG, and the kernel stops at the cap
    let dir = Scratch::new("efbig");
    let target = dir.path("big");
    let script = format!("trap '' 25; exec /usr/bin/dd if=/dev/zero of={} bs=4096 count=1000", target.display());
    let done = run(Spec::tool("/bin/sh", Limits::capped(CAP)), &dir.0, "out", vec!["-c".into(), script]).expect("spawn sh");
    assert_eq!(done.signal(), None, "an ignored SIGXFSZ does not kill: {:?}", done.status);
    assert_eq!(done.code(), Some(1), "dd reports EFBIG and exits 1: {:?}", done.status);
    let len = fs::metadata(&target).unwrap().len();
    assert!(len > 0 && len <= CAP, "the file is {len} bytes, the cap {CAP}");
}

fn mask_of(status_text: &str, key: &str) -> u64 {
    let line = status_text.lines().find(|l| l.starts_with(key)).unwrap_or_else(|| panic!("no {key} in {status_text}"));
    u64::from_str_radix(line[key.len()..].trim(), 16).unwrap()
}

#[test]
fn the_childs_sigxfsz_is_not_ignored_when_the_parent_ignored_it() {
    let dir = Scratch::new("sig");
    let bit = 1u64 << (libc::SIGXFSZ - 1);
    // the control: a browser child inherits the parent's SIG_IGN, as `std` leaves it, so the tool case below is measuring something
    run(Spec::browser("/usr/bin/cat"), &dir.0, "browser", vec!["/proc/self/status".into()]).expect("spawn cat");
    let inherited = mask_of(&fs::read_to_string(dir.path("browser")).unwrap(), "SigIgn:");
    assert_ne!(inherited & bit, 0, "the parent's SIG_IGN reached a browser child: {inherited:#x}");
    run(Spec::tool("/usr/bin/cat", Limits::capped(CAP)), &dir.0, "tool", vec!["/proc/self/status".into()]).expect("spawn cat");
    let status = fs::read_to_string(dir.path("tool")).unwrap();
    assert_eq!(mask_of(&status, "SigIgn:") & bit, 0, "a tool child has SIGXFSZ at its default");
    assert_eq!(mask_of(&status, "SigCgt:") & bit, 0, "and not caught");
}

fn limit_of(limits_text: &str, name: &str) -> (String, String) {
    let line = limits_text.lines().find(|l| l.starts_with(name)).unwrap_or_else(|| panic!("no {name} in {limits_text}"));
    let words: Vec<&str> = line[name.len()..].split_whitespace().collect();
    (words[0].to_string(), words[1].to_string())
}

#[test]
fn the_limits_are_set_before_the_program_runs_and_a_browser_has_none_of_them() {
    let dir = Scratch::new("limits");
    run(Spec::tool("/usr/bin/cat", Limits::capped(CAP)), &dir.0, "tool", vec!["/proc/self/limits".into()]).expect("spawn cat");
    let text = fs::read_to_string(dir.path("tool")).unwrap();
    assert_eq!(limit_of(&text, "Max file size"), (CAP.to_string(), CAP.to_string()), "{text}");
    assert_eq!(limit_of(&text, "Max core file size"), ("0".to_string(), "0".to_string()), "{text}");
    run(Spec::browser("/usr/bin/cat"), &dir.0, "browser", vec!["/proc/self/limits".into()]).expect("spawn cat");
    let text = fs::read_to_string(dir.path("browser")).unwrap();
    let (soft, _) = limit_of(&text, "Max file size");
    assert_ne!(soft, CAP.to_string(), "a browser's file-size limit is what iris inherited: {text}");
}

#[test]
fn existing_specs_carry_no_limit_and_no_direct_exec() {
    for spec in [Spec::browser("chrome"), Spec::dev_server("sh")] {
        assert_eq!(spec.limits, None, "{spec:?}");
        assert!(!spec.direct_exec, "{spec:?}");
    }
    let tool = Spec::tool("/usr/bin/ffmpeg", Limits::capped(7));
    assert_eq!(tool.limits, Some(Limits { file_size: 7, core: 0, data: None }));
    assert!(tool.direct_exec);
}

/// An inherited hard limit BELOW the cap: the child gets the hard limit, the smaller of the two. The test re-runs itself as a helper process whose own hard limit it lowers, because a hard limit can never be
/// raised again and a thread of this binary must not carry one.
#[test]
fn the_smaller_of_the_inherited_hard_limit_and_the_cap_is_what_the_child_gets() {
    const LOWERED: u64 = 8192;
    if std::env::var_os("IRIS_LIMITS_INNER").is_some() {
        // the helper: lower our own limit, then spawn a tool whose cap is far above it
        let lowered = libc::rlimit { rlim_cur: LOWERED as libc::rlim_t, rlim_max: LOWERED as libc::rlim_t };
        // SAFETY: one valid `rlimit` that outlives the call.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &raw const lowered) }, 0);
        let dir = Scratch::new("inner");
        run(Spec::tool("/usr/bin/cat", Limits::capped(CAP)), &dir.0, "tool", vec!["/proc/self/limits".into()]).expect("a cap above the hard limit is not a spawn failure");
        let text = fs::read_to_string(dir.path("tool")).unwrap();
        assert_eq!(limit_of(&text, "Max file size"), (LOWERED.to_string(), LOWERED.to_string()), "{text}");
        return;
    }
    let me = std::env::current_exe().unwrap();
    let out = std::process::Command::new(me)
        .args(["--exact", "the_smaller_of_the_inherited_hard_limit_and_the_cap_is_what_the_child_gets", "--nocapture", "--test-threads=1"])
        .env("IRIS_LIMITS_INNER", "1")
        .output()
        .unwrap();
    let said = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success(), "{said}");
    assert!(said.contains("1 passed"), "the helper must really have run: {said}");
}

fn text_program(dir: &Scratch, name: &str, body: &str) -> PathBuf {
    let path = dir.path(name);
    fs::write(&path, body).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    path
}

#[test]
fn a_text_file_with_mode_755_is_a_spawn_error_and_is_never_run_by_a_shell() {
    let dir = Scratch::new("noexec");
    let marker = dir.path("ran");
    // no `#!` line: the kernel answers ENOEXEC, which is where execvp falls back to `/bin/sh`
    let script = text_program(&dir, "notaprogram", &format!("echo ran > {}\n", marker.display()));
    let err = run(Spec::tool(&script, Limits::capped(CAP)), &dir.0, "out", vec![]).err().expect("a spawn error");
    match err {
        SpawnError::Spawn(e) => assert_eq!(e.raw_os_error(), Some(libc::ENOEXEC), "the errno is the kernel's: {e}"),
        other => panic!("{other:?}"),
    }
    assert!(!marker.exists(), "no shell ran the file");
    // the CONTROL: `Command` (what a browser spawn uses) hands the same file to /bin/sh. The no-op `pre_exec` keeps `std` off `posix_spawn`, which is how every supervised spawn here is made.
    let mut plain = std::process::Command::new(&script);
    // SAFETY: the closure does nothing at all.
    unsafe { plain.pre_exec(|| Ok(())) };
    let status = plain.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status().expect("std runs it through a shell");
    assert!(status.success(), "{status:?}");
    assert!(marker.exists(), "the control must show the shell fallback, or the case above proved nothing");
}

#[test]
fn a_spawn_failure_names_its_errno_and_leaves_nothing_running() {
    let dir = Scratch::new("errno");
    let plain = dir.path("mode644");
    fs::write(&plain, "x").unwrap();
    fs::set_permissions(&plain, fs::Permissions::from_mode(0o644)).unwrap();
    for (program, errno) in [(dir.path("missing"), libc::ENOENT), (plain, libc::EACCES), (dir.0.clone(), libc::EACCES)] {
        match run(Spec::tool(&program, Limits::capped(CAP)), &dir.0, "out", vec![]) {
            Err(SpawnError::Spawn(e)) => assert_eq!(e.raw_os_error(), Some(errno), "{}: {e}", program.display()),
            Err(other) => panic!("{other:?}"),
            Ok(done) => panic!("{} started: {:?}", program.display(), done.status),
        }
    }
}

#[test]
fn a_direct_exec_needs_an_absolute_path_and_never_searches() {
    let dir = Scratch::new("abs");
    for program in ["sleep", "./sleep", "../x"] {
        match run(Spec::tool(program, Limits::capped(CAP)), &dir.0, "out", vec!["0".into()]) {
            Err(SpawnError::Spawn(e)) => assert_eq!(e.raw_os_error(), Some(libc::EINVAL), "{program}: {e}"),
            other => panic!("{program}: {:?}", other.map(|d| d.status)),
        }
    }
}

#[test]
fn the_environment_is_exactly_what_configure_set() {
    let dir = Scratch::new("env");
    ignore_sigxfsz_here();
    let file = fs::File::create(dir.path("env")).unwrap();
    let mut child = Supervisor::global()
        .unwrap()
        .spawn(Spec::tool("/usr/bin/env", Limits::capped(CAP)), move |c| {
            c.env("ONE", "1").env("TWO", "two words").stdout(Stdio::from(file));
        })
        .unwrap();
    assert!(child.wait_exit(Duration::from_secs(20)).unwrap());
    child.kill().unwrap();
    let mut lines: Vec<String> = fs::read_to_string(dir.path("env")).unwrap().lines().map(str::to_string).collect();
    lines.sort();
    assert_eq!(lines, ["ONE=1", "TWO=two words"], "nothing of iris's own environment (this process has dozens of variables)");
    assert!(std::env::var_os("PATH").is_some(), "the control: this process does have a PATH it could have leaked");
}

#[test]
fn a_descriptor_iris_holds_open_does_not_reach_a_tool_child() {
    let dir = Scratch::new("fds");
    ignore_sigxfsz_here();
    // two descriptors WITHOUT close-on-exec, numbered high so that `ls`'s own directory descriptor (3) cannot be mistaken for one of them
    let mut ends = [0i32; 2];
    // SAFETY: `ends` is two writable integers; `F_DUPFD` copies a descriptor to the lowest free number from 40 up and leaves close-on-exec clear.
    unsafe {
        let mut made = [0i32; 2];
        assert_eq!(libc::pipe2(made.as_mut_ptr(), 0), 0);
        for (i, fd) in made.iter().enumerate() {
            ends[i] = libc::fcntl(*fd, libc::F_DUPFD, 40);
            assert!(ends[i] >= 40);
            libc::close(*fd);
        }
    }
    let numbers = |text: &[u8]| -> Vec<i32> { String::from_utf8_lossy(text).lines().map(|l| l.trim().parse().unwrap()).collect() };
    run(Spec::tool("/usr/bin/ls", Limits::capped(CAP)), &dir.0, "tool", vec!["-1".into(), "/proc/self/fd".into()]).expect("spawn ls");
    let tool = numbers(&fs::read(dir.path("tool")).unwrap());
    // the control: plain `std` leaves a descriptor that has no close-on-exec in the child
    let kept = numbers(&std::process::Command::new("/usr/bin/ls").args(["-1", "/proc/self/fd"]).output().unwrap().stdout);
    // SAFETY: closing the two descriptors this test made.
    unsafe {
        libc::close(ends[0]);
        libc::close(ends[1]);
    }
    assert!(kept.contains(&ends[0]) && kept.contains(&ends[1]), "the control: a plain `std` child inherits them ({kept:?}, {ends:?})");
    // `ls` holds its own directory descriptor open while it lists, so 0, 1, 2 and that one
    assert!(!tool.contains(&ends[0]) && !tool.contains(&ends[1]), "{tool:?} {ends:?}");
    assert!(tool.iter().all(|fd| *fd <= 3), "{tool:?}");
}

#[test]
fn a_tool_child_leads_its_own_session_and_the_guard_ends_it() {
    use iris_proc::snapshot;
    let mut child = Supervisor::global().unwrap().spawn(Spec::tool("/usr/bin/sleep", Limits::capped(CAP)), |c| {
        c.arg("600");
    })
    .unwrap();
    let pid = child.pid();
    let snap = snapshot::read(pid).unwrap();
    assert_eq!(snap.pgid, pid, "the tool leads its own group, so one signal reaches whatever it starts");
    assert_ne!(snap.pgid, snapshot::read(std::process::id()).unwrap().pgid);
    assert_eq!(child.identity().exe.as_deref().map(|e| e.ends_with("/sleep") || e.ends_with("/coreutils")), Some(true), "{:?}", child.identity());
    let exit = child.kill().unwrap();
    assert_eq!(exit.status.and_then(|s| s.signal()), Some(libc::SIGKILL));
    assert!(!Path::new(&format!("/proc/{pid}")).exists(), "reaped");
}

/// D-20a (2): `RLIMIT_DATA` is set only when asked, before the program runs, and a browser child never gets it.
#[test]
fn the_data_limit_is_set_before_the_program_runs_only_when_asked_and_a_browser_has_none() {
    let dir = Scratch::new("data");
    const DATA: u64 = 300 * 1024 * 1024;
    run(Spec::tool("/usr/bin/cat", Limits::capped(CAP).with_data(DATA)), &dir.0, "asked", vec!["/proc/self/limits".into()]).expect("spawn cat");
    let text = fs::read_to_string(dir.path("asked")).unwrap();
    assert_eq!(limit_of(&text, "Max data size"), (DATA.to_string(), DATA.to_string()), "{text}");
    run(Spec::tool("/usr/bin/cat", Limits::capped(CAP)), &dir.0, "not-asked", vec!["/proc/self/limits".into()]).expect("spawn cat");
    let text = fs::read_to_string(dir.path("not-asked")).unwrap();
    assert_ne!(limit_of(&text, "Max data size").0, DATA.to_string(), "a tool that was not given a memory limit has the inherited one: {text}");
    run(Spec::browser("/usr/bin/cat"), &dir.0, "browser", vec!["/proc/self/limits".into()]).expect("spawn cat");
    let text = fs::read_to_string(dir.path("browser")).unwrap();
    assert_ne!(limit_of(&text, "Max data size").0, DATA.to_string(), "a browser's children carry no data limit: {text}");
    assert_eq!(Limits::capped(1).data, None);
    assert_eq!(Limits::capped(1).with_data(5).data, Some(5));
}

/// The smaller of the inherited hard limit and the cap, for `RLIMIT_DATA`: the test re-runs itself as a helper whose own hard limit it lowers (a hard limit can never be raised again).
#[test]
fn the_smaller_of_the_inherited_hard_data_limit_and_the_cap_is_what_the_child_gets() {
    const LOWERED: u64 = 512 * 1024 * 1024;
    if std::env::var_os("IRIS_LIMITS_INNER_DATA").is_some() {
        let lowered = libc::rlimit { rlim_cur: LOWERED as libc::rlim_t, rlim_max: LOWERED as libc::rlim_t };
        // SAFETY: one valid `rlimit` that outlives the call.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_DATA, &raw const lowered) }, 0);
        let dir = Scratch::new("inner-data");
        run(Spec::tool("/usr/bin/cat", Limits::capped(CAP).with_data(4 * LOWERED)), &dir.0, "tool", vec!["/proc/self/limits".into()]).expect("a cap above the hard limit is not a spawn failure");
        let text = fs::read_to_string(dir.path("tool")).unwrap();
        assert_eq!(limit_of(&text, "Max data size"), (LOWERED.to_string(), LOWERED.to_string()), "{text}");
        return;
    }
    let me = std::env::current_exe().unwrap();
    let out = std::process::Command::new(me)
        .args(["--exact", "the_smaller_of_the_inherited_hard_data_limit_and_the_cap_is_what_the_child_gets", "--nocapture", "--test-threads=1"])
        .env("IRIS_LIMITS_INNER_DATA", "1")
        .output()
        .unwrap();
    let said = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success(), "{said}");
    assert!(said.contains("1 passed"), "the helper must really have run: {said}");
}
