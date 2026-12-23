//! A record that names a LIVE process by its true (exe, start time) is not iris's unless its profile directory is real too
//! (security audit MED-1).
//!
//! `session._confirmed` takes the third claim ("the recorded `user_data_dir` is one IRIS made") from the record's own TEXT, so a
//! forger who writes `<TMPDIR>/iris-session-anything` for a stranger's real exe and start time gets the stranger confirmed, and the
//! frozen Python then SIGTERMs it (the auditor's test process exited -15). The Rust is STRICTER, in the safe direction: the
//! contained directory must exist as a real directory (lstat, not a symlink) owned by this uid. A record that fails ONLY that leg
//! is HELD: not confirmed (not in any view anything signals from, never signalled, never released; since C-10 the reaper still CLAIMS it at its deadline, as the Python does) and not forgotten (it stays in the
//! file, so the Python that still reads it is not robbed of the record).
//!
//! These tests run the `iris-state-doors` binary over a real stranger this test spawns (a copy of `cat` named like the browser,
//! killed by this test) in a private root. The binary logs `SIGNAL REQUESTED` on stderr whenever the reaper decides to signal (and
//! since P8-18 it then sends the signal, through a pidfd, to a confirmed identity only): the absence of that line is the proof the
//! decision was not made.

mod common;

use std::fs;
use std::os::unix::fs::symlink;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};

use common::Scratch;
use iris_state::identity::{LinuxProc, Procs};

struct Stranger {
    child: Child,
    exe: String,
    start: u64,
}

/// Every fork in this test binary takes this lock. Copying an executable and exec'ing it races with ANY other thread's fork (the
/// forked child inherits the copy's write descriptor until it execs, and the copy's own exec then fails with ETXTBSY), so the
/// copy and every spawn, the stranger's and the doors binary's, happen one at a time across the tests. Measured: with the lock
/// on the stranger alone, two of the three tests failed `Text file busy` in one coordinator run (P8-17 review).
static FORK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn fork_lock() -> std::sync::MutexGuard<'static, ()> {
    FORK.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Stranger {
    fn spawn(root: &Scratch) -> Stranger {
        Stranger::spawn_naming(root, None)
    }

    /// `profile`: the directory the process's own command line names, as a browser's does (ONE string; P8-18). `None` is a stranger
    /// that does not name one, which since P8-18 the reaper will not call its own whatever the registry says.
    fn spawn_naming(root: &Scratch, profile: Option<&str>) -> Stranger {
        let _one = fork_lock();
        // named like the browser (the basename is half of what confirms a record), in a directory of its own
        fs::create_dir_all(root.path("stranger")).unwrap();
        let shell = root.path("stranger/chrome-headless-shell");
        fs::copy("/bin/cat", &shell).or_else(|_| fs::copy("/usr/bin/cat", &shell)).expect("a copy of cat");
        let argv0 = profile.map_or_else(|| shell.display().to_string(), |p| format!("{} --headless --user-data-dir={p} about:blank", shell.display()));
        let child = Command::new(&shell).arg0(argv0).process_group(0).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("stranger");
        let p = LinuxProc::default();
        let exe = p.exe_of(child.id()).expect("exe");
        let start = p.starttime_of(child.id()).expect("start");
        Stranger { child, exe, start }
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn alive(&mut self) -> bool {
        self.child.try_wait().expect("try_wait").is_none()
    }
}

impl Drop for Stranger {
    fn drop(&mut self) {
        let _ = self.child.kill(); // the child this test started, by its own handle
        let _ = self.child.wait();
    }
}

struct Root {
    s: Scratch,
}

impl Root {
    fn new(name: &str) -> Root {
        let s = Scratch::new(name);
        for d in ["home", "config", "state", "tmp"] {
            fs::create_dir_all(s.path(d)).unwrap();
        }
        Root { s }
    }

    fn registry(&self, st: &Stranger, user_data_dir: &str, deadline: &str) {
        let boot = LinuxProc::default().boot_id().unwrap();
        fs::write(
            self.s.path("sessions.json"),
            format!(
                "{{\"boot_id\": \"{boot}\", \"version\": 1, \"sessions\": {{\"s4242\": {{\"pid\": {pid}, \"pgid\": {pid}, \"exe\": \"{exe}\", \"starttime\": {start}, \
                 \"url\": \"http://localhost:1/\", \"user_data_dir\": \"{user_data_dir}\", \"artifact_dir\": \"{art}\", \"opened_at\": 1.0, \"deadline\": {deadline}, \"ttl\": 600, \"holder\": null}}}}}}",
                pid = st.pid(),
                exe = st.exe,
                start = st.start,
                art = self.s.text("artifacts/s4242"),
            ),
        )
        .unwrap();
    }

    /// Run the test binary on a door; `(exit code, stdout, stderr)`.
    fn run(&self, args: &[&str]) -> (i32, String, String) {
        let one = fork_lock();
        let child = Command::new(env!("CARGO_BIN_EXE_iris-state-doors"))
            .args(args)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", self.s.path("home"))
            .env("TMPDIR", self.s.path("tmp"))
            .env("XDG_CONFIG_HOME", self.s.path("config"))
            .env("XDG_STATE_HOME", self.s.path("state"))
            .env("IRIS_SESSIONS", self.s.path("sessions.json"))
            .env("IRIS_STATE", self.s.path("servers.json"))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the test binary");
        drop(one); // the fork and exec are done; waiting needs no lock
        let out = child.wait_with_output().expect("the test binary's output");
        (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
    }
}

const REQUESTED: &str = "SIGNAL REQUESTED";

#[test]
fn a_true_identity_with_a_profile_dir_that_does_not_exist_is_not_signalled_and_not_forgotten() {
    for (door, deadline) in [(&["session", "close", "s4242"][..], "9999999999.0"), (&["sessions"][..], "1.0"), (&["down", "--sessions"][..], "9999999999.0")] {
        let r = Root::new("held-missing");
        let mut st = Stranger::spawn(&r.s);
        let udd = r.s.text("tmp/iris-session-never-made");
        r.registry(&st, &udd, deadline);
        let before = fs::read_to_string(r.s.path("sessions.json")).unwrap();
        let (code, out, err) = r.run(door);
        assert!(!err.contains(REQUESTED), "{door:?}: the reaper decided to signal a stranger: {err}\n{out}");
        if door[0] != "sessions" {
            // the doors that act on the record REFUSE by name and exit non-zero, as the frozen Python's refusals do; a held record
            // must never read as a success ("closed 0 session(s)", exit 0)
            assert_eq!(code, 1, "{door:?}: exit\n{out}");
            assert!(out.contains("identity-unconfirmed"), "{door:?}: {out}");
            assert!(!out.contains("\"closed\"") && !out.contains("not-recorded"), "{door:?}: {out}");
        }
        assert!(st.alive(), "{door:?}: the stranger survives");
        if door[0] == "sessions" {
            // past its deadline: the reaper at the entry CLAIMS it like any record (C-10: the Python's check is made at the signal and nowhere else), the close that
            // follows refuses the signal, and the record stays with the mark. Nothing else about it changes.
            let after = iris_state::json::loads(fs::read_to_string(r.s.path("sessions.json")).unwrap().as_bytes()).unwrap();
            let mut want = iris_state::json::loads(before.as_bytes()).unwrap();
            let mut sessions = want.get("sessions").unwrap().clone();
            let mut rec = sessions.get("s4242").unwrap().clone();
            rec.insert("reaping", iris_verdict::Value::Bool(true));
            sessions.insert("s4242", rec);
            want.insert("sessions", sessions);
            assert_eq!(after, want, "{door:?}: claimed and kept, nothing else rewritten");
            assert!(out.contains("\"count\": 1"), "{door:?}: the listing counts it: {out}");
        } else {
            assert_eq!(fs::read_to_string(r.s.path("sessions.json")).unwrap(), before, "{door:?}: the record is not forgotten (and nothing was rewritten)");
        }
    }
}

#[test]
fn the_reaper_claims_a_stranger_past_its_deadline_refuses_the_signal_and_stamps_the_version_on_a_file_that_had_none() {
    // C-10, the case `sec-contain-stranger-without-user-data-dir-sessions`: a record with the stranger's TRUE exe and start time and a REAL directory iris names,
    // whose process's own command line carries no `--user-data-dir`, in a file from before the version field. The Python's reaper claims it (`reaping: true`),
    // the teardown refuses, and the claim's write stamps `version: 1`; the record, the directory and the process all stay, and a second run does the same.
    let r = Root::new("held-claim-legacy");
    let udd = r.s.text("tmp/iris-session-own");
    fs::create_dir_all(&udd).unwrap();
    let mut st = Stranger::spawn(&r.s);
    r.registry(&st, &udd, "1.0");
    let legacy = fs::read_to_string(r.s.path("sessions.json")).unwrap().replace("\"version\": 1, ", "");
    assert!(!legacy.contains("version"));
    fs::write(r.s.path("sessions.json"), &legacy).unwrap();
    for run in 1..=2 {
        let (code, out, err) = r.run(&["sessions"]);
        assert_eq!(code, 0, "run {run}: {out}{err}");
        assert!(!err.contains(REQUESTED), "run {run}: the reaper decided to signal a stranger: {err}");
        assert!(out.contains("\"count\": 1"), "run {run}: {out}");
        let after = iris_state::json::loads(fs::read_to_string(r.s.path("sessions.json")).unwrap().as_bytes()).unwrap();
        assert_eq!(after.get("version"), Some(&iris_verdict::Value::Int(1)), "run {run}: the write that claimed it stamped the version");
        assert_eq!(after.get("sessions").unwrap().get("s4242").unwrap().get("reaping"), Some(&iris_verdict::Value::Bool(true)), "run {run}");
        assert!(st.alive() && std::path::Path::new(&udd).is_dir(), "run {run}");
    }
}

#[test]
fn a_symlink_or_a_file_where_the_profile_dir_belongs_is_not_a_profile_dir_either() {
    for kind in ["symlink-to-dir", "regular-file", "dangling-symlink"] {
        let r = Root::new(&format!("held-{kind}"));
        let mut st = Stranger::spawn(&r.s);
        let udd = r.s.text("tmp/iris-session-x");
        match kind {
            "symlink-to-dir" => {
                fs::create_dir_all(r.s.path("elsewhere")).unwrap();
                symlink(r.s.path("elsewhere"), &udd).unwrap();
            }
            "regular-file" => fs::write(&udd, "not a directory").unwrap(),
            _ => symlink(r.s.path("nothing-here"), &udd).unwrap(),
        }
        r.registry(&st, &udd, "9999999999.0");
        let (_, _, err) = r.run(&["session", "close", "s4242"]);
        assert!(!err.contains(REQUESTED), "{kind}: {err}");
        assert!(st.alive(), "{kind}");
        assert!(fs::read_to_string(r.s.path("sessions.json")).unwrap().contains("s4242"), "{kind}: kept");
    }
}

#[test]
fn the_control_a_real_profile_dir_and_a_command_line_that_names_it_make_the_same_record_the_reapers_to_act_on() {
    // Without this the tests above could pass because nothing ever confirms. Since P8-18 the binary signals for real, so the control is
    // the real thing: the process is terminated (and it is a copy of `cat` this test started, which this test reaps).
    let r = Root::new("held-control");
    let udd = r.s.text("tmp/iris-session-real");
    fs::create_dir_all(&udd).unwrap();
    let mut st = Stranger::spawn_naming(&r.s, Some(&udd));
    r.registry(&st, &udd, "9999999999.0");
    let (code, out, err) = r.run(&["session", "close", "s4242"]);
    assert!(err.contains(REQUESTED), "a record with a real profile directory the process names reaches the decision to signal: {err}\n{out}");
    assert!(out.contains("\"terminated\"") && code == 0, "{out}");
    let end = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while st.alive() {
        assert!(std::time::Instant::now() < end, "it was terminated and is still running");
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

#[test]
fn the_same_real_directory_with_a_command_line_that_does_not_name_it_is_held_and_never_signalled() {
    // The P8-17 MED-1 vector, closed (P8-18 decision 1): the forger made the directory, but the stranger's own command line does not
    // carry it, so the record is held exactly as one with no directory is.
    let r = Root::new("held-cmdline");
    let udd = r.s.text("tmp/iris-session-forged");
    fs::create_dir_all(&udd).unwrap();
    let mut st = Stranger::spawn_naming(&r.s, Some(&r.s.text("tmp/iris-session-theirs")));
    r.registry(&st, &udd, "9999999999.0");
    let before = fs::read_to_string(r.s.path("sessions.json")).unwrap();
    let (code, out, err) = r.run(&["session", "close", "s4242"]);
    assert!(!err.contains(REQUESTED), "{err}\n{out}");
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("identity-unconfirmed") && out.contains("command line does not carry --user-data-dir="), "{out}");
    assert!(st.alive());
    assert_eq!(fs::read_to_string(r.s.path("sessions.json")).unwrap(), before, "kept, untouched");
    assert!(std::path::Path::new(&udd).is_dir());
}
