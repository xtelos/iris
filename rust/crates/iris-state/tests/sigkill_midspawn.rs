//! P8-18 acceptance 1: the Rust process is killed with SIGKILL in the middle of opening a browser, 100 times, and afterwards no child
//! survives and no profile directory is left once the sweep has run.
//!
//! **How "mid-spawn" is made to land.** Not a sleep race. `iris-spawn-harness` (a test binary of this crate) opens a browser the way a
//! Rust session does (a profile directory, a child spawned from the dedicated thread, a registry record) and STOPS at a named phase
//! by blocking on a read the test never answers, after announcing the phase on stdout. The test waits for the announcement, so the
//! window is reached before the kill, every time. Four windows, 25 kills each:
//!
//! * `profile`: the directory exists, nothing is forked (the leak the Python has no answer to);
//! * `pre-exec`: the CHILD is between `fork` and `exec` (it says so itself, from a pre-exec hook, then blocks on a pipe it holds both
//!   ends of) and the parent is blocked inside `spawn` waiting for the exec: the window "mid-spawn" means most literally;
//! * `spawned`: spawn returned, nothing recorded (the window of a panic between spawn and record, killed instead of unwound);
//! * `recorded`: the registry record is written.
//!
//! Each iteration also checks, BEFORE the kill, that the sweep leaves a live open's directory alone (the creator is running), so the
//! sweep that follows the kill is shown to be what removes it. And the negative control: the same kill on a child spawned WITHOUT a
//! parent-death signal leaves a survivor that the same check reports, so "no surviving child" is a measurement that can fail.
//!
//! The test signals exactly one kind of process: the harness it started itself. The browser stand-in is a descendant that must die
//! of the kernel's parent-death signal; the test never signals it.

mod common;

use std::io::{BufRead, BufReader};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use common::{running, start_of, wait_until, Root};

struct Harness {
    child: Child,
    _stdin: ChildStdin,
    lines: mpsc::Receiver<String>,
}

impl Harness {
    fn start(root: &Root, phase: &str, detached: bool, lifetime_ms: Option<u64>) -> Harness {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_iris-spawn-harness"));
        cmd.arg(&root.s.dir).arg(&root.canary).arg(phase);
        if detached {
            cmd.arg("detached");
        }
        cmd.env_clear().env("PATH", std::env::var_os("PATH").unwrap_or_default());
        if let Some(ms) = lifetime_ms {
            cmd.env("IRIS_CANARY_LIFETIME_MS", ms.to_string());
        }
        let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit()).spawn().expect("the harness");
        let stdin = child.stdin.take().unwrap();
        let out = child.stdout.take().unwrap();
        let (tx, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(out).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        Harness { child, _stdin: stdin, lines }
    }

    /// The next announced line that starts with `prefix` (lines before it are returned too, in order).
    fn until(&self, prefix: &str) -> Vec<String> {
        let mut got = Vec::new();
        loop {
            let line = self.lines.recv_timeout(Duration::from_secs(20)).unwrap_or_else(|e| panic!("the harness never said `{prefix}` ({e}); it said {got:?}"));
            let done = line.starts_with(prefix);
            got.push(line);
            if done {
                return got;
            }
        }
    }

    fn sigkill(&mut self) {
        self.child.kill().expect("kill the harness (the process this test started)");
        let status = self.child.wait().unwrap();
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(status.signal(), Some(9), "the harness died of SIGKILL: {status:?}");
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// What a phase's window looked like when it was reached, and what the sweep must find after the kill.
struct Window {
    /// `(pid, start time)` of the child that exists in this window, if any.
    child: Option<(u32, u64)>,
    dir: String,
}

fn field<'a>(line: &'a str, n: usize) -> &'a str {
    line.split_whitespace().nth(n).unwrap_or_default()
}

/// The proof that the child IS in the fork-to-exec window: still a copy of the HARNESS (its exe ends with `iris-spawn-harness`), and
/// asleep in its read (state `S`). The child prints `pre-exec <pid>` and only THEN makes its blocking `read`, so a snapshot taken the
/// moment the line arrives can catch it still running (`R`) between the two (seen in a gate run on a loaded box). The wait is for the
/// state, not for a time: it polls /proc until both hold, and a child that never blocks, or that has exec'd, fails with the last state
/// and exe it showed.
fn blocked_copy_of_the_harness(pid: u32) -> iris_proc::snapshot::Snapshot {
    let end = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        let snap = iris_proc::snapshot::read(pid).expect("the forked child");
        let exe = snap.exe.clone().unwrap_or_default();
        let is_harness = exe.ends_with("iris-spawn-harness");
        if is_harness && snap.state == 'S' {
            return snap;
        }
        assert!(
            std::time::Instant::now() < end,
            "the child (pid {pid}) is not a blocked copy of the harness within 2 s: last state {:?}, last exe {exe:?} (the fork-to-exec window was not reached)",
            snap.state
        );
        std::thread::sleep(Duration::from_millis(3));
    }
}

fn reach(h: &Harness, phase: &str, root: &Root) -> Window {
    let dir_line = h.until("profile ").pop().unwrap();
    let dir = dir_line.trim_start_matches("profile ").to_string();
    assert!(std::path::Path::new(&dir).is_dir(), "the profile directory exists in every window: {dir}");
    let name = std::path::Path::new(&dir).file_name().unwrap().to_str().unwrap().to_string();
    assert!(iris_proc::profile::creator_of(&name).is_some(), "the directory's name carries its creator: {name}");
    let child = match phase {
        "profile" => None,
        "pre-exec" => {
            let line = h.until("pre-exec ").pop().unwrap();
            let pid: u32 = field(&line, 1).parse().unwrap();
            let snap = blocked_copy_of_the_harness(pid);
            Some((pid, snap.starttime))
        }
        "spawned" | "recorded" => {
            let line = h.until("spawned ").pop().unwrap();
            let (pid, start): (u32, u64) = (field(&line, 1).parse().unwrap(), field(&line, 2).parse().unwrap());
            let snap = iris_proc::snapshot::read(pid).expect("the child");
            assert_eq!(snap.exe.as_deref(), Some(root.canary.to_str().unwrap()), "after the exec the child is the browser stand-in");
            assert!(snap.names_user_data_dir(&dir), "and its own command line names the profile directory");
            if phase == "recorded" {
                h.until("recorded");
            }
            Some((pid, start))
        }
        other => panic!("{other}"),
    };
    Window { child, dir }
}

/// Run the sweep (`iris-state-doors sessions`) and return what it printed.
fn sweep(root: &Root) -> String {
    let (code, out, err) = root.doors(&["sessions"]);
    assert_eq!(code, 0, "{err}");
    out
}

#[test]
fn a_hundred_sigkills_in_the_middle_of_opening_a_browser_leave_no_child_and_no_directory() {
    let phases = ["profile", "pre-exec", "spawned", "recorded"];
    let mut tally = std::collections::BTreeMap::new();
    for i in 0..100 {
        let phase = phases[i % phases.len()];
        let root = Root::new("sigkill");
        let mut h = Harness::start(&root, phase, false, None);
        let w = reach(&h, phase, &root);

        // a live open's directory is not an orphan: the creator is running, so the sweep leaves it alone
        sweep(&root);
        assert!(std::path::Path::new(&w.dir).is_dir(), "{phase}: the sweep took a directory whose creator is alive");

        h.sigkill();

        // the directory outlived the process that made it: there is a leak for the sweep to find (so the sweep is what removes it)
        // (in `recorded` the registry names it, and the record's reap removes it the same way)
        assert!(std::path::Path::new(&w.dir).is_dir(), "{phase}: nothing removed it yet");
        if let Some((pid, start)) = w.child {
            wait_until(&format!("{phase}: the child (pid {pid}) is not running after its parent was killed"), || !running(pid, start));
            assert!(!running(pid, start), "{phase}: a child survived SIGKILL of its parent");
        }

        let out = sweep(&root);
        assert!(out.contains("\"count\": 0"), "{phase}: {out}");
        assert!(!std::path::Path::new(&w.dir).exists(), "{phase}: the sweep left the profile directory {}", w.dir);
        let leftover: Vec<String> = std::fs::read_dir(root.tmp()).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        assert!(leftover.is_empty(), "{phase}: the temp root still holds {leftover:?}");
        let registry = std::fs::read_to_string(root.sessions()).unwrap_or_default();
        assert!(!registry.contains("\"s1\""), "{phase}: the registry still names the dead session: {registry}");
        *tally.entry(phase).or_insert(0usize) += 1;
    }
    assert_eq!(tally.values().copied().collect::<Vec<_>>(), [25, 25, 25, 25], "{tally:?}");
}

#[test]
fn the_same_kill_of_a_child_with_no_parent_death_signal_leaves_a_survivor_the_check_reports() {
    // NEGATIVE CONTROL: Spec::dev_server has no PR_SET_PDEATHSIG, so the child outlives the harness. If the survivor check of the test
    // above could not see this, "no surviving child" there would mean nothing. The child exits by itself (IRIS_CANARY_LIFETIME_MS),
    // so no process is signalled to end it.
    let root = Root::new("control");
    let mut h = Harness::start(&root, "spawned", true, Some(4000));
    let w = reach(&h, "spawned", &root);
    let (pid, start) = w.child.unwrap();
    h.sigkill();
    std::thread::sleep(Duration::from_millis(500));
    assert!(running(pid, start), "a child spawned without the parent-death signal survives its parent's SIGKILL");
    // and the sweep does NOT take the directory out from under a survivor? It does not know of one: it only sees a dead creator. The
    // control is about the child; the directory is removed (nothing records the survivor, which is the leak a detached server accepts)
    wait_until("the control child ends by itself", || start_of(pid) != Some(start) || !running(pid, start));
}
