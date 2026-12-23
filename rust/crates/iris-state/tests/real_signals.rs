//! The real signaller wired into the reaper (P8-18): a signal goes to a confirmed identity, through a held pidfd, and to nothing else.
//!
//! Every process here is one the test spawned (a copy of `iris-canary` named like the browser, or a copy of `sh`), in a private root.
//! The doors binary is the real reaper (`iris-state-doors`, whose signaller is `ProcSignals`); nothing is signalled that this test
//! did not start, and a stranger's survival is read from its own `Child` handle.

mod common;

use std::fs;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{Child, Command, Stdio};

use common::{wait_until, Root};
use iris_state::signals::ProcSignals;
use iris_state::teardown::{SignalError, Signals, Target};

/// A browser stand-in: `program` run as its own group leader with `argv0` as its whole command line (a browser rewrites its own into
/// one string like this), so `/proc/<pid>/cmdline` is exactly `argv0`.
fn standin(program: &Path, argv0: &str, args: &[&str]) -> Child {
    Command::new(program).arg0(argv0).args(args).process_group(0).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("the stand-in")
}

fn boot_id() -> String {
    fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap().trim().to_string()
}

/// Write a sessions registry with one record `s1` naming `child`, whose true identity is read from `/proc`.
fn record(root: &Root, child: &Child, udd: &Path, start_offset: u64) {
    record_group(root, child.id(), child.id(), udd, start_offset);
}

/// As [`record`] for any pid and ANY recorded group (a record iris would never write has `pgid != pid`).
fn record_group(root: &Root, pid: u32, pgid: u32, udd: &Path, start_offset: u64) {
    let snap = iris_proc::snapshot::read(pid).expect("the stand-in");
    fs::write(
        root.sessions(),
        format!(
            "{{\"boot_id\": \"{}\", \"version\": 1, \"sessions\": {{\"s1\": {{\"pid\": {pid}, \"pgid\": {pgid}, \"exe\": \"{}\", \"starttime\": {}, \
             \"url\": \"http://localhost:1/\", \"user_data_dir\": \"{}\", \"artifact_dir\": \"{}\", \"opened_at\": 1.0, \"deadline\": 9999999999.0, \
             \"ttl\": 600, \"holder\": null}}}}}}",
            boot_id(),
            snap.exe.unwrap(),
            snap.starttime + start_offset,
            udd.display(),
            root.s.path("artifacts/s1").display()
        ),
    )
    .unwrap();
}

fn state_of(stdout: &str) -> String {
    stdout.lines().find_map(|l| l.trim().strip_prefix("\"state\": \"")).map(|v| v.trim_end_matches(&['"', ','][..]).to_string()).unwrap_or_default()
}

fn profile(root: &Root, name: &str) -> std::path::PathBuf {
    let dir = root.tmp().join(format!("iris-session-{name}"));
    fs::create_dir_all(dir.join("Default")).unwrap();
    fs::write(dir.join("Default/Preferences"), "{}").unwrap();
    dir
}

#[test]
fn a_confirmed_browser_is_terminated_for_real_and_its_record_and_directory_go() {
    let root = Root::new("real-term");
    let dir = profile(&root, "real");
    let mut child = standin(&root.canary, &format!("{} --headless --user-data-dir={} about:blank", root.canary.display(), dir.display()), &[]);
    record(&root, &child, &dir, 0);
    let (code, out, err) = root.doors(&["session", "close", "s1"]);
    assert_eq!((code, state_of(&out).as_str()), (0, "terminated"), "{out}\n{err}");
    assert!(err.contains("SIGNAL REQUESTED term pid="), "the signal was asked for and sent: {err}");
    wait_until("the stand-in exited", || child.try_wait().unwrap().is_some());
    assert_eq!(child.wait().unwrap().signal(), Some(15), "it died of the SIGTERM the pidfd carried");
    assert!(!dir.exists(), "the profile directory was released with the record");
    assert!(!fs::read_to_string(root.sessions()).unwrap().contains("\"s1\""), "and the record is forgotten");
}

#[test]
fn a_tree_that_ignores_sigterm_is_killed_whole_and_called_killed() {
    let root = Root::new("real-kill");
    let sh = root.s.path("bin/chrome-headless-shell-sh");
    fs::copy("/bin/sh", &sh).or_else(|_| fs::copy("/usr/bin/sh", &sh)).unwrap();
    common::exec_ready(&sh, &["-c", "true"]);
    // the browser stand-in must be named like the shell for the record to confirm: a second copy under the right name
    let named = root.s.path("bin2/chrome-headless-shell");
    fs::create_dir_all(named.parent().unwrap()).unwrap();
    fs::rename(&sh, &named).unwrap();
    let dir = profile(&root, "stubborn");
    let mut child = standin(&named, &format!("{} --user-data-dir={}", named.display(), dir.display()), &["-c", "trap '' TERM; sleep 600 & while :; do sleep 1; done"]);
    wait_until("the shell is running its loop", || iris_proc::snapshot::group_has_live_member(child.id()));
    record(&root, &child, &dir, 0);
    let (code, out, err) = root.doors(&["session", "close", "s1"]);
    assert_eq!((code, state_of(&out).as_str()), (0, "killed"), "SIGTERM was ignored, so SIGKILL followed: {out}\n{err}");
    assert!(err.contains("SIGNAL REQUESTED term") && err.contains("SIGNAL REQUESTED kill"), "{err}");
    assert_eq!(child.wait().unwrap().signal(), Some(9));
    wait_until("the group is empty", || !iris_proc::snapshot::group_has_live_member(child.id()));
    assert!(!dir.exists());
}

#[test]
fn a_stranger_browser_with_a_real_directory_forged_beside_it_is_never_signalled() {
    // THE SAME-UID FORGER (P8-17 audit MED-1): the record names a stranger's `chrome-headless-shell` by its true exe and start time
    // and a profile directory the forger made. The Python confirms it and signals the stranger. The stranger's own command line names
    // ITS directory (or none), so the Rust holds the record and sends nothing.
    for (what, line) in [
        ("no --user-data-dir at all", None),
        ("a different directory", Some("--user-data-dir=/home/someone/.config/chrome-profile")),
        ("the forged one with a suffix", Some("SUFFIX")),
        ("the forged one as a longer name", Some("LONGER")),
    ] {
        let root = Root::new("forger");
        let dir = profile(&root, "forged");
        let argv0 = match line {
            None => root.canary.display().to_string(),
            Some("SUFFIX") => format!("{} --user-data-dir={}/sub", root.canary.display(), dir.display()),
            Some("LONGER") => format!("{} --user-data-dir={}x", root.canary.display(), dir.display()),
            Some(other) => format!("{} {other}", root.canary.display()),
        };
        let mut stranger = standin(&root.canary, &argv0, &[]);
        record(&root, &stranger, &dir, 0);
        for door in [vec!["session", "close", "s1"], vec!["down", "--sessions"]] {
            let (code, out, err) = root.doors(&door);
            assert_ne!(code, 0, "{what}: {door:?}: a refusal exits non-zero: {out}");
            assert!(out.contains("identity-unconfirmed"), "{what}: {door:?}: {out}");
            assert!(!err.contains("SIGNAL REQUESTED"), "{what}: {door:?}: a signal was asked for: {err}");
        }
        assert!(stranger.try_wait().unwrap().is_none(), "{what}: the stranger is still running");
        assert!(dir.join("Default/Preferences").is_file(), "{what}: the forger's directory was not deleted either");
        assert!(fs::read_to_string(root.sessions()).unwrap().contains("\"s1\""), "{what}: a refusal keeps its record");
        stranger.kill().unwrap(); // the stand-in this test started
        stranger.wait().unwrap();
    }
}

#[test]
fn the_signaller_re_reads_the_identity_through_the_pin_and_a_reused_pid_is_gone_not_signalled() {
    let root = Root::new("reuse");
    let mut child = standin(&root.canary, &root.canary.display().to_string(), &[]);
    let snap = iris_proc::snapshot::read(child.id()).unwrap();
    let good = Target { pid: child.id(), group: Some(child.id()), exe: snap.exe.clone().unwrap(), starttime: snap.starttime };
    // a decision made about a process that is not the one at this number now (the start time differs: the number was reused)
    for wrong in [Target { starttime: good.starttime + 1, ..good.clone() }, Target { exe: "/usr/bin/other".to_string(), ..good.clone() }] {
        assert_eq!(ProcSignals::new().term_confirmed(&wrong), Err(SignalError::Gone), "{wrong:?}");
        assert_eq!(ProcSignals::new().kill_confirmed(&wrong), Err(SignalError::Gone));
    }
    // a group that is not the leader's own is refused, not signalled
    let forged_group = Target { group: Some(good.pid + 1), ..good.clone() };
    assert_eq!(ProcSignals::new().term_confirmed(&forged_group), Err(SignalError::Unavailable));
    assert!(child.try_wait().unwrap().is_none(), "none of that signalled the live process");
    // an identity-less call sends nothing
    assert_eq!(ProcSignals::new().term(good.pid, good.group), Err(SignalError::Unavailable));
    assert_eq!(ProcSignals::new().kill(good.pid, None), Err(SignalError::Unavailable));
    assert!(child.try_wait().unwrap().is_none());
    // and the true identity is signalled
    assert_eq!(ProcSignals::new().term_confirmed(&good), Ok(()));
    wait_until("it exits", || child.try_wait().unwrap().is_some());
    // gone now: a second signal to the same identity says so
    assert_eq!(ProcSignals::new().kill_confirmed(&good), Err(SignalError::Gone));
}

#[test]
fn a_record_that_names_this_process_or_its_own_group_is_never_signalled() {
    let me = std::process::id();
    let snap = iris_proc::snapshot::read(me).unwrap();
    let mine = Target { pid: me, group: None, exe: snap.exe.clone().unwrap(), starttime: snap.starttime };
    assert_eq!(ProcSignals::new().term_confirmed(&mine), Err(SignalError::Unavailable), "a forged record must not make iris signal itself");
    // a stand-in that does NOT lead its own group, with a true identity, named by this process's group: signalling the group would
    // signal the test itself
    let root = Root::new("own-group");
    let mut sibling = Command::new(&root.canary).arg0(root.canary.display().to_string()).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    let s = iris_proc::snapshot::read(sibling.id()).unwrap();
    assert_eq!(s.pgid, snap.pgid, "it shares this process's group");
    let group_of_mine = Target { pid: sibling.id(), group: Some(snap.pgid), exe: s.exe.clone().unwrap(), starttime: s.starttime };
    assert_eq!(ProcSignals::new().term_confirmed(&group_of_mine), Err(SignalError::Unavailable), "a group that is iris's own is never signalled");
    assert!(sibling.try_wait().unwrap().is_none());
    sibling.kill().unwrap();
    sibling.wait().unwrap();
}

#[test]
fn a_group_is_signalled_as_a_group_through_the_pin() {
    let root = Root::new("group");
    let sh = root.s.path("bin/sh");
    fs::copy("/bin/sh", &sh).or_else(|_| fs::copy("/usr/bin/sh", &sh)).unwrap();
    common::exec_ready(&sh, &["-c", "true"]);
    let mut child = standin(&sh, &sh.display().to_string(), &["-c", "sleep 600 & sleep 600 & wait"]);
    // the shell has forked both sleepers once it is waiting for them
    wait_until("the shell is waiting on its sleepers", || iris_proc::snapshot::read(child.id()).is_some_and(|s| s.state == 'S'));
    let snap = iris_proc::snapshot::read(child.id()).unwrap();
    let t = Target { pid: child.id(), group: Some(child.id()), exe: snap.exe.unwrap(), starttime: snap.starttime };
    assert_eq!(ProcSignals::new().term_confirmed(&t), Ok(()));
    assert_eq!(child.wait().unwrap().signal(), Some(15));
    wait_until("the whole group is gone", || !iris_proc::snapshot::group_has_live_member(t.pid));
}

// ------------------------------------------------------------------------------------------------------------------------------
// P8-18 review fixes: a member is never signalled by the group its pidfd does not lead, and the SIGKILL reaches a group whose leader
// was already reaped
// ------------------------------------------------------------------------------------------------------------------------------

fn named_sh(root: &Root) -> std::path::PathBuf {
    let sh = root.s.path("bin3/chrome-headless-shell");
    fs::create_dir_all(sh.parent().unwrap()).unwrap();
    fs::copy("/bin/sh", &sh).or_else(|_| fs::copy("/usr/bin/sh", &sh)).unwrap();
    common::exec_ready(&sh, &["-c", "true"]);
    sh
}

/// `sh -c <script>` in its own group with stdout piped; returns the child and the pid its script echoed first.
fn sh_tree(program: &Path, argv0: &str, args: &[&str]) -> (Child, u32) {
    use std::io::Read;
    let mut child = Command::new(program).arg0(argv0).args(args).process_group(0).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
    let mut out = child.stdout.take().unwrap();
    let (mut line, mut b) = (Vec::new(), [0u8; 1]);
    while out.read(&mut b).unwrap() == 1 && b[0] != b'\n' {
        line.push(b[0]);
    }
    (child, String::from_utf8(line).unwrap().trim().parse().expect("the echoed pid"))
}

#[test]
fn a_record_that_names_a_member_of_a_live_group_is_refused_and_kept_never_reported_gone() {
    // review MED-1: the pidfd group signal addresses the group the PINNED pid leads. A confirmed record whose pid is a MEMBER (pgid != pid:
    // iris never writes one) got ESRCH on this kernel, was answered `already-gone` and was forgotten while the process ran.
    let root = Root::new("member");
    let dir = profile(&root, "member");
    let sh = root.s.path("bin/sh");
    fs::copy("/bin/sh", &sh).or_else(|_| fs::copy("/usr/bin/sh", &sh)).unwrap();
    common::exec_ready(&sh, &["-c", "true"]);
    let script = "\"$0\" --headless \"--user-data-dir=$1\" & echo $!; wait";
    let (mut leader, member) = sh_tree(&sh, "sh", &["-c", script, root.canary.to_str().unwrap(), dir.to_str().unwrap()]);
    wait_until("the member is up", || iris_proc::snapshot::read(member).is_some_and(|s| s.is_running() && s.exe.as_deref() == Some(root.canary.to_str().unwrap())));
    assert_eq!(iris_proc::snapshot::read(member).unwrap().pgid, leader.id(), "the member is in the leader's group");
    record_group(&root, member, leader.id(), &dir, 0);
    for door in [vec!["session", "close", "s1"], vec!["down", "--sessions"]] {
        let (code, out, err) = root.doors(&door);
        assert_ne!(code, 0, "{door:?}: {out}");
        assert!(!out.contains("already-gone") && !out.contains("\"terminated\"") && !out.contains("\"killed\"") && !out.contains("\"closed\""), "{door:?}: {out}\n{err}");
        assert!(iris_proc::snapshot::read(member).is_some_and(|s| s.is_running()), "{door:?}: the member runs");
        assert!(leader.try_wait().unwrap().is_none(), "{door:?}: and so does the leader");
        assert!(fs::read_to_string(root.sessions()).unwrap().contains("\"s1\""), "{door:?}: the record is kept");
    }
    assert!(dir.is_dir(), "and so is the directory");
    // end what this test started: the leader by its handle, the member (its grandchild) by a pidfd taken while it is provably ours
    leader.kill().unwrap();
    leader.wait().unwrap();
    let pinned = iris_proc::pin::pin(member).unwrap();
    if pinned.snapshot().is_some_and(|s| s.exe.as_deref() == Some(root.canary.to_str().unwrap())) {
        let _ = pinned.signal(iris_proc::sys::Sig::Kill, None);
    }
}

#[test]
fn a_leader_that_dies_on_sigterm_and_is_reaped_while_a_member_ignores_it_still_gets_the_group_sigkill() {
    // security audit MED-2: the SIGKILL used to re-pin the LEADER's pid, which a reaper had freed, so it sent nothing, answered `killed`
    // and forgot the record over a live member. It now goes through the pidfd of the SIGTERM.
    let root = Root::new("reaped-leader");
    let dir = profile(&root, "reaped");
    let named = named_sh(&root);
    let script = "(trap \"\" TERM; exec sleep 600) & echo $!; wait";
    let (mut leader, member) = sh_tree(&named, &format!("{} --user-data-dir={}", named.display(), dir.display()), &["-c", script]);
    wait_until("the member is up and asleep", || iris_proc::snapshot::read(member).is_some_and(|s| s.state == 'S' && s.pgid == leader.id()));
    let start = iris_proc::snapshot::read(member).unwrap().starttime;
    record(&root, &leader, &dir, 0);
    // a reaper (init, a subreaper) collects the leader the moment it dies on SIGTERM: this thread does it, while the door runs
    let reaper = std::thread::spawn(move || leader.wait().unwrap());
    let (code, out, err) = root.doors(&["session", "close", "s1"]);
    let status = reaper.join().unwrap();
    assert_eq!(status.signal(), Some(15), "the leader died of the SIGTERM and was reaped before the escalation");
    assert!(err.contains("SIGNAL REQUESTED term") && err.contains("SIGNAL REQUESTED kill"), "{err}");
    assert_eq!((code, state_of(&out).as_str()), (0, "killed"), "{out}\n{err}");
    assert!(!common::running(member, start), "the member that ignored SIGTERM was killed through the pidfd of the SIGTERM");
}

/// A servers registry with one record `repo` for `pid` as `servers._spawn_entry` writes it: its true exe and start time, `pgid == pid`, and
/// `cmd`, the command it says it was started with.
fn server_record(root: &Root, repo: &str, pid: u32, cmd: &str) {
    let snap = iris_proc::snapshot::read(pid).expect("the process");
    fs::write(
        root.s.path("servers.json"),
        format!(
            "{{\"boot_id\": \"{}\", \"version\": 1, \"servers\": {{\"{repo}\": {{\"pid\": {pid}, \"pgid\": {pid}, \"exe\": \"{}\", \"starttime\": {}, \"port\": 3000, \"cmd\": \"{cmd}\", \"started_at\": 1.0, \"holder\": null}}}}}}",
            boot_id(),
            snap.exe.unwrap(),
            snap.starttime
        ),
    )
    .unwrap();
}

#[test]
fn a_server_record_naming_a_process_that_is_not_running_the_recorded_command_is_held_and_never_signalled() {
    // security audit MED-1: `servers._confirmed` is `(exe, start time)` alone, so a forged record naming any same-uid group leader was
    // SIGTERMed and SIGKILLed. The record's `cmd` is the strongest evidence the Python writes; the leader's own command line must be
    // `<sh> -c <cmd>`, and a stranger's is not.
    let root = Root::new("srv-forged");
    let mut victim = Command::new("sh").args(["-c", "sleep 600 & wait"]).process_group(0).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    wait_until("the victim is waiting", || iris_proc::snapshot::read(victim.id()).is_some_and(|s| s.state == 'S'));
    server_record(&root, "victimrepo", victim.id(), "npm run dev");
    let before = fs::read_to_string(root.s.path("servers.json")).unwrap();
    let (code, out, err) = root.doors(&["down", "victimrepo"]);
    assert_ne!(code, 0, "{out}");
    assert!(out.contains("identity-unconfirmed") && out.contains("command line is not `-c npm run dev`"), "{out}");
    assert!(!err.contains("SIGNAL REQUESTED"), "a signal was asked for: {err}");
    assert!(victim.try_wait().unwrap().is_none(), "the victim runs");
    assert_eq!(fs::read_to_string(root.s.path("servers.json")).unwrap(), before, "a refusal keeps its record, untouched");
    // the record's command a shell that is not the victim's, a non-string command, and a missing one are held the same way
    for cmd_json in ["5", "null", "[\"sleep 600 & wait\"]"] {
        let text = before.replace("\"cmd\": \"npm run dev\"", &format!("\"cmd\": {cmd_json}"));
        fs::write(root.s.path("servers.json"), text).unwrap();
        let (_, out, err) = root.doors(&["down", "victimrepo"]);
        assert!(out.contains("identity-unconfirmed") && !err.contains("SIGNAL REQUESTED"), "{cmd_json}: {out}\n{err}");
    }
    // end what this test started, the whole group (its `sleep` is a grandchild): through a pidfd of the victim, which is ours
    let pinned = iris_proc::pin::pin(victim.id()).unwrap();
    pinned.signal(iris_proc::sys::Sig::Kill, Some(victim.id())).unwrap();
    victim.wait().unwrap();
}

#[test]
fn the_control_a_server_running_the_recorded_command_is_terminated_for_real() {
    // what `Popen(cmd, shell=True)` execs: `/bin/sh -c <cmd>`
    let root = Root::new("srv-real");
    let cmd = "sleep 600 & wait";
    let mut server = Command::new("/bin/sh").args(["-c", cmd]).process_group(0).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    wait_until("the server is waiting", || iris_proc::snapshot::read(server.id()).is_some_and(|s| s.state == 'S'));
    server_record(&root, "devrepo", server.id(), cmd);
    let (code, out, err) = root.doors(&["down", "devrepo"]);
    assert_eq!((code, state_of(&out).as_str()), (0, "terminated"), "{out}\n{err}");
    assert!(err.contains("SIGNAL REQUESTED term"), "{err}");
    assert_eq!(server.wait().unwrap().signal(), Some(15));
    assert!(!fs::read_to_string(root.s.path("servers.json")).unwrap().contains("devrepo"), "and the record is forgotten");
}
