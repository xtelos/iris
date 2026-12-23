//! Dev servers as TREES (P8-32), with real processes: the `npx` then `vite` shape, a worker that `setsid`s away, a server started by ANOTHER process (this test binary run again, so the record is written
//! by one process and read by the next and the leader's parent is gone, as after a real `iris serve`), each identity-verified, and the strangers neither touches. (The frozen Python's `servers.start` and
//! `servers.stop` were that other process until the cutover: `docs/phase8/CUTOVER-TEST-AUDIT.md`.)
//!
//! Every process is one the test started (or one a script of the test wrote the pid of). Nothing is found by name; the cleanup ends a pid only after reading its start time.

use std::process::{Child, Command, Stdio};
use std::time::Duration;

use iris_proc::snapshot;
use iris_ritual::servers::{self, Ctx, RealClock};
use iris_state::identity::LinuxProc;
use iris_state::registry::Confirmation;
use iris_state::servers as record;
use iris_verdict::Value;

mod servers_support;
use servers_support::{clear_port, end_known, parse_json, pid_file, port_outside_the_ephemeral_range, running_as, serial, str_of, survivors_of, wait_until, Private};

const GONE: [&str; 3] = ["terminated", "killed", "already-gone"];

fn ctx(p: &Private) -> Ctx<'_> {
    Ctx { env: &p.env, clock: &RealClock }
}

/// The recorded server, read back from the registry file the way any reader would.
fn record_of(p: &Private) -> Value {
    let text = std::fs::read_to_string(p.servers_file()).expect("servers.json");
    let doc = parse_json(&text);
    let Some(Value::Dict(items)) = doc.get("servers") else { panic!("no servers in {text}") };
    items.iter().find(|(k, _)| k == "fakerepo").map(|(_, v)| v.clone()).unwrap_or_else(|| panic!("no record of fakerepo in {text}"))
}

fn pid_of(rec: &Value) -> u32 {
    match rec.get("pid") {
        Some(Value::Int(n)) => *n as u32,
        other => panic!("no pid: {other:?}"),
    }
}

/// The `npx` shape: a wrapper that starts the real server as its child and exits the moment it is told to (so a group TERM kills the wrapper and
/// leaves the question of the child), and a "vite" that IGNORES that TERM (so only the KILL, sent through the pin that carried the TERM, ends it).
fn write_npx_and_vite(p: &Private) {
    p.script(
        "npx",
        "#!/bin/sh\n# a wrapper like npx: the real server is its child, and it leaves when it is told to\ntrap 'exit 0' TERM\n./vite \"$2\" &\necho $! > vite.pid\nwait\n",
    );
    p.script(
        "vite",
        "#!/bin/sh\nexec python3 -c 'import signal, sys, http.server\nsignal.signal(signal.SIGTERM, signal.SIG_IGN)\nhttp.server.test(HandlerClass=http.server.SimpleHTTPRequestHandler, port=int(sys.argv[1]))' \"$1\"\n",
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// a wrapper killed during `down` leaves no child
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn a_wrapper_killed_during_down_leaves_no_child_the_npx_then_vite_case_started_by_rust() {
    let _guard = serial();
    let port = port_outside_the_ephemeral_range();
    let p = Private::new("npx-rs");
    write_npx_and_vite(&p);
    let started = servers::start(&ctx(&p), &p.profile(port, &format!("sh ./npx vite {port}")), 15.0);
    assert_eq!(str_of(&started, "state"), "started", "{}", str_of(&started, "reason"));
    let vite = pid_file(&p.repo().join("vite.pid"));
    let vite_start = snapshot::read(vite).expect("the child the wrapper started").starttime;
    let out = servers::stop(&ctx(&p), "fakerepo", true);
    let still = running_as(vite, vite_start);
    clear_port(port);
    assert_eq!(str_of(&out, "state"), "killed", "{out:?}");
    assert!(!still, "the wrapper was killed during down and its child (pid {vite}) was left running");
    // this process held the leader: it was collected, so no zombie is left behind it
    assert_eq!(servers::own_held(), 0, "a stopped server this process started is reaped, not left a zombie");
}

// ---------------------------------------------------------------------------------------------------------------------
// a worker that `setsid`s away
// ---------------------------------------------------------------------------------------------------------------------

/// A dev server whose launcher DETACHES a worker (`setsid`): the listener stays in the recorded group (so the start is confirmed), and a second
/// process, a CHILD of the launcher, leaves the group for a session of its own. Its pid is written to `escaped.pid` by the script (`$!` of a
/// `setsid` that execs is the process itself).
fn write_detaching_launcher(p: &Private, port: i64) -> String {
    p.script(
        "dev.sh",
        &format!("#!/bin/sh\npython3 -m http.server {port} >/dev/null 2>&1 &\nsetsid sleep 600 &\necho $! > escaped.pid\nwait\n"),
    );
    "sh ./dev.sh".to_string()
}

/// A stranger: a `sleep 600` that is nobody's child in any tree of this test, with a command line identical to the escaped one's.
fn decoy() -> Child {
    Command::new("sleep").arg("600").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("sleep")
}

#[test]
fn a_server_that_setsids_a_worker_away_is_collected_by_down_on_linux_and_a_stranger_is_not() {
    let _guard = serial();
    let port = port_outside_the_ephemeral_range();
    let p = Private::new("setsid");
    let cmd = write_detaching_launcher(&p, port);
    let mut stranger = decoy();
    let stranger_start = snapshot::read(stranger.id()).expect("the stranger").starttime;
    let started = servers::start(&ctx(&p), &p.profile(port, &cmd), 15.0);
    assert_eq!(str_of(&started, "state"), "started", "{}", str_of(&started, "reason"));
    let escaped = pid_file(&p.repo().join("escaped.pid"));
    let snap = snapshot::read(escaped).expect("the escaped worker");
    let leader = snapshot::read(pid_of(&record_of(&p))).expect("the leader");
    assert_eq!(snap.pgid, escaped, "the worker leads a session of its own: it is OUTSIDE the recorded group");
    assert_ne!(snap.pgid, leader.pgid);
    let out = servers::stop(&ctx(&p), "fakerepo", true);
    // the worker is ended through its pin within the grace; read it, then clean up regardless
    let gone = {
        wait_until("the escaped worker to end", 10.0, || !running_as(escaped, snap.starttime));
        true
    };
    end_known(escaped, snap.starttime);
    let stranger_alive = running_as(stranger.id(), stranger_start);
    let _ = stranger.kill();
    let _ = stranger.wait();
    clear_port(port);
    assert!(GONE.contains(&str_of(&out, "state")), "{out:?}");
    assert!(gone);
    assert!(stranger_alive, "an unrelated process with the same command line was ended: nothing finds a process by name");
}

#[test]
fn without_the_sweep_the_escaped_worker_survives_the_group_signal_which_is_what_the_sweep_is_for() {
    // THE CONTROL of the test above: the same tree, stopped by a signaller that does not sweep (what the frozen Python's `down` does), leaves the
    // worker running, so the test above proves the sweep and not the group signal.
    let _guard = serial();
    let port = port_outside_the_ephemeral_range();
    let p = Private::new("setsid-ctl");
    let cmd = write_detaching_launcher(&p, port);
    let started = servers::start(&ctx(&p), &p.profile(port, &cmd), 15.0);
    assert_eq!(str_of(&started, "state"), "started", "{}", str_of(&started, "reason"));
    let escaped = pid_file(&p.repo().join("escaped.pid"));
    let start = snapshot::read(escaped).expect("the escaped worker").starttime;
    let out = servers::stop(&ctx(&p), "fakerepo", false);
    std::thread::sleep(Duration::from_millis(500));
    let alive = running_as(escaped, start);
    end_known(escaped, start);
    clear_port(port);
    assert!(GONE.contains(&str_of(&out, "state")), "{out:?}");
    assert!(alive, "the escaped worker was ended by a group signal: the control does not isolate the sweep");
}

#[test]
fn a_worker_whose_parent_died_first_is_not_iriss_to_find_and_is_left_alone() {
    // THE RESIDUAL, stated by a test. A worker whose parent exited BEFORE `down` is a child of init: nothing links it to the tree iris recorded, so
    // iris does not end it (and a stranger that looks the same is safe for the same reason). The port it holds is reported by `survivors`.
    let _guard = serial();
    let port = port_outside_the_ephemeral_range();
    let p = Private::new("orphan");
    p.script("dev.sh", &format!("#!/bin/sh\n( setsid sleep 600 & echo $! > escaped.pid )\npython3 -m http.server {port} >/dev/null 2>&1 &\nwait\n"));
    let started = servers::start(&ctx(&p), &p.profile(port, "sh ./dev.sh"), 15.0);
    assert_eq!(str_of(&started, "state"), "started", "{}", str_of(&started, "reason"));
    let orphan = pid_file(&p.repo().join("escaped.pid"));
    let start = snapshot::read(orphan).expect("the orphan").starttime;
    let out = servers::stop(&ctx(&p), "fakerepo", true);
    std::thread::sleep(Duration::from_millis(500));
    let alive = running_as(orphan, start);
    end_known(orphan, start);
    clear_port(port);
    assert!(GONE.contains(&str_of(&out, "state")), "{out:?}");
    assert!(alive, "an orphaned worker (no parent link to the tree) was ended: iris found a process it cannot prove is its own");
}

// ---------------------------------------------------------------------------------------------------------------------
// both implementations of one registry
// ---------------------------------------------------------------------------------------------------------------------

/// Not a test of its own: the OTHER process the next test starts (this binary run again with the three variables set), which makes `servers::start` of the shipped shape in the world its parent made and
/// exits, so the record is written by a process that is gone and nobody holds the leader. Without the variables it does nothing.
#[test]
fn start_in_a_process_of_its_own_child() {
    let Some(root) = std::env::var_os("IRIS_SRV_CHILD_ROOT") else { return };
    let port: i64 = std::env::var("IRIS_SRV_CHILD_PORT").expect("the port").parse().expect("a port");
    let cmd = std::env::var("IRIS_SRV_CHILD_CMD").expect("the command");
    let timeout: f64 = std::env::var("IRIS_SRV_CHILD_TIMEOUT").ok().and_then(|t| t.parse().ok()).unwrap_or(15.0);
    let p = Private::attach(std::path::Path::new(&root));
    let out = servers::start(&ctx(&p), &p.profile(port, &cmd), timeout);
    println!("CHILD-ANSWER {} {}", str_of(&out, "state"), str_of(&out, "reason").replace('\n', " "));
    println!("CHILD-CHECK {}", str_of(&out, "port_check"));
}

/// Start `cmd` as the checkout's dev server in ANOTHER process of this binary and wait for it to exit; the state it answered.
fn started_by_another_process(p: &Private, port: i64, cmd: &str) -> String {
    started_by_another_process_with(p, port, cmd, None, 15.0)
}

/// [`started_by_another_process`] with the other process's `PATH` replaced (so a program it looks up by name can be absent) and its start timeout.
fn started_by_another_process_with(p: &Private, port: i64, cmd: &str, path: Option<&std::path::Path>, timeout: f64) -> String {
    let mut other = Command::new(std::env::current_exe().unwrap());
    other
        .args(["--exact", "start_in_a_process_of_its_own_child", "--nocapture", "--test-threads=1"])
        .env("IRIS_SRV_CHILD_ROOT", &p.root)
        .env("IRIS_SRV_CHILD_PORT", port.to_string())
        .env("IRIS_SRV_CHILD_CMD", cmd)
        .env("IRIS_SRV_CHILD_TIMEOUT", timeout.to_string())
        .stdin(Stdio::null());
    if let Some(path) = path {
        other.env("PATH", path);
    }
    let out = other.output().expect("this test binary run again");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.lines().find_map(|l| l.split_once("CHILD-ANSWER ").map(|(_, rest)| rest)).map(str::to_string).unwrap_or_else(|| panic!("the other process printed no answer: {text}{}", String::from_utf8_lossy(&out.stderr)))
}

#[test]
fn a_wrapper_killed_during_down_leaves_no_child_the_npx_then_vite_case_started_by_another_process() {
    let _guard = serial();
    let port = port_outside_the_ephemeral_range();
    let p = Private::new("npx-other");
    write_npx_and_vite(&p);
    // started by ANOTHER process, which has exited: the wrapper's parent is init and nobody holds the leader
    let answer = started_by_another_process(&p, port, &format!("sh ./npx vite {port}"));
    assert!(answer.starts_with("started "), "{answer}");
    let vite = pid_file(&p.repo().join("vite.pid"));
    let vite_start = snapshot::read(vite).expect("the child the wrapper started").starttime;
    let leader = pid_of(&record_of(&p));
    assert_ne!(leader, vite, "the recorded process is the wrapper, not the server");
    // `down`: the wrapper (and the shell above it) die on the group's SIGTERM, the server ignores it, and the leader is reaped by init while the
    // server still holds the group: the SIGKILL must still reach it (through the pin the SIGTERM went through)
    let began = std::time::Instant::now();
    let out = servers::stop(&ctx(&p), "fakerepo", true);
    let took = began.elapsed();
    let still = running_as(vite, vite_start);
    clear_port(port);
    assert!(GONE.contains(&str_of(&out, "state")), "{out:?}");
    assert_eq!(str_of(&out, "state"), "killed", "a server that ignores SIGTERM takes the SIGKILL: {out:?}");
    assert!(!still, "the wrapper was killed during down and its child (pid {vite}) was left running");
    assert!(took < Duration::from_secs(20), "down took {took:?}");
    assert!(survivors_of(&out).is_empty(), "{out:?}");
    assert!(servers::listeners(port as u32, true).is_free(), "the port is still held, or lsof could not say");
    assert_eq!(str_of(&servers::stop(&ctx(&p), "fakerepo", true), "state"), "not-recorded", "the record is forgotten");
}

#[test]
fn a_server_started_by_another_process_is_stopped_by_rust_and_its_record_has_the_registrys_key_set_each_identity_verified() {
    let _guard = serial();
    let port = port_outside_the_ephemeral_range();
    let p = Private::new("other-rs");
    let answer = started_by_another_process(&p, port, &format!("python3 -m http.server {port} & wait"));
    assert!(answer.starts_with("started "), "{answer}");
    let rec = record_of(&p);
    let pid = pid_of(&rec);
    let live = snapshot::read(pid).expect("the leader the other process started");
    assert_eq!(rec.get("exe").and_then(Value::as_str), live.exe.as_deref());
    assert_eq!(rec.get("starttime"), Some(&Value::Int(live.starttime as i64)));
    assert_eq!(rec.get("pgid"), Some(&Value::Int(pid as i64)), "the leader of its own group, as the Python records it");
    assert!(rec.get("holder").is_some_and(|h| h.get("kind").and_then(Value::as_str) == Some("cli")), "{rec:?}");
    // the record's key set is the Python's (ENTRY_KEYS), and nothing else
    let Value::Dict(items) = &rec else { panic!() };
    let keys: Vec<&str> = items.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(keys, ["pid", "pgid", "exe", "starttime", "port", "cmd", "started_at", "holder"]);
    assert_eq!(record::confirmation(&rec, &LinuxProc::default()), Confirmation::Ours, "Rust confirms a record written by a process that is gone");
    let out = servers::stop(&ctx(&p), "fakerepo", true);
    servers::reap_own();
    clear_port(port);
    assert!(GONE.contains(&str_of(&out, "state")), "{out:?}");
    assert!(!running_as(pid, live.starttime), "the server the other process started is still running after the stop");
    assert_eq!(str_of(&servers::stop(&ctx(&p), "fakerepo", true), "state"), "not-recorded");
}

// ---- the strangers ----

fn own_session_sleeper() -> Child {
    use std::os::unix::process::CommandExt;
    Command::new("sleep").arg("600").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).process_group(0).spawn().expect("sleep")
}

fn boot_id() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap().trim().to_string()
}

/// A registry file naming `rec` under `fakerepo`, in the format both implementations read.
fn write_registry(p: &Private, rec: &str) {
    std::fs::write(p.servers_file(), format!("{{\n  \"boot_id\": \"{}\",\n  \"version\": 1,\n  \"servers\": {{\n    \"fakerepo\": {rec}\n  }}\n}}", boot_id())).unwrap();
}

/// Run one forged record past `down` and say it left every stranger alone (the frozen Python's `down` was run beside it until the cutover, on its own copy of the world).
fn both_leave_the_strangers(name: &str, record_for: impl Fn(&Child, &Child) -> String, expect_rust: &[&str], expect_python: &[&str]) {
    let _guard = serial();
    for implementation in ["rust"] {
        let p = Private::new(&format!("{name}-{implementation}"));
        let mut a = own_session_sleeper();
        let mut b = own_session_sleeper();
        let (a_start, b_start) = (snapshot::read(a.id()).unwrap().starttime, snapshot::read(b.id()).unwrap().starttime);
        write_registry(&p, &record_for(&a, &b));
        let out = servers::stop(&ctx(&p), "fakerepo", true);
        let (a_alive, b_alive) = (running_as(a.id(), a_start), running_as(b.id(), b_start));
        let _ = a.kill();
        let _ = b.kill();
        let _ = a.wait();
        let _ = b.wait();
        let _ = expect_python; // (the frozen Python's own expectation, run beside it until the cutover)
        let want = expect_rust;
        assert!(want.contains(&str_of(&out, "state")), "{implementation}: {out:?}");
        assert!(a_alive && b_alive, "{implementation} ended a stranger it had no record of: {out:?}");
    }
}

fn sleeper_exe(c: &Child) -> String {
    snapshot::read(c.id()).unwrap().exe.unwrap()
}

#[test]
fn neither_implementation_touches_a_process_that_a_record_names_with_the_wrong_start_time() {
    both_leave_the_strangers(
        "wrongstart",
        |a, _| {
            let s = snapshot::read(a.id()).unwrap();
            format!(
                "{{\"pid\": {pid}, \"pgid\": {pid}, \"exe\": {exe:?}, \"starttime\": {start}, \"port\": 3999, \"cmd\": \"sleep 600\", \"started_at\": 1.0, \"holder\": null}}",
                pid = a.id(),
                exe = s.exe.unwrap(),
                start = s.starttime + 1
            )
        },
        &["not-recorded"],
        &["not-recorded"],
    );
}

#[test]
fn neither_implementation_touches_a_process_that_a_record_names_with_the_wrong_exe() {
    both_leave_the_strangers(
        "wrongexe",
        |a, _| {
            let s = snapshot::read(a.id()).unwrap();
            format!(
                "{{\"pid\": {pid}, \"pgid\": {pid}, \"exe\": \"/usr/bin/not-this\", \"starttime\": {start}, \"port\": 3999, \"cmd\": \"sleep 600\", \"started_at\": 1.0, \"holder\": null}}",
                pid = a.id(),
                start = s.starttime
            )
        },
        &["not-recorded"],
        &["not-recorded"],
    );
}

#[test]
fn neither_implementation_signals_a_group_a_record_names_that_is_not_the_leaders_own() {
    // the stranger's TRUE identity, and a process group that belongs to a SECOND stranger: both refuse, both keep the record, both strangers live
    both_leave_the_strangers(
        "forgedpgid",
        |a, b| {
            let s = snapshot::read(a.id()).unwrap();
            format!(
                "{{\"pid\": {pid}, \"pgid\": {other}, \"exe\": {exe:?}, \"starttime\": {start}, \"port\": 3999, \"cmd\": [\"npm\", \"run\", \"dev\"], \"started_at\": 1.0, \"holder\": null}}",
                pid = a.id(),
                other = b.id(),
                exe = sleeper_exe(a),
                start = s.starttime
            )
        },
        &["identity-unconfirmed"],
        &["identity-unconfirmed"],
    );
}

#[test]
fn rust_holds_a_live_process_whose_command_line_is_not_the_recorded_command() {
    // Rust is STRICTER than the Python here, in the safe direction: a record with a stranger's TRUE exe and start time but a command it is not running is
    // HELD (kept, never signalled, answered identity-unconfirmed), where the Python's `_confirmed` reads exe and start time alone. Pinned so the
    // difference is a decision and not an accident (`servers::confirmation`).
    let _guard = serial();
    let p = Private::new("held");
    let mut a = own_session_sleeper();
    let s = snapshot::read(a.id()).unwrap();
    write_registry(
        &p,
        &format!(
            "{{\"pid\": {pid}, \"pgid\": {pid}, \"exe\": {exe:?}, \"starttime\": {start}, \"port\": 3999, \"cmd\": \"npm run dev\", \"started_at\": 1.0, \"holder\": null}}",
            pid = a.id(),
            exe = s.exe.clone().unwrap(),
            start = s.starttime
        ),
    );
    let out = servers::stop(&ctx(&p), "fakerepo", true);
    let alive = running_as(a.id(), s.starttime);
    let kept = std::fs::read_to_string(p.servers_file()).unwrap().contains("npm run dev");
    let _ = a.kill();
    let _ = a.wait();
    assert_eq!(str_of(&out, "state"), "identity-unconfirmed", "{out:?}");
    assert!(alive, "Rust signalled a process whose command line is not the recorded command");
    assert!(kept, "a refusal keeps its record");
}

// ---- who answered the port ----

/// A stranger on `port` that appears AFTER the start's own "is something already up" check (which would otherwise answer `already-up`), answers ONE
/// request and lets go of the port (the listener is closed before the answer goes out, and the connection right after it), the way a dev server
/// that is restarting or shutting down does.
fn stranger_that_answers_once_then_leaves(port: i64) -> std::thread::JoinHandle<()> {
    use std::io::{Read, Write};
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(400));
        let listener = std::net::TcpListener::bind(("127.0.0.1", port as u16)).expect("the stranger binds the port the test chose");
        let Ok((mut conn, _)) = listener.accept() else { return };
        drop(listener);
        let mut request = [0u8; 4096];
        let _ = conn.read(&mut request);
        let _ = conn.write_all(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi");
        let _ = conn.flush();
    })
}

fn recorded_keys(p: &Private) -> Vec<String> {
    let Ok(text) = std::fs::read_to_string(p.servers_file()) else { return Vec::new() };
    match parse_json(&text).get("servers") {
        Some(Value::Dict(items)) => items.iter().map(|(k, _)| k.clone()).collect(),
        _ => Vec::new(),
    }
}

#[test]
fn a_stranger_that_answers_the_preflight_once_and_leaves_the_port_is_not_a_started_server_and_leaves_no_record() {
    let _guard = serial();
    let port = port_outside_the_ephemeral_range();
    let p = Private::new("stranger-once");
    let stranger = stranger_that_answers_once_then_leaves(port);
    // the command never listens: whatever answered was not it. `lsof` is present and runs, and finds nobody on the port by the time it is asked
    let out = servers::start(&ctx(&p), &p.profile(port, "sleep 30"), 4.0);
    stranger.join().expect("the stranger ends");
    clear_port(port);
    // read the registry, then end whatever a wrong answer left running (a red run must not leak its `sleep 30`)
    let recorded = recorded_keys(&p);
    let stopped = servers::stop(&ctx(&p), "fakerepo", true);
    let state = str_of(&out, "state");
    assert_ne!(state, "started", "a stranger's answer was taken for the server iris started: {out:?}");
    assert_eq!(state, "start-timeout", "{out:?}");
    assert!(str_of(&out, "reason").contains("Something else answered"), "the answer says the port was answered by something that is not iris's command: {out:?}");
    assert_eq!(recorded, Vec::<String>::new(), "a record was written for a server that never listened");
    assert_eq!(str_of(&stopped, "state"), "not-recorded");
}

/// A `PATH` directory with `names` linked in from wherever this box has them and NO `lsof`: the documented residual is "no `lsof`, trust the port".
fn path_without_lsof(p: &Private, names: &[&str]) -> std::path::PathBuf {
    let dir = p.root.join("nolsof-bin");
    std::fs::create_dir_all(&dir).unwrap();
    let real_path = std::env::var_os("PATH").unwrap_or_default();
    for name in names {
        let found = std::env::split_paths(&real_path).map(|d| d.join(name)).find(|c| c.is_file()).unwrap_or_else(|| panic!("no {name} on this box's PATH"));
        std::os::unix::fs::symlink(found, dir.join(name)).unwrap();
    }
    assert!(Command::new("lsof").env("PATH", &dir).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().is_err(), "lsof is still reachable: the test would not be about its absence");
    dir
}

#[test]
fn with_no_lsof_the_port_answer_is_trusted_which_is_the_documented_residual() {
    let _guard = serial();
    let port = port_outside_the_ephemeral_range();
    let p = Private::new("nolsof");
    let dir = path_without_lsof(&p, &["python3"]);
    let answer = started_by_another_process_with(&p, port, &format!("python3 -m http.server {port} & wait"), Some(&dir), 15.0);
    let recorded = recorded_keys(&p);
    let out = servers::stop(&ctx(&p), "fakerepo", true);
    servers::reap_own();
    clear_port(port);
    assert!(answer.starts_with("started "), "with no lsof the port answer is trusted: {answer}");
    assert_eq!(recorded, ["fakerepo"], "the server was recorded");
    assert!(GONE.contains(&str_of(&out, "state")), "{out:?}");
}

// ---- a survivor check that could not look ----

/// Not a test of its own: the OTHER process the next tests start (this binary run again with `IRIS_SRV_STOP_ROOT` set and a `PATH` with no `lsof`), which makes
/// `servers::stop` of the recorded server in the world its parent made, so the stop's `lsof` read is the unreadable one. It prints what it answered. Without the variable it does nothing.
#[test]
fn stop_in_a_process_of_its_own_child() {
    let Some(root) = std::env::var_os("IRIS_SRV_STOP_ROOT") else { return };
    let p = Private::attach(std::path::Path::new(&root));
    let out = servers::stop(&ctx(&p), "fakerepo", true);
    println!("CHILD-STOP state={}", str_of(&out, "state"));
    println!("CHILD-STOP port_check={}", str_of(&out, "port_check"));
    println!("CHILD-STOP has_survivors={}", out.get("survivors").is_some());
    println!("CHILD-STOP reason={}", str_of(&out, "reason").replace('\n', " "));
}

/// What a `stop` made in another process whose `PATH` is `path` answered: `(state, port_check, has_survivors, reason)`.
fn stopped_by_another_process_with(p: &Private, path: &std::path::Path) -> (String, String, bool, String) {
    stopped_by_another_process_seeing(p, path, None)
}

/// [`stopped_by_another_process_with`] with the other process's `/proc` root (`IRIS_PROC_ROOT`) pointed at a fixture, so what the kernel's socket tables say is the test's to choose.
fn stopped_by_another_process_seeing(p: &Private, path: &std::path::Path, proc_root: Option<&std::path::Path>) -> (String, String, bool, String) {
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    if let Some(root) = proc_root {
        cmd.env("IRIS_PROC_ROOT", root);
    }
    let out = cmd
        .args(["--exact", "stop_in_a_process_of_its_own_child", "--nocapture", "--test-threads=1"])
        .env("IRIS_SRV_STOP_ROOT", &p.root)
        .env("PATH", path)
        .stdin(Stdio::null())
        .output()
        .expect("this test binary run again");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let field = |name: &str| -> String {
        let key = format!("CHILD-STOP {name}=");
        text.lines().find_map(|l| l.split_once(key.as_str()).map(|(_, rest)| rest.to_string())).unwrap_or_else(|| panic!("the other process printed no {name}: {text}{}", String::from_utf8_lossy(&out.stderr)))
    };
    (field("state"), field("port_check"), field("has_survivors") == "true", field("reason"))
}

#[test]
fn a_stop_that_could_not_read_the_port_keeps_its_state_and_says_the_port_check_was_unavailable_not_that_the_port_is_clear() {
    let _guard = serial();
    let port = port_outside_the_ephemeral_range();
    let p = Private::new("stop-nolsof");
    let dir = path_without_lsof(&p, &["python3"]);
    let answer = started_by_another_process(&p, port, &format!("python3 -m http.server {port} & wait"));
    assert!(answer.starts_with("started "), "{answer}");
    let pid = pid_of(&record_of(&p));
    let start = snapshot::read(pid).expect("the leader the other process started").starttime;
    let (state, port_check, has_survivors, reason) = stopped_by_another_process_with(&p, &dir);
    let alive = running_as(pid, start);
    servers::reap_own();
    clear_port(port);
    assert!(GONE.contains(&state.as_str()), "the stop still reaches the state it reached: {state} {reason}");
    assert!(!alive, "the server is gone, as the stop said");
    assert!(!has_survivors, "nothing was READ as a survivor, so no survivors list is made up");
    assert_eq!(port_check, "unavailable", "the stop answered `{state}` over a port it never read, and did not say so: {reason}");
    assert!(reason.contains("port-check-unavailable"), "{reason}");
}

#[test]
fn a_stop_that_read_the_port_clear_carries_no_port_check_field() {
    // THE CONTROL of the test above: with `lsof` on the PATH the same stop read the port, so the answer is the plain one
    let _guard = serial();
    let port = port_outside_the_ephemeral_range();
    let p = Private::new("stop-lsof");
    let answer = started_by_another_process(&p, port, &format!("python3 -m http.server {port} & wait"));
    assert!(answer.starts_with("started "), "{answer}");
    let out = servers::stop(&ctx(&p), "fakerepo", true);
    servers::reap_own();
    clear_port(port);
    assert!(GONE.contains(&str_of(&out, "state")), "{out:?}");
    assert!(out.get("port_check").is_none(), "a port that was read clear says nothing of a check that could not run: {out:?}");
    assert!(!str_of(&out, "reason").contains("port-check-unavailable"), "{out:?}");
}

/// The other process's PRINTED lines of one child run (`CHILD-ANSWER` is the state and the reason, `CHILD-CHECK` the `port_check` field or nothing).
fn started_with_check(p: &Private, port: i64, cmd: &str, path: &std::path::Path, timeout: f64) -> (String, String) {
    started_with_check_seeing(p, port, cmd, path, timeout, None)
}

/// [`started_with_check`] with the other process's `/proc` root (`IRIS_PROC_ROOT`) pointed at a fixture.
fn started_with_check_seeing(p: &Private, port: i64, cmd: &str, path: &std::path::Path, timeout: f64, proc_root: Option<&std::path::Path>) -> (String, String) {
    let mut child = Command::new(std::env::current_exe().unwrap());
    if let Some(root) = proc_root {
        child.env("IRIS_PROC_ROOT", root);
    }
    let out = child
        .args(["--exact", "start_in_a_process_of_its_own_child", "--nocapture", "--test-threads=1"])
        .env("IRIS_SRV_CHILD_ROOT", &p.root)
        .env("IRIS_SRV_CHILD_PORT", port.to_string())
        .env("IRIS_SRV_CHILD_CMD", cmd)
        .env("IRIS_SRV_CHILD_TIMEOUT", timeout.to_string())
        .env("PATH", path)
        .stdin(Stdio::null())
        .output()
        .expect("this test binary run again");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let line = |key: &str| text.lines().find_map(|l| l.split_once(key).map(|(_, rest)| rest.to_string())).unwrap_or_else(|| panic!("the other process printed no {key}: {text}{}", String::from_utf8_lossy(&out.stderr)));
    (line("CHILD-ANSWER "), line("CHILD-CHECK "))
}

#[test]
fn a_start_timeout_that_could_not_read_the_port_does_not_say_iris_tore_down_what_it_started_over_a_clear_port() {
    let _guard = serial();
    let port = port_outside_the_ephemeral_range();
    let p = Private::new("timeout-nolsof");
    let dir = path_without_lsof(&p, &["sleep"]);
    let (answer, check) = started_with_check(&p, port, "sleep 30", &dir, 2.0);
    let recorded = recorded_keys(&p);
    assert!(answer.starts_with("start-timeout "), "{answer}");
    assert_eq!(check, "unavailable", "the start timed out, tore down and answered over a port it never read: {answer}");
    assert!(answer.contains("port-check-unavailable"), "{answer}");
    assert!(!answer.contains("iris tore down what it started"), "that sentence reads as 'and nothing is left': {answer}");
    assert_eq!(recorded, Vec::<String>::new(), "a timed-out start leaves no record");
}

#[test]
fn a_start_whose_command_exited_and_whose_port_could_not_be_read_does_not_say_nothing_was_left_behind() {
    let _guard = serial();
    let port = port_outside_the_ephemeral_range();
    let p = Private::new("exited-nolsof");
    let dir = path_without_lsof(&p, &[]);
    let (answer, check) = started_with_check(&p, port, "exit 3", &dir, 4.0);
    assert!(answer.starts_with("start-failed "), "{answer}");
    assert!(answer.contains("exited with code 3"), "{answer}");
    assert_eq!(check, "unavailable", "a wrapper that forked the real server and left is not ruled out, and the answer did not say so: {answer}");
    assert!(answer.contains("port-check-unavailable"), "{answer}");
    assert!(!answer.contains(".."), "{answer}");
}

// ---- `lsof` that names nobody over a port the kernel says is listening ----

/// A `/proc` of the test's own: `net/tcp` with a socket in `LISTEN` (state 0A) on `port` and an empty `net/tcp6`. What `lsof` cannot see (another user's process, a service, a
/// docker-published port), the world-readable tables still show.
fn proc_with_a_listener_on(p: &Private, port: i64) -> std::path::PathBuf {
    let dir = p.root.join("fixture-proc");
    std::fs::create_dir_all(dir.join("net")).unwrap();
    let header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
    std::fs::write(dir.join("net/tcp"), format!("{header}   0: 0100007F:{port:04X} 00000000:0000 0A 00000000:00000000 00:00000000 00000000   113        0 7311 1 0000000000000000 100 0 0 10 0\n")).unwrap();
    std::fs::write(dir.join("net/tcp6"), "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n").unwrap();
    dir
}

fn this_path() -> std::path::PathBuf {
    std::path::PathBuf::from(std::env::var_os("PATH").expect("a PATH"))
}

#[test]
fn a_stop_whose_lsof_names_nobody_but_whose_kernel_lists_a_listener_keeps_its_state_and_does_not_call_the_port_clear() {
    // `lsof` is on the PATH and RUNS: the recorded server is gone and it finds nobody (status 1, no output), which is also what it says for a holder it may not look at. The fixture's
    // tables say a socket is still listening on the port, so "nobody survived" is not the answer.
    let _guard = serial();
    let port = port_outside_the_ephemeral_range();
    let p = Private::new("stop-unseen");
    let answer = started_by_another_process(&p, port, &format!("python3 -m http.server {port} & wait"));
    assert!(answer.starts_with("started "), "{answer}");
    let proc_root = proc_with_a_listener_on(&p, port);
    let pid = pid_of(&record_of(&p));
    let start = snapshot::read(pid).expect("the leader the other process started").starttime;
    let (state, port_check, has_survivors, reason) = stopped_by_another_process_seeing(&p, &this_path(), Some(&proc_root));
    let alive = running_as(pid, start);
    servers::reap_own();
    clear_port(port);
    assert!(GONE.contains(&state.as_str()), "the stop still reaches the state it reached: {state} {reason}");
    assert!(!alive, "the server is gone, as the stop said");
    assert!(!has_survivors, "no pid was READ, so no survivors list is made up");
    assert_eq!(port_check, "held-unseen", "the kernel lists a listener on :{port} and the stop answered as if nobody held it: {reason}");
    assert!(reason.contains("could not name"), "{reason}");
    assert!(!reason.contains("port-check-unavailable"), "`lsof` did run, so the check was not unavailable: {reason}");
}

#[test]
fn a_start_timeout_whose_lsof_names_nobody_but_whose_kernel_lists_a_listener_does_not_say_iris_tore_down_what_it_started() {
    let _guard = serial();
    let port = port_outside_the_ephemeral_range();
    let p = Private::new("timeout-unseen");
    let proc_root = proc_with_a_listener_on(&p, port);
    let (answer, check) = started_with_check_seeing(&p, port, "sleep 30", &this_path(), 2.0, Some(&proc_root));
    let recorded = recorded_keys(&p);
    assert!(answer.starts_with("start-timeout "), "{answer}");
    assert_eq!(check, "held-unseen", "the port is listening and the start timed out as if it were clear: {answer}");
    assert!(answer.contains("could not name"), "{answer}");
    assert!(!answer.contains("iris tore down what it started"), "that sentence reads as 'and nothing is left': {answer}");
    assert_eq!(recorded, Vec::<String>::new(), "a timed-out start leaves no record");
}

#[test]
fn a_start_whose_command_exited_and_whose_lsof_names_nobody_over_a_listening_port_does_not_say_nothing_was_left_behind() {
    let _guard = serial();
    let port = port_outside_the_ephemeral_range();
    let p = Private::new("exited-unseen");
    let proc_root = proc_with_a_listener_on(&p, port);
    let (answer, check) = started_with_check_seeing(&p, port, "exit 3", &this_path(), 4.0, Some(&proc_root));
    assert!(answer.starts_with("start-failed "), "{answer}");
    assert!(answer.contains("exited with code 3"), "{answer}");
    assert_eq!(check, "held-unseen", "{answer}");
    assert!(answer.contains("could not name"), "{answer}");
    assert!(!answer.contains(".."), "{answer}");
}
