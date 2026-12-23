//! What the registry says about a server while and after it starts (P8-32), as the frozen Python's `test_server_starting.py` and
//! `test_server_record_identity.py` pin it: a `starting` record exists before the first poll and names the group and its identity (so a hard-killed
//! starter leaves something `down` can stop), it is promoted when the server answers, a failed start leaves no record of its own and never removes a
//! live one, and two overlapping starts of one repo each keep theirs (the second under a side key) and `down` stops both.

use iris_proc::snapshot;
use iris_ritual::servers::{self, Ctx, RealClock};
use iris_state::dirs::Env;
use iris_verdict::Value;

mod servers_support;
use servers_support::{clear_port, parse_json, port_outside_the_ephemeral_range, running_as, serial, str_of, wait_until, Private};

fn ctx(p: &Private) -> Ctx<'_> {
    Ctx { env: &p.env, clock: &RealClock }
}

fn servers_doc(p: &Private) -> Value {
    parse_json(&std::fs::read_to_string(p.servers_file()).unwrap_or_else(|_| "{\"servers\": {}}".to_string()))
}

fn record(p: &Private, key: &str) -> Option<Value> {
    match servers_doc(p).get("servers") {
        Some(Value::Dict(items)) => items.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone()),
        _ => None,
    }
}

fn keys(p: &Private) -> Vec<String> {
    match servers_doc(p).get("servers") {
        Some(Value::Dict(items)) => items.iter().map(|(k, _)| k.clone()).collect(),
        _ => Vec::new(),
    }
}

fn int(v: &Value, k: &str) -> i64 {
    match v.get(k) {
        Some(Value::Int(n)) => *n,
        other => panic!("{k}: {other:?}"),
    }
}

#[test]
fn the_record_names_the_group_and_its_identity_before_any_wait_and_is_promoted_when_the_server_answers() {
    let _guard = serial();
    let port = port_outside_the_ephemeral_range();
    let p = Private::new("starting");
    // a server that answers 2 s after the spawn: the record must exist, as `starting`, long before the first answer
    let cmd = format!("sleep 2; python3 -m http.server {port} & wait");
    let (tx, rx) = std::sync::mpsc::channel();
    let env = p.env.clone();
    let profile = p.profile(port, &cmd);
    let starter = std::thread::spawn(move || {
        let ctx = Ctx { env: &env, clock: &RealClock };
        tx.send(servers::start(&ctx, &profile, 15.0)).unwrap();
    });
    let mut early = None;
    wait_until("the starting record to appear", 5.0, || {
        early = record(&p, "fakerepo");
        early.is_some()
    });
    let early = early.unwrap();
    assert_eq!(str_of(&early, "state"), "starting", "{early:?}");
    let pid = int(&early, "pid") as u32;
    let live = snapshot::read(pid).expect("the leader is running while the record says starting");
    assert_eq!(int(&early, "pgid"), i64::from(pid), "the leader of its own group");
    assert_eq!(early.get("exe").and_then(Value::as_str), live.exe.as_deref());
    assert_eq!(int(&early, "starttime"), live.starttime as i64);
    assert_eq!(int(&early, "port"), port);
    assert_eq!(str_of(&early, "cmd"), cmd);
    let started = rx.recv().unwrap();
    starter.join().unwrap();
    assert_eq!(str_of(&started, "state"), "started", "{}", str_of(&started, "reason"));
    let after = record(&p, "fakerepo").expect("recorded");
    assert!(after.get("state").is_none(), "a started server is no longer marked starting: {after:?}");
    assert_eq!(int(&after, "pid"), i64::from(pid), "the same spawn, promoted in place");
    let out = servers::stop(&ctx(&p), "fakerepo", true);
    clear_port(port);
    assert!(["terminated", "killed"].contains(&str_of(&out, "state")), "{out:?}");
}

#[test]
fn a_start_that_times_out_leaves_no_record_and_no_process() {
    let _guard = serial();
    let port = port_outside_the_ephemeral_range();
    let p = Private::new("timeout");
    let out = servers::start(&ctx(&p), &p.profile(port, "sleep 30"), 1.5);
    assert_eq!(str_of(&out, "state"), "start-timeout", "{}", str_of(&out, "reason"));
    assert!(str_of(&out, "reason").contains("iris tore down what it started"), "{}", str_of(&out, "reason"));
    assert!(keys(&p).is_empty(), "a timed-out start left a record: {:?}", keys(&p));
    assert_eq!(servers::own_held(), 0, "the torn-down leader is reaped, not left a zombie");
}

#[test]
fn two_overlapping_starts_of_one_repo_each_keep_a_record_and_down_stops_both() {
    let _guard = serial();
    let (one, two) = (port_outside_the_ephemeral_range(), port_outside_the_ephemeral_range());
    let two = if two == one { one + 1 } else { two };
    let p = Private::new("overlap");
    let a = servers::start(&ctx(&p), &p.profile(one, &format!("python3 -m http.server {one} & wait")), 15.0);
    assert_eq!(str_of(&a, "state"), "started", "{}", str_of(&a, "reason"));
    let b = servers::start(&ctx(&p), &p.profile(two, &format!("python3 -m http.server {two} & wait")), 15.0);
    assert_eq!(str_of(&b, "state"), "started", "{}", str_of(&b, "reason"));
    let mut names = keys(&p);
    names.sort();
    assert_eq!(names.len(), 2, "{names:?}");
    assert!(names.contains(&"fakerepo".to_string()), "the first start keeps the plain key: {names:?}");
    let side = names.iter().find(|k| k.starts_with("fakerepo#")).unwrap_or_else(|| panic!("the second start has no side key: {names:?}"));
    let (first_pid, second_pid) = (int(&record(&p, "fakerepo").unwrap(), "pid") as u32, int(&record(&p, side).unwrap(), "pid") as u32);
    assert_eq!(side, &format!("fakerepo#{second_pid}"));
    let (first_start, second_start) = (snapshot::read(first_pid).unwrap().starttime, snapshot::read(second_pid).unwrap().starttime);
    let out = servers::stop(&ctx(&p), "fakerepo", true);
    let (alive1, alive2) = (running_as(first_pid, first_start), running_as(second_pid, second_start));
    clear_port(one);
    clear_port(two);
    assert!(["terminated", "killed"].contains(&str_of(&out, "state")), "{out:?}");
    assert!(str_of(&out, "reason").contains("and stopped 1 other recorded start(s) of fakerepo"), "{}", str_of(&out, "reason"));
    assert!(!alive1 && !alive2, "down left one of two recorded starts running: {alive1} {alive2}");
    assert!(keys(&p).is_empty(), "{:?}", keys(&p));
}

#[test]
fn a_failed_second_start_leaves_the_first_starts_record_and_down_still_stops_it() {
    let _guard = serial();
    let (one, two) = (port_outside_the_ephemeral_range(), port_outside_the_ephemeral_range());
    let two = if two == one { one + 1 } else { two };
    let p = Private::new("failed-second");
    let a = servers::start(&ctx(&p), &p.profile(one, &format!("python3 -m http.server {one} & wait")), 15.0);
    assert_eq!(str_of(&a, "state"), "started", "{}", str_of(&a, "reason"));
    let before = record(&p, "fakerepo").unwrap();
    let b = servers::start(&ctx(&p), &p.profile(two, "exit 3"), 5.0);
    assert_eq!(str_of(&b, "state"), "start-failed", "{}", str_of(&b, "reason"));
    assert_eq!(record(&p, "fakerepo"), Some(before), "the failed start must not forget the live server's record");
    assert_eq!(keys(&p), vec!["fakerepo".to_string()], "and left none of its own");
    let out = servers::stop(&ctx(&p), "fakerepo", true);
    clear_port(one);
    assert!(["terminated", "killed"].contains(&str_of(&out, "state")), "{out:?}");
}

/// What the answer to a start says about the world it ran in, with this world's own root and port replaced so two worlds compare.
fn said(v: &Value, root: &std::path::Path, port: i64) -> (String, String) {
    let reason = str_of(v, "reason").replace(root.to_string_lossy().as_ref(), "ROOT").replace(&port.to_string(), "PORT");
    (str_of(v, "state").to_string(), reason)
}

/// P8-32 round 2 (review 2): the `starting` record lands, the server answers, and the promotion cannot be written (the state directory went read-only
/// meanwhile). The Python says `started` and LEAVES the server running ("`iris down` will still stop it"); the Rust said the same and then ended the
/// server it had just named, because that arm alone did not hand the leader over (`Supervised`'s drop terminated the group).
#[test]
fn a_promotion_that_cannot_be_written_says_started_and_leaves_the_server_running_as_the_frozen_python_did() {
    use std::os::unix::fs::PermissionsExt;
    let _guard = serial();
    let mut answers = Vec::new();
    for rust in [true] {
        let port = port_outside_the_ephemeral_range();
        let p = Private::new(if rust { "ro-promote-r" } else { "ro-promote-p" });
        // after the `starting` record landed (a second in), the directory every state write goes through is made read-only, then the server answers
        let cmd = format!("sleep 1; chmod 555 {}; python3 -m http.server {port} & wait", p.root.display());
        let out = servers::start(&ctx(&p), &p.profile(port, &cmd), 15.0);
        // half a second AFTER the answer: the guard that was wrongly dropped ends the group at once, and a signal needs a moment to land
        std::thread::sleep(std::time::Duration::from_millis(700));
        let pid = int(&out, "pid") as u32;
        let alive = snapshot::read(pid).is_some_and(|s| s.is_running());
        let held = servers::listeners(port as u32, true).is_held();
        let record_state = record(&p, "fakerepo").map(|r| str_of(&r, "state").to_string());
        std::fs::set_permissions(&p.root, std::fs::Permissions::from_mode(0o755)).unwrap();
        let stopped = servers::stop(&ctx(&p), "fakerepo", true);
        clear_port(port);
        assert_eq!(str_of(&out, "state"), "started", "rust={rust}: {}", str_of(&out, "reason"));
        assert!(alive && held, "rust={rust}: the server named in a `started` answer is gone (alive={alive}, port held={held}): {out:?}");
        assert_eq!(record_state.as_deref(), Some("starting"), "rust={rust}: the record still reads `starting`");
        assert!(["terminated", "killed"].contains(&str_of(&stopped, "state")), "rust={rust}: `iris down` still stops it: {stopped:?}");
        answers.push(said(&out, &p.root, port));
    }
    assert!(answers[0].1.contains("is not writable by this user"), "the reason measures the directory, as the Python's `blocked_reason` does: {}", answers[0].1);
    // the frozen Python's answer to the same start, RECORDED (`tests/data/frozen/servers_records.json`, the `iris/` tree `c1b1bc7e`, not `f22224b` (`frozen_said::PROVENANCE`), the root written as ROOT and the port as PORT): word for word this one
    let key = format!("{}#1", std::thread::current().name().unwrap_or("main"));
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/frozen/servers_records.json");
    let raw = std::fs::read(&path).unwrap_or_else(|e| panic!("the frozen Python's recorded answers {} are missing: {e}", path.display()));
    let doc = iris_state::json::loads(&raw).expect("the recording parses");
    let recorded = doc.get("answers").and_then(|a| a.get(&key)).and_then(|r| r.get("text")).and_then(Value::as_str).unwrap_or_else(|| panic!("the recording has no answer for {key}: a comparison with nothing to compare to must never pass"));
    assert_eq!(format!("{:?}", answers[0]), recorded, "the Rust answer is the frozen Python's, word for word");
}

/// An environment whose `XDG_CONFIG_HOME` is set to bytes that are not UTF-8, as `std::env::var` reports one: `get` says unset and `not_unicode` says why.
struct ConfigNotUtf8<'a>(&'a std::collections::HashMap<String, String>);

impl Env for ConfigNotUtf8<'_> {
    fn get(&self, name: &str) -> Option<String> {
        if name == "XDG_CONFIG_HOME" { None } else { self.0.get(name).cloned() }
    }

    fn not_unicode(&self, name: &str) -> bool {
        name == "XDG_CONFIG_HOME"
    }
}

/// When the configuration directory cannot be named there is no profile table at all, and a table nobody could read is not an empty one: a remote profile file iris could not
/// see would be a pid of another host's app. With a server recorded under the name `stop` answers `refused:profile-invalid` (nothing signalled, the record kept, the reason
/// naming what could not be read); with nothing recorded the old answer stays. The CLI and `iris_down` refuse this environment before they reach `stop` (`route::config_guard`),
/// so this is the function's own answer, the one a caller that skips the guard would get.
#[test]
fn stop_signals_nothing_for_a_recorded_name_when_the_configuration_directory_cannot_be_named() {
    let _guard = serial();
    let port = port_outside_the_ephemeral_range();
    let p = Private::new("config-unnamed");
    let started = servers::start(&ctx(&p), &p.profile(port, &format!("python3 -m http.server {port} >/dev/null 2>&1; :")), 15.0);
    assert_eq!(str_of(&started, "state"), "started", "{}", str_of(&started, "reason"));
    let pid = int(&record(&p, "fakerepo").expect("recorded"), "pid") as u32;
    let bad = ConfigNotUtf8(&p.env);
    let refused = servers::stop(&Ctx { env: &bad, clock: &RealClock }, "fakerepo", true);
    let alive = snapshot::read(pid).is_some();
    let kept = keys(&p);
    let ghost = servers::stop(&Ctx { env: &bad, clock: &RealClock }, "ghost", true);
    let sandbox = servers::stop(&Ctx { env: &bad, clock: &RealClock }, "fakerepo@p5", true);
    let out = servers::stop(&ctx(&p), "fakerepo", true);
    clear_port(port);
    assert_eq!(str_of(&refused, "state"), "refused:profile-invalid", "{refused:?}");
    let why = str_of(&refused, "reason");
    assert!(why.contains("configuration directory") && why.contains("XDG_CONFIG_HOME") && why.contains("left running") && why.contains("record is kept"), "{why}");
    assert!(alive, "the recorded server was signalled");
    assert_eq!(kept, vec!["fakerepo".to_string()], "the record is kept");
    assert_eq!(str_of(&ghost, "state"), "not-recorded", "nothing recorded under the name: the old answer, {ghost:?}");
    assert_eq!(str_of(&sandbox, "state"), "not-recorded", "{sandbox:?}");
    assert!(["terminated", "killed"].contains(&str_of(&out, "state")), "with the directory named again the server comes down: {out:?}");
}
