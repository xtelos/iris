//! `check`, `wait`, `pause`, `tabs`, `tab switch`, `tab close`, `downloads` (P8-37) and `upload` (P8-38) answered by Rust, held to the frozen Python's recorded answers.
//!
//! From a shell no session is live in the process (T-25), so each verb answers the registry's refusal. Every run is the SHIPPED front binary and the frozen `bin/iris` in an identical
//! private root (`HOME`, `TMPDIR`, the XDG directories and `IRIS_SESSIONS` inside one directory), stdout, stderr and exit code compared byte for byte (the Python's side RECORDED at the cutover, `tests/data/frozen/held_native.json`, the `iris/` tree `c1b1bc7e`, not `f22224b` (`frozen_said::PROVENANCE`), read through `frozen_said`; a missing recording FAILS), over names the registry has no
//! record of (a plain one, an empty one, one with a control character and one past 80 characters, which the tab verbs print as `printable(sid, 80)`) and a name it does record
//! (a forged record of a process that is not this one's pipe).
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

mod frozen_said;

fn front() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_iris"))
}

struct Root {
    path: PathBuf,
}

impl Root {
    fn new(tag: &str) -> Root {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
        let path = std::env::temp_dir().join(format!("iris-held-{tag}-{}-{nanos:08x}", std::process::id()));
        for d in ["home", "tmp", "config/iris/profiles", "state", "data"] {
            std::fs::create_dir_all(path.join(d)).unwrap();
        }
        Root { path }
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.path.join(rel)
    }

    fn command(&self, bin: &Path) -> Command {
        let mut cmd = Command::new(bin);
        cmd.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.p("home"))
            .env("TMPDIR", self.p("tmp"))
            .env("XDG_CONFIG_HOME", self.p("config"))
            .env("XDG_STATE_HOME", self.p("state"))
            .env("XDG_DATA_HOME", self.p("data"))
            .env("IRIS_SESSIONS", self.p("state/sessions.json"))
            .env("IRIS_STATE", self.p("state/servers.json"))
            .env("IRIS_CHROME", "/nonexistent")
            .env("PYTHONDONTWRITEBYTECODE", "1");
        cmd
    }

    /// A registry that records `sid` as a session whose holder is a live process that is not this one (a sleeping child the test owns).
    fn record(&self, sid: &str, pid: u32, start: u64) {
        let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap().trim().to_string();
        let exe = std::fs::read_link(format!("/proc/{pid}/exe")).unwrap();
        let body = format!(
            "{{\n \"boot_id\": \"{boot}\",\n \"sessions\": {{\n  \"{sid}\": {{\n   \"artifact_dir\": \"{t}/artifacts/{sid}\",\n   \"blackhole\": true,\n   \"deadline\": 9999999999.0,\n   \"exe\": \"{exe}\",\n   \"holder\": null,\n   \"opened_at\": 1.0,\n   \"pgid\": {pid},\n   \"pid\": {pid},\n   \"starttime\": {start},\n   \"ttl\": 600,\n   \"url\": \"http://localhost:1/\",\n   \"user_data_dir\": \"{t}/tmp/iris-session-live\"\n  }}\n }}\n}}",
            t = self.path.display(),
            exe = exe.display()
        );
        std::fs::create_dir_all(self.p("tmp/iris-session-live/Default")).unwrap();
        std::fs::write(self.p("tmp/iris-session-live/Default/Preferences"), "{}").unwrap();
        std::fs::write(self.p("state/sessions.json"), body).unwrap();
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// The start time (clock ticks since boot) of `pid`, as `/proc/<pid>/stat` field 22.
fn starttime(pid: u32) -> u64 {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let after = &stat[stat.rfind(')').unwrap() + 2..];
    after.split(' ').nth(19).unwrap().parse().unwrap()
}

fn argvs(sid: &str) -> Vec<Vec<String>> {
    let s = |v: &[&str]| v.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();
    let mut out = Vec::new();
    for json in [true, false] {
        let j = if json { vec!["--json"] } else { vec![] };
        let mut push = |mut v: Vec<String>| {
            v.extend(j.iter().map(|x| (*x).to_string()));
            out.push(v);
        };
        push(s(&["check", "--session", sid, "--check", "not_blank"]));
        push(s(&["check", "--session", sid, "--check", "text", "--expected", "x", "--role", "button", "--name", "Go"]));
        push(s(&["wait", "--session", sid, "--until", "network-idle"]));
        push(s(&["wait", "--session", sid, "--until", "visible", "--role", "button", "--name", "Go", "--timeout", "1"]));
        push(s(&["pause", "--session", sid, "--seconds", "0.1"]));
        push(s(&["pause", "--session", sid]));
        push(s(&["tabs", "--session", sid]));
        push(s(&["tab", "switch", "--session", sid, "t2"]));
        push(s(&["tab", "close", "--session", sid]));
        push(s(&["tab", "close", "--session", sid, "t2"]));
        push(s(&["downloads", "--session", sid]));
        // P8-38: the upload verb is the registry's refusal too, with the empty `upload` block and the raw name in `%r`
        push(s(&["upload", "--session", sid, "--ref", "e1"]));
        push(s(&["upload", "--session", sid, "--ref", "e1", "--path", "a.txt"]));
        push(s(&["upload", "--session", sid, "--ref", "e1", "--path", "a.txt", "--path", "/etc/hostname", "--path", "../x"]));
        // P8-37: a batch is refused before it is read, whatever it holds, with the verb `steps`
        push(s(&["act", "--session", sid, "--steps", "[]"]));
        push(s(&["act", "--session", sid, "--steps", "not json"]));
        push(s(&["act", "--session", sid, "--steps", ""]));
        push(s(&["act", "--session", sid, "--steps", "[{\"verb\": \"dialog\", \"value\": \"accept\"}]"]));
        push(s(&["act", "--session", sid, "--steps", "[{\"verb\": \"upload\", \"role\": \"button\", \"name\": \"Pick\", \"value\": \"/etc/hostname\"}]"]));
        push(s(&["act", "--session", sid, "--steps", "[{\"verb\": \"type\", \"role\": \"textbox\", \"name\": \"Password\", \"value\": \"{{pass}}\"}]"]));
        push(s(&["act", "--session", sid, "--verb", "click", "--steps", "[]"]));
        push(s(&["act", "--session", sid, "--verb", "click", "--ref", "e1"]));
    }
    out
}

fn compare(root: &Root, argv: &[String]) {
    let args: Vec<&str> = argv.iter().map(String::as_str).collect();
    let r = root.command(&front()).args(&args).output().expect("start");
    let p = frozen_said::said("held_native", &[("$ROOT", root.path.to_str().unwrap())]);
    assert_eq!(String::from_utf8_lossy(&r.stdout), p.stdout, "stdout of {argv:?}");
    assert_eq!(String::from_utf8_lossy(&r.stderr), p.stderr, "stderr of {argv:?}");
    assert_eq!(r.status.code(), p.code, "exit of {argv:?}");
    // the front's answer is its own, not a hand-over
    assert_eq!(r.status.code(), Some(1), "{argv:?}");
}

#[test]
fn an_unrecorded_session_is_refused_as_the_frozen_python_refused_it_by_every_verb() {
    let _every = frozen_said::every("held_native");
    let r = Root::new("a");
    let long = "s".repeat(120);
    let mut n = 0;
    for sid in ["s404", "", "s\u{7}x\ny", "it's", long.as_str()] {
        for argv in argvs(sid) {
            compare(&r, &argv);
            n += 1;
        }
    }
    eprintln!("held verbs, unrecorded names: {n} invocations equal to the frozen Python's recorded answers, byte for byte");
}

#[test]
fn a_recorded_session_another_process_holds_is_not_live_here_in_every_verb() {
    let _every = frozen_said::every("held_native");
    let mut stranger = Command::new("sleep").arg("600").spawn().expect("sleep");
    let pid = stranger.id();
    let start = starttime(pid);
    let r = Root::new("c");
    r.record("s4242", pid, start);
    let mut n = 0;
    for argv in argvs("s4242") {
        compare(&r, &argv);
        n += 1;
    }
    stranger.kill().ok();
    stranger.wait().ok();
    eprintln!("held verbs, a recorded name: {n} invocations equal to the frozen Python's recorded answers, byte for byte");
}
