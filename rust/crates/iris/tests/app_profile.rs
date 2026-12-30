//! The fourth POWER of a profile file, `app`: `iris verify NAME ROUTE` launches a desktop (Electron) app itself on the pipe, into a throwaway instance, judges its
//! real window and tears every process and folder of the instance down.
//!
//! The app here is a STAND-IN (a `python3` script that plays the app's side of the pipe), because what is proved is what a real app cannot be made to do on
//! demand: die at once, open a window of another origin, leave a detached daemon behind that starts late. Each test runs in a PRIVATE root (`HOME`, `TMPDIR`,
//! the XDG directories, `IRIS_STATE`, `IRIS_SESSIONS`), so what is left in that `TMPDIR` or in a process that names it was left by iris.
#![cfg(target_os = "linux")]

use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

#[path = "support/openers.rs"]
mod openers;

struct World {
    root: PathBuf,
}

/// `$MODE` of the stand-in: `exit` (spawn the daemon and die), `elsewhere` (answer with a window of another origin), `quiet` (read and never answer), `bare`
/// (`quiet`, with a detached helper that was handed an environment without the instance's folder: only the parent links say whose it is).
const STAND_IN: &str = r#"#!/usr/bin/env python3
import json, os, subprocess, sys
here = os.path.dirname(os.path.abspath(__file__))
mode = open(os.path.join(here, "mode")).read().strip()
with open(os.path.join(here, "launched"), "a") as f:
    f.write(json.dumps({"argv": sys.argv[1:], "env": dict(os.environ), "cwd": os.getcwd()}) + "\n")
if mode == "open":
    #OPENERS
    try_openers(here)
    sys.exit(3)
quiet = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
# the daemon: in a session of its own, outliving the app, and starting its real process LATE (still starting at teardown)
subprocess.Popen(["sh", "-c", "sleep 1; exec sleep 120"], start_new_session=True, **quiet)
if mode == "exit":
    sys.exit(3)
if mode == "bare":
    helper = subprocess.Popen(["sleep", "120"], env={"PATH": "/usr/bin:/bin"}, start_new_session=True, cwd="/", **quiet)
    with open(os.path.join(here, "helper"), "w") as f:
        f.write(str(helper.pid))
buf = b""
while True:
    chunk = os.read(3, 65536)
    if not chunk:
        break
    buf += chunk
    while b"\0" in buf:
        raw, buf = buf.split(b"\0", 1)
        ask = json.loads(raw)
        if mode in ("quiet", "bare"):
            continue
        result = {}
        if ask["method"] == "Target.getTargets":
            result = {"targetInfos": [{"targetId": "t1", "type": "page", "title": "x", "url": "https://elsewhere.test/", "attached": False, "canAccessOpener": False}]}
        os.write(4, json.dumps({"id": ask["id"], "result": result}).encode() + b"\0")
"#;

/// `code` as the body of a block.
fn indented(code: &str) -> String {
    code.lines().map(|l| format!("    {l}\n")).collect()
}

fn world(tag: &str) -> World {
    let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
    // short on purpose: the instance's folder lies under TMPDIR and a unix socket path has 108 bytes
    let root = PathBuf::from(format!("/tmp/ia-{tag}-{}-{n:08x}", std::process::id()));
    for d in ["home", "tmp", "state", "app"] {
        std::fs::create_dir_all(root.join(d)).unwrap();
    }
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(root.join("config/iris/profiles")).unwrap();
    let exe = root.join("app/electron");
    std::fs::write(&exe, STAND_IN.replace("    #OPENERS\n", &indented(openers::PYTHON))).unwrap();
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
    let w = World { root };
    w.mode("exit");
    w
}

impl Drop for World {
    fn drop(&mut self) {
        for pid in self.processes() {
            if let Ok(pinned) = iris_proc::pin::pin(pid) {
                let _ = pinned.signal(iris_proc::sys::Sig::Kill, None);
            }
        }
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl World {
    fn mode(&self, mode: &str) {
        std::fs::write(self.root.join("app/mode"), mode).unwrap();
    }

    fn document(&self, extra: &str) -> String {
        format!(
            r#"{{"format": 2, "name": "desk", "app": {{"exec": "{0}/app/electron", "dir": "{0}/app", "origin": "sample-desk://app/", "isolate": ["SAMPLE_DESK_HOME"]}}, "routes": ["/"], "ready": {{"text": "Welcome"}}{extra}}}"#,
            self.root.display()
        )
    }

    fn put(&self, body: &str, mode: u32) {
        let at = self.root.join("config/iris/profiles/desk.json");
        let _ = std::fs::remove_file(&at);
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(&at).unwrap();
        std::io::Write::write_all(&mut f, body.as_bytes()).unwrap();
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn iris(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_iris"));
        command
            .args(args)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("HOME", self.root.join("home"))
            .env("TMPDIR", self.root.join("tmp"))
            .env("XDG_CONFIG_HOME", self.root.join("config"))
            .env("XDG_STATE_HOME", self.root.join("state"))
            .env("XDG_DATA_HOME", self.root.join("home"))
            .env("XDG_CACHE_HOME", self.root.join("home"))
            .env("DISPLAY", ":99")
            .env("A_SECRET_OF_MINE", "do-not-pass-on")
            .stdin(Stdio::null());
        command
    }

    fn launches(&self) -> String {
        std::fs::read_to_string(self.root.join("app/launched")).unwrap_or_default()
    }

    /// Every process that carries this test's `TMPDIR`: the instance's, since nothing else runs under it. (The `kill9` test's control shows it finds some.)
    fn processes(&self) -> Vec<u32> {
        iris_proc::marked::naming(&format!("{}/tmp", self.root.display()))
    }

    fn assert_nothing_left(&self) {
        // the late daemon had a second to start: give a survivor time to show itself before looking
        std::thread::sleep(std::time::Duration::from_millis(1500));
        assert_eq!(self.processes(), Vec::<u32>::new(), "a process of the throwaway instance is still running");
        let tmp = self.root.join("tmp");
        let left: Vec<_> = std::fs::read_dir(&tmp).unwrap().flatten().map(|e| e.file_name()).filter(|n| n.to_string_lossy().starts_with("iris-app-")).collect();
        assert!(left.is_empty(), "a throwaway folder is still there: {left:?}");
    }
}

fn text(out: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

#[test]
fn an_app_that_dies_is_not_a_pass_and_leaves_no_daemon_and_no_folder() {
    let w = world("die");
    w.put(&w.document(""), 0o600);
    let out = w.iris(&["verify", "desk", "/", "--json"]);
    let said = text(&out);
    assert!(!out.status.success(), "{said}");
    assert!(said.contains(r#""verdict": "unverified""#), "{said}");
    assert!(said.contains("the app"), "{said}");
    assert!(said.contains(r#""profile_source": "local""#), "{said}");
    let launched = w.launches();
    assert_eq!(launched.lines().count(), 1, "launched once: {launched}\n{said}");
    w.assert_nothing_left();
}

#[test]
fn the_instance_is_launched_on_the_pipe_with_an_environment_of_its_own_and_nothing_of_the_callers() {
    let w = world("env");
    w.put(&w.document(""), 0o600);
    let out = w.iris(&["verify", "desk", "/", "--json"]);
    let line = w.launches();
    let seen: serde_lite::Seen = serde_lite::read(&line, &text(&out));
    assert!(seen.argv.contains("--remote-debugging-pipe"), "{}", seen.argv);
    for bad in ["--headless", "--no-sandbox", "remote-debugging-port", "about:blank"] {
        assert!(!seen.argv.contains(bad), "{bad}: {}", seen.argv);
    }
    let under = format!("{}/tmp/iris-app-", w.root.display());
    for name in ["HOME", "TMPDIR", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_RUNTIME_DIR", "SAMPLE_DESK_HOME"] {
        assert!(seen.env.contains(&format!("\"{name}\": \"{under}")), "{name} is not inside the throwaway folder: {}", seen.env);
    }
    assert!(!seen.env.contains("A_SECRET_OF_MINE") && !seen.env.contains("IRIS_"), "{}", seen.env);
    w.assert_nothing_left();
}

/// The stand-in's one launch line, cut into its argv and environment (the workspace takes no JSON crate).
mod serde_lite {
    pub struct Seen {
        pub argv: String,
        pub env: String,
    }

    pub fn read(line: &str, said: &str) -> Seen {
        let (argv, rest) = line.split_once("\"env\": ").unwrap_or_else(|| panic!("the app was not launched: {said}"));
        Seen { argv: argv.to_string(), env: rest.to_string() }
    }
}

#[test]
fn a_window_of_another_origin_is_never_attached_judged_or_captured() {
    let w = world("else");
    w.mode("elsewhere");
    // the window wait is bounded by the profile's own `ready_timeout`
    w.put(&w.document(r#", "ready_timeout": 3"#), 0o600);
    let png = w.root.join("shot.png");
    let out = w.iris(&["verify", "desk", "/", "--out", png.to_str().unwrap(), "--outside-root", "--json"]);
    let said = text(&out);
    assert!(!out.status.success(), "{said}");
    assert!(said.contains("refused:target") && said.contains("sample-desk://app/") && said.contains("elsewhere.test"), "{said}");
    assert!(!png.exists(), "{said}");
    w.assert_nothing_left();
}

#[test]
fn an_app_that_never_answers_is_not_a_pass() {
    let w = world("quiet");
    w.mode("quiet");
    w.put(&w.document(r#", "ready_timeout": 3"#), 0o600);
    let out = w.iris(&["verify", "desk", "/", "--json"]);
    let said = text(&out);
    assert!(!out.status.success() && said.contains(r#""verdict": "unverified""#), "{said}");
    w.assert_nothing_left();
}

#[test]
fn a_file_without_the_guard_or_the_format_never_launches_anything() {
    let w = world("guard");
    let writable = w.document("");
    let format_1 = writable.replace(r#""format": 2"#, r#""format": 1, "port": 80"#);
    for (body, mode, said) in [(writable.as_str(), 0o660, "writable by group or others"), (format_1.as_str(), 0o600, "format 2")] {
        w.put(body, mode);
        let out = w.iris(&["verify", "desk", "/", "--json"]);
        assert!(!out.status.success() && text(&out).contains(said), "{said}: {}", text(&out));
        assert_eq!(w.launches(), "", "{said}");
    }
}

#[test]
fn a_call_argument_grants_nothing_and_the_origin_opens_for_no_other_verb() {
    let w = world("arg");
    w.put(&w.document(""), 0o600);
    for args in [
        vec!["verify", "desk", "/", "--app", "/bin/sh"],
        vec!["shoot", "sample-desk://app/", "--json"],
        vec!["shoot", "sample-desk://app/", "--allow-scheme", "sample-desk", "--json"],
    ] {
        let out = w.iris(&args);
        assert!(!out.status.success(), "{args:?}: {}", text(&out));
    }
    assert!(text(&w.iris(&["shoot", "sample-desk://app/", "--json"])).contains("refused:scheme"));
    assert_eq!(w.launches(), "");
}

#[test]
fn what_needs_more_than_a_one_shot_look_is_refused_by_name_before_the_app_is_launched() {
    let w = world("flags");
    w.put(&w.document(""), 0o600);
    for flags in [
        vec!["--film", "f.png"],
        vec!["--film-seconds", "2"],
        vec!["--recurrence"],
        vec!["--contrast"],
        vec!["--a11y"],
        vec!["--keyboard"],
        vec!["--after", "x.json"],
        vec!["--device", "iphone-se"],
        vec!["--widths", "390"],
        vec!["--dpr", "2"],
        vec!["--repeat", "2"],
    ] {
        let mut args = vec!["verify", "desk", "/", "--json"];
        args.extend(&flags);
        let out = w.iris(&args);
        assert!(!out.status.success() && text(&out).contains("refused:use") && text(&out).contains(flags[0]), "{flags:?}: {}", text(&out));
    }
    for args in [
        vec!["sweep", "desk", "--json"],
        vec!["serve", "desk", "--json"],
        vec!["baseline", "record", "b", "--repo", "desk", "--route", "/", "--json"],
        vec!["look", "--repo", "desk", "--route", "/", "--json"],
    ] {
        let out = w.iris(&args);
        assert!(!out.status.success() && text(&out).contains("app profile"), "{args:?}: {}", text(&out));
    }
    // and a profile cannot declare them either
    w.put(&w.document(r#", "contrast": true"#), 0o600);
    let out = w.iris(&["verify", "desk", "/", "--json"]);
    assert!(text(&out).contains("contrast") && text(&out).contains("app profile"), "{}", text(&out));
    assert_eq!(w.launches(), "");
}

#[test]
fn a_route_with_no_readiness_condition_is_refused_so_a_splash_never_reads_as_the_app() {
    let w = world("ready");
    w.put(&w.document("").replace(r#", "ready": {"text": "Welcome"}"#, ""), 0o600);
    let out = w.iris(&["verify", "desk", "/", "--json"]);
    assert!(!out.status.success() && text(&out).contains("ready"), "{}", text(&out));
    w.put(&w.document(""), 0o600);
    let out = w.iris(&["verify", "desk", "//elsewhere.test/", "--json"]);
    assert!(!out.status.success(), "{}", text(&out));
    assert_eq!(w.launches().lines().count(), 1, "`//x` is a path of the app's own origin, never another host: {}", text(&out));
    assert!(!text(&out).contains(r#""url": "https://"#), "{}", text(&out));
    w.assert_nothing_left();
}

/// An app run that sits waiting for its window, the app's side fully started.
fn waiting(w: &World) -> std::process::Child {
    w.put(&w.document(r#", "ready_timeout": 60"#), 0o600);
    let child = w.command(&["verify", "desk", "/", "--json"]).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let until = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while w.launches().is_empty() {
        assert!(std::time::Instant::now() < until, "the app was never launched");
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    std::thread::sleep(std::time::Duration::from_millis(300));
    child
}

#[test]
fn an_iris_that_is_terminated_or_hung_up_takes_its_instance_with_it() {
    // TERM and HUP arrive in pairs from one event (a closed terminal, `timeout`): a repeat must not cut the teardown short, early or in the middle of it
    for (tag, signal, names) in [
        ("term", libc::SIGTERM, &["TERM", "TERM", "TERM"][..]),
        ("hup", libc::SIGHUP, &["HUP", "HUP", "HUP"][..]),
        ("mix", libc::SIGTERM, &["TERM", "HUP", "TERM"][..]),
        ("int", libc::SIGINT, &["INT"][..]),
    ] {
        let w = world(tag);
        w.mode("quiet");
        let mut child = waiting(&w);
        for (i, name) in names.iter().enumerate() {
            std::thread::sleep(std::time::Duration::from_millis([0, 5, 300][i]));
            assert!(Command::new("kill").args(["-s", name, &child.id().to_string()]).status().unwrap().success());
        }
        let status = child.wait().unwrap();
        assert_eq!(std::os::unix::process::ExitStatusExt::signal(&status), Some(signal), "{tag}: ended by the signal it was sent first: {status:?}");
        w.assert_nothing_left();
    }
}

#[test]
fn a_signal_ends_a_helper_that_does_not_carry_the_instance_folder() {
    let w = world("bare");
    w.mode("bare");
    let mut child = waiting(&w);
    // the stand-in starts the helper after it says it was launched: waited for, never assumed
    let until = std::time::Instant::now() + std::time::Duration::from_secs(20);
    let helper: u32 = loop {
        if let Some(pid) = std::fs::read_to_string(w.root.join("app/helper")).ok().and_then(|t| t.parse().ok()) {
            break pid;
        }
        assert!(std::time::Instant::now() < until, "the helper was never started");
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    let pinned = iris_proc::pin::pin(helper).expect("the helper runs");
    let running = || std::fs::read_to_string(format!("/proc/{helper}/stat")).is_ok_and(|s| !s.rsplit_once(')').is_some_and(|(_, rest)| rest.trim_start().starts_with('Z')));
    assert!(running() && !w.processes().contains(&helper), "the control: the helper runs and nothing but its parent says whose it is");
    assert!(Command::new("kill").args(["-s", "TERM", &child.id().to_string()]).status().unwrap().success());
    let _ = child.wait();
    let left = running();
    // never leave it behind, whatever the verdict
    let _ = pinned.signal(iris_proc::sys::Sig::Kill, None);
    assert!(!left, "the helper outlived iris");
    w.assert_nothing_left();
}

#[test]
fn an_app_profile_is_listed_and_named_as_known_and_marked_with_its_two_verbs() {
    let w = world("list");
    w.put(&w.document(""), 0o600);
    for args in [vec!["profiles", "--json"], vec!["profiles", "--repo", "desk", "--json"]] {
        let out = w.iris(&args);
        let said = text(&out);
        assert!(out.status.success(), "{args:?}: {said}");
        for want in [r#""count": 1"#, r#""name": "desk""#, r#""kind": "app""#, r#""session open""#, "sample-desk://app/"] {
            assert!(said.contains(want), "{args:?}: {want}: {said}");
        }
    }
    let out = w.iris(&["verify", "nope", "/", "--json"]);
    assert!(text(&out).contains("app profiles (verify and session open only): desk"), "{}", text(&out));
    assert_eq!(w.launches(), "");
}

#[test]
fn an_instance_a_killed_iris_left_behind_is_ended_by_the_next_launch() {
    let w = world("kill9");
    w.mode("quiet");
    w.put(&w.document(r#", "ready_timeout": 60"#), 0o600);
    let mut child = w.command(&["verify", "desk", "/", "--json"]).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    let until = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while w.launches().is_empty() {
        assert!(std::time::Instant::now() < until, "the app was never launched");
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    std::thread::sleep(std::time::Duration::from_millis(1500));
    child.kill().unwrap();
    let _ = child.wait();
    assert!(!w.processes().is_empty(), "the control: a SIGKILLed iris leaves the detached daemon running");
    w.mode("exit");
    let out = w.iris(&["verify", "desk", "/", "--json"]);
    assert!(!out.status.success(), "{}", text(&out));
    w.assert_nothing_left();
}

#[test]
fn nothing_the_app_starts_in_a_one_shot_can_open_the_users_browser() {
    let w = world("open");
    w.mode("open");
    w.put(&w.document(""), 0o600);
    let (path, browser) = openers::fake_user(&w.root);
    let out = w.command(&["verify", "desk", "/", "--json"]).env("PATH", path).env("BROWSER", browser).output().unwrap();
    assert!(!out.status.success(), "{}", text(&out));
    openers::assert_all_blocked(&w.root, &w.root.join("app"));
    w.assert_nothing_left();
}
