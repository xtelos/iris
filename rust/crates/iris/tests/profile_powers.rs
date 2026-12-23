//! The three POWERS of a profile file (2026-12-18), through the real command lines: a format 2 file in `~/.config/iris/profiles/` may carry a `start` (so `iris serve` brings
//! its dev server up and `iris down` takes it down, as for a shipped profile), a remote `host` (so `iris profiles` lists it as remote and `iris serve` and `iris down` refuse
//! it by name, as for any remote profile, and a sandbox may be declared for it) and a `login` (so `iris profiles` says the profile signs in). A file that uses a power is judged by the
//! guard and refused WHOLE when it fails it, and `iris doctor` lists it with its powers and the guard's answer without writing or starting anything.
//!
//! Every name and host here is made up (`demo`, `remote-demo` on a `.test` host). Each test runs in a PRIVATE root (`HOME`, `TMPDIR`, the XDG
//! directories, `IRIS_STATE`, `IRIS_SESSIONS`) with a fake-free `PATH` (`python3` serves the dev server).
#![cfg(unix)]

use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn front() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_iris"))
}

/// A TCP port nothing listens on (asked of the kernel, so two tests never share one).
fn free_port() -> u16 {
    std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap().local_addr().unwrap().port()
}

fn port_is_free(port: u16) -> bool {
    std::net::TcpListener::bind(("127.0.0.1", port)).is_ok()
}

struct World {
    root: PathBuf,
}

fn world(tag: &str) -> World {
    let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
    let root = std::env::temp_dir().join(format!("iris-pow-{tag}-{}-{n:08x}", std::process::id()));
    for d in ["home", "tmp", "state"] {
        std::fs::create_dir_all(root.join(d)).unwrap();
    }
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(root.join("config/iris/profiles")).unwrap();
    World { root }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl World {
    fn profiles_dir(&self) -> PathBuf {
        self.root.join("config/iris/profiles")
    }

    fn put(&self, name: &str, body: &str) {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(self.profiles_dir().join(format!("{name}.json"))).unwrap();
        std::io::Write::write_all(&mut f, body.as_bytes()).unwrap();
    }

    /// Replace (or create) a profile file, owner-only, as an editor would.
    fn put_over(&self, name: &str, body: &str) {
        let at = self.profiles_dir().join(format!("{name}.json"));
        let _ = std::fs::remove_file(&at);
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(at).unwrap();
        std::io::Write::write_all(&mut f, body.as_bytes()).unwrap();
    }

    /// Make the profiles directory what the guard refuses (`group` writable) or what it accepts.
    fn guard(&self, passes: bool) {
        std::fs::set_permissions(self.profiles_dir(), std::fs::Permissions::from_mode(if passes { 0o700 } else { 0o770 })).unwrap();
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut c = Command::new(front());
        let at = |p: &str| self.root.join(p).to_string_lossy().into_owned();
        c.args(args)
            .env_clear()
            .env("HOME", at("home"))
            .env("TMPDIR", at("tmp"))
            .env("XDG_STATE_HOME", at("state"))
            .env("XDG_CONFIG_HOME", at("config"))
            .env("IRIS_STATE", at("state/servers.json"))
            .env("IRIS_SESSIONS", at("state/sessions.json"))
            .env("IRIS_CHROME", "/nonexistent")
            .env("PATH", "/usr/local/bin:/usr/bin:/bin")
            .current_dir(&self.root)
            .stdin(Stdio::null());
        c
    }

    /// Run the CLI to its end: `(exit code, stdout parsed as the JSON it printed)`.
    fn run(&self, args: &[&str]) -> (i32, iris_verdict::Value) {
        self.run_tweaked(args, |_| {})
    }

    /// [`World::run`] with the command changed first (an environment variable the private root does not set).
    fn run_tweaked(&self, args: &[&str], tweak: impl FnOnce(&mut Command)) -> (i32, iris_verdict::Value) {
        let mut command = self.command(args);
        tweak(&mut command);
        let out = command.output().expect("the front binary runs");
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let doc = iris_state::json::loads(text.as_bytes()).unwrap_or_else(|e| panic!("{args:?} printed no JSON ({e:?}): {text}\n{}", String::from_utf8_lossy(&out.stderr)));
        (out.status.code().unwrap_or(-1), doc)
    }
}

fn text(v: &iris_verdict::Value, key: &str) -> String {
    v.get(key).and_then(iris_verdict::Value::as_str).map(str::to_string).unwrap_or_else(|| panic!("no `{key}` in {v:?}"))
}

/// The row of `iris profiles --json` named `name`.
fn row(doc: &iris_verdict::Value, name: &str) -> iris_verdict::Value {
    let Some(iris_verdict::Value::List(rows)) = doc.get("profiles") else { panic!("no rows: {doc:?}") };
    rows.iter().find(|r| r.get("name").and_then(iris_verdict::Value::as_str) == Some(name)).cloned().unwrap_or_else(|| panic!("no row {name}: {doc:?}"))
}

/// A format 2 file whose `start` runs a one-file web server. The trailing `; :` keeps the shell in the tree as `npm run dev` does: a command the shell `exec`s over itself
/// changes the recorded process's executable, and a record whose identity moved is rightly not trusted by `iris down`.
fn start_file(port: u16) -> String {
    format!(r#"{{"format": 2, "name": "demo", "port": {port}, "routes": ["/"], "start": "python3 -m http.server {port} >/dev/null 2>&1; :"}}"#)
}

const REMOTE_FILE: &str = r#"{"format": 2, "name": "remote-demo", "port": 443, "routes": ["/app/"], "scheme": "https", "host": "remote-demo.example.test", "remote": true,
    "login": {"route": "/app/", "flow": "remote-demo-login.json", "cred": "remote-demo-dev"}}"#;

fn wait_until(what: &str, mut ok: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(15);
    while Instant::now() < end {
        if ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("{what}");
}

#[test]
fn iris_serve_starts_a_file_profiles_server_by_its_start_and_iris_down_takes_it_down() {
    let w = world("serve");
    let port = free_port();
    w.put("demo", &start_file(port));
    // `start` runs in the checkout of the profile's name, found at ~/demo, exactly as a shipped profile's does
    std::fs::create_dir_all(w.root.join("home/demo")).unwrap();
    let (code, started) = w.run(&["serve", "demo", "--json"]);
    assert_eq!((code, text(&started, "state").as_str()), (0, "started"), "{started:?}");
    assert_eq!(text(&started, "profile_source"), "local");
    assert!(!port_is_free(port), "the server the file's start brought up is listening on {port}");
    let (code, down) = w.run(&["down", "demo", "--json"]);
    assert_eq!(code, 0, "{down:?}");
    wait_until("the server iris started is gone", || port_is_free(port));
    let (_, again) = w.run(&["down", "demo", "--json"]);
    assert_eq!(text(&again, "state"), "not-recorded", "a second down finds nothing recorded");
}

#[test]
fn a_file_profile_without_a_start_is_not_started_as_a_shipped_profile_without_one_is_not() {
    let w = world("nostart");
    w.put("demo", &format!(r#"{{"format": 1, "name": "demo", "port": {}, "routes": ["/"]}}"#, free_port()));
    let (code, out) = w.run(&["serve", "demo", "--json"]);
    assert_eq!((code, text(&out, "state").as_str()), (1, "refused:not-ours"), "{out:?}");
}

#[test]
fn a_remote_file_profile_is_never_started_or_stopped_and_says_which_host_it_is() {
    let w = world("remote");
    w.put("remote-demo", REMOTE_FILE);
    for argv in [vec!["serve", "remote-demo", "--json"], vec!["down", "remote-demo", "--json"]] {
        let (code, out) = w.run(&argv);
        assert_eq!((code, text(&out, "state").as_str()), (1, "refused:remote"), "{argv:?}: {out:?}");
        assert!(text(&out, "reason").contains("remote-demo.example.test"), "{argv:?}: {out:?}");
    }
    // the same file with a `start` beside the host is refused whole, so it cannot even be asked
    w.put("remote-bad", r#"{"format": 2, "name": "remote-bad", "port": 443, "scheme": "https", "host": "remote-demo.example.test", "remote": true, "start": "npm run dev"}"#);
    let (code, out) = w.run(&["serve", "remote-bad", "--json"]);
    assert_eq!((code, text(&out, "state").as_str()), (1, "unknown-repo"), "{out:?}");
    assert!(text(&out, "reason").contains("a remote profile can never be started or stopped"), "{out:?}");
}

#[test]
fn iris_profiles_lists_a_file_profiles_start_remote_host_and_login_as_it_lists_a_shipped_one() {
    let w = world("listing");
    w.put("demo", &start_file(free_port()));
    w.put("remote-demo", REMOTE_FILE);
    let (code, doc) = w.run(&["profiles", "--json"]);
    assert_eq!(code, 0, "{doc:?}");
    let demo = row(&doc, "demo");
    assert_eq!(demo.get("starts_server"), Some(&iris_verdict::Value::Bool(true)));
    assert_eq!((demo.get("remote"), demo.get("login"), text(&demo, "scheme").as_str(), text(&demo, "host").as_str(), text(&demo, "kind").as_str()), (Some(&iris_verdict::Value::Bool(false)), Some(&iris_verdict::Value::Bool(false)), "http", "localhost", "local"));
    let remote = row(&doc, "remote-demo");
    assert_eq!(remote.get("remote"), Some(&iris_verdict::Value::Bool(true)));
    assert_eq!(remote.get("login"), Some(&iris_verdict::Value::Bool(true)));
    assert_eq!(remote.get("starts_server"), Some(&iris_verdict::Value::Bool(false)));
    assert_eq!((text(&remote, "scheme").as_str(), text(&remote, "host").as_str(), remote.get("port")), ("https", "remote-demo.example.test", Some(&iris_verdict::Value::Int(443))));
    assert_eq!(text(&remote, "landing"), "https://remote-demo.example.test:443/app/");
    // iris ships no row of its own: the listing holds the two files and nothing else
    let Some(iris_verdict::Value::List(rows)) = doc.get("profiles") else { panic!("{doc:?}") };
    assert_eq!(rows.len(), 2, "{doc:?}");
}

#[test]
fn a_file_that_fails_the_guard_is_refused_whole_by_every_door_and_named() {
    let w = world("guard");
    w.put("demo", &start_file(free_port()));
    w.put("remote-demo", REMOTE_FILE);
    w.put("plain", &format!(r#"{{"format": 1, "name": "plain", "port": {}, "routes": ["/"]}}"#, free_port()));
    std::fs::set_permissions(w.profiles_dir(), std::fs::Permissions::from_mode(0o770)).unwrap();
    let (_, doc) = w.run(&["profiles", "--json"]);
    let Some(iris_verdict::Value::List(rows)) = doc.get("profiles") else { panic!("{doc:?}") };
    let names: Vec<&str> = rows.iter().filter_map(|r| r.get("name").and_then(iris_verdict::Value::as_str)).collect();
    assert!(names.contains(&"plain") && !names.contains(&"demo") && !names.contains(&"remote-demo"), "never loaded with the power dropped: {names:?}");
    let (code, out) = w.run(&["profiles", "--repo", "remote-demo", "--json"]);
    assert_eq!((code, text(&out, "state").as_str()), (1, "unknown-repo"), "{out:?}");
    let why = text(&out, "reason");
    assert!(why.contains("remote-demo.json") && why.contains("the profiles directory") && why.contains("writable by group or others") && why.contains("The whole file is refused"), "{why}");
    let (code, out) = w.run(&["serve", "demo", "--json"]);
    assert_eq!((code, text(&out, "state").as_str()), (1, "unknown-repo"), "a server whose file was refused is never started: {out:?}");
    // doctor says the same, with the powers and the guard's answer
    let (_, doctor) = w.run(&["doctor", "--json"]);
    let profiles = doctor.get("profiles").expect("the profiles block");
    let Some(iris_verdict::Value::List(powers)) = profiles.get("powers") else { panic!("{profiles:?}") };
    assert_eq!(powers.len(), 2);
    for p in powers {
        assert_eq!(p.get("guard"), Some(&iris_verdict::Value::Str("refused".into())), "{p:?}");
    }
}

#[test]
fn a_symlinked_file_or_directory_cannot_carry_a_power() {
    let w = world("links");
    let outside = w.root.join("outside");
    std::fs::DirBuilder::new().mode(0o700).create(&outside).unwrap();
    std::fs::write(outside.join("remote-demo.json"), REMOTE_FILE).unwrap();
    std::fs::set_permissions(outside.join("remote-demo.json"), std::fs::Permissions::from_mode(0o600)).unwrap();
    std::os::unix::fs::symlink(outside.join("remote-demo.json"), w.profiles_dir().join("remote-demo.json")).unwrap();
    let (_, out) = w.run(&["profiles", "--repo", "remote-demo", "--json"]);
    assert!(text(&out, "reason").contains("is a symbolic link"), "{out:?}");
    // the directory itself a link: nothing in it may use a power
    let w = world("links2");
    let real = w.root.join("elsewhere");
    std::fs::DirBuilder::new().mode(0o700).create(&real).unwrap();
    std::fs::write(real.join("remote-demo.json"), REMOTE_FILE).unwrap();
    std::fs::set_permissions(real.join("remote-demo.json"), std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::remove_dir(w.profiles_dir()).unwrap();
    std::os::unix::fs::symlink(&real, w.profiles_dir()).unwrap();
    let (_, out) = w.run(&["profiles", "--repo", "remote-demo", "--json"]);
    assert!(text(&out, "reason").contains("symbolic link or lies behind one"), "{out:?}");
}

#[test]
fn a_format_1_file_with_a_power_key_keeps_the_refusal_it_always_had() {
    let w = world("format1");
    w.put("demo", &start_file(free_port()).replace("\"format\": 2", "\"format\": 1"));
    let (code, out) = w.run(&["profiles", "--repo", "demo", "--json"]);
    assert_eq!((code, text(&out, "state").as_str()), (1, "unknown-repo"), "{out:?}");
    assert!(text(&out, "reason").contains("start: it would be a program or a place iris runs or enters: a profile file is data"), "{out:?}");
}

/// Every path under `dir` with its modes and, for a FILE, its size and modification time: what a read-only verb must leave exactly as it found it. A directory's own
/// time is left out because `iris doctor` creates and removes its writability probe in the temporary directory, which moves that directory's time and leaves nothing.
fn snapshot(dir: &Path, into: &mut Vec<(PathBuf, u32, Option<(u64, std::time::SystemTime)>)>) {
    let mut entries: Vec<_> = std::fs::read_dir(dir).unwrap().flatten().collect();
    entries.sort_by_key(std::fs::DirEntry::path);
    for e in entries {
        let m = e.metadata().unwrap();
        into.push((e.path(), m.permissions().mode(), m.is_file().then(|| (m.len(), m.modified().unwrap()))));
        if m.is_dir() {
            snapshot(&e.path(), into);
        }
    }
}

#[test]
fn doctor_lists_each_file_with_its_powers_and_the_guard_and_writes_and_starts_nothing() {
    let w = world("doctor");
    let port = free_port();
    w.put("demo", &start_file(port));
    w.put("remote-demo", REMOTE_FILE);
    w.put("plain", &format!(r#"{{"format": 1, "name": "plain", "port": {}, "routes": ["/"]}}"#, free_port()));
    std::fs::create_dir_all(w.root.join("home/demo")).unwrap();
    let mut before = Vec::new();
    snapshot(&w.root, &mut before);
    let (_, doctor) = w.run(&["doctor", "--json"]);
    let mut after = Vec::new();
    snapshot(&w.root, &mut after);
    assert_eq!(before, after, "doctor wrote or created something");
    assert!(port_is_free(port), "doctor must not start a file's server");
    let profiles = doctor.get("profiles").expect("the profiles block");
    let Some(iris_verdict::Value::List(powers)) = profiles.get("powers") else { panic!("{profiles:?}") };
    let by = |n: &str| powers.iter().find(|p| p.get("name").and_then(iris_verdict::Value::as_str) == Some(n)).cloned().unwrap_or_else(|| panic!("no powers row for {n}: {powers:?}"));
    assert_eq!(by("demo").get("powers"), Some(&iris_verdict::Value::List(vec![iris_verdict::Value::Str("start".into())])));
    assert_eq!(by("remote-demo").get("powers"), Some(&iris_verdict::Value::List(vec![iris_verdict::Value::Str("host".into()), iris_verdict::Value::Str("login".into())])));
    for n in ["demo", "remote-demo"] {
        assert_eq!(by(n).get("guard"), Some(&iris_verdict::Value::Str("passed".into())), "{n}");
    }
    assert_eq!(by("remote-demo").get("remote"), Some(&iris_verdict::Value::Bool(true)));
    assert!(powers.iter().all(|p| p.get("name").and_then(iris_verdict::Value::as_str) != Some("plain")), "a file that uses no power is not listed here");
}

fn sandboxes_json(w: &World, base: &str, port: u16) {
    std::fs::write(w.root.join("ca.pem"), "x").unwrap();
    std::fs::write(
        w.root.join("config/iris/sandboxes.json"),
        format!(r#"{{"p5": {{"base": "{base}", "port": {port}, "spki": "{}", "ca_file": "{}"}}}}"#, "A".repeat(43) + "=", w.root.join("ca.pem").display()),
    )
    .unwrap();
}

#[test]
fn a_remote_file_profile_is_a_sandbox_base_and_a_local_one_is_refused_as_a_base() {
    let w = world("sandbox");
    w.put("demo", &start_file(free_port()));
    w.put("remote-demo", REMOTE_FILE);
    sandboxes_json(&w, "remote-demo", 18443);
    let (code, out) = w.run(&["profiles", "--repo", "remote-demo@p5", "--json"]);
    assert_eq!(code, 0, "{out:?}");
    let r = row(&out, "remote-demo@p5");
    assert_eq!((text(&r, "kind").as_str(), text(&r, "host").as_str(), text(&r, "scheme").as_str(), r.get("port"), r.get("login")), ("sandbox", "remote-demo.example.test", "https", Some(&iris_verdict::Value::Int(18443)), Some(&iris_verdict::Value::Bool(true))));
    assert_eq!(text(&r, "landing"), "https://remote-demo.example.test:18443/app/");
    let (_, all) = w.run(&["profiles", "--json"]);
    row(&all, "remote-demo@p5");
    // a LOCAL file is no base
    sandboxes_json(&w, "demo", 18443);
    let (code, out) = w.run(&["profiles", "--repo", "demo@p5", "--json"]);
    assert_eq!((code, text(&out, "state").as_str()), (1, "refused:sandbox"), "{out:?}");
    assert!(text(&out, "reason").contains("'demo' is local"), "{out:?}");
    // and a sandbox of a remote file is never started or stopped
    sandboxes_json(&w, "remote-demo", 18443);
    let (code, out) = w.run(&["serve", "remote-demo@p5", "--json"]);
    assert_eq!((code, text(&out, "state").as_str()), (1, "refused:remote"), "{out:?}");
}

/// The five verbs that build a URL from a sandbox copy's base (`sandbox_run::url_for`) must not need the base to be a SHIPPED row: a sandbox of a profile file used to
/// panic there (`expect("a resolved sandbox names a shipped base")`). With no browser each answers a refusal or an `unverified`, never a crash.
#[test]
fn a_sandbox_of_a_profile_file_is_a_target_for_observe_look_measure_session_and_baseline_and_never_a_panic() {
    let w = world("sbxverbs");
    w.put("remote-demo", REMOTE_FILE);
    sandboxes_json(&w, "remote-demo", 18443);
    let cases: Vec<Vec<&str>> = vec![
        vec!["observe", "--repo", "remote-demo@p5", "--route", "/app/", "--json"],
        vec!["look", "--repo", "remote-demo@p5", "--route", "/app/", "--json"],
        vec!["measure", "--repo", "remote-demo@p5", "--route", "/app/", "--selector", "h1", "--json"],
        vec!["session", "open", "--repo", "remote-demo@p5", "--route", "/app/", "--json"],
        vec!["baseline", "record", "x", "--repo", "remote-demo@p5", "--route", "/app/", "--json"],
    ];
    for argv in &cases {
        let out = w.command(argv).output().expect("the front binary runs");
        let (stdout, stderr) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        assert!(!stderr.contains("panicked"), "{argv:?} panicked: {stderr}");
        assert_eq!(out.status.code(), Some(1), "{argv:?}: {stdout} {stderr}");
        // the target it was about to look at is the file's host, scheme and the SANDBOX's port, never the real origin
        assert!(!stdout.contains("remote-demo.example.test:443"), "{argv:?}: {stdout}");
    }
}

#[test]
fn a_sandbox_of_a_profile_file_is_stamped_as_a_sandbox() {
    let w = world("sbxsource");
    w.put("remote-demo", REMOTE_FILE);
    sandboxes_json(&w, "remote-demo", 18443);
    let (_, out) = w.run(&["serve", "remote-demo@p5", "--json"]);
    assert_eq!(text(&out, "profile_source"), "sandbox", "{out:?}");
}

/// Ends the server a test started under `demo` however the test ends: the file made local again (and the guard satisfied), then `iris down demo`.
struct Reap<'a> {
    w: &'a World,
    port: u16,
}

impl Drop for Reap<'_> {
    fn drop(&mut self) {
        self.w.guard(true);
        self.w.put_over("demo", &start_file(self.port));
        let _ = self.w.command(&["down", "demo", "--json"]).output();
        wait_until("the server a test started is gone", || port_is_free(self.port));
    }
}

fn recorded_names(w: &World) -> Vec<String> {
    let text = std::fs::read_to_string(w.root.join("state/servers.json")).unwrap_or_default();
    match iris_state::json::loads(text.as_bytes()).ok().as_ref().and_then(|d| d.get("servers").cloned()) {
        Some(iris_verdict::Value::Dict(items)) => items.into_iter().map(|(k, _)| k).collect(),
        _ => Vec::new(),
    }
}

/// THE REMOVAL ROW'S GAP (2026-12-18): with no compiled-in list of remote names, a file the guard refused is no profile, so `iris down NAME` for it used to take the
/// unknown-name path. A refused file that SAYS it is remote is still a remote profile: `down` refuses it, plain and as a sandbox copy.
#[test]
fn down_refuses_the_name_of_a_guard_refused_remote_file_and_its_sandbox_form() {
    let w = world("downrefused");
    w.put("remote-demo", REMOTE_FILE);
    sandboxes_json(&w, "remote-demo", 18443);
    w.guard(false);
    for name in ["remote-demo", "remote-demo@p5"] {
        let (code, out) = w.run(&["down", name, "--json"]);
        assert_eq!((code, text(&out, "state").as_str()), (1, "refused:remote"), "{name}: {out:?}");
    }
    // and a sandbox of a guarded remote file that no `sandboxes.json` declares is still a copy of a remote app (the valid file is the base, the guard having passed)
    let w2 = world("downrefused-valid");
    w2.put("remote-demo", REMOTE_FILE);
    for name in ["remote-demo", "remote-demo@nowhere"] {
        let (code, out) = w2.run(&["down", name, "--json"]);
        assert_eq!((code, text(&out, "state").as_str()), (1, "refused:remote"), "{name}: {out:?}");
    }
    // a refused file that says nothing about a remote host is not one: its name is the unknown-name answer it always had
    w.put("plain", &format!(r#"{{"format": 2, "name": "plain", "port": {}, "routes": ["/"], "start": "true"}}"#, free_port()));
    let (_, out) = w.run(&["down", "plain", "--json"]);
    assert_eq!(text(&out, "state"), "not-recorded", "{out:?}");
}

/// A server iris started under a local file's name stays running when the file is rewritten as remote, and `down` must not signal it (a pid means nothing for a
/// remote profile) and must say it left a recorded server, never that "iris never started it". Both with a file the guard passes and one it refuses.
#[test]
fn down_never_signals_a_server_recorded_under_a_name_whose_file_became_remote() {
    for guard_passes in [true, false] {
        let w = world(if guard_passes { "convert-ok" } else { "convert-refused" });
        let port = free_port();
        w.put("demo", &start_file(port));
        std::fs::create_dir_all(w.root.join("home/demo")).unwrap();
        let _reap = Reap { w: &w, port };
        let (code, started) = w.run(&["serve", "demo", "--json"]);
        assert_eq!((code, text(&started, "state").as_str()), (0, "started"), "{started:?}");
        assert_eq!(recorded_names(&w), vec!["demo".to_string()]);
        w.put_over("demo", &REMOTE_FILE.replace("remote-demo.example.test", "demo.example.test").replace("remote-demo", "demo"));
        w.guard(guard_passes);
        let (code, out) = w.run(&["down", "demo", "--json"]);
        assert_eq!((code, text(&out, "state").as_str()), (1, "refused:remote"), "guard_passes={guard_passes}: {out:?}");
        let why = text(&out, "reason");
        assert!(why.contains("a record of a server it started") && why.contains("left running") && !why.contains("never started it"), "guard_passes={guard_passes}: {why}");
        assert!(!port_is_free(port), "the recorded server was signalled (guard_passes={guard_passes})");
        assert_eq!(recorded_names(&w), vec!["demo".to_string()], "the record is kept");
    }
}

/// THE SECOND GAP (review, 2026-12-19): a file converted to remote that still carries `start` FAILS TO PARSE ("a remote profile can never be started or stopped"), so it
/// is in no table of loaded or guard-judged files and its `"remote": true` used to be lost: `iris down` took the unknown-name path and signalled the server iris had
/// started. A refused file whose decoded document says it is remote is a remote profile whatever refused it: `down` leaves the recorded server and its record alone,
/// plain, as `iris_down` takes it (the same `servers::stop`) and as a sandbox copy.
#[test]
fn down_never_signals_a_server_recorded_under_a_name_whose_file_is_remote_but_fails_to_parse() {
    let w = world("convert-start-left-in");
    let port = free_port();
    w.put("demo", &start_file(port));
    std::fs::create_dir_all(w.root.join("home/demo")).unwrap();
    let _reap = Reap { w: &w, port };
    let (code, started) = w.run(&["serve", "demo", "--json"]);
    assert_eq!((code, text(&started, "state").as_str()), (0, "started"), "{started:?}");
    // the conversion with `start` forgotten: remote host, scheme and marker added, the `start` line still there
    let both = format!(r#"{{"format": 2, "name": "demo", "port": {port}, "routes": ["/"], "scheme": "https", "host": "demo.example.test", "remote": true, "start": "true"}}"#);
    w.put_over("demo", &both);
    let (_, listed) = w.run(&["doctor", "--json"]);
    assert!(format!("{listed:?}").contains("can never be started or stopped"), "the file is refused at parse, not by the guard: {listed:?}");
    sandboxes_json(&w, "demo", 18443);
    for name in ["demo", "demo@p5"] {
        let (code, out) = w.run(&["down", name, "--json"]);
        assert_eq!((code, text(&out, "state").as_str()), (1, "refused:remote"), "{name}: {out:?}");
        let why = text(&out, "reason");
        // the sandbox copy has no record of its own: it is refused as a remote app and the server under the base's name is not touched
        if name == "demo" {
            assert!(why.contains("a record of a server it started") && why.contains("left running") && !why.contains("never started it"), "{name}: {why}");
        }
        assert!(!port_is_free(port), "the recorded server was signalled ({name})");
        assert_eq!(recorded_names(&w), vec!["demo".to_string()], "the record is kept ({name})");
    }
    // any other parse refusal of a file that still says it is remote reads the same (a typo'd key here), and so does a marker that is not a plain `true`
    for broken in [
        format!(r#"{{"format": 2, "name": "demo", "port": {port}, "scheme": "https", "host": "demo.example.test", "remote": true, "colour": "red"}}"#),
        format!(r#"{{"format": 2, "name": "demo", "port": {port}, "scheme": "https", "host": "demo.example.test", "remote": "yes"}}"#),
        format!(r#"{{"format": 2, "name": "demo", "port": 0, "scheme": "https", "host": "demo.example.test", "remote": true}}"#),
    ] {
        w.put_over("demo", &broken);
        let (code, out) = w.run(&["down", "demo", "--json"]);
        assert_eq!((code, text(&out, "state").as_str()), (1, "refused:remote"), "{broken}: {out:?}");
        assert!(!port_is_free(port), "the recorded server was signalled: {broken}");
        assert_eq!(recorded_names(&w), vec!["demo".to_string()], "the record is kept: {broken}");
    }
}

/// A file that exists but gives no document to read a marker from (not JSON, not UTF-8, a mode the file-level check refuses) cannot say it is NOT remote. With a record
/// held, `down` does not guess: it leaves the server and the record and says the file could not be read (`refused:profile-invalid`, which names the file's trouble and
/// does not claim a remote host). With nothing recorded there is nothing to signal, so the answer is the one it always was. A readable file that says nothing about
/// being remote is local, and `down` takes the server down.
#[test]
fn down_does_not_guess_for_a_file_it_cannot_read_while_a_server_is_recorded_under_its_name() {
    let w = world("unreadable-file");
    let port = free_port();
    w.put("demo", &start_file(port));
    std::fs::create_dir_all(w.root.join("home/demo")).unwrap();
    let _reap = Reap { w: &w, port };
    let (code, started) = w.run(&["serve", "demo", "--json"]);
    assert_eq!((code, text(&started, "state").as_str()), (0, "started"), "{started:?}");
    let at = w.profiles_dir().join("demo.json");
    let remote_body = format!(r#"{{"format": 2, "name": "demo", "port": {port}, "scheme": "https", "host": "demo.example.test", "remote": true}}"#);
    let cases: Vec<(&str, Vec<u8>, u32)> = vec![
        ("not json", b"this is not json".to_vec(), 0o600),
        ("not utf-8", vec![0xff, 0xfe, 0x00], 0o600),
        ("a json array", b"[1, 2]".to_vec(), 0o600),
        ("a remote file the mode check refuses", remote_body.clone().into_bytes(), 0o664),
    ];
    for (what, body, mode) in cases {
        let _ = std::fs::remove_file(&at);
        std::fs::write(&at, &body).unwrap();
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(mode)).unwrap();
        let (code, out) = w.run(&["down", "demo", "--json"]);
        assert_eq!((code, text(&out, "state").as_str()), (1, "refused:profile-invalid"), "{what}: {out:?}");
        let why = text(&out, "reason");
        assert!(why.contains("could not be read") && why.contains("left running") && why.contains("record is kept"), "{what}: {why}");
        assert!(!port_is_free(port), "the recorded server was signalled ({what})");
        assert_eq!(recorded_names(&w), vec!["demo".to_string()], "the record is kept ({what})");
    }
    // nothing recorded under a name: an unreadable file of THAT name changes nothing, the answer is the unknown-name one (`ghost.json` is not JSON and no server is recorded
    // under `ghost`, so dropping the record condition of the refusal turns this red)
    let ghost = w.profiles_dir().join("ghost.json");
    std::fs::write(&ghost, b"this is not json").unwrap();
    std::fs::set_permissions(&ghost, std::fs::Permissions::from_mode(0o600)).unwrap();
    let (code, out) = w.run(&["down", "ghost", "--json"]);
    assert_eq!(text(&out, "state"), "not-recorded", "{out:?} (exit {code})");
    assert_eq!(recorded_names(&w), vec!["demo".to_string()], "the other record is untouched");
    std::fs::remove_file(&ghost).unwrap();
    let _ = std::fs::remove_file(&at);
    std::fs::write(&at, b"this is not json").unwrap();
    std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o600)).unwrap();
    // a readable file that is refused for another reason and does not say remote is local: its server is taken down
    w.put_over("demo", &format!(r#"{{"format": 2, "name": "demo", "port": {port}, "routes": ["/"], "start": "python3 -m http.server {port} >/dev/null 2>&1; :", "colour": "red"}}"#));
    let (code, out) = w.run(&["down", "demo", "--json"]);
    assert_eq!(code, 0, "{out:?}");
    wait_until("the server is gone", || port_is_free(port));
}

/// A profiles directory that cannot be listed has no rows at all, so no file can say whether its name is remote. With a record held `down` does not guess for any name: the
/// server stays up, the record is kept and the directory's trouble is named.
#[test]
fn down_does_not_guess_when_the_profiles_directory_cannot_be_listed() {
    let w = world("unlistable-dir");
    let port = free_port();
    w.put("demo", &start_file(port));
    std::fs::create_dir_all(w.root.join("home/demo")).unwrap();
    let _reap = Reap { w: &w, port };
    let (code, started) = w.run(&["serve", "demo", "--json"]);
    assert_eq!((code, text(&started, "state").as_str()), (0, "started"), "{started:?}");
    // owner may write and search the directory but not read it: `metadata` succeeds and `read_dir` fails
    std::fs::set_permissions(w.profiles_dir(), std::fs::Permissions::from_mode(0o300)).unwrap();
    if std::fs::read_dir(w.profiles_dir()).is_ok() {
        w.guard(true);
        eprintln!("this user can list a mode 0300 directory (root): nothing to test");
        return;
    }
    let (code, out) = w.run(&["down", "demo", "--json"]);
    let why = text(&out, "reason");
    let held = !port_is_free(port);
    let kept = recorded_names(&w);
    w.guard(true);
    assert_eq!((code, text(&out, "state").as_str()), (1, "refused:profile-invalid"), "{out:?}");
    assert!(why.contains("could not be listed") && why.contains("left running") && why.contains("record is kept"), "{why}");
    assert!(held, "the recorded server was signalled");
    assert_eq!(kept, vec!["demo".to_string()], "the record is kept");
    // listable again and still local: the server comes down
    let (code, out) = w.run(&["down", "demo", "--json"]);
    assert_eq!(code, 0, "{out:?}");
    wait_until("the server is gone", || port_is_free(port));
}

/// A file that sorts past the first 64 is never opened, so it cannot say it is not remote either: with a record held, `down` leaves the server and names the cap.
#[test]
fn down_does_not_guess_for_a_profile_file_past_the_64_file_cap() {
    let w = world("past-the-cap");
    let port = free_port();
    w.put("demo", &start_file(port));
    std::fs::create_dir_all(w.root.join("home/demo")).unwrap();
    let _reap = Reap { w: &w, port };
    let (code, started) = w.run(&["serve", "demo", "--json"]);
    assert_eq!((code, text(&started, "state").as_str()), (0, "started"), "{started:?}");
    for i in 0..64 {
        w.put(&format!("a{i:02}"), r#"{"format": 2}"#);
    }
    let (code, out) = w.run(&["down", "demo", "--json"]);
    assert_eq!((code, text(&out, "state").as_str()), (1, "refused:profile-invalid"), "{out:?}");
    let why = text(&out, "reason");
    assert!(why.contains("past the first 64") && why.contains("left running") && why.contains("record is kept"), "{why}");
    assert!(!port_is_free(port), "the recorded server was signalled");
    assert_eq!(recorded_names(&w), vec!["demo".to_string()], "the record is kept");
    // the same name inside the cap is read, and a readable local file is taken down
    for i in 0..64 {
        std::fs::remove_file(w.profiles_dir().join(format!("a{i:02}.json"))).unwrap();
    }
    let (code, out) = w.run(&["down", "demo", "--json"]);
    assert_eq!(code, 0, "{out:?}");
    wait_until("the server is gone", || port_is_free(port));
}

// The profile table is READ for a name or it is not, and a table iris could not read is not an empty one. These cases are not a file that refused (the rest of this
// file): there is no table to ask at all. (The configuration directory that cannot be named is the third: `iris down` and `iris_down` refuse it before they get here, `route::config_guard`,
// so `iris-ritual/tests/servers_records.rs` holds that case at `servers::stop`, the function the guard stands in front of.) With a server recorded under a name, `down` takes the conservative answer for each (`refused:profile-invalid`, nothing signalled, the
// record kept, the reason naming what could not be read), because a remote file iris never saw would be a pid of another host's app.

/// (1) A directory of more profile files than iris lists stops listing, and a name that sorts into the part never seen has no row. Here no file of the recorded name is left and
/// 4100 others are (a name with no row on a cut listing is the case that signalled).
#[test]
fn down_does_not_guess_for_a_name_when_the_profiles_listing_stopped_at_its_cap() {
    let w = world("listing-cut");
    let port = free_port();
    w.put("demo", &start_file(port));
    std::fs::create_dir_all(w.root.join("home/demo")).unwrap();
    let _reap = Reap { w: &w, port };
    let (code, started) = w.run(&["serve", "demo", "--json"]);
    assert_eq!((code, text(&started, "state").as_str()), (0, "started"), "{started:?}");
    std::fs::remove_file(w.profiles_dir().join("demo.json")).unwrap();
    let cap = iris_session::localprofiles::MAX_LISTED;
    for i in 0..cap + 4 {
        std::fs::File::create(w.profiles_dir().join(format!("f{i:05}.json"))).unwrap();
    }
    let (code, out) = w.run(&["down", "demo", "--json"]);
    let why = text(&out, "reason");
    let held = !port_is_free(port);
    let kept = recorded_names(&w);
    assert_eq!((code, text(&out, "state").as_str()), (1, "refused:profile-invalid"), "{out:?}");
    assert!(why.contains(&format!("more than {cap} profile files")) && why.contains("left running") && why.contains("record is kept"), "{why}");
    assert!(held, "the recorded server was signalled");
    assert_eq!(kept, vec!["demo".to_string()], "the record is kept");
    // the sandbox form of the name is the same question
    let (_, out) = w.run(&["down", "demo@p5", "--json"]);
    assert_eq!(text(&out, "state"), "not-recorded", "nothing is recorded under the sandbox name, so the old answer stays: {out:?}");
    // nothing recorded under a name: the old answer
    let (_, out) = w.run(&["down", "ghost", "--json"]);
    assert_eq!(text(&out, "state"), "not-recorded", "{out:?}");
    // listed whole again, and the file says local: the server comes down
    for i in 0..cap + 4 {
        std::fs::remove_file(w.profiles_dir().join(format!("f{i:05}.json"))).unwrap();
    }
    w.put("demo", &start_file(port));
    let (code, out) = w.run(&["down", "demo", "--json"]);
    assert_eq!(code, 0, "{out:?}");
    wait_until("the server is gone", || port_is_free(port));
}

/// (2) A profiles directory that is a link to nowhere reads as absent to a path check, and absent means "no profiles". It is something iris cannot read, so it is refused like an
/// unlistable directory; a directory that is really not there stays "no table", the old behaviour.
#[test]
fn down_does_not_guess_when_the_profiles_directory_is_a_dangling_link_and_a_missing_one_stays_absent() {
    let w = world("dangling-dir");
    let port = free_port();
    w.put("demo", &start_file(port));
    std::fs::create_dir_all(w.root.join("home/demo")).unwrap();
    let _reap = Reap { w: &w, port };
    let (code, started) = w.run(&["serve", "demo", "--json"]);
    assert_eq!((code, text(&started, "state").as_str()), (0, "started"), "{started:?}");
    let real = w.root.join("config/iris/profiles-real");
    std::fs::rename(w.profiles_dir(), &real).unwrap();
    std::os::unix::fs::symlink(w.root.join("config/iris/nowhere"), w.profiles_dir()).unwrap();
    let (code, out) = w.run(&["down", "demo", "--json"]);
    let (_, ghost) = w.run(&["down", "ghost", "--json"]);
    let held = !port_is_free(port);
    let kept = recorded_names(&w);
    // put the directory back before anything is asserted: the cleanup of this test needs it
    std::fs::remove_file(w.profiles_dir()).unwrap();
    std::fs::rename(&real, w.profiles_dir()).unwrap();
    let why = text(&out, "reason");
    assert_eq!((code, text(&out, "state").as_str()), (1, "refused:profile-invalid"), "{out:?}");
    assert!(why.contains("link") && why.contains("points nowhere") && why.contains("left running") && why.contains("record is kept"), "{why}");
    assert!(held, "the recorded server was signalled");
    assert_eq!(kept, vec!["demo".to_string()], "the record is kept");
    assert_eq!(text(&ghost, "state"), "not-recorded", "nothing recorded under the name: the old answer, {ghost:?}");
    // no path and no link: no profiles, the old behaviour, and a server this box started under a name no file claims is taken down
    std::fs::rename(w.profiles_dir(), &real).unwrap();
    let (code, out) = w.run(&["down", "demo", "--json"]);
    std::fs::rename(&real, w.profiles_dir()).unwrap();
    assert_eq!(code, 0, "{out:?}");
    wait_until("the server is gone", || port_is_free(port));
}
