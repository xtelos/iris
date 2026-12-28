//! `iris verify` around a dev server it starts itself (P8-32), end to end through the real command line, against the frozen Python's own.
//!
//! A profile that says how to start (iris ships none, so this is a format 2 profile FILE, `demo-serve`: `npx vite --port <port> --strictPort`) is started by `verify` when
//! nothing listens on its port, and torn down when the run ends, whatever the verdict. A fake `npx` first on `PATH` runs a small HTTP app on the
//! profile's port that appends each request line to a log, so the test can say the capture was judged against the server `verify` started. Three scenarios, each
//! run by the Rust front and by `bin/iris` in a private root (`HOME`, `TMPDIR`, the XDG directories, `IRIS_STATE`, `IRIS_SESSIONS`), and compared:
//!
//! * a server that is not up is started once, the page is judged, the server is stopped and nothing is recorded or left on the port;
//! * a server that is already up is left alone (not started, not stopped);
//! * a server whose forked child keeps the listening socket and leaves the recorded group with `setsid` is answering (its parent is in the group) and is
//!   stopped by a signal to the group, which the child survives: the port stays held by a process nobody recorded, so the verdict is `leaked-server`, the
//!   capture's own verdict is kept in `judged`, and the answer is the Python's (`verify`'s stop reports the survivor, and only `down` collects it).
//!
//! The frozen Python's side of every comparison is RECORDED (`tests/data/frozen/verify_server_native.json`, the `iris/` tree `c1b1bc7e`, not `f22224b` (`frozen_said::PROVENANCE`), read through `frozen_said`): no Python runs here, and a recording
//! that is missing or a call it does not hold fails the test.
//!
//! The browser is the pinned `chrome-headless-shell` (`IRIS_CHROME`, else the Playwright cache): a box without one FAILS, it never skips. The profile's port is one the kernel
//! handed out a moment before (asked for at each test; the binary is in the nextest `ports` group).
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use iris_verdict::Value;

mod frozen_said;

static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn front() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_iris"))
}

fn chrome() -> PathBuf {
    if let Some(over) = std::env::var_os("IRIS_CHROME").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(over);
        assert!(p.exists(), "IRIS_CHROME names {} and nothing is there: a browser test never falls back to another binary", p.display());
        return p;
    }
    let home = std::env::var_os("HOME").map(PathBuf::from).expect("HOME is not set");
    let cache = home.join(".cache/ms-playwright");
    let mut hits: Vec<PathBuf> = std::fs::read_dir(&cache)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("chromium_headless_shell-")))
        .map(|p| p.join("chrome-headless-shell-linux64/chrome-headless-shell"))
        .filter(|p| p.exists())
        .collect();
    hits.sort();
    hits.pop().unwrap_or_else(|| panic!("no chrome-headless-shell under {}: install the pinned build (or set IRIS_CHROME); this test never skips", cache.display()))
}

fn port_is_free(port: u16) -> bool {
    std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() && std::net::TcpListener::bind(("0.0.0.0", port)).is_ok()
}

/// The fake dev server: serves one small page on the port in `$1`, appends each request line to `hits.log` beside it, and writes its pid to `app.pid`.
const APP: &str = r#"import http.server, os, signal, sys, time
here = os.path.dirname(os.path.abspath(__file__))
modes = sys.argv[2:]
open(os.path.join(here, "app.pid"), "a").write(str(os.getpid()) + " " + open("/proc/self/stat").read().rsplit(")", 1)[1].split()[19] + "\n")
PAGE = b"<!doctype html><meta charset=utf-8><title>app</title><h1>Dashboard</h1><p>Real content that renders every time.</p>"
# a page that never settles (its layout changes every 50 ms) and says, with a request of its own, that the BROWSER is running it
BUSY = b"<!doctype html><meta charset=utf-8><title>app</title><h1>Dashboard</h1><div id=a></div><script>fetch('/beacon');let n=0;setInterval(()=>{n++;var a=document.getElementById('a');a.style.height=(n%400)+'px';a.textContent='tick '+n;},50)</script>"
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        open(os.path.join(here, "hits.log"), "a").write(self.requestline + "\n")
        page = BUSY if "busy" in modes else PAGE
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(page)))
        self.end_headers()
        self.wfile.write(page)
    def log_message(self, *a):
        pass
server = http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H)
if "stubborn" in modes:
    # a server that ignores SIGTERM and says it was asked: a stop has to wait out its grace and escalate
    def note(signum, frame):
        open(os.path.join(here, "term.log"), "a").write("term\n")
    signal.signal(signal.SIGTERM, note)
if "leak" in modes:
    # a child that inherits the listening socket and leaves the process group: the server's own signal never reaches it
    if os.fork() == 0:
        os.setsid()
        open(os.path.join(here, "app.pid"), "a").write(str(os.getpid()) + " " + open("/proc/self/stat").read().rsplit(")", 1)[1].split()[19] + "\n")
        time.sleep(600)
        os._exit(0)
server.serve_forever()
"#;

struct World {
    root: PathBuf,
    repo: &'static str,
    port: u16,
}

fn world(tag: &str, runner: &str) -> World {
    let repo = "demo-serve";
    let port = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap().local_addr().unwrap().port();
    let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
    let root = std::env::temp_dir().join(format!("iris-vs-{tag}-{}-{n:08x}", std::process::id()));
    for d in ["home", "tmp", "bin", "state", "config"] {
        std::fs::create_dir_all(root.join(d)).unwrap();
    }
    std::fs::create_dir_all(root.join("home").join(repo)).unwrap();
    std::fs::write(root.join("bin/app.py"), APP).unwrap();
    let script = |name: &str, body: &str| {
        let p = root.join("bin").join(name);
        std::fs::write(&p, body).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    };
    let app = root.join("bin/app.py").display().to_string();
    let extra = match runner {
        "plain" => "",
        // the server forks a child that keeps the listening socket and leaves the group
        "leak" => " leak",
        // the page never settles and fetches `/beacon` once the BROWSER runs it
        "busy" => " busy",
        // the server ignores SIGTERM, so a stop waits out the grace
        "stubborn" => " stubborn",
        other => panic!("unknown runner {other}"),
    };
    // the profile file (owner-only directory and file, which a format 2 `start` needs from the guard)
    std::fs::create_dir_all(root.join("config/iris/profiles")).unwrap();
    std::fs::set_permissions(root.join("config/iris/profiles"), std::fs::Permissions::from_mode(0o700)).unwrap();
    let file = root.join("config/iris/profiles").join(format!("{repo}.json"));
    std::fs::write(&file, format!("{{\"format\": 2, \"name\": \"{repo}\", \"port\": {port}, \"routes\": [\"/\"], \"start\": \"npx vite --port {port} --strictPort\"}}")).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    script("npx", &format!("#!/bin/sh\nexec python3 {app} \"$3\"{extra}\n"));
    World { root, repo, port }
}

impl Drop for World {
    fn drop(&mut self) {
        // the fake app records its own pid AND start time; one that is still that process (the pair, read through a pin) is ended, nothing else. No process
        // is found by its name or command line (the census forbids it, and a stranger with the same line would be ended).
        for (pid, start) in self.app_procs() {
            if let Ok(p) = iris_proc::pin::pin(pid) {
                if p.snapshot().is_some_and(|s| s.starttime == start) {
                    let _ = p.signal(iris_proc::sys::Sig::Kill, None);
                }
            }
        }
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl World {
    fn command(&self, program: &Path, args: &[&str]) -> Command {
        let mut c = Command::new(program);
        let at = |p: &str| self.root.join(p).to_string_lossy().into_owned();
        c.args(args)
            .env_clear()
            .env("HOME", at("home"))
            .env("TMPDIR", at("tmp"))
            .env("XDG_STATE_HOME", at("state"))
            .env("XDG_CONFIG_HOME", at("config"))
            .env("IRIS_STATE", at("state/servers.json"))
            .env("IRIS_SESSIONS", at("state/sessions.json"))
            .env("IRIS_CHROME", chrome())
            .env("IRIS_BROWSER_SLOTS", "2")
            .env("PATH", format!("{}:/usr/local/bin:/usr/bin:/bin", at("bin")))
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .current_dir(&self.root)
            .stdin(Stdio::null());
        c
    }

    /// `iris verify <repo> / --json` by the Rust front or the frozen Python: the parsed answer, the exit code and stderr.
    fn verify(&self, rust: bool) -> (Value, i32, String) {
        self.verify_with(rust, &[])
    }

    /// The same with more flags (`--widths 390,768,1280`, `--device nokia`).
    fn verify_with(&self, _rust: bool, extra: &[&str]) -> (Value, i32, String) {
        let program = front();
        let mut argv = vec!["verify", self.repo, "/", "--json"];
        argv.extend_from_slice(extra);
        let out = self.command(&program, &argv).output().expect("run iris verify");
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let value = iris_state::json::loads(text.as_bytes()).unwrap_or_else(|e| panic!("verify did not answer JSON ({e:?}): {text:?} {}", String::from_utf8_lossy(&out.stderr)));
        (value, out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stderr).into_owned())
    }

    fn port_held(&self) -> bool {
        !port_is_free(self.port)
    }

    fn wait_port_free(&self) -> bool {
        let end = Instant::now() + Duration::from_secs(10);
        while Instant::now() < end {
            if !self.port_held() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        false
    }

    /// The `(pid, start time)` of every process the fake app wrote about itself.
    fn app_procs(&self) -> Vec<(u32, u64)> {
        std::fs::read_to_string(self.root.join("bin/app.pid"))
            .unwrap_or_default()
            .lines()
            .filter_map(|l| {
                let mut words = l.split_whitespace();
                Some((words.next()?.parse().ok()?, words.next()?.parse().ok()?))
            })
            .collect()
    }

    fn app_pids(&self) -> Vec<u32> {
        self.app_procs().into_iter().map(|(p, _)| p).collect()
    }

    fn hits(&self) -> Vec<String> {
        std::fs::read_to_string(self.root.join("bin/hits.log")).unwrap_or_default().lines().map(str::to_string).collect()
    }

    fn recorded(&self) -> bool {
        std::fs::read_to_string(self.root.join("state/servers.json")).unwrap_or_default().contains(self.repo)
    }
}

fn s<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str)
}

/// What an answer says that must not differ between the two implementations (a session id, a pid, a path and a time are each this run's own).
fn essence(v: &Value) -> Vec<(&'static str, Option<String>)> {
    ["verdict", "arm", "profile_source", "server_teardown", "judged"].into_iter().map(|k| (k, v.get(k).map(|x| iris_script::pyrepr::str_of(x)))).collect()
}

#[test]
fn a_server_that_is_not_up_is_started_once_judged_and_stopped_in_both_implementations() {
    let _every = frozen_said::every("verify_server_native");
    let _guard = LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut answers = Vec::new();
    for rust in [true] {
        let w = world(if rust { "up-r" } else { "up-p" }, "plain");
        assert!(!w.port_held());
        let (res, code, err) = w.verify(rust);
        assert!(w.wait_port_free(), "rust={rust}: the server verify started still holds port {} after the run", w.port);
        let pids = w.app_pids();
        assert_eq!(pids.len(), 1, "rust={rust}: the fake server was started once: {pids:?} ({err})");
        assert!(w.hits().iter().any(|l| l.starts_with("GET /")), "rust={rust}: the page was fetched from the server verify started: {:?}", w.hits());
        assert!(!Path::new(&format!("/proc/{}", pids[0])).exists(), "rust={rust}: the server's process {} is gone", pids[0]);
        assert!(!w.recorded(), "rust={rust}: a stopped server is still recorded");
        assert_eq!(s(&res, "profile_source"), Some("local"), "rust={rust}: {res:?}");
        assert!(res.get("server_teardown").is_none(), "rust={rust}: a clean teardown adds no key: {res:?}");
        assert_eq!(s(&res, "verdict"), Some("pass"), "rust={rust}: a rendered page judged against a started server passes: {res:?} {err}");
        assert_eq!(code, 0, "rust={rust}");
        answers.push(essence(&res));
    }
    assert_eq!(format!("{:?}", answers[0]), frozen_said::text("verify_server_native"), "the Rust outcome is the frozen Python's (recorded): {answers:?}");
}

#[test]
fn a_verify_whose_server_teardown_could_not_check_the_port_keeps_the_capture_verdict_and_says_unchecked() {
    // The owner's ruling (2026-12-18). The frozen Python read a stop it could not check as a clean one and says nothing, so there is no recording to hold this against: the controls are
    // the test above (a port that WAS read adds no key) and the leak test below (a real leak still outranks the verdict).
    frozen_said::some("a verify whose teardown could not read the port has no frozen answer: the Python read an lsof it could not run as an empty port");
    let _guard = LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let w = world("unchecked", "plain");
    // an `lsof` that ends with a status that is neither "listed" (0) nor "found none" (1): the look could not be made
    let at = w.root.join("bin/lsof");
    std::fs::write(&at, "#!/bin/sh\nexit 2\n").unwrap();
    std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(!w.port_held());
    let (res, code, err) = w.verify(true);
    assert!(w.wait_port_free(), "the server verify started still holds port {} after the run", w.port);
    assert!(!w.recorded(), "a stopped server is still recorded");
    assert_eq!(s(&res, "server_teardown"), Some("unchecked"), "the teardown could not read the port and the answer did not say so: {res:?} {err}");
    assert!(s(&res, "server_teardown_reason").is_some_and(|r| r.contains("could not check the port") && r.contains("port-check-unavailable")), "{res:?}");
    assert_eq!(s(&res, "verdict"), Some("pass"), "the capture's own verdict moved: {res:?} {err}");
    assert!(s(&res, "judged").is_none(), "`judged` belongs to an outranked verdict: {res:?}");
    assert_eq!(code, 0, "an unchecked teardown is not a failed verify: {res:?}");
}

#[test]
fn a_server_that_was_already_up_is_left_alone_in_both_implementations() {
    let _every = frozen_said::every("verify_server_native");
    let _guard = LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut answers = Vec::new();
    for rust in [true] {
        let w = world(if rust { "al-r" } else { "al-p" }, "plain");
        // a server a human raised: the same fake app on the profile's own port, started by the test and recorded nowhere
        let said = w.root.join("human.err");
        let err_file = std::fs::File::create(&said).unwrap();
        let mut human = Command::new("python3").arg(w.root.join("bin/app.py")).arg(w.port.to_string()).stdin(Stdio::null()).stdout(Stdio::null()).stderr(err_file).spawn().expect("python3");
        // it is up when it takes a connection. Not a bind check: binding the port to look at it can take it from the server that is about to bind. A server that never
        // comes up is this test's own failure and is said here, or `verify` starts one of its own and the failure reads as a second server.
        let end = Instant::now() + Duration::from_secs(30);
        let up = loop {
            if std::net::TcpStream::connect(("127.0.0.1", w.port)).is_ok() {
                break true;
            }
            if human.try_wait().expect("wait").is_some() || Instant::now() >= end {
                break false;
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        if !up {
            let _ = human.kill();
            let _ = human.wait();
            panic!("rust={rust}: the server a human raised never listened on {}: {}", w.port, std::fs::read_to_string(&said).unwrap_or_default());
        }
        let before = w.app_pids();
        let (res, code, err) = w.verify(rust);
        let alive = human.try_wait().expect("wait").is_none();
        let after = w.app_pids();
        let held = w.port_held();
        let _ = human.kill();
        let _ = human.wait();
        assert_eq!(before, after, "rust={rust}: verify started a second server beside the one that was up: {after:?}");
        assert!(alive && held, "rust={rust}: verify ended a server it did not start");
        assert!(!w.recorded(), "rust={rust}: verify recorded a server it did not start");
        assert_eq!(s(&res, "verdict"), Some("pass"), "rust={rust}: {res:?} {err}");
        assert_eq!(code, 0);
        answers.push(essence(&res));
    }
    assert_eq!(format!("{:?}", answers[0]), frozen_said::text("verify_server_native"), "the Rust outcome is the frozen Python's (recorded): {answers:?}");
}

#[test]
fn a_child_that_left_the_recorded_group_with_the_socket_is_a_leaked_server_that_outranks_the_verdict_in_both_implementations() {
    let _every = frozen_said::every("verify_server_native");
    let _guard = LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut answers = Vec::new();
    for rust in [true] {
        let w = world(if rust { "lk-r" } else { "lk-p" }, "leak");
        let (res, code, err) = w.verify(rust);
        let still_held = w.port_held();
        let pids = w.app_pids();
        assert_eq!(pids.len(), 2, "rust={rust}: the server and the child it forked: {pids:?} ({err})");
        // the child is alive because `verify`'s stop signals the recorded group and the child is in another one: the verdict says so and never passes
        assert!(still_held, "rust={rust}: the escaped child should still hold the port (verify's stop does not sweep): {res:?}");
        assert_eq!(s(&res, "verdict"), Some("leaked-server"), "rust={rust}: {res:?}");
        assert_eq!(s(&res, "server_teardown"), Some("leaked-server"), "rust={rust}: {res:?}");
        assert_eq!(s(&res, "judged"), Some("pass"), "rust={rust}: the capture's own verdict is kept beside the leak: {res:?}");
        assert!(s(&res, "reason").is_some_and(|r| r.contains("could not account for it afterwards")), "rust={rust}: {res:?}");
        assert_ne!(code, 0, "rust={rust}: a leaked server is never an exit 0");
        answers.push(essence(&res));
        // the world's Drop ends the child by its recorded pid
    }
    assert_eq!(format!("{:?}", answers[0]), frozen_said::text("verify_server_native"), "the Rust outcome is the frozen Python's (recorded): {answers:?}");
}

// ---------------------------------------------------------------------------------------------------------------------
// the operator's interrupt (P8-32 round 2, review 1)
// ---------------------------------------------------------------------------------------------------------------------

/// How a finished process ended: `(killed by a signal, exit code)`.
fn ended(status: std::process::ExitStatus) -> (Option<i32>, Option<i32>) {
    use std::os::unix::process::ExitStatusExt;
    (status.signal(), status.code())
}

impl World {
    /// `iris verify <repo> / --json --settle 20` as a child this test can signal, with its output going to files (a pipe nobody reads could block it).
    fn spawn_verify(&self, rust: bool, settle: &str) -> std::process::Child {
        self.spawn_verify_with(rust, settle, &[])
    }

    fn spawn_verify_with(&self, _rust: bool, settle: &str, extra: &[&str]) -> std::process::Child {
        let program = front();
        let out = std::fs::File::create(self.root.join("verify.out")).unwrap();
        let err = std::fs::File::create(self.root.join("verify.err")).unwrap();
        let mut argv = vec!["verify", self.repo, "/", "--json", "--settle", settle];
        argv.extend_from_slice(extra);
        self.command(&program, &argv).stdout(out).stderr(err).spawn().expect("spawn iris verify")
    }

    /// How many times the BROWSER has run the busy page (each load fetches `/beacon` once).
    fn beacons(&self) -> usize {
        self.hits().iter().filter(|l| l.starts_with("GET /beacon")).count()
    }

    /// Wait until the browser has run the busy page `n` times, or fail.
    fn wait_beacons(&self, n: usize, secs: u64) {
        let end = Instant::now() + Duration::from_secs(secs);
        while Instant::now() < end {
            if self.beacons() >= n {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("the busy page ran {} time(s), not {n}: {:?}", self.beacons(), self.hits());
    }

    /// Wait for a request line the app logged (`GET /beacon`: the BROWSER is running the page), or fail.
    fn wait_hit(&self, prefix: &str, secs: u64) {
        let end = Instant::now() + Duration::from_secs(secs);
        while Instant::now() < end {
            if self.hits().iter().any(|l| l.starts_with(prefix)) {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("the app never logged {prefix}: {:?}", self.hits());
    }

    /// Wait for a file beside the app to exist.
    fn wait_file(&self, name: &str, secs: u64) {
        let end = Instant::now() + Duration::from_secs(secs);
        while Instant::now() < end {
            if self.root.join("bin").join(name).exists() {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("{name} never appeared");
    }

    /// The iris profile directories left in this world's `TMPDIR` (a run that cleans up leaves none).
    fn profile_dirs(&self) -> Vec<String> {
        let tmp = self.root.join("tmp");
        std::fs::read_dir(&tmp).into_iter().flatten().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with("iris-")).collect()
    }

    /// Every process below `pid` by PARENT LINK, as `(pid, start time)`: what iris had started when this was read (the browser, its helpers, a dev server).
    /// No process is found by a name or a command line.
    fn tree_of(pid: u32) -> Vec<(u32, u64)> {
        iris_proc::snapshot::descendants_of(pid).into_iter().map(|d| (d.pid, d.starttime)).collect()
    }

    /// Which of these `(pid, start time)` pairs are still running processes (a number reused since is another start time, so not it).
    fn running_of(procs: &[(u32, u64)]) -> Vec<u32> {
        procs.iter().filter(|(p, st)| iris_proc::snapshot::read(*p).is_some_and(|s| s.starttime == *st && s.is_running())).map(|(p, _)| *p).collect()
    }

    fn wait_gone(procs: &[(u32, u64)], secs: u64) -> Vec<u32> {
        let end = Instant::now() + Duration::from_secs(secs);
        let mut left = Self::running_of(procs);
        while !left.is_empty() && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(100));
            left = Self::running_of(procs);
        }
        left
    }

    fn wait_pids_gone(&self, secs: u64) -> Vec<u32> {
        Self::wait_gone(&self.app_procs(), secs)
    }
}

fn send(child: &std::process::Child, sig: &str) {
    let st = Command::new("kill").args([&format!("-{sig}"), &child.id().to_string()]).status().expect("kill");
    assert!(st.success());
}

#[test]
fn an_interrupt_during_the_capture_ends_the_server_the_browser_and_the_profile_directory_in_both_implementations() {
    let _every = frozen_said::every("verify_server_native");
    // The frozen `cmd_verify` stops the server in a `finally`, and `_run_browser`'s `finally` closes the browser and removes its profile directory, so a
    // ctrl-C in the middle of a capture leaves nothing and the process ends by the signal. The Rust had no `finally`: the default disposition ended iris, the
    // browser died with it, and the server (its own session, detached) and its record stayed, so every later verify judged against that orphan.
    let _guard = LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut outcomes = Vec::new();
    for rust in [true] {
        let w = world(if rust { "intr-r" } else { "intr-p" }, "busy");
        let mut verify = w.spawn_verify(rust, "20");
        w.wait_hit("GET /beacon", 30);
        std::thread::sleep(Duration::from_millis(1500));
        // everything this run has started so far (the browser and its helpers, the server and the processes below it), by parent link
        let started = World::tree_of(verify.id());
        assert!(started.len() >= 2, "rust={rust}: the run has started nothing to end? {started:?}");
        send(&verify, "INT");
        let status = verify.wait().expect("verify ends");
        let alive = w.wait_pids_gone(15);
        let freed = w.wait_port_free();
        let browsers = World::wait_gone(&started, 10);
        let profiles = w.profile_dirs();
        let recorded = w.recorded();
        assert!(alive.is_empty() && freed, "rust={rust}: the server verify started is still running after the interrupt: {alive:?} port held={}", !freed);
        assert!(!recorded, "rust={rust}: the interrupt left the server's record behind");
        assert!(browsers.is_empty(), "rust={rust}: a process this run started is still running (the browser, its helpers or the server): {browsers:?}");
        assert!(profiles.is_empty(), "rust={rust}: the browser's profile directory was left behind: {profiles:?}");
        outcomes.push(ended(status));
    }
    assert_eq!(format!("{:?}", outcomes[0]), frozen_said::text("verify_server_native"), "the Rust outcome is the frozen Python's (recorded): {outcomes:?}");
    assert_eq!(outcomes[0].0, Some(2), "both are ended by the interrupt itself: {outcomes:?}");
}

#[test]
fn an_interrupt_while_the_stop_is_running_still_ends_the_server_and_forgets_it_and_ends_by_the_signal() {
    let _every = frozen_said::every("verify_server_native");
    // The server ignores SIGTERM, so the stop the verify makes after its capture waits out the grace and escalates. The operator's interrupt lands in that
    // wait. The Rust finishes the stop (the interrupt's job is the same stop) and then ends by the signal. The frozen Python's own `KeyboardInterrupt` lands
    // INSIDE `servers.stop` and aborts it: its server (which ignored the one SIGTERM it was sent) and its record stay. The Python is the oracle for how the
    // process ends, and not for what it leaves.
    let _guard = LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut outcomes = Vec::new();
    for rust in [true] {
        let w = world(if rust { "intrs-r" } else { "intrs-p" }, "stubborn");
        let mut verify = w.spawn_verify(rust, "0");
        // the capture is done and the stop has begun when the server has been asked to end once
        w.wait_file("term.log", 40);
        std::thread::sleep(Duration::from_millis(300));
        let started = Instant::now();
        send(&verify, "INT");
        let status = verify.wait().expect("verify ends");
        let after_signal = started.elapsed();
        let alive = w.wait_pids_gone(15);
        let freed = w.wait_port_free();
        let recorded = w.recorded();
        if rust {
            assert!(alive.is_empty() && freed, "rust: the server is still running after the interrupt that landed in the stop: {alive:?} (after {after_signal:?})");
            assert!(!recorded, "rust: the record of the stopped server is still there");
            assert!(after_signal < Duration::from_secs(20), "rust: {after_signal:?}");
            assert!(w.profile_dirs().is_empty(), "rust: a profile directory was left");
        }
        outcomes.push(ended(status));
    }
    assert_eq!(format!("{:?}", outcomes[0]), frozen_said::text("verify_server_native"), "the Rust outcome is the frozen Python's (recorded): {outcomes:?}");
    assert_eq!(outcomes[0].0, Some(2), "both are ended by the interrupt itself: {outcomes:?}");
}

#[test]
fn a_terminate_signal_during_the_capture_ends_both_implementations_the_same_way() {
    let _every = frozen_said::every("verify_server_native");
    // SIGTERM is not SIGINT: the frozen Python installs no handler for it, so the default action ends the interpreter at once, no `finally` runs, and the
    // server it started stays up with its record. The Rust keeps the same default disposition for SIGTERM (nothing is installed for it), so this pins that
    // the two agree on what a terminate leaves of the server and its record.
    let _guard = LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut outcomes = Vec::new();
    for rust in [true] {
        let w = world(if rust { "term-r" } else { "term-p" }, "busy");
        let mut verify = w.spawn_verify(rust, "20");
        w.wait_hit("GET /beacon", 30);
        std::thread::sleep(Duration::from_millis(1000));
        send(&verify, "TERM");
        let status = verify.wait().expect("verify ends");
        let server_alive = !w.wait_pids_gone(1).is_empty();
        let held = w.port_held();
        let recorded = w.recorded();
        outcomes.push((ended(status), server_alive, held, recorded));
        // the world's Drop ends the server by the pid it wrote
    }
    assert_eq!(format!("{:?}", outcomes[0]), frozen_said::text("verify_server_native"), "the Rust outcome is the frozen Python's (recorded): {outcomes:?}");
    assert_eq!((outcomes[0].0).0, Some(15), "{outcomes:?}");
}

// ---------------------------------------------------------------------------------------------------------------------
// `--widths` and `--device` around the server (P8-48c stage 1)
// ---------------------------------------------------------------------------------------------------------------------

/// The widths the answer says it tried.
fn tried(v: &Value) -> Vec<i64> {
    match v.get("widths").and_then(|w| w.get("tried")) {
        Some(Value::List(l)) => l.iter().filter_map(|x| if let Value::Int(n) = x { Some(*n) } else { None }).collect(),
        _ => Vec::new(),
    }
}

#[test]
fn a_server_is_started_once_and_stopped_once_across_three_widths_in_both_implementations() {
    let _every = frozen_said::every("verify_server_native");
    // `cmd_verify` starts the dev server once, before the first width, and stops it once, after the third, in one `try/finally`: three browsers, one server
    let _guard = LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut answers = Vec::new();
    let mut fetches = Vec::new();
    for rust in [true] {
        let w = world(if rust { "w3-r" } else { "w3-p" }, "plain");
        assert!(!w.port_held());
        let (res, code, err) = w.verify_with(rust, &["--widths", "390,768,1280"]);
        assert!(w.wait_port_free(), "rust={rust}: the server verify started still holds port {} after the run", w.port);
        let pids = w.app_pids();
        assert_eq!(pids.len(), 1, "rust={rust}: the fake server was started ONCE for three widths: {pids:?} ({err})");
        assert!(!Path::new(&format!("/proc/{}", pids[0])).exists(), "rust={rust}: the server's process {} is gone", pids[0]);
        assert!(!w.recorded(), "rust={rust}: a stopped server is still recorded");
        assert_eq!(tried(&res), vec![390, 768, 1280], "rust={rust}: {res:?}");
        assert_eq!(s(&res, "verdict"), Some("pass"), "rust={rust}: {res:?} {err}");
        assert!(res.get("server_teardown").is_none(), "rust={rust}: a clean teardown adds no key: {res:?}");
        assert_eq!(code, 0, "rust={rust}");
        // one document load per width at least: the page was fetched by three browsers, from the one server
        let pages = w.hits().iter().filter(|l| l.starts_with("GET / ")).count();
        assert!(pages >= 3, "rust={rust}: three widths fetched the page {pages} time(s): {:?}", w.hits());
        fetches.push(pages);
        answers.push(essence(&res));
        assert!(w.profile_dirs().is_empty(), "rust={rust}: a profile directory was left: {:?}", w.profile_dirs());
    }
    assert_eq!(format!("{:?}", answers[0]), frozen_said::text("verify_server_native"), "the Rust outcome is the frozen Python's (recorded): {answers:?}");
    // how many probes each implementation makes beside the browser's own load (the start's readiness poll, each run's preflight) is theirs and not a claim of this row: measured 7 and 10
    assert!(fetches.iter().all(|n| *n >= 3), "{fetches:?}");
}

#[test]
fn an_interrupt_at_the_second_width_ends_the_server_the_browser_and_the_profile_directory_in_both_implementations() {
    let _every = frozen_said::every("verify_server_native");
    // the `finally` of `cmd_verify` surrounds ALL the widths: a ctrl-C while the second width's page is being watched stops the one server the first width started, the second width's
    // browser and its profile directory, and the process ends by the signal. (The first width's browser and directory went with that width.)
    let _guard = LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut outcomes = Vec::new();
    for rust in [true] {
        let w = world(if rust { "w2-r" } else { "w2-p" }, "busy");
        // each width watches the never-settling page for the whole of `--settle 6`, so the second width is under way a few seconds after the first has ended
        let mut verify = w.spawn_verify_with(rust, "6", &["--widths", "390,768,1280"]);
        w.wait_beacons(1, 30);
        w.wait_beacons(2, 30);
        std::thread::sleep(Duration::from_millis(1500));
        assert_eq!(w.beacons(), 2, "rust={rust}: the interrupt is meant to land in the SECOND width, the third has not begun: {:?}", w.hits());
        let started = World::tree_of(verify.id());
        assert!(started.len() >= 2, "rust={rust}: the run has started nothing to end? {started:?}");
        send(&verify, "INT");
        let status = verify.wait().expect("verify ends");
        let alive = w.wait_pids_gone(15);
        let freed = w.wait_port_free();
        let browsers = World::wait_gone(&started, 10);
        let profiles = w.profile_dirs();
        let recorded = w.recorded();
        assert_eq!(w.app_pids().len(), 1, "rust={rust}: the server was started once, at the first width: {:?}", w.app_pids());
        assert!(alive.is_empty() && freed, "rust={rust}: the server verify started is still running after the interrupt at the second width: {alive:?} port held={}", !freed);
        assert!(!recorded, "rust={rust}: the interrupt left the server's record behind");
        assert!(browsers.is_empty(), "rust={rust}: a process this run started is still running (the browser, its helpers or the server): {browsers:?}");
        assert!(profiles.is_empty(), "rust={rust}: a browser's profile directory was left behind: {profiles:?}");
        outcomes.push(ended(status));
    }
    assert_eq!(format!("{:?}", outcomes[0]), frozen_said::text("verify_server_native"), "the Rust outcome is the frozen Python's (recorded): {outcomes:?}");
    assert_eq!(outcomes[0].0, Some(2), "both are ended by the interrupt itself: {outcomes:?}");
}

#[test]
fn a_device_iris_refuses_and_a_widths_text_it_cannot_parse_start_no_server_and_leave_nothing_in_both_implementations() {
    let _every = frozen_said::every("verify_server_native");
    // a refusal comes before the dev server is started or a browser built: it is the answer, once, with the port free, no process and no record. The Python's own
    // comment on `--widths` is the reason: a typo in a flag must not manufacture the orphan `_server_leak` exists to report.
    let _guard = LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let asks: &[(&str, &[&str], &str)] = &[
        ("an unknown device", &["--device", "nokia"], "refused:device"),
        ("a device beside widths", &["--device", "iphone-15", "--widths", "390,768"], "refused:device"),
        ("a device beside a ratio", &["--device", "iphone-15", "--dpr", "2"], "refused:device"),
        ("a widths text that is no number", &["--widths", "wide"], "unverified:not-looked"),
        ("a width nobody uses", &["--widths", "390,10001"], "unverified:not-looked"),
        ("no number at all", &["--widths", " , "], "unverified:not-looked"),
    ];
    for (what, flags, arm) in asks {
        let mut answers = Vec::new();
        for rust in [true] {
            let w = world(if rust { "ref-r" } else { "ref-p" }, "plain");
            let (res, code, err) = w.verify_with(rust, flags);
            assert!(!w.port_held(), "{what}, rust={rust}: a server was started for a run that was refused: {res:?}");
            assert!(w.app_pids().is_empty(), "{what}, rust={rust}: the fake server was started for a refused run: {:?} ({err})", w.app_pids());
            assert!(w.hits().is_empty(), "{what}, rust={rust}: the server was asked for something: {:?}", w.hits());
            assert!(!w.recorded(), "{what}, rust={rust}: a refused run recorded a server");
            assert!(w.profile_dirs().is_empty(), "{what}, rust={rust}: a browser's profile directory exists for a refused run: {:?}", w.profile_dirs());
            assert_eq!((s(&res, "verdict"), s(&res, "arm"), code), (Some("unverified"), Some(*arm), 1), "{what}, rust={rust}: {res:?}");
            assert!(res.get("server_teardown").is_none(), "{what}, rust={rust}: {res:?}");
            answers.push(essence(&res));
        }
        assert_eq!(format!("{:?}", answers[0]), frozen_said::text("verify_server_native"), "the Rust outcome is the frozen Python's (recorded): {answers:?}");
    }
}
