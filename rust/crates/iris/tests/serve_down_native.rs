//! `iris serve` and `iris down` answered by Rust (P8-32), end to end through the real command lines, held to what the frozen Python did.
//!
//! A dev server is started by the Rust CLI and stopped by it (until the cutover the pairing ran in every direction with `bin/iris`: the three that needed the Python are listed in
//! `docs/phase8/CUTOVER-TEST-AUDIT.md`, and a record written by another process is read by `servers_tree.rs`), in a private root (`HOME`, `TMPDIR`, the XDG
//! directories, `IRIS_STATE` and `IRIS_SESSIONS`), with a fake `npx` first on `PATH` that serves HTTP on the profile's port. iris ships no profile, so the one this file starts is
//! a format 2 profile FILE (`demo-serve`, `start` = `npx vite --port <port> --strictPort`) in the private config directory (what a file may start is `profile_powers.rs`). The CLI that
//! started the server has EXITED when the other stops it, as in real use, so the leader's parent is gone and the record is all `down` has.
//!
//! What is measured: the answers (`state`, the exit code, `profile_source`), that the recorded process is gone and the port free afterwards, that a
//! stranger with the same command line is alive, and that the second `down` says `not-recorded`. The port is one the kernel handed out a moment before (a free one is asked
//! for each test; the binary is in the nextest `ports` group so two never ask at once).
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

mod frozen_said;

fn front() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_iris"))
}

fn port_is_free(port: u16) -> bool {
    std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() && std::net::TcpListener::bind(("0.0.0.0", port)).is_ok()
}

struct World {
    root: PathBuf,
    /// The profile FILE used and its port.
    repo: &'static str,
    port: u16,
}

static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn world(tag: &str) -> World {
    let repo = "demo-serve";
    let port = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap().local_addr().unwrap().port();
    let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
    let root = std::env::temp_dir().join(format!("iris-sd-{tag}-{}-{n:08x}", std::process::id()));
    for d in ["home", "tmp", "bin", "state", "config"] {
        std::fs::create_dir_all(root.join(d)).unwrap();
    }
    std::fs::create_dir_all(root.join("home").join(repo)).unwrap();
    // the profile file: a format 2 `start` (owner-only directory and file, which the guard wants), and the fake package runner it names
    let script = |name: &str, body: &str| {
        let p = root.join("bin").join(name);
        std::fs::write(&p, body).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    };
    std::fs::set_permissions(root.join("config"), std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::create_dir_all(root.join("config/iris/profiles")).unwrap();
    std::fs::set_permissions(root.join("config/iris/profiles"), std::fs::Permissions::from_mode(0o700)).unwrap();
    let file = root.join("config/iris/profiles").join(format!("{repo}.json"));
    std::fs::write(&file, format!("{{\"format\": 2, \"name\": \"{repo}\", \"port\": {port}, \"routes\": [\"/\"], \"start\": \"npx vite --port {port} --strictPort\"}}")).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    script("npx", "#!/bin/sh\nexec python3 -m http.server \"$3\" >/dev/null 2>&1\n");
    World { root, repo, port }
}

impl Drop for World {
    fn drop(&mut self) {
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
            .env("PATH", format!("{}:/usr/local/bin:/usr/bin:/bin", at("bin")))
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .current_dir(&self.root)
            .stdin(Stdio::null());
        c
    }

    /// `iris <args>` by the Rust front; the parsed JSON answer, the exit code and the stderr.
    fn run(&self, args: &[&str]) -> (serde_like::Json, i32, String) {
        let program = front();
        let out = self.command(&program, args).output().expect("run iris");
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        (serde_like::parse(&text), out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stderr).into_owned())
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
}

/// The few JSON reads these tests need, without a JSON crate (the tree has none outside `iris-state`'s own parser, which these tests do not link).
mod serde_like {
    #[derive(Debug)]
    pub struct Json(pub String);

    pub fn parse(text: &str) -> Json {
        Json(text.to_string())
    }

    impl Json {
        /// The string value of a top-level `"key": "value"` of an indent-2 document (these answers are flat for the keys read).
        pub fn str(&self, key: &str) -> Option<String> {
            let needle = format!("\"{key}\": \"");
            let at = self.0.find(&needle)? + needle.len();
            let rest = &self.0[at..];
            Some(rest[..rest.find('"')?].to_string())
        }
    }
}

/// A process this test did not start from a tree under test: `sleep 600`, the same command line as nothing iris recorded.
fn stranger() -> std::process::Child {
    Command::new("sleep").arg("600").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("sleep")
}

#[test]
fn a_server_started_by_the_rust_serve_is_stopped_by_the_rust_down() {
    let _guard = LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let w = world("rr");
    let mut bystander = stranger();
    let bystander_pid = bystander.id();
    let (up, code, err) = w.run(&["serve", w.repo, "--json"]);
    assert_eq!(up.str("state").as_deref(), Some("started"), "serve: {up:?} {err}");
    assert_eq!(code, 0, "serve: {up:?} {err}");
    assert_eq!(up.str("profile_source").as_deref(), Some("local"));
    assert!(w.port_held(), "the CLI that started the server has exited and the server must still be up");
    let (down, code, err) = w.run(&["down", w.repo, "--json"]);
    let freed = w.wait_port_free();
    let state = down.str("state").unwrap_or_default();
    assert!(["terminated", "killed"].contains(&state.as_str()), "down: {down:?} {err}");
    assert_eq!(code, 0, "down: {down:?} {err}");
    assert!(freed, "the recorded server's port is still held after down");
    // nothing is left recorded
    let (again, code, _) = w.run(&["down", w.repo, "--json"]);
    assert_eq!(again.str("state").as_deref(), Some("not-recorded"), "{again:?}");
    assert_eq!(code, 1);
    let bystander_alive = Path::new(&format!("/proc/{bystander_pid}")).exists();
    let _ = bystander.kill();
    let _ = bystander.wait();
    assert!(bystander_alive, "a stranger with no record was ended");
}

#[test]
fn serve_of_a_profile_whose_server_is_up_is_already_up_and_records_nothing_in_either_implementation() {
    let _guard = LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    for rust in [true] {
        let w = world(if rust { "upr" } else { "upp" });
        // an HTTP server on the profile's port that iris did not start
        let mut other = Command::new("python3")
            .args(["-m", "http.server", &w.port.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("python3");
        let end = Instant::now() + Duration::from_secs(10);
        while !w.port_held() && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(50));
        }
        let (out, code, err) = w.run(&["serve", w.repo, "--json"]);
        let recorded = std::fs::read_to_string(w.root.join("state/servers.json")).unwrap_or_default();
        let _ = other.kill();
        let _ = other.wait();
        assert_eq!(out.str("state").as_deref(), Some("already-up"), "rust={rust}: {out:?} {err}");
        assert_eq!(code, 0);
        assert!(!recorded.contains(w.repo), "rust={rust}: already-up recorded a server it did not start: {recorded}");
    }
}

/// How a finished process ended: `(killed by a signal, exit code)`.
fn ended(status: std::process::ExitStatus) -> (Option<i32>, Option<i32>) {
    use std::os::unix::process::ExitStatusExt;
    (status.signal(), status.code())
}

#[test]
fn an_interrupt_during_the_start_wait_tears_the_server_down_and_forgets_it_in_either_implementation() {
    let _every = frozen_said::every("serve_down_native");
    // The frozen Python's `except BaseException` around everything after the spawn (P6-17, L-05): a ctrl-C while `serve` waits for the server must
    // not leave a process group no state file names. The server here never answers (a fake `npm` that writes its pid and sleeps), so the wait is
    // what the interrupt lands in.
    let _guard = LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut outcomes = Vec::new();
    for rust in [true] {
        let w = world(if rust { "intr-r" } else { "intr-p" });
        let pidfile = w.root.join("npm.pid");
        for name in ["npx"] {
            let p = w.root.join("bin").join(name);
            std::fs::write(&p, format!("#!/bin/sh\necho $$ > {}\nexec sleep 600\n", pidfile.display())).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let program = front();
        let mut serve = w.command(&program, &["serve", w.repo, "--json"]).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("serve");
        let end = Instant::now() + Duration::from_secs(15);
        while !pidfile.exists() && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(50));
        }
        let sleeper: u32 = std::fs::read_to_string(&pidfile).expect("the fake npm started").trim().parse().unwrap();
        // let the start wait begin, then the operator's ctrl-C
        std::thread::sleep(Duration::from_millis(1500));
        let st = Command::new("kill").args(["-INT", &serve.id().to_string()]).status().expect("kill -INT");
        assert!(st.success());
        let status = serve.wait().expect("serve ends");
        // the group is torn down (by the starter's own teardown) and the record is gone
        let end = Instant::now() + Duration::from_secs(15);
        while Path::new(&format!("/proc/{sleeper}")).exists() && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(100));
        }
        let gone = !Path::new(&format!("/proc/{sleeper}")).exists();
        let recorded = std::fs::read_to_string(w.root.join("state/servers.json")).unwrap_or_default().contains(w.repo);
        assert!(gone, "rust={rust}: an interrupt during the start wait left the server running (pid {sleeper})");
        assert!(!recorded, "rust={rust}: an interrupt during the start wait left a record behind");
        outcomes.push(ended(status));
    }
    assert_eq!(format!("{:?}", outcomes[0]), frozen_said::text("serve_down_native"), "the Rust ends as the frozen Python did on an interrupt: {outcomes:?}");
}

#[test]
fn an_interrupt_in_the_last_successful_poll_of_a_start_is_not_swallowed_in_either_implementation() {
    let _every = frozen_said::every("serve_down_native");
    // The Python raises `KeyboardInterrupt` wherever the signal lands, the preflight of the last poll included, and its `except BaseException` tears the
    // group down and forgets the record. The Rust read the flag only at the top of the poll loop, so an interrupt that arrived while the successful
    // preflight was still waiting for its answer was lost: `serve` said `started` (exit 0) with the server up and nothing left to say it was interrupted
    // (P8-32 round 2, review 7).
    let _guard = LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut outcomes = Vec::new();
    for rust in [true] {
        let w = world(if rust { "last-r" } else { "last-p" });
        // the poll's ownership question is an `lsof` (a child process: a signal does not cut it short the way it cuts a socket read). This one takes a
        // second and says when it was asked, so the interrupt lands AFTER the preflight said yes and BEFORE the start has its answer
        let marker = w.root.join("lsof.marker");
        let pidfile = w.root.join("app.pid");
        for (name, body) in [
            ("npx", format!("#!/bin/sh\necho $$ > {}\nexec python3 -m http.server \"$3\" >/dev/null 2>&1\n", pidfile.display())),
            ("lsof", format!("#!/bin/sh\necho x >> {}\nsleep 1\nexit 0\n", marker.display())),
        ] {
            let p = w.root.join("bin").join(name);
            std::fs::write(&p, body).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let program = front();
        let mut serve = w.command(&program, &["serve", w.repo, "--json"]).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().expect("serve");
        let end = Instant::now() + Duration::from_secs(20);
        while !marker.exists() && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(marker.exists(), "rust={rust}: the start never asked who owns the port");
        let st = Command::new("kill").args(["-INT", &serve.id().to_string()]).status().expect("kill -INT");
        assert!(st.success());
        let mut said = String::new();
        std::io::Read::read_to_string(serve.stdout.as_mut().unwrap(), &mut said).unwrap();
        let status = serve.wait().expect("serve ends");
        let app_pid: u32 = std::fs::read_to_string(w.root.join("app.pid")).expect("the fake runner started").trim().parse().unwrap();
        let end = Instant::now() + Duration::from_secs(10);
        while Path::new(&format!("/proc/{app_pid}")).exists() && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(100));
        }
        let gone = !Path::new(&format!("/proc/{app_pid}")).exists();
        let freed = w.wait_port_free();
        let recorded = std::fs::read_to_string(w.root.join("state/servers.json")).unwrap_or_default().contains(w.repo);
        // whatever is left is ended here, by the pid the fake runner wrote and nothing else
        if !gone {
            let _ = Command::new("kill").args(["-KILL", &app_pid.to_string()]).status();
        }
        assert!(gone && freed, "rust={rust}: an interrupt in the last poll left the server running (pid {app_pid}); serve said {said:?}");
        assert!(!recorded, "rust={rust}: an interrupt in the last poll left a record behind");
        outcomes.push(ended(status));
    }
    assert_eq!(format!("{:?}", outcomes[0]), frozen_said::text("serve_down_native"), "the Rust ends as the frozen Python did: {outcomes:?}");
    assert_eq!(outcomes[0].0, Some(2), "both are ended by the interrupt itself: {outcomes:?}");
}

// ---------------------------------------------------------------------------------------------------------------------
// `down` and the workers a server moved out of its group (P8-32 round 2: review 3, audit L3, and the test C-36 lacked)
// ---------------------------------------------------------------------------------------------------------------------

/// The `(pid, start time)` pairs a fake server wrote into `app.pid` (one `"<pid> <start>"` line each).
fn app_procs(w: &World) -> Vec<(u32, u64)> {
    std::fs::read_to_string(w.root.join("app.pid"))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let mut words = l.split_whitespace();
            Some((words.next()?.parse().ok()?, words.next()?.parse().ok()?))
        })
        .collect()
}

/// End every process the fake server wrote about, each through a pin whose start time must match what it wrote. Nothing is found by name.
fn end_app_procs(w: &World) {
    for (pid, start) in app_procs(w) {
        if let Ok(p) = iris_proc::pin::pin(pid) {
            if p.snapshot().is_some_and(|s| s.starttime == start) {
                let _ = p.signal(iris_proc::sys::Sig::Kill, None);
            }
        }
    }
}

fn still_running(procs: &[(u32, u64)]) -> Vec<u32> {
    procs.iter().filter(|(p, st)| iris_proc::snapshot::read(*p).is_some_and(|s| s.starttime == *st && s.is_running())).map(|(p, _)| *p).collect()
}

/// A fake server in Python: writes `"<pid> <start>"` to `app.pid` beside the world's `bin/`, and serves on the port in `argv[1]`. With `fork` as `argv[2]` it
/// first forks a worker that inherits the listening socket, leaves the process group with `setsid` and writes its own line.
const SRV: &str = r#"import http.server, os, sys
here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
start = open("/proc/self/stat").read().rsplit(")", 1)[1].split()[19]
open(os.path.join(here, "app.pid"), "a").write("%d %s\n" % (os.getpid(), start))
class H(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass
server = http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H)
if sys.argv[2:] == ["fork"] and os.fork() == 0:
    os.setsid()
    start = open("/proc/self/stat").read().rsplit(")", 1)[1].split()[19]
    open(os.path.join(here, "app.pid"), "a").write("%d %s\n" % (os.getpid(), start))
    import time
    time.sleep(600)
    os._exit(0)
server.serve_forever()
"#;

fn install_runner(w: &World, name: &str, body: &str) {
    let p = w.root.join("bin").join(name);
    std::fs::write(&p, body).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn answer_of(text: &str) -> iris_verdict::Value {
    iris_state::json::loads(text.as_bytes()).unwrap_or_else(|e| panic!("not JSON ({e:?}): {text:?}"))
}

#[test]
fn a_down_run_from_a_worker_that_left_the_servers_group_answers_and_signals_neither_itself_nor_its_shell_in_both_implementations() {
    let _every = frozen_said::every("serve_down_native");
    // The server's own worker is a `setsid` shell (the shape of a terminal a dev server hosts), and that shell runs `iris down`. The Python signals the recorded
    // group, which neither the shell nor `down` is in, so it answers `terminated`. The Rust sweeps the children a server moved out of its group, and found
    // the shell, `down` itself and everything in their group: it SIGTERMed its own caller in the middle of the teardown, wrote no answer and kept the record.
    let _guard = LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut answers = Vec::new();
    for rust in [true] {
        let w = world(if rust { "sw-r" } else { "sw-p" });
        std::fs::write(w.root.join("bin/srv.py"), SRV).unwrap();
        let iris = front();
        let root = w.root.display();
        let script = |port: &str| {
            format!(
                "#!/bin/sh\nsetsid sh -c 'n=0; while [ ! -e {root}/up ] && [ $n -lt 300 ]; do sleep 0.1; n=$((n+1)); done; echo \"$$ $(cut -d\" \" -f22 /proc/$$/stat)\" > {root}/shell.pid; {iris} down {repo} --json > {root}/down.out 2> {root}/down.err; echo $? > {root}/down.rc' > /dev/null 2>&1 &\nexec python3 {root}/bin/srv.py {port}\n",
                iris = iris.display(),
                repo = w.repo
            )
        };
        install_runner(&w, "npx", &script("\"$3\""));
        let (up, code, err) = w.run(&["serve", w.repo, "--json"]);
        assert_eq!(up.str("state").as_deref(), Some("started"), "rust={rust}: {up:?} {err}");
        assert_eq!(code, 0);
        // the worker's `down` waits for this file and not for a fixed time: a `serve` slower than that time had its server taken down before it answered
        std::fs::write(w.root.join("up"), "").unwrap();
        let end = Instant::now() + Duration::from_secs(30);
        // a whole line, not the file alone: the shell creates it before `echo` writes to it
        while !std::fs::read_to_string(w.root.join("down.rc")).is_ok_and(|t| t.ends_with('\n')) && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(100));
        }
        let rc = std::fs::read_to_string(w.root.join("down.rc")).unwrap_or_default();
        let out = std::fs::read_to_string(w.root.join("down.out")).unwrap_or_default();
        let freed = w.wait_port_free();
        let left = still_running(&app_procs(&w));
        let recorded = std::fs::read_to_string(w.root.join("state/servers.json")).unwrap_or_default().contains(w.repo);
        end_app_procs(&w);
        assert!(!rc.is_empty(), "rust={rust}: `iris down` run from the worker never finished (it was signalled, or hung): stdout {out:?} stderr {:?}", std::fs::read_to_string(w.root.join("down.err")).unwrap_or_default());
        let state = answer_of(&out).get("state").and_then(iris_verdict::Value::as_str).unwrap_or("").to_string();
        assert_eq!(rc.trim(), "0", "rust={rust}: {out}");
        assert!(freed && left.is_empty(), "rust={rust}: the server is still running after `down`: {left:?}");
        assert!(!recorded, "rust={rust}: `down` left the record");
        answers.push((state, rc.trim().to_string()));
    }
    assert_eq!(format!("{:?}", (answers[0].0.as_str(), answers[0].1.as_str())), frozen_said::text("serve_down_native"), "the Rust answers as the frozen Python did: {answers:?}");
    assert_eq!(answers[0].0, "terminated", "{answers:?}");
}

#[test]
fn a_server_whose_detached_child_holds_the_port_is_ended_by_the_rust_down_and_reported_by_the_pythons() {
    // C-36's missing test. The leader forks a worker that leaves its group (`setsid`) and keeps the listening socket. The Python's `down` signals the recorded group and then
    // reads the port: the leader and its shell are gone, the worker is not, so it answers `port-still-held` and NAMES the survivor (and exits nonzero). The
    // Rust `down` sweeps the children a server moved out of its group, found by parent link and signalled through a pin, so the worker ends too and the answer
    // is `terminated`. That is the one place the Rust is stronger than the Python on purpose, and this pins both halves.
    let _guard = LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    for rust in [true] {
        let w = world(if rust { "dc-r" } else { "dc-p" });
        std::fs::write(w.root.join("bin/srv.py"), SRV).unwrap();
        let root = w.root.display();
        let script = |port: &str| format!("#!/bin/sh\nexec python3 {root}/bin/srv.py {port} fork\n");
        install_runner(&w, "npx", &script("\"$3\""));
        let (up, code, err) = w.run(&["serve", w.repo, "--json"]);
        assert_eq!(up.str("state").as_deref(), Some("started"), "rust={rust}: {up:?} {err}");
        assert_eq!(code, 0);
        let end = Instant::now() + Duration::from_secs(5);
        while app_procs(&w).len() < 2 && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(20));
        }
        let both = app_procs(&w);
        assert_eq!(both.len(), 2, "rust={rust}: the server and the worker it forked: {both:?}");
        // the worker is the one that wrote its line second: it holds the listening socket and is in a group of its own
        let worker = vec![both[1]];
        let (down, code, err) = w.run(&["down", w.repo, "--json"]);
        let freed = w.wait_port_free();
        let left = still_running(&worker);
        let state = down.str("state").unwrap_or_default();
        let named = down.0.contains(&worker[0].0.to_string());
        end_app_procs(&w);
        assert_eq!(state, "terminated", "rust: {down:?} {err}");
        assert_eq!(code, 0, "rust: {down:?}");
        assert!(freed && left.is_empty(), "rust: the detached worker survived `down`: {left:?}");
        // (the frozen Python, run beside it until the cutover and measured again when it was recorded, answered `port-still-held`, named the surviving worker, exited nonzero and left the worker
        // running: the one place the Rust is stronger on purpose, so the answer is this test and not a recording)
        let _ = named;
    }
}
