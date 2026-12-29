//! A HELD session over an app profile: `iris_open` (or `session open --repo`) launches the app into its throwaway instance and keeps it, later calls drive its
//! window, and every way the session ends takes the whole instance with it.
//!
//! The app here is a RELAY (a `python3` script iris launches as the app's binary): it speaks the app's side of the debugging pipe by forwarding it to a real
//! `chrome-headless-shell`, and spells the app's own origin `sample-desk://app/` for the local server that serves its pages. So the clicks, the accessibility
//! tree and the navigations are a real browser's. It also starts what a real app leaves behind: a detached background service, and a child of that service
//! which was handed an environment without the instance's folder.
#![cfg(target_os = "linux")]

mod support;
#[path = "support/openers.rs"]
mod openers;

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use iris_script::pyjson;
use iris_verdict::Value;

const RELAY: &str = r##"#!/usr/bin/env python3
import fcntl, http.server, json, os, subprocess, sys, threading, time
# as Electron's main process does, the app's own process shows nothing of the instance in its environment block or its command line: it starts again with a
# clean one and takes its real environment back in memory, which its children still inherit
if "KEPT" not in os.environ:
    os.execve(sys.executable, [sys.executable, os.path.abspath(__file__)], {"PATH": "/usr/bin:/bin", "KEPT": json.dumps(dict(os.environ))})
os.environ.update(json.loads(os.environ.pop("KEPT")))
here = os.path.dirname(os.path.abspath(__file__))
#OPENERS
if os.path.isdir(os.path.join(os.path.dirname(here), "fake")):
    try_openers(here)
# iris's pipe, moved out of the way of the browser's own descriptors 3 and 4
from_iris = fcntl.fcntl(3, fcntl.F_DUPFD, 20)
to_iris = fcntl.fcntl(4, fcntl.F_DUPFD, 20)

PAGES = {
    "/": """<!doctype html><title>Sample Desk</title><main id=m><h1>Welcome to Sample Desk</h1>
<button onclick="document.getElementById('m').innerHTML='<h1>Choose a folder</h1><button>Open board</button>'">Get started</button>
<a href="/settings">Settings</a> <a href="ELSEWHERE">Leave the app</a>
<button onclick="setTimeout(function(){location.href='ELSEWHERE'},300)">Leave later</button>
<button onclick="setTimeout(function(){location.href='/auto'},1500)">Move on</button></main>""",
    "/auto": """<title>Auto</title><h1>Welcome to Auto</h1><button>Still here</button><script>setTimeout(function(){location.href='ELSEWHERE'},600)</script>""",
    "/opaque": "<!doctype html><title>Opaque</title><h1>Welcome, opaque</h1><a href=\'ELSEWHERE\'>Leave the app</a>",
    "/settings": "<!doctype html><title>Settings</title><h1>Welcome to Settings</h1><button>Save</button>",
}

def serve(pages, hits):
    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass
        def do_GET(self):
            if hits:
                with open(os.path.join(here, hits), "a") as f:
                    f.write(self.path + "\n")
            body = pages.get(self.path.split("?")[0].split("#")[0], "<h1>Elsewhere</h1>")
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            if self.path == "/opaque":
                # an opaque origin, which is what a document of a scheme not registered as standard has
                self.send_header("Content-Security-Policy", "sandbox allow-scripts")
            self.end_headers()
            self.wfile.write(body.encode())
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return "http://127.0.0.1:%d/" % s.server_address[1]

other = serve({}, "elsewhere-hits")
for k in PAGES:
    PAGES[k] = PAGES[k].replace("ELSEWHERE", other + "out")
base = serve(PAGES, None)
ORIGIN, BASE = b"sample-desk://app/", base.encode()

quiet = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
# a helper in the app's own process group that carries the instance's folder, as an Electron renderer does
subprocess.Popen(["/bin/sleep", "300"], **quiet)
# the background service (its own session, outliving the app) and the child it gave a clean environment
service = 'env -i /bin/sleep 300 & echo $! > "%s/helper"; exec sleep 300' % here
subprocess.Popen(["sh", "-c", service], start_new_session=True, cwd="/", **quiet)

r_in, w_in = os.pipe()
r_out, w_out = os.pipe()
chrome = open(os.path.join(here, "chrome")).read().strip()
pid = os.fork()
if pid == 0:
    a, b = fcntl.fcntl(r_in, fcntl.F_DUPFD, 40), fcntl.fcntl(w_out, fcntl.F_DUPFD, 40)
    os.dup2(a, 3)
    os.dup2(b, 4)
    for fd in (a, b, r_in, w_in, r_out, w_out, from_iris, to_iris):
        if fd > 4:
            os.close(fd)
    # the display iris requires of an app is a name here: a headless browser pointed at one that is not there never paints a frame
    os.environ.pop("DISPLAY", None)
    os.execv(chrome, [chrome, "--headless", "--no-sandbox", "--disable-gpu", "--window-size=1280,800", "--enable-unsafe-swiftshader", "--use-gl=angle", "--use-angle=swiftshader", "--remote-debugging-pipe", "--user-data-dir=" + os.environ["HOME"] + "/u", "--no-first-run", base])
os.close(r_in)
os.close(w_out)

# one lock per direction: a single one deadlocks when both pipes are full
to_app, to_front = threading.Lock(), threading.Lock()
session = []

def send(fd, data):
    while data:
        data = data[os.write(fd, data):]

def pump(src, dst, lock, old, new, seen):
    buf = b""
    while True:
        chunk = os.read(src, 1 << 20)
        if not chunk:
            os._exit(0)
        buf += chunk
        while b"\0" in buf:
            raw, buf = buf.split(b"\0", 1)
            if seen(raw):
                # an app whose Electron has no Navigation API, as far as the guard can tell
                if flag("no-navigation-api"):
                    raw = raw.replace(b"navigation.addEventListener", b"noSuchThing.addEventListener")
                with lock:
                    send(dst, raw.replace(old, new) + b"\0")

def flag(name):
    return os.path.exists(os.path.join(here, name))

def from_front(raw):
    ask = json.loads(raw)
    if flag("jump-at-shot") and ask.get("method") == "Page.captureScreenshot":
        # the app's main process loading another address between iris's look at the address and its capture
        os.unlink(os.path.join(here, "jump-at-shot"))
        with to_app:
            send(w_in, json.dumps({"id": 900000002, "sessionId": ask["sessionId"], "method": "Page.navigate", "params": {"url": other + "shot"}}).encode() + b"\0")
        time.sleep(1.5)
    if ask.get("sessionId") and ask.get("method") == "Page.enable":
        session[:] = [ask["sessionId"]]
    return True

def jumper():
    # a navigation the PAGE did not make (an app's main process loading another address), asked for by a file the test writes
    want = os.path.join(here, "jump")
    while True:
        time.sleep(0.05)
        if os.path.exists(want) and session:
            os.unlink(want)
            ask = {"id": 900000001, "sessionId": session[0], "method": "Page.navigate", "params": {"url": other + "jumped"}}
            with to_app:
                send(w_in, json.dumps(ask).encode() + b"\0")

threading.Thread(target=jumper, daemon=True).start()
threading.Thread(target=pump, args=(r_out, to_iris, to_front, BASE, ORIGIN, lambda raw: not raw.startswith(b'{"id":90000000')), daemon=True).start()
pump(from_iris, w_in, to_app, ORIGIN, BASE, from_front)
"##;

static SERIAL: Mutex<()> = Mutex::new(());

struct World {
    root: PathBuf,
    _one: MutexGuard<'static, ()>,
}

fn chrome() -> PathBuf {
    if let Some(over) = std::env::var_os("IRIS_CHROME").filter(|v| !v.is_empty()) {
        return PathBuf::from(over);
    }
    let cache = PathBuf::from(std::env::var_os("HOME").expect("HOME")).join(".cache/ms-playwright");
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
    hits.pop().expect("no chrome-headless-shell: run `iris browser install` or set IRIS_CHROME; these tests never skip")
}

fn world(tag: &str) -> World {
    let one = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
    let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
    // short on purpose: the instance's folder lies under TMPDIR and a unix socket path has 108 bytes
    let root = PathBuf::from(format!("/tmp/ih-{tag}-{}-{n:08x}", std::process::id()));
    for d in ["home", "tmp", "state", "app"] {
        std::fs::create_dir_all(root.join(d)).unwrap();
    }
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(root.join("config/iris/profiles")).unwrap();
    let exe = root.join("app/electron");
    std::fs::write(&exe, RELAY.replace("#OPENERS\n", openers::PYTHON)).unwrap();
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(root.join("app/chrome"), chrome().to_str().unwrap()).unwrap();
    let profile = format!(
        r#"{{"format": 2, "name": "desk", "app": {{"exec": "{0}/app/electron", "dir": "{0}/app", "origin": "sample-desk://app/"}}, "routes": ["/"], "ready": {{"text": "Welcome"}}, "ready_timeout": 30}}"#,
        root.display()
    );
    let at = root.join("config/iris/profiles/desk.json");
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&at).unwrap();
    f.write_all(profile.as_bytes()).unwrap();
    World { root, _one: one }
}

impl Drop for World {
    fn drop(&mut self) {
        for pid in self.processes() {
            if let Ok(pinned) = iris_proc::pin::pin(pid) {
                let _ = pinned.signal(iris_proc::sys::Sig::Kill, None);
            }
        }
        if let Some(Ok(pinned)) = self.helper().filter(|p| running(*p)).map(iris_proc::pin::pin) {
            let _ = pinned.signal(iris_proc::sys::Sig::Kill, None);
        }
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn running(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| !s.rsplit_once(')').is_some_and(|(_, rest)| rest.trim_start().starts_with('Z')))
}

/// Poll `until` for up to `seconds`.
fn within(seconds: u64, what: &str, mut until: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(seconds);
    while !until() {
        assert!(Instant::now() < end, "{what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

impl World {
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
            .env("IRIS_SESSIONS", self.root.join("state/sessions.json"))
            .env("IRIS_STATE", self.root.join("state/servers.json"))
            .env("DISPLAY", ":99")
            .current_dir(&self.root)
            .stdin(Stdio::null());
        command
    }

    fn iris(&self, args: &[&str]) -> String {
        let out = self.command(args).output().unwrap();
        format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
    }

    /// Every process that carries this test's `TMPDIR`, iris's own excepted: the instance's, since nothing else runs under it.
    fn processes(&self) -> Vec<u32> {
        let iris = std::fs::canonicalize(env!("CARGO_BIN_EXE_iris")).unwrap();
        let found = iris_proc::marked::naming(&format!("{}/tmp", self.root.display()));
        found.into_iter().filter(|pid| std::fs::read_link(format!("/proc/{pid}/exe")).map_or(true, |exe| exe != iris)).collect()
    }

    fn folders(&self) -> Vec<String> {
        let tmp = self.root.join("tmp");
        std::fs::read_dir(tmp).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with("iris-app-")).collect()
    }

    fn helper(&self) -> Option<u32> {
        std::fs::read_to_string(self.root.join("app/helper")).ok()?.trim().parse().ok()
    }

    /// The controls, while the app is held: the background service and its clean-environment child are both running.
    fn assert_the_app_is_up(&self) {
        within(10, "the service's child was never started", || self.helper().is_some());
        let helper = self.helper().unwrap();
        assert!(running(helper) && !self.processes().contains(&helper), "the control: a child that does not carry the folder");
        assert!(!self.processes().is_empty() && self.folders().len() == 1, "{:?} {:?}", self.processes(), self.folders());
    }

    fn assert_nothing_left(&self) {
        let helper = self.helper();
        let left = || (self.processes(), self.folders(), helper.filter(|p| running(*p)));
        let end = Instant::now() + Duration::from_secs(30);
        while left() != (Vec::new(), Vec::new(), None) {
            assert!(Instant::now() < end, "left behind (processes, folders, helper): {:?}", left());
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn elsewhere_hits(&self) -> String {
        std::fs::read_to_string(self.root.join("app/elsewhere-hits")).unwrap_or_default()
    }

    fn serve(&self) -> Server {
        Server::start(self.command(&["mcp"]))
    }
}

struct Server {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    id: i64,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Server {
    fn start(mut command: Command) -> Server {
        let mut child = command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
        let (stdin, stdout) = (child.stdin.take(), BufReader::new(child.stdout.take().unwrap()));
        Server { child, stdin, stdout, id: 0 }
    }

    /// Send one line and wait for nothing.
    fn send(&mut self, line: &str) {
        let stdin = self.stdin.as_mut().unwrap();
        writeln!(stdin, "{line}").unwrap();
        stdin.flush().unwrap();
    }

    /// `iris_open`, not awaited.
    fn begin_open(&mut self) -> i64 {
        self.id += 1;
        let line = format!(r#"{{"jsonrpc":"2.0","id":{},"method":"tools/call","params":{{"name":"iris_open","arguments":{{"repo":"desk"}}}}}}"#, self.id);
        self.send(&line);
        self.id
    }

    /// One tool call: the payload's text, parsed.
    fn call(&mut self, tool: &str, arguments: &str) -> Value {
        self.id += 1;
        let line = format!(r#"{{"jsonrpc":"2.0","id":{},"method":"tools/call","params":{{"name":"{tool}","arguments":{arguments}}}}}"#, self.id);
        let stdin = self.stdin.as_mut().unwrap();
        writeln!(stdin, "{line}").unwrap();
        stdin.flush().unwrap();
        let mut answer = String::new();
        self.stdout.read_line(&mut answer).unwrap();
        let doc = pyjson::loads_text(answer.as_bytes()).unwrap_or_else(|_| panic!("{tool}: not a line of JSON: {answer}"));
        let Some(Value::List(content)) = doc.get("result").and_then(|r| r.get("content")) else { panic!("{tool}: {answer}") };
        let text = content[0].get("text").and_then(Value::as_str).unwrap();
        pyjson::loads_text(text.as_bytes()).unwrap_or_else(|_| Value::Str(text.to_string()))
    }

    fn open(&mut self, extra: &str) -> String {
        let out = self.call("iris_open", &format!(r#"{{"repo":"desk"{extra}}}"#));
        assert_eq!(state(&out), "opened", "{out:?}");
        out.get("session").and_then(Value::as_str).unwrap().to_string()
    }

    fn names(&mut self, sid: &str) -> String {
        let out = self.call("iris_observe", &format!(r#"{{"session":"{sid}"}}"#));
        format!("{out:?}")
    }

    fn click(&mut self, sid: &str, role: &str, name: &str) -> Value {
        self.call("iris_act", &format!(r#"{{"session":"{sid}","verb":"click","role":"{role}","name":"{name}"}}"#))
    }
}

fn state(out: &Value) -> &str {
    out.get("state").and_then(Value::as_str).unwrap_or("")
}

fn reason(out: &Value) -> &str {
    out.get("reason").and_then(Value::as_str).unwrap_or("")
}

#[test]
fn a_held_app_is_opened_clicked_observed_photographed_and_closed_with_nothing_left() {
    let w = world("loop");
    let mut s = w.serve();
    let sid = s.open("");
    w.assert_the_app_is_up();
    let first = s.names(&sid);
    assert!(first.contains("Get started") && !first.contains("Open board"), "{first}");
    let acted = s.click(&sid, "button", "Get started");
    assert_eq!(state(&acted), "acted", "{acted:?}");
    let second = s.names(&sid);
    assert!(second.contains("Open board") && second.contains("Choose a folder"), "{second}");
    let snapped = s.call("iris_snap", &format!(r#"{{"session":"{sid}"}}"#));
    assert_eq!(state(&snapped), "snapped", "{snapped:?}");
    let png = std::fs::read(snapped.get("out").and_then(Value::as_str).unwrap()).unwrap();
    assert!(png.starts_with(b"\x89PNG"), "not a PNG");
    let listed = w.iris(&["session", "list", "--json"]);
    assert!(listed.contains(&sid) && listed.contains("sample-desk://app/"), "a held app is listed: {listed}");
    let closed = s.call("iris_close", &format!(r#"{{"session":"{sid}"}}"#));
    assert_eq!(state(&closed), "closed", "{closed:?}");
    w.assert_nothing_left();
}

#[test]
fn a_click_to_another_origin_is_refused_and_never_loads() {
    let w = world("origin");
    let mut s = w.serve();
    let sid = s.open("");
    let left = s.click(&sid, "link", "Leave the app");
    assert_eq!(state(&left), "refused:target", "{left:?}");
    assert!(reason(&left).contains("sample-desk://app/") && reason(&left).contains("127.0.0.1"), "{left:?}");
    assert!(s.names(&sid).contains("Get started"), "the window still shows the app");
    // one the page makes after the act answered is said by the next call
    let later = s.click(&sid, "button", "Leave later");
    assert_eq!(state(&later), "acted", "{later:?}");
    std::thread::sleep(Duration::from_millis(800));
    let seen = s.call("iris_observe", &format!(r#"{{"session":"{sid}"}}"#));
    assert_eq!(state(&seen), "refused:target", "{seen:?}");
    assert!(s.names(&sid).contains("Get started"), "and said once");
    assert_eq!(w.elsewhere_hits(), "", "no request reached the other origin");
    // a navigation of the app's own origin is not refused
    let ok = s.click(&sid, "link", "Settings");
    assert_eq!(state(&ok), "acted", "{ok:?}");
    assert!(s.names(&sid).contains("Save"));
}

#[test]
fn a_window_that_left_the_origin_anyway_is_never_read_or_photographed() {
    let w = world("jump");
    let mut s = w.serve();
    let sid = s.open("");
    std::fs::write(w.root.join("app/jump"), "go").unwrap();
    within(10, "the control: the window never went elsewhere", || w.elsewhere_hits().contains("jumped"));
    std::thread::sleep(Duration::from_millis(500));
    for (tool, args) in [("iris_observe", ""), ("iris_snap", ""), ("iris_act", r#","verb":"click","role":"button","name":"Save""#)] {
        let out = s.call(tool, &format!(r#"{{"session":"{sid}"{args}}}"#));
        assert_eq!(state(&out), "refused:target", "{tool}: {out:?}");
        assert!(!format!("{out:?}").contains("Elsewhere"), "{tool}: {out:?}");
        assert!(out.get("out").is_none(), "{tool}: {out:?}");
    }
    assert_eq!(state(&s.call("iris_close", &format!(r#"{{"session":"{sid}"}}"#))), "closed");
    w.assert_nothing_left();
}

#[test]
fn what_a_held_app_does_not_offer_is_refused_by_name() {
    let w = world("names");
    let mut s = w.serve();
    for extra in [r#","keep_tabs":true"#, r#","allow_downloads":true"#, r#","device":"iphone-se""#, r#","window":"800x600""#, r#","allow_all_hosts":true"#, r#","dpr":2"#] {
        let out = s.call("iris_open", &format!(r#"{{"repo":"desk"{extra}}}"#));
        assert_eq!(state(&out), "refused:use", "{extra}: {out:?}");
    }
    assert!(w.folders().is_empty() && w.helper().is_none(), "nothing was launched");
    let sid = s.open("");
    for (tool, args, name) in [
        ("iris_look", "", "look"),
        ("iris_tabs", "", "tabs"),
        ("iris_act", r#","steps":[{"verb":"click","role":"button","name":"Get started"}]"#, "steps"),
        ("iris_flow", r#","action":"run","path":"x.json""#, "flow run"),
        ("iris_snap", r#","width":390"#, "width"),
    ] {
        let out = s.call(tool, &format!(r#"{{"session":"{sid}"{args}}}"#));
        assert_eq!(state(&out), "refused:use", "{tool}: {out:?}");
        assert!(reason(&out).contains(name), "{tool}: {out:?}");
    }
    assert!(s.names(&sid).contains("Get started"), "nothing was dispatched");
}

#[test]
fn an_idle_held_app_expires_and_leaves_nothing() {
    let w = world("ttl");
    let mut s = w.serve();
    let sid = s.open(r#","ttl":2"#);
    w.assert_the_app_is_up();
    w.assert_nothing_left();
    let after = s.call("iris_observe", &format!(r#"{{"session":"{sid}"}}"#));
    assert_ne!(state(&after), "observed", "{after:?}");
}

#[test]
fn a_server_that_ends_or_is_terminated_takes_its_held_app_with_it() {
    for signal in [None, Some("TERM"), Some("HUP"), Some("INT")] {
        let w = world("exit");
        let mut s = w.serve();
        s.open("");
        w.assert_the_app_is_up();
        match signal {
            None => drop(s.stdin.take()),
            Some(name) => assert!(Command::new("kill").args(["-s", name, &s.child.id().to_string()]).status().unwrap().success()),
        }
        within(30, "the server did not end", || s.child.try_wait().unwrap().is_some());
        w.assert_nothing_left();
    }
}

#[test]
fn a_killed_server_leaves_a_held_app_that_the_next_iris_ends() {
    let w = world("kill9");
    let mut s = w.serve();
    s.open("");
    w.assert_the_app_is_up();
    let helper = w.helper().unwrap();
    s.child.kill().unwrap();
    s.child.wait().unwrap();
    std::thread::sleep(Duration::from_millis(500));
    assert!(!w.processes().is_empty() && w.folders().len() == 1, "the control: a SIGKILLed server leaves the detached service");
    let listed = w.iris(&["session", "list", "--json"]);
    w.assert_nothing_left();
    assert!(!running(helper), "{listed}");
}

#[test]
fn a_held_app_closed_from_another_shell_is_torn_down_by_its_holder() {
    let w = world("other");
    let mut s = w.serve();
    let sid = s.open("");
    w.assert_the_app_is_up();
    let closed = w.iris(&["session", "close", &sid, "--json"]);
    assert!(closed.contains(r#""state": "terminated""#) || closed.contains(r#""state": "killed""#) || closed.contains(r#""state": "already-gone""#), "{closed}");
    w.assert_nothing_left();
}

#[test]
fn the_shell_probes_an_app_and_holds_one_until_it_is_told_to_stop() {
    let w = world("cli");
    let probed = w.iris(&["session", "open", "--repo", "desk", "--json"]);
    assert!(probed.contains(r#""state": "probed""#) && probed.contains("sample-desk://app/"), "{probed}");
    w.assert_nothing_left();
    for signal in ["TERM", "HUP", "INT"] {
        std::fs::remove_file(w.root.join("app/helper")).unwrap();
        let mut held = w.command(&["session", "open", "--repo", "desk", "--hold", "--json"]).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
        let mut said = String::new();
        let mut out = BufReader::new(held.stdout.take().unwrap());
        while !said.contains("\"session\"") {
            assert!(out.read_line(&mut said).unwrap() > 0, "{said}");
        }
        assert!(said.contains(r#""state": "opened""#), "{said}");
        w.assert_the_app_is_up();
        assert!(Command::new("kill").args(["-s", signal, &held.id().to_string()]).status().unwrap().success());
        within(30, "the hold did not end", || held.try_wait().unwrap().is_some());
        w.assert_nothing_left();
    }
}

#[test]
fn an_app_that_never_becomes_ready_is_no_session_and_leaves_nothing() {
    let w = world("unready");
    let at = w.root.join("config/iris/profiles/desk.json");
    let body = std::fs::read_to_string(&at).unwrap().replace(r#""text": "Welcome""#, r#""text": "Never there""#).replace(r#""ready_timeout": 30"#, r#""ready_timeout": 3"#);
    std::fs::write(&at, body).unwrap();
    let mut s = w.serve();
    let out = s.call("iris_open", r#"{"repo":"desk"}"#);
    assert_ne!(state(&out), "opened", "{out:?}");
    assert!(reason(&out).contains("Never there"), "{out:?}");
    w.assert_nothing_left();
}

#[test]
fn two_held_apps_are_two_instances_and_one_that_dies_takes_only_its_own() {
    let w = world("two");
    let mut s = w.serve();
    let first = s.open("");
    let out = s.call("iris_open", r#"{"repo":"desk","route":"settings"}"#);
    assert_eq!(state(&out), "opened", "{out:?}");
    let second = out.get("session").and_then(Value::as_str).unwrap().to_string();
    assert_eq!(w.folders().len(), 2);
    assert!(s.names(&second).contains("Save") && s.names(&first).contains("Get started"));
    // the first app dies under its holder
    let pid: u32 = first.trim_start_matches('s').parse().unwrap();
    iris_proc::pin::pin(pid).unwrap().signal(iris_proc::sys::Sig::Kill, None).unwrap();
    within(30, "the dead app's instance was not ended", || w.folders().len() == 1);
    let gone = s.call("iris_observe", &format!(r#"{{"session":"{first}"}}"#));
    assert_ne!(state(&gone), "observed", "{gone:?}");
    assert!(s.names(&second).contains("Save"), "the other app is untouched");
    assert_eq!(state(&s.call("iris_close", &format!(r#"{{"session":"{second}"}}"#))), "closed");
    within(30, "the second app's instance was not ended", || w.folders().is_empty() && w.processes().is_empty());
}

#[test]
fn nothing_a_held_app_starts_can_open_the_users_browser() {
    let w = world("open");
    let (path, browser) = openers::fake_user(&w.root);
    let mut command = w.command(&["mcp"]);
    command.env("PATH", path).env("BROWSER", browser);
    let mut s = Server::start(command);
    s.open("");
    openers::assert_all_blocked(&w.root, &w.root.join("app"));
}

#[test]
fn a_page_the_app_loads_by_itself_is_guarded_from_its_start() {
    let w = world("newdoc");
    let mut s = w.serve();
    let sid = s.open("");
    let acted = s.click(&sid, "button", "Move on");
    assert_eq!(state(&acted), "acted", "{acted:?}");
    // no call of iris's between the load of the next page and its own leaving
    std::thread::sleep(Duration::from_secs(4));
    assert_eq!(w.elsewhere_hits(), "", "the new page was not guarded: its navigation went out");
    let seen = s.call("iris_observe", &format!(r#"{{"session":"{sid}"}}"#));
    assert_eq!(state(&seen), "refused:target", "{seen:?}");
    assert!(reason(&seen).contains("asked to navigate"), "{seen:?}");
    assert!(s.names(&sid).contains("Still here"));
}

#[test]
fn an_app_whose_window_cannot_be_guarded_is_not_held() {
    let w = world("noapi");
    std::fs::write(w.root.join("app/no-navigation-api"), "").unwrap();
    let mut s = w.serve();
    let out = s.call("iris_open", r#"{"repo":"desk"}"#);
    assert_ne!(state(&out), "opened", "{out:?}");
    assert!(reason(&out).contains("guard"), "{out:?}");
    w.assert_nothing_left();
}

/// Every `.png` anywhere under `root`.
fn pictures(root: &std::path::Path) -> Vec<PathBuf> {
    let (mut found, mut dirs) = (Vec::new(), vec![root.to_path_buf()]);
    while let Some(d) = dirs.pop() {
        for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
            match e.file_type() {
                Ok(t) if t.is_dir() => dirs.push(e.path()),
                _ if e.path().extension().is_some_and(|x| x == "png") => found.push(e.path()),
                _ => {}
            }
        }
    }
    found
}

#[test]
fn a_window_that_leaves_as_it_is_photographed_leaves_no_picture() {
    // into the session's own folder, and at a path the caller names
    for named in [false, true] {
        let w = world("shot");
        let mut s = w.serve();
        let sid = s.open("");
        let args = if named { format!(r#","out":"{}","outside_root":true"#, w.root.join("asked.png").display()) } else { String::new() };
        std::fs::write(w.root.join("app/jump-at-shot"), "").unwrap();
        let out = s.call("iris_snap", &format!(r#"{{"session":"{sid}"{args}}}"#));
        assert_eq!(state(&out), "refused:target", "{named}: {out:?}");
        assert!(w.elsewhere_hits().contains("shot"), "the control: the window left during the snap");
        assert_eq!(pictures(&w.root), Vec::<PathBuf>::new(), "{named}: a picture of the other origin was left");
    }
}

#[test]
fn an_open_that_is_cancelled_or_interrupted_stops_waiting_for_the_app() {
    for interrupt in [false, true] {
        let w = world("cancel");
        let at = w.root.join("config/iris/profiles/desk.json");
        let body = std::fs::read_to_string(&at).unwrap().replace(r#""text": "Welcome""#, r#""text": "Never there""#).replace(r#""ready_timeout": 30"#, r#""ready_timeout": 120"#);
        std::fs::write(&at, body).unwrap();
        let mut s = w.serve();
        let id = s.begin_open();
        w.assert_the_app_is_up();
        std::thread::sleep(Duration::from_secs(3));
        if interrupt {
            assert!(Command::new("kill").args(["-s", "INT", &s.child.id().to_string()]).status().unwrap().success());
            within(20, "the server is still waiting for the app", || s.child.try_wait().unwrap().is_some());
        } else {
            s.send(&format!(r#"{{"jsonrpc":"2.0","method":"notifications/cancelled","params":{{"requestId":{id}}}}}"#));
        }
        w.assert_nothing_left();
    }
}

#[test]
fn an_app_whose_documents_the_guard_cannot_watch_is_not_held() {
    let w = world("opaque");
    let mut s = w.serve();
    let out = s.call("iris_open", r#"{"repo":"desk","route":"opaque"}"#);
    assert_ne!(state(&out), "opened", "{out:?}");
    assert!(reason(&out).contains("guard") && reason(&out).contains("opaque origin"), "{out:?}");
    w.assert_nothing_left();
}
