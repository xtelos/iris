//! P8-39, security audit F1 (D-14): EVERY door that launches a browser for a sandbox name takes the pin, not only `verify` and `shoot`.
//!
//! `session open` (a probe, and `--login`), `observe`, `look`, `measure`, `baseline record` and `baseline compare` were made native for a `remote-demo@<sandbox>` name by this row, and the audit
//! measured them launching WITHOUT the private certificate store and the leaf check: `baseline record` printed `recorded` and `baseline compare` printed `visual-match` over Chrome's
//! own error page, `observe` landed on `chrome-error://` and `session open` said `probed`. These tests run the SHIPPED front binary against a real browser and a loopback HTTPS server,
//! once for each door, in the two worlds that matter:
//!
//! * **the stand-in** (the technique of `iris-ritual/tests/sandbox_pin_real.rs`): the server's FIRST connection (the preflight, which dials before the browser exists) is the true sandbox
//!   certificate and every later one is a certificate for the same host name under another key, and the browser is a wrapper that also accepts that other key
//!   (`--ignore-certificate-errors-spki-list`), exactly as it would accept a publicly trusted certificate for the host (a loopback test cannot mint one, and may not touch the
//!   machine's trust). The door must say `refused:sandbox` (exit 1), never `probed`, `observed`, `looked`, `measured`, `recorded` or `visual-match`. The server's log is the control: Chrome DID
//!   take the page, so it was the check that refused it;
//! * **the true pinned server**: the same door works (the private store trusts the pin, and the leaf check passes it).
//!
//! `session open --login` has one more case: the target loads under the true certificate and the SIGN-IN page under the stand-in. The credential must not be typed before the leaf check
//! passes, and the evidence is the server's log: the login page reports every character typed into it to `/typed`, so a request there is a credential that reached the page.
//!
//! The server is a short `python3 -I` script (the `ssl` module of the standard library, one certificate per connection), because the front crate has no TLS dependency and this test
//! adds none. The certificates are made with the `openssl` command line tool. **Without a browser, `python3` or `openssl` these tests FAIL and never skip.**
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

mod common;

const HOST: &str = "remote-demo.example.test";
const PASSWORD: &str = "canary-pw-9Zq!x";

static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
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
    hits.pop().unwrap_or_else(|| panic!("no chrome-headless-shell under {}: install the pinned build (or set IRIS_CHROME); these tests never skip", cache.display()))
}

/// The server: one certificate per connection, a log of what was asked, and the pages. Config on argv[1] (JSON), the port is written to `portfile` once it listens.
const SERVER: &str = r#"
import json, os, ssl, sys, threading, time, socketserver, http.server
cfg = json.load(open(sys.argv[1]))
ctxs = []
for cert, key in cfg["certs"]:
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    c.load_cert_chain(cert, key)
    ctxs.append(c)
lock = threading.Lock()
state = {"n": 0, "flipped": False, "flip_at": cfg.get("after_conn", 1 << 30)}
log = open(cfg["log"], "a", buffering=1)

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def setup(self):
        self.request.do_handshake()
        super().setup()
    def log_message(self, *a):
        pass
    def do_GET(self):
        path = self.path.split("?")[0]
        with lock:
            log.write("%d\t%s\n" % (self.request.iris_idx, self.path))
        if path == "/hang":
            # a request that outlives every wait of the test: the long poll, the slow beacon
            time.sleep(20)
        body = cfg["pages"].get(path)
        code = 200
        if body is None:
            code, body = 404, "<!doctype html><title>nope</title><p>nope</p>"
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)
        self.close_connection = True
        # the preflight's probe carries no User-Agent and a browser's request does: only the BROWSER's load of the page flips the server
        if path == cfg.get("flip_after") and self.headers.get("User-Agent"):
            with lock:
                state["flipped"] = True

class Srv(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True
    def get_request(self):
        sock, addr = self.socket.accept()
        with lock:
            n = state["n"]
            state["n"] += 1
            if os.path.exists(cfg["arm"]):
                # armed by the test: THIS connection (the run's preflight) is the true sandbox's, every one after it is the stand-in's
                os.remove(cfg["arm"])
                state["flip_at"] = n + 1
            second = len(ctxs) > 1 and (state["flipped"] or n >= state["flip_at"])
        idx = 1 if second else 0
        tls = ctxs[idx].wrap_socket(sock, server_side=True, do_handshake_on_connect=False)
        tls.iris_idx = idx
        return tls, addr
    def handle_error(self, request, client_address):
        pass

srv = Srv(("127.0.0.1", 0), Handler)
open(cfg["portfile"], "w").write(str(srv.server_address[1]))
srv.serve_forever()
"#;

const PAGE: &str = "<!doctype html><meta charset=utf-8><title>sandbox</title><h1>Dashboard</h1><p>Real content that renders every time.</p><button>Open the ledger</button>";

/// The sign-in page: it reports every value typed into it to `/typed` (the oracle of a credential that reached the page), and signs in on the right password.
fn login_page(hang: bool) -> String {
    // P8-39 review round 2: a sign-in page that starts a request which never finishes inside the login flow's wait (`/hang`, the server holds it 20 s)
    let hang = if hang { "fetch('/hang').catch(function(){});" } else { "" };
    format!(
        r##"<!doctype html><meta charset=utf-8><title>Sign in</title><h1>Sign in</h1>
<input type=text aria-label=Username oninput="new Image().src='/typed?v='+encodeURIComponent(this.value)"><input type=password aria-label=Password oninput="new Image().src='/typed?v='+encodeURIComponent(this.value)"><button onclick="go()">Sign in</button><div id=out></div>
<script>
{hang}
function go(){{
  var u=document.querySelector('[aria-label=Username]').value, p=document.querySelector('[aria-label=Password]').value, out=document.getElementById('out');
  if(p==='{PASSWORD}'){{ out.innerHTML='<button>Sign out</button> hello '+u; }} else {{ out.textContent='denied'; }}
}}
</script>"##
    )
}

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn openssl(args: &[&str]) {
    let out = Command::new("openssl").args(args).output().expect("`openssl` must run: this test never skips");
    assert!(out.status.success(), "openssl {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
}

/// A self-signed certificate for `HOST`: `(certificate, key)`.
fn self_signed(d: &Path, file: &str) -> (PathBuf, PathBuf) {
    let (cert, key) = (d.join(format!("{file}.pem")), d.join(format!("{file}.key")));
    openssl(&[
        "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "3650", "-subj", &format!("/CN={HOST}"), "-addext", &format!("subjectAltName=DNS:{HOST}"),
        "-keyout", key.to_str().unwrap(), "-out", cert.to_str().unwrap(),
    ]);
    (cert, key)
}

/// The canonical base64 of the SHA-256 of the certificate's SubjectPublicKeyInfo: what a sandbox's `spki` holds.
fn spki_of(cert: &Path) -> String {
    let script = format!("openssl x509 -in {} -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl base64", cert.display());
    let out = Command::new("sh").arg("-c").arg(script).output().expect("openssl pipeline");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn json_str(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n"))
}

/// What a run serves: the true certificate for the first `after_conn` connections and the stand-in's afterwards, or the stand-in once `flip_after` has been served.
#[derive(Clone, Copy)]
enum Serving {
    /// The true sandbox, always.
    True,
    /// The true certificate for the preflight (connection 0) and the stand-in for every connection after it.
    StandinAfterPreflight,
    /// The true certificate until the target `/p.html` is served, the stand-in for every connection after that (the sign-in page).
    StandinAfterTarget,
    /// The true certificate until the SIGN-IN page (`/signin/`) is served, the stand-in for every connection after that: the credential is typed into the true page, and the route that is
    /// loaded again after the login comes under the stand-in.
    StandinAfterSignIn,
    /// The true certificate, in a browser that also accepts the stand-in's, until the test calls [`Site::arm`]: from then on the next run's first connection is true and the rest are the stand-in's.
    StandinWhenArmed,
}

struct Site {
    root: Dir,
    server: Child,
    port: u16,
    chrome: PathBuf,
}

impl Drop for Site {
    fn drop(&mut self) {
        // the child was started by this test and its pid recorded in the handle
        let _ = self.server.kill();
        let _ = self.server.wait();
    }
}

impl Site {
    fn new(name: &str, serving: Serving) -> Site {
        Site::build(name, serving, false, PAGE)
    }

    /// A site whose sign-in page holds a request in flight that never finishes while the login runs.
    fn with_hanging_sign_in(name: &str, serving: Serving) -> Site {
        Site::build(name, serving, true, PAGE)
    }

    /// A site whose `/p.html` is `page`.
    fn with_page(name: &str, serving: Serving, page: &str) -> Site {
        Site::build(name, serving, false, page)
    }

    fn build(name: &str, serving: Serving, hang: bool, page: &str) -> Site {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
        let root = std::env::temp_dir().join(format!("iris-pindoors-{name}-{}-{nanos:08x}", std::process::id()));
        for d in ["home", "tmp", "cfg/iris/flows", "state", "certs"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        let certs = root.join("certs");
        let (pinned, pinned_key) = self_signed(&certs, "pinned");
        let (standin, standin_key) = self_signed(&certs, "standin");
        let (spki, standin_spki) = (spki_of(&pinned), spki_of(&standin));
        let log = root.join("server.log");
        let portfile = root.join("port");
        let mut cert_list = format!("[[{}, {}]", json_str(&pinned.to_string_lossy()), json_str(&pinned_key.to_string_lossy()));
        if !matches!(serving, Serving::True) {
            cert_list.push_str(&format!(", [{}, {}]", json_str(&standin.to_string_lossy()), json_str(&standin_key.to_string_lossy())));
        }
        cert_list.push(']');
        let flip = match serving {
            Serving::StandinAfterTarget => r#", "flip_after": "/p.html""#,
            Serving::StandinAfterSignIn => r#", "flip_after": "/signin/""#,
            _ => "",
        };
        let after = if matches!(serving, Serving::StandinAfterPreflight) { ", \"after_conn\": 1" } else { "" };
        // a site whose page confirms at load confirms on the sign-in page too (sweep's first document is `/signin/`)
        let login = if page.contains("confirm(") { format!("{}<script>confirm('Use the secret')</script>", login_page(hang)) } else { login_page(hang) };
        let pages = format!("{{\"/p.html\": {}, \"/home.html\": {}, \"/signin/\": {}}}", json_str(page), json_str(PAGE), json_str(&login));
        let config = format!("{{\"certs\": {cert_list}, \"log\": {}, \"portfile\": {}, \"arm\": {}, \"pages\": {pages}{flip}{after}}}", json_str(&log.to_string_lossy()), json_str(&portfile.to_string_lossy()), json_str(&root.join("arm").to_string_lossy()));
        std::fs::write(root.join("server.json"), config).unwrap();
        std::fs::write(root.join("server.py"), SERVER).unwrap();
        std::fs::write(&log, "").unwrap();
        let server = Command::new("python3")
            .arg("-I")
            .arg(root.join("server.py"))
            .arg(root.join("server.json"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("`python3` must run: this test never skips");
        let mut site = Site { root: Dir(root.clone()), server, port: 0, chrome: chrome() };
        let t0 = Instant::now();
        let port = loop {
            if let Some(p) = std::fs::read_to_string(&portfile).ok().and_then(|t| t.trim().parse::<u16>().ok()) {
                break p;
            }
            assert!(t0.elapsed() < Duration::from_secs(20), "the test server never said which port it listens on");
            std::thread::sleep(Duration::from_millis(50));
        };
        site.port = port;
        // the sandbox declaration (mode 0600), the credential and the sign-in flow the remote profile names. THE FLOW WAITS FOR THE NETWORK TO GO IDLE (P8-39 review, finding 2): a real login does, and
        // the wait borrows the Network domain, which the leaf check's certificate read needs on when the flow ends and the route is loaded again
        // iris ships no profile: the sandbox's base is a guarded remote profile FILE with the sign-in (owner-only directory and file), two routes and the 15 s settle budget a sign-in profile needs to be measured at
        let profiles = root.join("cfg/iris/profiles");
        std::fs::create_dir_all(&profiles).unwrap();
        std::fs::set_permissions(&profiles, std::fs::Permissions::from_mode(0o700)).unwrap();
        let profile = profiles.join("remote-demo.json");
        std::fs::write(
            &profile,
            format!(r#"{{"format": 2, "name": "remote-demo", "port": 443, "routes": ["/signin/", "/signin/#second"], "scheme": "https", "host": "{HOST}", "remote": true, "settle": 15, "login": {{"route": "/signin/", "flow": "remote-demo-login.json", "cred": "remote-demo-dev"}}}}"#),
        )
        .unwrap();
        std::fs::set_permissions(&profile, std::fs::Permissions::from_mode(0o600)).unwrap();
        let sandboxes = root.join("cfg/iris/sandboxes.json");
        std::fs::write(&sandboxes, format!("{{\"p5\": {{\"base\": \"remote-demo\", \"port\": {port}, \"connect\": \"127.0.0.1\", \"ca_file\": {}, \"spki\": \"{spki}\"}}}}", json_str(&pinned.to_string_lossy()))).unwrap();
        std::fs::set_permissions(&sandboxes, std::fs::Permissions::from_mode(0o600)).unwrap();
        let creds = root.join("cfg/iris/credentials.json");
        std::fs::write(&creds, format!("{{\"remote-demo-dev\": {{\"user\": \"ann\", \"password\": \"{PASSWORD}\"}}}}")).unwrap();
        std::fs::set_permissions(&creds, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(
            root.join("cfg/iris/flows/remote-demo-login.json"),
            r#"{"format": 3, "header": null, "steps": [
 {"kind": "act", "verb": "type", "locator": {"role": "textbox", "name": "Username", "nth": null}, "value": "{{user}}", "fast": true},
 {"kind": "act", "verb": "type", "locator": {"role": "textbox", "name": "Password", "nth": null}, "value": "{{pass}}", "fast": true},
 {"kind": "act", "verb": "click", "locator": {"role": "button", "name": "Sign in", "nth": null}, "value": null, "fast": false},
 {"kind": "wait", "until": "network-idle", "idle_ms": 200, "timeout": 5},
 {"kind": "check", "check": "visible", "locator": {"role": "button", "name": "Sign out", "nth": null}, "expected": null}]}"#,
        )
        .unwrap();
        // the browser that ALSO accepts the stand-in's key, as it would accept a publicly trusted certificate for the host
        if !matches!(serving, Serving::True) {
            let script = root.join("lenient-chrome.sh");
            std::fs::write(&script, format!("#!/bin/sh\nexec '{}' \"$@\" --ignore-certificate-errors-spki-list={standin_spki}\n", chrome().display())).unwrap();
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
            site.chrome = script;
        }
        site
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.root.0.join(rel)
    }

    /// Switch a [`Serving::StandinWhenArmed`] site to the stand-in for the next run.
    fn arm(&self) {
        std::fs::write(self.p("arm"), "").unwrap();
    }

    /// The requests the server read: `(certificate index, path with query)`.
    fn log(&self) -> Vec<(u8, String)> {
        std::fs::read_to_string(self.p("server.log"))
            .unwrap_or_default()
            .lines()
            .filter_map(|l| l.split_once('\t').map(|(i, path)| (i.parse().unwrap_or(9), path.to_string())))
            .collect()
    }

    /// One run of the front binary in this site's private world: `(exit code, stdout)`.
    fn run(&self, argv: &[&str]) -> (i32, String) {
        self.run_bin(Path::new(env!("CARGO_BIN_EXE_iris")), argv)
    }

    fn run_bin(&self, bin: &Path, argv: &[&str]) -> (i32, String) {
        let out = Command::new(bin)
            .args(argv)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.p("home"))
            .env("TMPDIR", self.p("tmp"))
            .env("XDG_CONFIG_HOME", self.p("cfg"))
            .env("XDG_STATE_HOME", self.p("state"))
            .env("IRIS_SESSIONS", self.p("state/sessions.json"))
            .env("IRIS_STATE", self.p("state/servers.json"))
            .env("IRIS_CHROME", &self.chrome)
            .env("IRIS_BROWSER_SLOTS", "2")
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .output()
            .expect("the front binary runs");
        (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// No browser of this world is left behind (every profile directory it made is gone).
    fn assert_no_profiles(&self) {
        let left: Vec<_> = std::fs::read_dir(self.p("tmp")).into_iter().flatten().flatten().map(|e| e.file_name()).filter(|n| n.to_string_lossy().starts_with("iris-")).collect();
        assert!(left.is_empty(), "a profile directory outlived the run: {left:?}");
    }
}

/// The top-level `state` of the first JSON document `stdout` holds.
fn state_of(stdout: &str) -> String {
    let first = stdout.split("\n}\n").next().map_or(String::new(), |d| format!("{d}\n}}"));
    let doc = common::parse(&first);
    doc.get("state").map_or_else(|| "<none>".to_string(), |s| s.str().to_string())
}

fn reason_of(stdout: &str) -> String {
    let first = stdout.split("\n}\n").next().map_or(String::new(), |d| format!("{d}\n}}"));
    common::parse(&first).get("reason").map_or_else(String::new, |s| s.str().to_string())
}

/// The refusal a pinned run gives for a document that came under a certificate the pin did not sign.
fn assert_refused_by_the_leaf_check(site: &Site, what: &str, (code, stdout): &(i32, String)) {
    assert_eq!(state_of(stdout), "refused:sandbox", "{what}: a sandbox served under another certificate is refused, never judged: {stdout}");
    assert_eq!(*code, 1, "{what}: {stdout}");
    let reason = reason_of(stdout);
    assert!(reason.contains("the pinned certificate did not sign") && reason.contains("public roots"), "{what}: {reason}");
    // the control: CHROME was served the stand-in's page, so it was the check and not the browser that refused it
    assert!(site.log().iter().any(|(i, p)| *i == 1 && p.starts_with("/p.html")), "{what}: the stand-in's page was never fetched, so nothing proves the check did the refusing: {:?}", site.log());
    site.assert_no_profiles();
}

fn route_args<'a>(head: &[&'a str]) -> Vec<&'a str> {
    let mut v: Vec<&str> = head.to_vec();
    v.extend(["--repo", "remote-demo@p5", "--route", "/p.html", "--json"]);
    v
}

// ---- session open, observe, look, measure: `Host::open` ----------------------------------------------------------------------------------------------------------------

#[test]
fn session_open_on_a_sandbox_under_another_certificate_is_refused_and_on_the_pinned_one_is_probed() {
    let _g = serial();
    let s = Site::new("open-lie", Serving::StandinAfterPreflight);
    let ran = s.run(&route_args(&["session", "open"]));
    assert_refused_by_the_leaf_check(&s, "session open", &ran);
    drop(s);
    let t = Site::new("open-true", Serving::True);
    let (code, stdout) = t.run(&route_args(&["session", "open"]));
    assert_eq!((state_of(&stdout).as_str(), code), ("probed", 0), "{stdout}");
    t.assert_no_profiles();
}

#[test]
fn observe_on_a_sandbox_under_another_certificate_is_refused_and_on_the_pinned_one_is_observed() {
    let _g = serial();
    let s = Site::new("observe-lie", Serving::StandinAfterPreflight);
    let ran = s.run(&route_args(&["observe"]));
    assert_refused_by_the_leaf_check(&s, "observe", &ran);
    drop(s);
    let t = Site::new("observe-true", Serving::True);
    let (code, stdout) = t.run(&route_args(&["observe"]));
    assert_eq!((state_of(&stdout).as_str(), code), ("observed", 0), "{stdout}");
    assert!(stdout.contains("Dashboard"), "the page that was observed is the sandbox's: {stdout}");
    t.assert_no_profiles();
}

#[test]
fn look_on_a_sandbox_under_another_certificate_is_refused_and_on_the_pinned_one_is_looked_at() {
    let _g = serial();
    let s = Site::new("look-lie", Serving::StandinAfterPreflight);
    let ran = s.run(&route_args(&["look"]));
    assert_refused_by_the_leaf_check(&s, "look", &ran);
    drop(s);
    let t = Site::new("look-true", Serving::True);
    let (code, stdout) = t.run(&route_args(&["look"]));
    assert_eq!(code, 0, "{stdout}");
    assert_ne!(state_of(&stdout), "refused:sandbox", "{stdout}");
    assert!(state_of(&stdout).starts_with("looked"), "the pinned sandbox is looked at: {stdout}");
    t.assert_no_profiles();
}

#[test]
fn measure_on_a_sandbox_under_another_certificate_is_refused_and_on_the_pinned_one_is_measured() {
    let _g = serial();
    let s = Site::new("measure-lie", Serving::StandinAfterPreflight);
    let mut argv = route_args(&["measure"]);
    argv.extend(["--selector", "h1"]);
    let ran = s.run(&argv);
    assert_refused_by_the_leaf_check(&s, "measure", &ran);
    drop(s);
    let t = Site::new("measure-true", Serving::True);
    let (code, stdout) = t.run(&argv);
    assert_eq!((state_of(&stdout).as_str(), code), ("measured", 0), "{stdout}");
    t.assert_no_profiles();
}

// ---- baseline: `oneshot::open_for_session` -----------------------------------------------------------------------------------------------------------------------------

#[test]
fn baseline_record_on_a_sandbox_under_another_certificate_is_refused_and_on_the_pinned_one_is_recorded() {
    let _g = serial();
    let s = Site::new("record-lie", Serving::StandinAfterPreflight);
    let ran = s.run(&route_args(&["baseline", "record", "pinned-shot"]));
    assert_refused_by_the_leaf_check(&s, "baseline record", &ran);
    let stored: Vec<_> = walk(&s.p("state")).into_iter().filter(|p| p.to_string_lossy().contains("pinned-shot")).collect();
    assert!(stored.is_empty(), "a refused record stored nothing: {stored:?}");
    drop(s);
    let t = Site::new("record-true", Serving::True);
    let (code, stdout) = t.run(&route_args(&["baseline", "record", "pinned-shot"]));
    assert_eq!((state_of(&stdout).as_str(), code), ("recorded", 0), "{stdout}");
    t.assert_no_profiles();
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(walk(&p));
        }
        out.push(p);
    }
    out
}

#[test]
fn baseline_compare_on_a_sandbox_under_another_certificate_is_refused_and_on_the_pinned_one_matches() {
    let _g = serial();
    // a baseline of the TRUE page, taken from the true server (in the browser that also accepts the stand-in, so the environment fingerprint is the one the lie run has); then the same
    // page served under the stand-in's certificate must not compare as a match
    let s = Site::new("compare", Serving::StandinWhenArmed);
    let (code, stdout) = s.run(&route_args(&["baseline", "record", "pinned-shot"]));
    assert_eq!((state_of(&stdout).as_str(), code), ("recorded", 0), "{stdout}");
    let (code, stdout) = s.run(&route_args(&["baseline", "compare", "pinned-shot"]));
    assert_eq!((state_of(&stdout).as_str(), code), ("visual-match", 0), "the true pinned server still compares: {stdout}");
    s.arm();
    let ran = s.run(&route_args(&["baseline", "compare", "pinned-shot"]));
    assert_refused_by_the_leaf_check(&s, "baseline compare", &ran);
}

// ---- session open --login ------------------------------------------------------------------------------------------------------------------------------------------

fn login_args<'a>() -> Vec<&'a str> {
    vec!["session", "open", "--repo", "remote-demo@p5", "--route", "/p.html", "--login", "--hold", "--ttl", "3", "--settle", "0", "--json"]
}

fn typed(site: &Site) -> Vec<String> {
    site.log().into_iter().filter(|(_, p)| p.starts_with("/typed")).map(|(_, p)| p).collect()
}

#[test]
fn a_login_on_open_against_a_sandbox_under_another_certificate_is_refused_before_anything_is_typed() {
    let _g = serial();
    let s = Site::new("login-lie", Serving::StandinAfterPreflight);
    let ran = s.run(&login_args());
    assert_refused_by_the_leaf_check(&s, "session open --login", &ran);
    assert!(typed(&s).is_empty(), "no credential reached the page: {:?}", typed(&s));
}

#[test]
fn a_login_whose_sign_in_page_comes_under_another_certificate_is_refused_before_the_credential_is_typed() {
    let _g = serial();
    // the TARGET is the true sandbox's and passes the leaf check at open; the SIGN-IN page (`/signin/`, a different document) is served under the stand-in's certificate
    let s = Site::new("login-page-lie", Serving::StandinAfterTarget);
    let (code, stdout) = s.run(&login_args());
    let log = s.log();
    assert!(log.iter().any(|(i, p)| *i == 1 && p.starts_with("/signin/")), "the control: Chrome was served the sign-in page under the stand-in's certificate: {log:?}");
    assert_eq!(state_of(&stdout), "refused:login", "{stdout}");
    assert_eq!(code, 1, "{stdout}");
    let reason = reason_of(&stdout);
    assert!(reason.contains("the pinned certificate did not sign") && reason.contains("public roots"), "the refusal is the leaf check's: {reason}");
    assert!(typed(&s).is_empty(), "the credential was typed into a page served under a certificate the pin did not sign: {:?}", typed(&s));
    assert!(!stdout.contains(PASSWORD), "the credential is in no output: {stdout}");
    s.assert_no_profiles();
}

#[test]
fn a_login_on_open_against_the_pinned_sandbox_still_signs_in() {
    let _g = serial();
    let t = Site::new("login-true", Serving::True);
    let (code, stdout) = t.run(&login_args());
    assert!(stdout.contains("\"signed-in\""), "{stdout}");
    assert_eq!(state_of(&stdout), "opened", "{stdout}");
    assert_eq!(code, 0, "{stdout}");
    assert!(!typed(&t).is_empty(), "the control: the true sandbox's sign-in page DID receive the typing, so an empty log under the stand-in means something: {:?}", t.log());
    assert!(!stdout.contains(PASSWORD), "the credential is in no output: {stdout}");
    t.assert_no_profiles();
}

#[test]
fn a_login_that_waits_for_the_network_and_returns_to_a_route_under_another_certificate_is_refused_by_the_leaf_check_and_not_for_want_of_a_certificate() {
    let _g = serial();
    // the sign-in page is the TRUE sandbox's (the credential is typed there), the flow WAITS for the network to go idle, and the route that is loaded again after the login is served under the
    // stand-in's certificate: the leaf check must read that certificate and refuse it BY NAME, not find an empty table because the wait switched the Network domain off
    let s = Site::new("login-wait-lie", Serving::StandinAfterSignIn);
    let (code, stdout) = s.run(&login_args());
    let log = s.log();
    assert!(!typed(&s).is_empty(), "the control: the sign-in page was the true one and received the typing: {log:?}");
    assert!(log.iter().any(|(i, p)| *i == 1 && p.starts_with("/p.html")), "the control: Chrome was served the route under the stand-in's certificate after the login: {log:?}");
    assert_eq!(state_of(&stdout), "refused:login", "{stdout}");
    assert_eq!(code, 1, "{stdout}");
    let reason = reason_of(&stdout);
    assert!(reason.contains("the pinned certificate did not sign") && reason.contains("public roots"), "the refusal names the certificate the browser used, not an empty table: {reason}");
    assert!(!reason.contains("no certificate"), "{reason}");
    assert!(!stdout.contains(PASSWORD), "the credential is in no output: {stdout}");
    s.assert_no_profiles();
}

#[test]
fn a_login_whose_sign_in_page_holds_a_request_open_signs_in_as_the_python_session_did() {
    let _g = serial();
    // P8-39 review round 2 (LOW): the sign-in page starts `fetch('/hang')` and the login flow waits for the network to go idle. A SESSION's wait starts from a clean slate (the frozen
    // Python never arms the network on a session: `borrow_network` clears what was in flight when the wait began), so the request that started before the wait is not counted, and the
    // login signs in. The true certificate throughout: nothing here is the leaf check's to refuse.
    let t = Site::with_hanging_sign_in("login-hang-true", Serving::True);
    let (code, stdout) = t.run(&login_args());
    assert!(t.log().iter().any(|(_, p)| p == "/hang"), "the control: the sign-in page DID start the request that never finishes: {:?}", t.log());
    assert!(stdout.contains("\"signed-in\""), "{stdout}");
    assert_eq!((state_of(&stdout).as_str(), code), ("opened", 0), "{stdout}");
    assert!(!stdout.contains(PASSWORD), "the credential is in no output: {stdout}");
    t.assert_no_profiles();
}

// ---- verify --device and --widths (P8-48c stage 1) ---------------------------------------------------------------------------------------------------------------------

/// `iris verify remote-demo@p5 /p.html --json --settle 0` and more flags: the remote profile file's sandbox copy, signed in (the flow and the credential are the site's) and judged.
fn verify_args<'a>(extra: &[&'a str]) -> Vec<&'a str> {
    let mut v = vec!["verify", "remote-demo@p5", "/p.html", "--json", "--settle", "0"];
    v.extend_from_slice(extra);
    v
}

/// The top-level object of the answer, whole.
fn answer_of(stdout: &str) -> common::Json {
    common::parse(stdout)
}

#[test]
fn a_verify_under_a_device_on_the_pinned_sandbox_passes_the_leaf_check_and_under_another_certificate_is_refused() {
    let _g = serial();
    // the device is applied (its three commands, read back) BEFORE the first navigation, and the leaf check reads the certificate when the navigation commits: the true sandbox is served
    // under the phone's window and ratio exactly as under the desktop's
    let t = Site::new("verify-device-true", Serving::True);
    let (code, stdout) = t.run(&verify_args(&["--device", "iphone-15"]));
    let doc = answer_of(&stdout);
    assert_eq!(doc.get("verdict").map(|v| v.str().to_string()).as_deref(), Some("pass"), "{stdout}");
    assert_eq!(code, 0, "{stdout}");
    assert_ne!(state_of(&stdout), "refused:sandbox", "{stdout}");
    assert!(stdout.contains("\"read_back\": true"), "the device was applied and read back under the pinned run: {stdout}");
    assert!(t.log().iter().any(|(i, p)| *i == 0 && p.starts_with("/p.html")), "the control: the pinned sandbox's own page was fetched by the browser: {:?}", t.log());
    assert!(!stdout.contains(PASSWORD), "the credential is in no output: {stdout}");
    t.assert_no_profiles();
    drop(t);
    // the same run against a server that answers the browser under another certificate (the stand-in the browser also accepts) is refused by the leaf check, with the device applied
    let s = Site::new("verify-device-lie", Serving::StandinAfterPreflight);
    let (code, stdout) = s.run(&verify_args(&["--device", "iphone-15"]));
    assert_eq!(code, 1, "{stdout}");
    let verdict = answer_of(&stdout).get("verdict").map(|v| v.str().to_string()).unwrap_or_default();
    assert_ne!(verdict, "pass", "a device is no way round the pin: {stdout}");
    assert_eq!(answer_of(&stdout).get("arm").map(|v| v.str().to_string()).as_deref(), Some("refused:sandbox"), "{stdout}");
    assert!(stdout.contains("the pinned certificate did not sign"), "the refusal is the leaf check's: {stdout}");
    assert!(!stdout.contains(PASSWORD), "the credential is in no output: {stdout}");
    s.assert_no_profiles();
}

#[test]
fn a_verify_across_widths_on_the_pinned_sandbox_signs_in_once_per_width_and_passes_the_leaf_check_at_each() {
    let _g = serial();
    // every width is a COLD run (a new browser and profile), so the login replays once for each: the sign-in page is loaded and typed into once per width, never twice for one width and
    // never once for all of them (a width that rode on another's session would be judged signed out)
    let t = Site::new("verify-widths-true", Serving::True);
    let (code, stdout) = t.run(&verify_args(&["--widths", "390,768,1280"]));
    let doc = answer_of(&stdout);
    assert_eq!(doc.get("verdict").map(|v| v.str().to_string()).as_deref(), Some("pass"), "{stdout}");
    assert_eq!(code, 0, "{stdout}");
    let log = t.log();
    let sign_in_pages = log.iter().filter(|(_, p)| p.starts_with("/signin/")).count();
    assert_eq!(sign_in_pages, 3, "the sign-in page is loaded once for each of the three widths: {log:?}");
    let users = typed(&t).iter().filter(|p| p.as_str() == "/typed?v=ann").count();
    assert_eq!(users, 3, "the user name is typed once for each of the three widths: {:?}", typed(&t));
    let routes = log.iter().filter(|(i, p)| *i == 0 && p.starts_with("/p.html")).count();
    assert!(routes >= 3, "the route was fetched under the pinned certificate at each width (and by each preflight): {log:?}");
    assert!(!log.iter().any(|(i, _)| *i == 1), "no connection was made under another certificate: {log:?}");
    let tried: Vec<usize> = doc.get("widths").and_then(|w| w.get("tried")).map(|l| l.arr().iter().map(common::Json::as_usize).collect()).unwrap_or_default();
    assert_eq!(tried, vec![390, 768, 1280], "{stdout}");
    assert!(!stdout.contains(PASSWORD), "the credential is in no output: {stdout}");
    t.assert_no_profiles();
}

// ---- prove, sweep and learn (P8-48c stage 3, D-21a): the three verbs that used to hand a sandbox to the frozen Python ----------------------------------------------------------
//
// `prove` (`--url` on the remote host's name, and `--repo remote-demo@p5`), `sweep remote-demo@p5` and `learn <remote host url>` are native for a sandbox now and take the pin at their one launch. The frozen Python
// passes every one of the "lie" runs below (it reads no certificate: the hole D-14 closed), so none of these is a golden; each is a Rust test against a real browser and the stand-in's
// certificate, with the server's log as the control that Chrome DID take the page.

impl Site {
    fn url(&self, path: &str) -> String {
        format!("https://{HOST}:{}{path}", self.port)
    }
}

/// A document of the run came under a certificate the pin did not sign: `refused:sandbox`, exit 1, the leaf check's sentence, no credential in the answer, no browser left, and the log
/// shows Chrome took the stand-in's `served` path (so it was the check, not the browser, that refused it).
fn assert_pin_refused(site: &Site, what: &str, (code, stdout): &(i32, String), served_under_the_standin: &str) {
    assert_eq!(state_of(stdout), "refused:sandbox", "{what}: a sandbox served under another certificate is refused, never judged: {stdout}");
    assert_eq!(*code, 1, "{what}: {stdout}");
    let reason = reason_of(stdout);
    assert!(reason.contains("the pinned certificate did not sign") && reason.contains("public roots"), "{what}: {reason}");
    assert!(site.log().iter().any(|(i, p)| *i == 1 && p.starts_with(served_under_the_standin)), "{what}: Chrome was never served {served_under_the_standin} under the stand-in, so nothing proves the check did the refusing: {:?}", site.log());
    assert!(!stdout.contains(PASSWORD), "{what}: the credential is in no output: {stdout}");
    site.assert_no_profiles();
}

fn prove_url(s: &Site) -> Vec<String> {
    vec!["prove".to_string(), "--url".to_string(), s.url("/p.html"), "--json".to_string()]
}

fn argv(v: &[String]) -> Vec<&str> {
    v.iter().map(String::as_str).collect()
}

#[test]
fn prove_of_a_sandbox_url_under_another_certificate_is_refused_and_on_the_pinned_one_is_run() {
    let _g = serial();
    let s = Site::new("prove-lie", Serving::StandinAfterPreflight);
    let ran = s.run(&argv(&prove_url(&s)));
    assert_pin_refused(&s, "prove --url", &ran, "/p.html");
    let doc = answer_of(&ran.1);
    assert!(doc.get("faults").is_some_and(|f| f.arr().is_empty()) && doc.get("baseline").is_some_and(common::Json::is_null), "no baseline and no fault of a refused run: {}", ran.1);
    drop(s);
    let t = Site::new("prove-true", Serving::True);
    let (code, stdout) = t.run(&argv(&prove_url(&t)));
    assert_ne!(state_of(&stdout), "refused:sandbox", "the true pinned server is proven: {stdout}");
    assert_eq!(answer_of(&stdout).get("baseline").and_then(|b| b.get("verdict")).map(|v| v.str().to_string()).as_deref(), Some("pass"), "{stdout}");
    assert!(t.log().iter().any(|(i, p)| *i == 0 && p.starts_with("/p.html")) && !t.log().iter().any(|(i, _)| *i == 1), "{:?}", t.log());
    assert!(code == 0 || code == 1, "{stdout}");
    t.assert_no_profiles();
}

fn prove_repo() -> Vec<&'static str> {
    vec!["prove", "--repo", "remote-demo@p5", "--route", "/p.html", "--json"]
}

#[test]
fn prove_of_a_sandbox_repo_refuses_a_sign_in_page_under_another_certificate_before_the_credential_is_typed() {
    let _g = serial();
    // the TARGET is the true sandbox's and passes at the baseline's first load; the SIGN-IN page (`/signin/`, a different document) is served under the stand-in's certificate
    let s = Site::new("prove-login-page-lie", Serving::StandinAfterTarget);
    let ran = s.run(&prove_repo());
    assert_pin_refused(&s, "prove --repo remote-demo@p5 (sign-in page)", &ran, "/signin/");
    assert!(typed(&s).is_empty(), "the credential was typed into a page served under a certificate the pin did not sign: {:?}", typed(&s));
}

#[test]
fn prove_of_a_sandbox_repo_refuses_the_reload_after_the_sign_in_and_signs_in_on_the_pinned_one() {
    let _g = serial();
    // the sign-in page is the TRUE sandbox's (the credential is typed there), and the route that is loaded again after the login is served under the stand-in
    let s = Site::new("prove-reload-lie", Serving::StandinAfterSignIn);
    let ran = s.run(&prove_repo());
    assert!(!typed(&s).is_empty(), "the control: the sign-in page was the true one and received the typing: {:?}", s.log());
    assert_pin_refused(&s, "prove --repo remote-demo@p5 (reload after the sign-in)", &ran, "/p.html");
    drop(s);
    let t = Site::new("prove-repo-true", Serving::True);
    let (_, stdout) = t.run(&prove_repo());
    assert_ne!(state_of(&stdout), "refused:sandbox", "{stdout}");
    assert!(!typed(&t).is_empty(), "the control: the true sandbox's sign-in page DID receive the typing: {:?}", t.log());
    // a profile's own settle budget (15 s) is the run's, and a static page never changes inside it, so the baseline is `unverified:unsettled` and the run `refused:not-passing`: what is asserted
    // is that the sign-in happened on the pinned sandbox and the document was loaded, not a verdict this site's static page cannot earn
    let baseline = answer_of(&stdout);
    let baseline = baseline.get("baseline").expect("a baseline was taken");
    assert_eq!(baseline.get("login").and_then(|l| l.get("state")).map(|v| v.str().to_string()).as_deref(), Some("signed-in"), "the baseline signed in on the pinned sandbox: {stdout}");
    assert!(!stdout.contains(PASSWORD), "the credential is in no output: {stdout}");
    assert!(!t.log().iter().any(|(i, _)| *i == 1), "no connection was made under another certificate: {:?}", t.log());
    t.assert_no_profiles();
}

fn sweep_repo() -> Vec<&'static str> {
    vec!["sweep", "remote-demo@p5", "--json", "--settle", "0"]
}

#[test]
fn sweep_of_a_sandbox_under_another_certificate_is_refused_and_on_the_pinned_one_is_swept() {
    let _g = serial();
    let s = Site::new("sweep-lie", Serving::StandinAfterPreflight);
    let ran = s.run(&sweep_repo());
    assert_pin_refused(&s, "sweep remote-demo@p5", &ran, "/signin/");
    assert!(answer_of(&ran.1).get("routes").is_some_and(|r| r.arr().is_empty()), "a refused first document leaves no row: {}", ran.1);
    drop(s);
    // the reload after the sign-in (the route is the sign-in page itself): the first document and the typing are the true sandbox's, the reload is the stand-in's
    let r = Site::new("sweep-reload-lie", Serving::StandinAfterSignIn);
    let ran = r.run(&sweep_repo());
    assert!(!typed(&r).is_empty(), "the control: the sign-in page was the true one and received the typing: {:?}", r.log());
    assert_pin_refused(&r, "sweep remote-demo@p5 (reload after the sign-in)", &ran, "/signin/");
    drop(r);
    let t = Site::new("sweep-true", Serving::True);
    let (_, stdout) = t.run(&sweep_repo());
    // both routes of the profile are the same page on this site, so the sweep's own pair rule makes the state `unverified` (an indistinct pair): what is asserted is that every route was looked at, signed in and judged
    assert_ne!(state_of(&stdout), "refused:sandbox", "{stdout}");
    let rows = answer_of(&stdout);
    let rows = rows.get("routes").map(|r| r.arr().to_vec()).unwrap_or_default();
    assert_eq!(rows.len(), 2, "both routes of the profile were looked at: {stdout}");
    assert!(rows.iter().all(|r| r.get("verdict").is_some_and(|v| v.str() != "fail")), "{stdout}");
    assert!(!typed(&t).is_empty(), "the control: the true sandbox's sign-in page DID receive the typing: {:?}", t.log());
    assert!(!stdout.contains(PASSWORD), "the credential is in no output: {stdout}");
    assert!(!t.log().iter().any(|(i, _)| *i == 1), "no connection was made under another certificate: {:?}", t.log());
    t.assert_no_profiles();
}

fn learn_args(s: &Site) -> Vec<String> {
    ["learn", &s.url("/p.html"), "--json", "--depth", "0", "--samples", "1", "--film-seconds", "1"].iter().map(ToString::to_string).collect()
}

#[test]
fn learn_of_a_sandbox_url_under_another_certificate_is_refused_with_no_row_and_on_the_pinned_one_is_learned() {
    let _g = serial();
    let s = Site::new("learn-lie", Serving::StandinAfterPreflight);
    let ran = s.run(&argv(&learn_args(&s)));
    assert_pin_refused(&s, "learn", &ran, "/p.html");
    let doc = answer_of(&ran.1);
    assert!(doc.get("stanza").is_some_and(common::Json::is_null) && doc.get("evidence").is_some_and(|e| e.arr().is_empty()) && doc.get("routes").is_some_and(|e| e.arr().is_empty()), "no film, no row and no stanza of a refused run: {}", ran.1);
    drop(s);
    let t = Site::new("learn-true", Serving::True);
    let (code, stdout) = t.run(&argv(&learn_args(&t)));
    assert_eq!((state_of(&stdout).as_str(), code), ("learned", 0), "{stdout}");
    assert!(answer_of(&stdout).get("evidence").is_some_and(|e| e.arr().len() == 1), "{stdout}");
    assert!(!t.log().iter().any(|(i, _)| *i == 1), "{:?}", t.log());
    t.assert_no_profiles();
}

/// A page that raises a confirm the moment it parses, on BOTH pages the verbs open first (`/p.html` for prove and learn, `/signin/` for sweep), under the stand-in. D-14e: whichever of the two
/// things happens (the leaf read wins the race and the stand-in's certificate is refused by name, or the page's confirm is recorded first and the read never answers) the run is
/// `refused:sandbox`: a certificate that could not be read is never a pass, and the page is never measured.
#[test]
fn a_confirm_raised_at_load_beside_a_certificate_the_pin_did_not_sign_is_refused_by_every_one_of_the_three_verbs() {
    let _g = serial();
    for (what, argv) in [("prove", prove_url_of_confirm()), ("sweep", sweep_repo().into_iter().map(ToString::to_string).collect()), ("learn", learn_args_of_confirm())] {
        let s = Site::with_page(&format!("confirm-{what}"), Serving::StandinAfterPreflight, CONFIRM_AT_LOAD);
        let argv: Vec<String> = argv.into_iter().map(|a: String| a.replace("@PORT@", &s.port.to_string())).collect();
        let (code, stdout) = s.run(&argv.iter().map(String::as_str).collect::<Vec<_>>());
        assert_eq!(state_of(&stdout), "refused:sandbox", "{what}: a page that confirms at load under a certificate the pin did not sign is refused, never judged: {stdout}");
        assert_eq!(code, 1, "{what}: {stdout}");
        assert!(!stdout.contains(PASSWORD), "{what}: {stdout}");
        assert!(s.log().iter().any(|(i, _)| *i == 1), "{what}: the control: Chrome took the stand-in's page: {:?}", s.log());
        s.assert_no_profiles();
    }
}

const CONFIRM_AT_LOAD: &str = "<!doctype html><meta charset=utf-8><title>c</title><h1>Dashboard</h1><p>Real content that renders every time.</p><script>confirm('Use the secret')</script>";

fn prove_url_of_confirm() -> Vec<String> {
    ["prove", "--url", &format!("https://{HOST}:@PORT@/p.html"), "--json"].iter().map(ToString::to_string).collect()
}

fn learn_args_of_confirm() -> Vec<String> {
    ["learn", &format!("https://{HOST}:@PORT@/p.html"), "--json", "--depth", "0", "--samples", "1", "--film-seconds", "1"].iter().map(ToString::to_string).collect()
}

/// An allow-host the pinned certificate would vouch for is refused BEFORE anything is dialled, on `prove` and `sweep` (`learn` has no `--allow-host`); `--allow-all-hosts` is no flag of any of
/// the three, so the parser refuses it (exit 2) before the run starts. The server's log is empty in every case: not even the preflight dialled it.
#[test]
fn an_allow_host_or_allow_all_hosts_on_a_pinned_run_is_refused_before_anything_is_dialled() {
    let _g = serial();
    let s = Site::new("reach", Serving::True);
    for (what, mut args) in [("prove", prove_url(&s)), ("prove with a repo", prove_repo().into_iter().map(ToString::to_string).collect()), ("sweep", sweep_repo().into_iter().map(ToString::to_string).collect())] {
        args.extend(["--allow-host".to_string(), "cdn.example".to_string()]);
        let (code, stdout) = s.run(&argv(&args));
        assert_eq!(state_of(&stdout), "refused:sandbox", "{what}: {stdout}");
        assert_eq!(code, 1, "{what}: {stdout}");
        assert!(reason_of(&stdout).contains("cdn.example") && reason_of(&stdout).contains("nothing was dialled"), "{what}: {stdout}");
        assert!(s.log().is_empty(), "{what}: nothing was dialled, not even the preflight: {:?}", s.log());
    }
    for (what, mut args) in [("prove", prove_url(&s)), ("sweep", sweep_repo().into_iter().map(ToString::to_string).collect()), ("learn", learn_args(&s))] {
        args.push("--allow-all-hosts".to_string());
        let (code, stdout) = s.run(&argv(&args));
        assert_eq!(code, 2, "{what}: --allow-all-hosts is no flag of this verb: {stdout}");
        assert!(s.log().is_empty(), "{what}: {:?}", s.log());
    }
    // the remote host's own name widens nothing: it is not refused (the run goes on to its own refusals or its verdict)
    let mut own = prove_url(&s);
    own.extend(["--allow-host".to_string(), HOST.to_string()]);
    let (_, stdout) = s.run(&argv(&own));
    assert_ne!(state_of(&stdout), "refused:sandbox", "the remote host's own name as an allow entry is harmless: {stdout}");
    s.assert_no_profiles();
}

impl Site {
    /// The sandbox as another key's pin: the file now declares `spki` and nothing else of it changes (Chrome, in a run under it, is given a store that trusts nothing the server holds).
    fn repin(&self, spki: &str) {
        let path = self.p("cfg/iris/sandboxes.json");
        let text = std::fs::read_to_string(&path).unwrap();
        let old = text.split("\"spki\": \"").nth(1).and_then(|r| r.split('"').next()).unwrap().to_string();
        std::fs::write(&path, text.replace(&old, spki)).unwrap();
    }
}

/// A WRONG PIN, on each of the three verbs: the sandbox pins another key than the server's, so Chrome (a private store that is EMPTY of the server's certificate) refuses the connection and the
/// document is its own error page. Never a pass: `prove` reads a baseline that is not the page (`refused:not-passing`), `sweep` reads `unverified:elsewhere` on every route, and `learn` (which
/// has no arm to read an error page with) refuses the commit by name. The frozen Python agrees on the first two (recorded cases `st-p848c-pinned-prove-url-wrong-pin-is-never-proven` and
/// `st-p848c-pinned-sweep-wrong-pin-is-never-swept`) and FILMS the error page as the app on `learn`: that one is a Rust test and not a golden.
#[test]
fn a_wrong_pin_is_never_a_pass_on_prove_sweep_and_learn() {
    let _g = serial();
    let wrong = "A".repeat(43) + "=";
    let s = Site::new("wrong-pin", Serving::True);
    s.repin(&wrong);
    let (code, stdout) = s.run(&argv(&prove_url(&s)));
    assert_eq!((state_of(&stdout).as_str(), code), ("refused:not-passing", 1), "{stdout}");
    assert!(reason_of(&stdout).contains("chrome-error"), "the baseline was Chrome's own error page: {stdout}");
    let (code, stdout) = s.run(&sweep_repo());
    assert_ne!(state_of(&stdout), "swept", "{stdout}");
    assert_eq!(code, 1, "{stdout}");
    let rows = answer_of(&stdout);
    assert!(rows.get("routes").is_some_and(|r| r.arr().iter().all(|row| row.get("verdict").is_some_and(|v| v.str() != "pass"))), "{stdout}");
    let (code, stdout) = s.run(&argv(&learn_args(&s)));
    assert_eq!((state_of(&stdout).as_str(), code), ("refused:sandbox", 1), "a film of Chrome's error page is never measured as the app: {stdout}");
    assert!(reason_of(&stdout).contains("its own error page and not the sandbox's"), "{stdout}");
    let doc = answer_of(&stdout);
    assert!(doc.get("stanza").is_some_and(common::Json::is_null) && doc.get("evidence").is_some_and(|e| e.arr().is_empty()), "no row of a refused run: {stdout}");
    assert!(!s.log().iter().any(|(i, _)| *i == 1), "Chrome refused the certificate and was served nothing: {:?}", s.log());
    // (the frozen Python, run here as an oracle until the cutover, answered `learned` for this `learn`: it filmed Chrome's error page and called it the app, which is why this answer is a Rust test and no golden)
    s.assert_no_profiles();
}
