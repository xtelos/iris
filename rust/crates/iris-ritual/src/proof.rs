//! The planted proof, run natively (`checks.run_proofs`, `checks.main`, `graduation._serve_and_verify`, P8-29): one headless browser, one
//! loopback server over the planted pages, each registered check's must-fail pages and must-pass twin through the REAL page-checks verify.
//!
//! **A check that cannot prove it can fire must not be allowed to pass a page.** The registry's [`checks::gate`] rewrites a `fail:` whose
//! planted file is gone to `unverified:unproven-check`; this module is what shows, before a verdict depends on it, that every must-fail page
//! makes its own check fire and every twin passes. `blind` is the honest answer when iris could not look (no browser, no slot, a browser that
//! did not start): it proves nothing about a check either way and exits 2.
//!
//! The browser is started FIRST and the fixture server second: `--remote-debugging-pipe` needs descriptors 3 and 4 free, and a listening
//! socket opened before the launch takes one of them (the frozen Python's trap, `browser-cdp`). The server here is a plain loopback socket on
//! a thread; it serves files under one directory and nothing else.

use std::ffi::OsString;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use iris_browser::discover::{self, Discovery, Mode};
use iris_browser::pin::Target;
use iris_cdp::{Browser, Deadline, DialogPolicy, LaunchOptions, Page};
use iris_proc::profile::ProfileDir;
use iris_proc::slots::{self, NoSlot};
use iris_state::dirs::{self, Env, Platform};
use iris_state::json;
use iris_verdict::Value;

use crate::checks::{self, FixtureRunner, Spec, Verified};
use crate::graduation::{Ctx, LedgerError, Out};
use crate::oneshot::ATTACH_BUDGET;
use crate::verify::{self, Options};
use crate::{closed, graduation};

/// What a proof run reads from outside itself, so a test gives it a private world.
pub struct World<'a> {
    pub env: &'a dyn Env,
    /// `IRIS_CHROME` as the raw bytes the process was given.
    pub chrome_override: Option<OsString>,
    pub platform: Platform,
    pub target: Target,
    pub discovery: Mode,
}

/// The slot pool reads its variables through this, so a test's private environment reaches it.
struct SlotEnv<'a>(&'a dyn Env);

impl slots::Env for SlotEnv<'_> {
    fn get(&self, name: &str) -> Option<String> {
        self.0.get(name)
    }
}

// ---------------------------------------------------------------------------------------------------------------- the server

fn content_type(name: &str) -> &'static str {
    match name.rsplit('.').next().unwrap_or("") {
        "html" | "htm" => "text/html",
        "css" => "text/css",
        "js" | "mjs" => "text/javascript",
        "json" => "application/json",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "svg" => "image/svg+xml",
        "txt" => "text/plain",
        _ => "application/octet-stream",
    }
}

/// A request path as a file name under the served directory, or `None`: no directory, no `..`, no hidden path, one component.
fn served_name(target: &str) -> Option<String> {
    let path = target.split(['?', '#']).next().unwrap_or("");
    let decoded = iris_verdict::pystr::unquote(path);
    let name = decoded.strip_prefix('/')?;
    if name.is_empty() || name.contains('/') || name.contains('\\') || name.starts_with('.') || name.contains('\0') {
        return None;
    }
    Some(name.to_string())
}

fn handle(mut stream: TcpStream, dir: &Path) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut head = Vec::new();
    let mut buf = [0u8; 1024];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") && head.len() < 16_384 {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => head.extend_from_slice(&buf[..n]),
        }
    }
    let text = String::from_utf8_lossy(&head).into_owned();
    let mut first = text.lines().next().unwrap_or("").split_whitespace();
    let (method, target) = (first.next().unwrap_or(""), first.next().unwrap_or(""));
    let body = served_name(target).and_then(|n| crate::assets::read(&dir.join(&n)).ok().map(|b| (n, b)));
    let (status, ctype, bytes) = match (&body, method) {
        (Some((name, b)), "GET" | "HEAD") => ("200 OK", content_type(name), Some(b.clone())),
        (None, "GET" | "HEAD") => ("404 File not found", "text/plain", Some(b"File not found\n".to_vec())),
        _ => ("501 Unsupported method", "text/plain", Some(Vec::new())),
    };
    let bytes = bytes.unwrap_or_default();
    let _ = write!(stream, "HTTP/1.0 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", bytes.len());
    if method != "HEAD" {
        let _ = stream.write_all(&bytes);
    }
    let _ = stream.flush();
    let _ = stream.shutdown(Shutdown::Both);
}

/// A loopback server over one directory (`checks.serve`), stopped when this drops.
pub struct Server {
    pub base: String,
    stop: Arc<AtomicBool>,
    port: u16,
    thread: Option<JoinHandle<()>>,
}

/// # Errors
/// The loopback socket could not be opened.
pub fn serve(dir: &Path) -> std::io::Result<Server> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let port = listener.local_addr()?.port();
    let stop = Arc::new(AtomicBool::new(false));
    let (flag, root) = (stop.clone(), dir.to_path_buf());
    let thread = std::thread::spawn(move || {
        for conn in listener.incoming() {
            if flag.load(Ordering::SeqCst) {
                break;
            }
            if let Ok(stream) = conn {
                let root = root.clone();
                std::thread::spawn(move || handle(stream, &root));
            }
        }
    });
    Ok(Server { base: format!("http://127.0.0.1:{port}"), stop, port, thread: Some(thread) })
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // wake the accept loop so it sees the flag
        let _ = TcpStream::connect(("127.0.0.1", self.port));
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------- the browser

/// What a launch holds, dropped in the order that is the teardown: the browser first (its process group ends), then the slot, then the
/// profile directory (removed, contained: it is a directory this process made).
pub struct Live {
    pub browser: Browser,
    pub page: Page,
    _slot: Option<slots::Slot>,
    _profile: ProfileDir,
}

/// Why no browser ran: a refusal that means nothing was looked at.
#[derive(Debug)]
pub struct NoBrowser(pub String);

/// A contained cold browser, as `Browser.start` makes one: a slot of the box-wide pool, an `iris-*` profile directory, the pinned browser on
/// the PIPE (no debugging port), attached, with downloads denied.
///
/// # Errors
/// No browser (`refused:no-browser`), a full or unusable slot pool, an armed test clock (C-30), or a browser that did not start or answer.
pub fn launch(world: &World<'_>, window: (i64, i64)) -> Result<Live, NoBrowser> {
    let exe = match discover::discover_with(world.discovery, world.chrome_override.as_deref(), world.env, world.target) {
        Discovery::Found { exec, .. } => PathBuf::from(exec),
        // an installed tree iris will not run is named, as `doctor` and `shoot` name it (P8-48c review F2); a box with no browser keeps the old words
        Discovery::InstalledRefused { reason } => return Err(NoBrowser(format!("chrome-headless-shell not installed: {reason}, so nothing was looked at"))),
        _ => return Err(NoBrowser("no chrome-headless-shell on this box, so nothing was looked at".to_string())),
    };
    if iris_state::testclock::arm(world.env).is_some() {
        return Err(NoBrowser(iris_state::testclock::refusal("start a browser")));
    }
    let slot = if slots::disabled(&SlotEnv(world.env)) {
        None
    } else {
        let sessions = dirs::sessions_file(world.platform, world.env).map_err(|e| NoBrowser(format!("refused:slots-unavailable: no state location ({e:?}), so nothing was looked at")))?;
        let dir = slots::slot_dir(Path::new(&sessions));
        let (k, _) = slots::slot_count(&SlotEnv(world.env), slots::default_slots());
        let (wait, _) = slots::slot_wait(&SlotEnv(world.env));
        match slots::acquire(&dir, k, Duration::from_secs_f64(wait)) {
            Ok(s) => Some(s),
            Err(NoSlot::Busy { .. }) => return Err(NoBrowser("refused:busy: no browser slot, so nothing was looked at".to_string())),
            Err(NoSlot::Unavailable { .. }) => return Err(NoBrowser("refused:slots-unavailable: no browser slot, so nothing was looked at".to_string())),
        }
    };
    let tmp = dirs::temp_dir(world.env).map(PathBuf::from).map_err(|e| NoBrowser(format!("no usable temporary directory ({e:?})")))?;
    let profile = ProfileDir::create(&tmp).map_err(|e| NoBrowser(format!("could not make a profile directory in {}: {e}", tmp.display())))?;
    discover::recheck(world.discovery, world.chrome_override.as_deref(), world.env, world.target, &exe).map_err(NoBrowser)?;
    let mut opts = LaunchOptions::new(&exe, profile.path());
    opts.window = (u32::try_from(window.0).unwrap_or(1280), u32::try_from(window.1).unwrap_or(800));
    opts.dialogs = DialogPolicy::Dismiss;
    let args = opts.args().map_err(|e| NoBrowser(e.to_string()))?;
    let browser = Browser::open_pipe(&exe, args, DialogPolicy::Dismiss, false).map_err(|e| NoBrowser(format!("failed to start {}: {e}", exe.display())))?;
    let page = browser.attach_page(Deadline::after(ATTACH_BUDGET)).map_err(|e| NoBrowser(crate::oneshot::failure_text(&e, ATTACH_BUDGET)))?;
    let _ = browser.call(None, "Browser.setDownloadBehavior", iris_cdp::codec::dict(vec![("behavior", Value::Str("deny".to_string())), ("eventsEnabled", Value::Bool(true))]), Deadline::after(ATTACH_BUDGET));
    Ok(Live { browser, page, _slot: slot, _profile: profile })
}

// ---------------------------------------------------------------------------------------------------------------- the proofs

struct BrowserRunner<'a, 'c> {
    ctx: &'a Ctx<'c>,
    gate_dir: &'a Path,
    live: &'a Live,
    base: &'a str,
}

impl FixtureRunner for BrowserRunner<'_, '_> {
    fn run(&mut self, filename: &str, spec: &Spec) -> Verified {
        let url = format!("{}/{filename}", self.base.trim_end_matches('/'));
        let res = verify::verify_page(self.ctx, self.gate_dir, &self.live.browser, &self.live.page, &url, &Options::for_check(spec));
        Verified { verdict: res.get("verdict").and_then(Value::as_str).map(str::to_string), reason: res.get("reason").cloned().unwrap_or(Value::Null) }
    }
}

/// `run_proofs(selected)`: prove the named checks (default all) in one headless browser. One row per check.
pub fn run_proofs(ctx: &Ctx<'_>, world: &World<'_>, fixture_dir: &Path, selected: &[&str]) -> Vec<Value> {
    let names: Vec<&str> = if selected.is_empty() { checks::names() } else { selected.to_vec() };
    let blind = |why: &str| -> Vec<Value> { names.iter().filter_map(|n| checks::get(n)).map(|s| checks::blind_row(s, why)).collect() };
    // THE BROWSER FIRST (descriptors 3 and 4), then the server.
    let live = match launch(world, (1280, 800)) {
        Ok(l) => l,
        Err(NoBrowser(why)) => return blind(&why),
    };
    let server = match serve(fixture_dir) {
        Ok(s) => s,
        Err(e) => return blind(&format!("the fixture server could not start ({e}), so nothing was looked at")),
    };
    let mut runner = BrowserRunner { ctx, gate_dir: fixture_dir, live: &live, base: &server.base };
    let rows: Vec<Value> = names.iter().filter_map(|n| checks::get(n)).map(|spec| checks::prove_check(ctx, spec, &mut runner)).collect();
    drop(server);
    drop(live);
    rows
}

/// `python3 -m iris.checks [--list] [name ...]`: exit 0 all proven, 1 not-proven, 2 blind (or an unknown name).
pub fn checks_main(ctx: &Ctx<'_>, world: &World<'_>, fixture_dir: &Path, args: &[String]) -> Out {
    if args.first().map(String::as_str) == Some("--list") {
        return Out { stdout: checks::list_table(ctx), stderr: String::new(), code: 0 };
    }
    let known = checks::names();
    let unknown: Vec<&str> = args.iter().map(String::as_str).filter(|a| !known.contains(a)).collect();
    if !unknown.is_empty() {
        return Out { stdout: String::new(), stderr: checks::unknown_message(&unknown), code: 2 };
    }
    if let Err(e) = checks::assert_fixtures(fixture_dir) {
        return Out { stdout: String::new(), stderr: format!("iris checks: {}\n", e.0), code: 1 };
    }
    let selected: Vec<&str> = args.iter().map(String::as_str).collect();
    let rows = run_proofs(ctx, world, fixture_dir, &selected);
    let code = checks::exit_code(&rows);
    Out { stdout: format!("{}\n", json::dumps_indent2(&Value::List(rows))), stderr: String::new(), code }
}

// ---------------------------------------------------------------------------------------------------------------- graduation

/// The verifier `iris graduation record` runs a page through: the real page-checks verify with the check switched on, in a browser of its
/// own, and the DOM Chrome rendered in that same run (what a url or private page's content hash is of).
pub struct BrowserVerifier<'a> {
    pub world: &'a World<'a>,
    pub gate_dir: PathBuf,
    /// The ledger and the checkout the run's verdict is judged against (a check that has not earned the right to block reports an advisory).
    pub ledger: PathBuf,
    pub root: PathBuf,
}

impl graduation::Verifier for BrowserVerifier<'_> {
    fn verify(&mut self, check: &str, target: &str, is_file: bool) -> Result<(Value, Option<String>), LedgerError> {
        let spec = checks::get(check).ok_or_else(|| LedgerError(format!("unknown check {check}")))?;
        let ctx_env: &dyn Env = self.world.env;
        let live = launch(self.world, (1280, 800)).map_err(|NoBrowser(why)| LedgerError(why))?;
        let (server, url);
        if is_file {
            let p = Path::new(target);
            let s = serve(p.parent().unwrap_or(Path::new("."))).map_err(|e| LedgerError(format!("the fixture server could not start ({e}), so nothing was looked at")))?;
            url = format!("{}/{}", s.base, p.file_name().map_or(String::new(), |f| f.to_string_lossy().into_owned()));
            server = Some(s);
        } else {
            url = target.to_string();
            server = None;
        }
        let ctx = Ctx::new(ctx_env, self.ledger.clone(), self.gate_dir.clone(), self.root.clone());
        let result = verify::verify_page(&ctx, &self.gate_dir, &live.browser, &live.page, &url, &Options::for_check(spec));
        let dom = closed::probe_top(&live.browser, &live.page, "document.documentElement ? document.documentElement.outerHTML : ''", 15.0).ok().and_then(|v| v.as_str().map(str::to_string));
        drop(server);
        drop(live);
        Ok((result, dom))
    }

    fn fetch_raw(&mut self, url: &str) -> Option<Vec<u8>> {
        let rest = url.strip_prefix("http://")?;
        let (hostport, path) = rest.split_once('/').map_or((rest, "/".to_string()), |(h, p)| (h, format!("/{p}")));
        let addr = if hostport.contains(':') { hostport.to_string() } else { format!("{hostport}:80") };
        let mut stream = TcpStream::connect_timeout(&std::net::ToSocketAddrs::to_socket_addrs(&addr).ok()?.next()?, Duration::from_secs(5)).ok()?;
        stream.set_read_timeout(Some(Duration::from_secs(20))).ok()?;
        write!(stream, "GET {path} HTTP/1.0\r\nHost: {hostport}\r\nConnection: close\r\n\r\n").ok()?;
        let mut raw = Vec::new();
        let mut chunk = [0u8; 8192];
        while raw.len() < 8 * 1024 * 1024 {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => raw.extend_from_slice(&chunk[..n]),
            }
        }
        let at = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
        Some(raw[at + 4..].to_vec())
    }
}
