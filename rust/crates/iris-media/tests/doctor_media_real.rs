//! P8-48 stage 3: the browser half of `iris doctor --media` against a REAL browser, through the library (`iris_media::doctor_media::browser_check`) with a private environment per test.
//!
//! The Python's own tests (`tests/test_doctor_media.py`) patch the module (`_PROBE_JS`, `Path.as_uri`); here `Options` carries the same two substitutions, and the front never sets either.
//!
//! What each test holds, none of which a conformance case can say:
//!
//! * a finished check reads WebCodecs from a secure `file:` page and leaves no `iris-media-*` directory and no process;
//! * BOTH guards: a page that never commits as a `file:` page (an `about:blank` stands in for it), an answer from an insecure document and an answer whose href is not a `file:` page are each
//!   `unchecked` with every claim `null`, never `false`; and a page that throws, or an answer that is not JSON, is `unchecked` too;
//! * a full slot pool answers the pool's own state (`refused:busy`) and starts no browser;
//! * the browser is KILLED from outside in the middle of the read: `unchecked`, and nothing is left;
//! * D-20: the check's browser is network-blackholed. The rule is read back from the RUNNING process's command line, and a request the scratch page makes to a loopback listener is never connected
//!   (while the same request from a browser launched without the rule is, so the listener can see one).
//!
//! **Without a browser these tests FAIL and never skip.** Each runs in its own private root (home, state, sessions file, temporary directory), so nothing the box holds is read or written.
#![cfg(unix)]

use std::collections::HashMap;
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use iris_cdp::{codec, Deadline};
use iris_media::cut::chrome::{ScratchBrowser, ScratchSpec, World, BLACKHOLE_RULE};
use iris_media::doctor_media::{browser_check, media_report, render, Options, Probed, Shell, CHECK_TIMEOUT_S, PROFILE_PREFIX, SCRATCH_PAGE};
use iris_state::dirs::Platform;
use iris_verdict::Value;

mod procs_support;

/// One browser at a time in this binary: each is real time and the box has a small slot pool.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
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
    hits.pop().unwrap_or_else(|| panic!("no chrome-headless-shell under {}: this test never skips", cache.display()))
}

/// A private root: the temporary directory, the state and the sessions file all live in it.
struct Root {
    dir: PathBuf,
    env: HashMap<String, String>,
}

static NEXT: AtomicU32 = AtomicU32::new(0);

impl Root {
    fn new(name: &str, slots: &str) -> Root {
        procs_support::adopt_orphans();
        let dir = std::env::temp_dir().join(format!("iris-doctor-media-{}-{}-{name}", std::process::id(), NEXT.fetch_add(1, Ordering::SeqCst)));
        let _ = std::fs::remove_dir_all(&dir);
        for d in ["home", "tmp", "state"] {
            std::fs::create_dir_all(dir.join(d)).unwrap();
        }
        let dir = std::fs::canonicalize(&dir).unwrap();
        let mut env = HashMap::new();
        env.insert("HOME".to_string(), dir.join("home").to_string_lossy().into_owned());
        env.insert("TMPDIR".to_string(), dir.join("tmp").to_string_lossy().into_owned());
        env.insert("IRIS_SESSIONS".to_string(), dir.join("state/sessions.json").to_string_lossy().into_owned());
        env.insert("IRIS_STATE".to_string(), dir.join("state/servers.json").to_string_lossy().into_owned());
        env.insert("IRIS_BROWSER_SLOTS".to_string(), slots.to_string());
        Root { dir, env }
    }

    fn tmp(&self) -> PathBuf {
        self.dir.join("tmp")
    }

    /// Every `iris-media*` entry of the private temporary directory.
    fn leftovers(&self) -> Vec<String> {
        std::fs::read_dir(self.tmp()).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with("iris-media")).collect()
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn assert_nothing_left(root: &Root) {
    assert_eq!(root.leftovers(), Vec::<String>::new(), "the check left a directory behind");
    procs_support::assert_no_descendant_left(&root.tmp(), 5);
}

const VERSION: &str = "Test Chrome 1.2.3";

fn probed() -> Probed {
    Probed { state: "ok".to_string(), version: Some(VERSION.to_string()), error: None }
}

fn check(root: &Root, opts: &Options<'_>) -> Value {
    let exe = chrome();
    browser_check(&root.env, Platform::current(), &Shell::Found { exe: &exe, probe: probed(), recheck: &|| Ok(()) }, opts)
}

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or_else(|| panic!("no text at {key}: {v:?}"))
}

/// `unchecked`: the state and the sentence as given, the version the probe read, and every claim null.
fn assert_unchecked(got: &Value, state: &str, error: &str) {
    assert_eq!(text(got, "state"), state, "{got:?}");
    assert_eq!(text(got, "error"), error, "{got:?}");
    assert_eq!(text(got, "chrome_version"), VERSION);
    for claim in ["secure_context", "webcodecs", "media_recorder_present", "video_encoder", "media_recorder"] {
        assert_eq!(got.get(claim), Some(&Value::Null), "an unchecked claim is never false: {claim} in {got:?}");
    }
}

const NOT_SECURE_FILE: &str = "the scratch page answered from a document that is not a secure file page, so WebCodecs was not read";

/// A page script that answers with a fixed document (the Python's tests patch `_PROBE_JS` the same way).
fn answer(href: &str, secure: bool) -> String {
    format!("JSON.stringify({{href: {href}, secure: {secure}, webcodecs: false, recorder: true, agent: 'x', encoder: {{}}, types: {{}}}})")
}

#[test]
fn a_finished_check_reads_a_secure_file_page_and_leaves_no_directory_and_no_process() {
    let _g = serial();
    let root = Root::new("ok", "2");
    let got = check(&root, &Options::default());
    assert_eq!(text(&got, "state"), "ok", "{got:?}");
    assert_eq!(got.get("error"), Some(&Value::Null));
    assert_eq!(text(&got, "chrome_version"), VERSION, "the version is the probe's");
    assert_eq!(got.get("secure_context"), Some(&Value::Bool(true)));
    assert_eq!(got.get("webcodecs"), Some(&Value::Bool(true)), "WebCodecs is there in a secure context");
    assert_eq!(got.get("media_recorder_present"), Some(&Value::Bool(true)));
    for (key, names) in [
        ("video_encoder", ["avc1.42001f", "avc1.640028", "vp8", "vp09.00.10.08"]),
        ("media_recorder", ["video/mp4;codecs=avc1.42001f", "video/mp4;codecs=avc1.640028", "video/webm;codecs=vp8", "video/webm;codecs=vp9"]),
    ] {
        let Some(Value::Dict(rows)) = got.get(key) else { panic!("{key}: {got:?}") };
        assert_eq!(rows.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(), names, "{key}: the closed list, in the Python's order");
        assert!(rows.iter().all(|(_, v)| matches!(v, Value::Bool(_))), "{key}: a read codec is a bool: {rows:?}");
    }
    assert_nothing_left(&root);
}

#[test]
fn a_scratch_page_that_never_commits_as_a_file_page_is_unchecked_never_absent() {
    let _g = serial();
    let root = Root::new("never", "2");
    let started = Instant::now();
    let got = check(&root, &Options { timeout_s: 2.0, page_url: Some("about:blank"), probe_js: None });
    // the TIMEOUT branch's own sentence: the href guard behind it would also say `unchecked`, and a deleted wait must not hide behind that second layer
    assert_unchecked(&got, "unchecked", "the scratch page did not load as a file page within 2s, so WebCodecs was not read");
    assert!(started.elapsed() >= Duration::from_secs(2), "the wait ran its whole bound: {:?}", started.elapsed());
    assert_nothing_left(&root);
}

#[test]
fn an_answer_from_a_document_that_is_not_a_secure_context_is_unchecked() {
    // WebCodecs is a secure-context API: "absent" from a page that is not one says nothing
    let _g = serial();
    let root = Root::new("insecure", "2");
    let js = answer("String(location.href)", false);
    let got = check(&root, &Options { probe_js: Some(&js), ..Options::default() });
    assert_unchecked(&got, "unchecked", NOT_SECURE_FILE);
    assert_nothing_left(&root);
}

#[test]
fn an_answer_whose_href_is_not_a_file_page_is_unchecked_even_when_it_claims_a_secure_context() {
    let _g = serial();
    let root = Root::new("href", "2");
    for href in ["'about:blank'", "'https://example.com/'", "'FILE:///x'", "5"] {
        let js = answer(href, true);
        let got = check(&root, &Options { probe_js: Some(&js), ..Options::default() });
        assert_unchecked(&got, "unchecked", NOT_SECURE_FILE);
    }
    // the control: the same script naming a real file href is read, so the refusals above are the href's doing
    let js = answer("String(location.href)", true);
    let got = check(&root, &Options { probe_js: Some(&js), ..Options::default() });
    assert_eq!(text(&got, "state"), "ok", "{got:?}");
    assert_eq!(got.get("webcodecs"), Some(&Value::Bool(false)), "the page said false and was believed, from a secure file page");
    assert_nothing_left(&root);
}

#[test]
fn an_unchecked_browser_makes_the_report_not_ok_and_the_human_form_says_unknown_never_no() {
    // the Python's `test_the_report_and_the_exit_say_the_check_could_not_run` and `test_the_cli_exits_nonzero_and_prints_unknown_not_NO`: a check that could not read the page is exit 1 (`ok` false)
    // and is never "WebCodecs is NOT present"
    let _g = serial();
    let root = Root::new("report", "2");
    let exe = chrome();
    let insecure = answer("String(location.href)", false);
    for opts in [Options { timeout_s: 2.0, page_url: Some("about:blank"), probe_js: None }, Options { probe_js: Some(&insecure), ..Options::default() }] {
        let report = media_report(&root.env, Platform::current(), &Shell::Found { exe: &exe, probe: probed(), recheck: &|| Ok(()) }, &opts);
        assert_eq!(report.get("ok"), Some(&Value::Bool(false)), "{report:?}");
        let note = text(&report, "note");
        assert!(note.starts_with("the browser media check could not run: "), "{note}");
        assert!(!note.contains("NOT present"), "{note}");
        let lines = render(&report);
        assert!(lines.iter().any(|l| l == "webcodecs        unknown"), "{lines:?}");
        assert!(lines.iter().any(|l| l == "ok               no"), "{lines:?}");
    }
    assert_nothing_left(&root);
}

#[test]
fn a_page_that_throws_or_answers_with_no_json_is_unchecked() {
    let _g = serial();
    let root = Root::new("throws", "2");
    let throws = "(() => { throw new Error('boom') })()";
    let got = check(&root, &Options { probe_js: Some(throws), ..Options::default() });
    assert_unchecked(&got, "unchecked", "the scratch page threw while it was read");
    for js in ["'not json'", "JSON.stringify([1])", "JSON.stringify('x')", "42"] {
        let got = check(&root, &Options { probe_js: Some(js), ..Options::default() });
        assert_unchecked(&got, "unchecked", "the scratch page returned an unreadable answer");
    }
    assert_nothing_left(&root);
}

#[test]
fn a_full_slot_pool_gives_the_pools_own_state_and_starts_no_browser() {
    let _g = serial();
    let mut root = Root::new("pool", "1");
    root.env.insert("IRIS_BROWSER_SLOT_WAIT".to_string(), "0.3".to_string());
    // the whole pool, held by this test (a lock of another open file, so the check's own request waits and is refused)
    let sessions = root.dir.join("state/sessions.json");
    let held = iris_proc::slots::acquire(&iris_proc::slots::slot_dir(&sessions), 1, Duration::from_secs(1)).expect("the test takes the one slot");
    let got = check(&root, &Options::default());
    assert_eq!(text(&got, "state"), "refused:busy", "the pool's own state, not `unchecked`: {got:?}");
    assert!(text(&got, "error").starts_with("refused:busy"), "{got:?}");
    assert_eq!(text(&got, "chrome_version"), VERSION);
    for claim in ["secure_context", "webcodecs", "media_recorder_present", "video_encoder", "media_recorder"] {
        assert_eq!(got.get(claim), Some(&Value::Null), "{claim}");
    }
    assert_nothing_left(&root);
    drop(held);
    // the control: with the slot released the same call reads the browser, so the refusal above was the pool's
    let again = check(&root, &Options::default());
    assert_eq!(text(&again, "state"), "ok", "{again:?}");
    assert_nothing_left(&root);
}

/// The browser of this root's check: the descendant whose command line names, as a whole `--user-data-dir=` argument, the `iris-media-` profile directory the check made, and which is the browser
/// itself (renderers and helpers carry a `--type=`). `(pid, start time, the command line joined)`.
fn wait_for_the_check_browser(root: &Root) -> (u32, u64, String) {
    procs_support::adopt_orphans();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let dirs = procs_support::profile_dirs(&root.tmp(), PROFILE_PREFIX);
        // (Chrome rewrites its own argv in place, so `/proc/<pid>/cmdline` of the browser is ONE string with spaces: it is read joined)
        let found = procs_support::descendants_where(&|s| {
            let line = procs_support::words(s).join(" ");
            dirs.iter().any(|d| s.names_user_data_dir(&d.to_string_lossy())) && line.contains(" --remote-debugging-pipe ") && line.contains(" --headless ") && !line.contains(" --type=")
        });
        if let Some(s) = found.first() {
            return (s.pid, s.starttime, procs_support::words(s).join(" "));
        }
        assert!(Instant::now() < deadline, "no check browser appeared under {} (profile directories: {dirs:?})", root.tmp().display());
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A page script that answers after `ms` (so the browser is alive for a window a test can act in), from a secure file page.
fn answer_after(ms: u32) -> String {
    format!("(async () => {{ await new Promise(r => setTimeout(r, {ms})); return JSON.stringify({{href: String(location.href), secure: true, webcodecs: true, recorder: true, agent: 'x', encoder: {{}}, types: {{}}}}); }})()")
}

#[test]
fn a_browser_killed_from_outside_in_the_middle_of_the_read_is_unchecked_and_leaves_nothing() {
    let _g = serial();
    let root = Root::new("killed", "2");
    let exe = chrome();
    let js = answer_after(4000);
    let got = std::thread::scope(|scope| {
        let handle = scope.spawn(|| check(&root, &Options { probe_js: Some(&js), ..Options::default() }));
        let (pid, starttime, _) = wait_for_the_check_browser(&root);
        // give the read a moment to be in flight, then end the browser by the identity recorded when it appeared
        std::thread::sleep(Duration::from_millis(600));
        assert_eq!(procs_support::kill_recorded(pid, starttime, &exe), 1, "the browser was signalled once");
        handle.join().expect("the check thread")
    });
    assert_eq!(text(&got, "state"), "unchecked", "{got:?}");
    assert!(text(&got, "error").starts_with("the browser could not be driven ("), "{got:?}");
    assert_eq!(got.get("webcodecs"), Some(&Value::Null));
    assert_nothing_left(&root);
}

#[test]
fn the_check_browser_carries_the_blackhole_rule_while_it_runs_and_a_request_to_a_loopback_listener_is_never_connected() {
    // D-20, the running process: the rule is read back from the command line of the browser the check itself launched (never from a list the code built)
    let _g = serial();
    let root = Root::new("rule", "2");
    let js = answer_after(1500);
    let line = std::thread::scope(|scope| {
        let handle = scope.spawn(|| check(&root, &Options { probe_js: Some(&js), ..Options::default() }));
        let (_, _, line) = wait_for_the_check_browser(&root);
        let got = handle.join().expect("the check thread");
        assert_eq!(text(&got, "state"), "ok", "{got:?}");
        line
    });
    let from: Vec<usize> = line.match_indices("--host-resolver-rules=").map(|(i, _)| i).collect();
    assert_eq!(from.len(), 1, "exactly one rule flag: {line}");
    let rest = &line[from[0] + "--host-resolver-rules=".len()..];
    let value = rest.split(" --").next().unwrap().trim_end_matches(" about:blank");
    assert_eq!(value, BLACKHOLE_RULE, "the rule in the running process is the blackhole: {line}");
    assert!(!line.contains("--remote-debugging-port") && line.contains("--remote-debugging-pipe"), "no debugging port, a pipe: {line}");
    assert_nothing_left(&root);
}

/// What a page of this browser can do to a loopback listener: `(the page's own fetch answers, connections after the fetch, connections after the browser itself was sent there)`.
fn reaches(browser: &iris_cdp::Browser, page_uri: &str, hits: &Arc<AtomicU32>, port: u16) -> (String, u32, u32) {
    let b = browser;
    let made = b.call(None, "Target.createTarget", codec::dict(vec![("url", Value::Str(page_uri.to_string()))]), Deadline::after(Duration::from_secs(30))).expect("a target");
    let target = made.get("targetId").and_then(Value::as_str).unwrap().to_string();
    let attached = b.call(None, "Target.attachToTarget", codec::dict(vec![("targetId", Value::Str(target)), ("flatten", Value::Bool(true))]), Deadline::after(Duration::from_secs(30))).expect("a session");
    let session = attached.get("sessionId").and_then(Value::as_str).unwrap().to_string();
    let deadline = Instant::now() + Duration::from_secs(20);
    while b.page_world_evaluate(&session, "String(location.protocol)", Deadline::after(Duration::from_secs(10))).ok() != Some(Value::Str("file:".to_string())) {
        assert!(Instant::now() < deadline, "the scratch page never loaded");
        std::thread::sleep(Duration::from_millis(50));
    }
    let before = hits.load(Ordering::SeqCst);
    let expression = format!("fetch('http://127.0.0.1:{port}/x', {{mode: 'no-cors'}}).then(function () {{ return 'reached'; }}, function (e) {{ return 'blocked: ' + e.name; }})");
    let answer = iris_script::pyrepr::str_of(&b.page_world_evaluate(&session, &expression, Deadline::after(Duration::from_secs(20))).expect("the fetch answers"));
    std::thread::sleep(Duration::from_millis(500));
    let after_fetch = hits.load(Ordering::SeqCst) - before;
    // and the browser itself sent to the same address (a top-level request, which Chrome's local-network rules for a page do not touch)
    let _ = b.call(Some(&session), "Page.navigate", codec::dict(vec![("url", Value::Str(format!("http://127.0.0.1:{port}/y")))]), Deadline::after(Duration::from_secs(20)));
    std::thread::sleep(Duration::from_millis(800));
    (answer, after_fetch, hits.load(Ordering::SeqCst) - before)
}

#[test]
fn a_request_the_check_page_makes_to_a_loopback_listener_is_never_connected_but_is_from_an_open_browser() {
    let _g = serial();
    let root = Root::new("blackhole", "2");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let hits = Arc::new(AtomicU32::new(0));
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let counter = {
        let (hits, stop) = (hits.clone(), stop.clone());
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut conn, _)) => {
                        hits.fetch_add(1, Ordering::SeqCst);
                        let _ = std::io::Write::write_all(&mut conn, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(10)),
                }
            }
        })
    };
    let exe = chrome();
    // the check's own browser (the spec `browser_check` launches with): neither the page's request nor a navigation of the browser itself reaches the listener
    let spec = ScratchSpec { prefix: PROFILE_PREFIX, page: SCRATCH_PAGE, call_timeout_s: CHECK_TIMEOUT_S };
    let world = World { env: &root.env, platform: Platform::current(), exe: &exe, recheck: &|| Ok(()) };
    let sb = ScratchBrowser::open_with(&world, &spec).expect("the check's browser");
    let (answer, after_fetch, connected) = reaches(sb.browser(), sb.page_uri(), &hits, port);
    assert!(answer.starts_with("blocked"), "the page's request must fail, got {answer:?}");
    assert_eq!((after_fetch, connected), (0, 0), "the blackholed check browser connected to a loopback listener");
    assert!(sb.reaped(), "the check's browser is reaped");
    // the control: the SAME page in a browser launched WITHOUT the rule is sent to the listener and connects, so a zero above is the rule's doing and not a listener nobody could reach
    let profile = iris_proc::profile::ProfileDir::create_prefixed(&root.tmp(), "iris-media-control-").unwrap();
    std::fs::write(profile.path().join("scratch.html"), SCRATCH_PAGE).unwrap();
    let uri = iris_media::cut::chrome::file_uri(&profile.path().join("scratch.html"));
    let open = iris_cdp::Browser::launch(&iris_cdp::LaunchOptions::new(&exe, profile.path())).expect("a browser with no rule");
    let (_answer, _after_fetch, connected) = reaches(&open, &uri, &hits, port);
    assert!(connected >= 1, "the control browser must connect, or the listener proves nothing");
    drop(open);
    drop(profile);
    stop.store(true, Ordering::Relaxed);
    counter.join().unwrap();
    procs_support::assert_no_descendant_left(&root.tmp(), 5);
}
