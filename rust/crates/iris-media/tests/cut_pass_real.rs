//! P8-47 stage 3: the Chrome pass of `iris cut` against a REAL browser, through the library (`iris_media::cut::chrome::chrome_pass`) with a private environment per test.
//!
//! What each test holds, none of which a conformance case can say:
//!
//! * the pass leaves no `iris-cut-*` directory and no process: after a finished cut, after a pass that failed, and after its browser was KILLED from outside in the middle of the pass (a process found
//!   by the `--user-data-dir` of this test's private temporary directory and the profile prefix, never by name);
//! * the output reads at the PLANNED size through `iris_ritual::mp4::read` (16:9 and 9:16, so one is a crop), and the facts name the browser (`exe_verified`, `reaped`);
//! * a take swapped after it was validated (a different size, or the same size with other bytes) is `refused:take-mismatch`, caught while the take is read once and hashed;
//! * the pass stops at its limit, `unverified:cut-timeout`, and leaves nothing;
//! * D-19: the scratch browser of the mp4 pass is network-blackholed. The rule is read back from the RUNNING process's own command line, and a request the scratch page makes to a loopback
//!   listener is never connected (while the same request from a browser launched without the rule is, so the listener can see one).
//!
//! **Without a browser these tests FAIL and never skip.** Each runs in its own private root (home, state, sessions file, temporary directory), so nothing the box holds is read or written. The film
//! is `conformance/fixtures/takes/real-two-frames.mp4` (1920x1080, 3.5 s), the one the conformance cases cut.
#![cfg(unix)]

use std::collections::HashMap;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use iris_cdp::{codec, Deadline};
use iris_media::cut::chrome::{chrome_pass, Facts, PassError, ScratchBrowser, World, BLACKHOLE_RULE, PROFILE_PREFIX};
use iris_media::cut::plan::{plan, Plan, PlanOptions};
use iris_script::pyjson;
use iris_state::dirs::Platform;
use iris_verdict::Value;

mod procs_support;

/// One browser pass at a time in this binary: each is real time and the box has a small slot pool.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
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
    fn new(name: &str) -> Root {
        procs_support::adopt_orphans();
        let dir = std::env::temp_dir().join(format!("iris-cut-pass-{}-{}-{name}", std::process::id(), NEXT.fetch_add(1, Ordering::SeqCst)));
        let _ = std::fs::remove_dir_all(&dir);
        for d in ["home", "tmp", "state", "w"] {
            std::fs::create_dir_all(dir.join(d)).unwrap();
        }
        let dir = std::fs::canonicalize(&dir).unwrap();
        let mut env = HashMap::new();
        env.insert("HOME".to_string(), dir.join("home").to_string_lossy().into_owned());
        env.insert("TMPDIR".to_string(), dir.join("tmp").to_string_lossy().into_owned());
        env.insert("IRIS_SESSIONS".to_string(), dir.join("state/sessions.json").to_string_lossy().into_owned());
        env.insert("IRIS_STATE".to_string(), dir.join("state/servers.json").to_string_lossy().into_owned());
        env.insert("IRIS_BROWSER_SLOTS".to_string(), "2".to_string());
        Root { dir, env }
    }

    fn tmp(&self) -> PathBuf {
        self.dir.join("tmp")
    }

    /// Every `iris-cut*` entry of the private temporary directory.
    fn leftovers(&self) -> Vec<String> {
        std::fs::read_dir(self.tmp()).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with("iris-cut")).collect()
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn film() -> Vec<u8> {
    std::fs::read(repo().join("conformance/fixtures/takes/real-two-frames.mp4")).expect("the fixture film")
}

fn sha256(bytes: &[u8]) -> String {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    ctx.update(bytes);
    ctx.finish().as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

/// The timeline of the plain success case (two clicks over the 3.5 s film), as the case file seeds it.
fn timeline() -> Value {
    let case = pyjson::loads_text(&std::fs::read(repo().join("conformance/cases/P8-47/st-cli-cut-ok-16-9-plain.json")).expect("the case file")).expect("it parses");
    let doc = case.get("state").and_then(|s| s.get("files")).and_then(|f| f.get("$TMP/artifacts/take.mp4.json")).and_then(|f| f.get("json")).expect("the seeded sidecar");
    doc.get("timeline").cloned().expect("its timeline")
}

fn plan_for(aspect: &str) -> Plan {
    plan(&timeline(), &Value::Str(aspect.to_string()), &PlanOptions::default()).expect("the plan")
}

/// The take on disk in the root, and the hash and size the sidecar would have validated it against.
fn seed(root: &Root) -> (String, String, u64) {
    let bytes = film();
    let path = root.dir.join("w/take.mp4");
    std::fs::write(&path, &bytes).unwrap();
    (path.to_string_lossy().into_owned(), sha256(&bytes), bytes.len() as u64)
}

fn world<'a>(root: &'a Root, exe: &'a Path) -> World<'a> {
    World { env: &root.env, platform: Platform::current(), exe, recheck: &|| Ok(()) }
}

fn run(root: &Root, take: &(String, String, u64), the_plan: &Plan, limit: Option<f64>) -> Result<Facts, PassError> {
    let exe = chrome();
    chrome_pass(&world(root, &exe), &take.0, &take.1, take.2, the_plan, &mut |_, _| {}, limit)
}

/// Wait up to five seconds for no process of this root to be left: no descendant of this test process (a browser, its helpers, and an orphan of a browser that was killed, which the test adopts) carries the
/// root's private temporary directory in its command line.
fn assert_no_process_left(root: &Root) {
    procs_support::assert_no_descendant_left(&root.tmp(), 5);
}

fn assert_nothing_left(root: &Root) {
    assert_eq!(root.leftovers(), Vec::<String>::new(), "the pass left a directory behind");
    assert_no_process_left(root);
}

/// Wait for the scratch browser of THIS root to appear and return `(pid, start time, arguments)`: the descendant of this test process whose command line names, as a whole `--user-data-dir=` argument, the
/// `iris-cut-` profile directory the pass made under the root's temporary directory (`Snapshot::names_user_data_dir`), and which is the browser itself.
fn wait_for_the_scratch_browser(root: &Root) -> (u32, u64, Vec<String>) {
    procs_support::adopt_orphans();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let dirs = procs_support::profile_dirs(&root.tmp(), PROFILE_PREFIX);
        // the browser itself is the one without a `--type=` (renderers and helpers carry one)
        // (Chrome rewrites its own argv in place, so `/proc/<pid>/cmdline` of the browser is ONE string with spaces: every test below reads it joined)
        let found = procs_support::descendants_where(&|s| {
            let line = procs_support::words(s).join(" ");
            dirs.iter().any(|d| s.names_user_data_dir(&d.to_string_lossy())) && line.contains(" --remote-debugging-pipe ") && line.contains(" --headless ") && !line.contains(" --type=")
        });
        if let Some(s) = found.first() {
            return (s.pid, s.starttime, procs_support::words(s));
        }
        assert!(Instant::now() < deadline, "no scratch browser appeared under {} (profile directories: {dirs:?})", root.tmp().display());
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a_finished_pass_reads_at_the_planned_size_and_leaves_no_directory_and_no_process() {
    let _g = serial();
    for (aspect, size) in [("16:9", (1920.0, 1080.0)), ("9:16", (594.0, 1056.0))] {
        let root = Root::new("size");
        let take = seed(&root);
        let the_plan = plan_for(aspect);
        assert_eq!((the_plan.output_size.0 as f64, the_plan.output_size.1 as f64), size, "{aspect}");
        let facts = run(&root, &take, &the_plan, None).unwrap_or_else(|e| panic!("{aspect}: the pass failed: {e:?}"));
        let data = facts.bytes.as_ref().expect("a film");
        assert_eq!(&data[4..8], b"ftyp");
        // the film, read through the box-tree reader the cut itself judges with
        let path = root.dir.join("w/out.mp4");
        std::fs::write(&path, data).unwrap();
        let info = iris_ritual::mp4::read(&path.to_string_lossy());
        assert!(info.ok, "{aspect}: {:?}", info.error);
        assert_eq!((info.track_width, info.track_height), (Some(size.0), Some(size.1)), "{aspect}: the output is the planned size");
        assert!(info.samples > 0, "{aspect}: a film with frames");
        // the facts name the browser as the one that was discovered, closed before the pass reported
        assert!(facts.exe_verified, "/proc/<pid>/exe read back is the discovered binary");
        assert_eq!(facts.reaped, Some(true), "the browser is gone when the pass reports");
        assert!(facts.pid > 0 && !iris_state::identity::Procs::is_alive(&iris_state::identity::LinuxProc::default(), facts.pid), "the recorded pid is not a live process");
        assert_eq!(facts.source_video.get("width"), Some(&Value::Int(1920)));
        assert_nothing_left(&root);
    }
}

#[test]
fn a_browser_killed_in_the_middle_of_the_pass_fails_by_name_and_leaves_nothing() {
    let _g = serial();
    let root = Root::new("killed");
    let take = seed(&root);
    let the_plan = plan_for("16:9");
    let exe = chrome();
    let outcome = std::thread::scope(|scope| {
        let handle = scope.spawn(|| chrome_pass(&world(&root, &exe), &take.0, &take.1, take.2, &the_plan, &mut |_, _| {}, None));
        let (pid, started, line) = wait_for_the_scratch_browser(&root);
        // the pass is under way: let it read the take and start the run, then end the browser the way a crash does. The pid is the one found by the profile directory this pass made
        std::thread::sleep(Duration::from_millis(1500));
        assert!(!handle.is_finished(), "the pass ended before the browser was killed ({line:?})");
        let own = std::fs::read_link(format!("/proc/{pid}/exe")).expect("the browser is still there");
        assert_eq!(std::fs::canonicalize(own).unwrap(), std::fs::canonicalize(&exe).unwrap(), "the pid found is the discovered binary");
        // the browser is ended through iris-proc's identity-checked door: a pid, the start time read when it was found and the binary it must still be (never a name, never a plain kill)
        assert_eq!(procs_support::kill_recorded(pid, started, &exe), 1, "the browser found by its profile directory was signalled");
        handle.join().expect("the pass thread")
    });
    match outcome {
        Err(PassError::Driven(class, _)) => assert_eq!(class, "BrowserError", "the browser's pipe closed"),
        other => panic!("a killed browser must fail the pass by name, got {other:?}"),
    }
    assert_nothing_left(&root);
}

#[test]
fn a_take_swapped_after_it_was_validated_is_refused_take_mismatch_and_leaves_nothing() {
    let _g = serial();
    let the_plan = plan_for("16:9");
    // the same size and other bytes: caught by the hash, while the take is read once
    let root = Root::new("swap-same");
    let mut take = seed(&root);
    let mut bytes = film();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0xff;
    std::fs::write(&take.0, &bytes).unwrap();
    match run(&root, &take, &the_plan, None) {
        Err(PassError::Failed(e)) => assert_eq!((e.state.as_str(), e.reason.as_str()), ("refused:take-mismatch", "the take changed while it was being read")),
        other => panic!("{other:?}"),
    }
    assert_nothing_left(&root);
    // another size: caught before a byte is pushed
    std::fs::write(&take.0, &bytes).unwrap();
    take.2 = bytes.len() as u64 + 1;
    match run(&root, &take, &the_plan, None) {
        Err(PassError::Failed(e)) => assert_eq!((e.state.as_str(), e.reason.as_str()), ("refused:take-mismatch", "the take changed size after it was checked")),
        other => panic!("{other:?}"),
    }
    assert_nothing_left(&root);
}

#[test]
fn a_pass_that_outlasts_its_limit_is_a_timeout_and_leaves_nothing() {
    let _g = serial();
    let root = Root::new("limit");
    let take = seed(&root);
    let the_plan = plan_for("16:9");
    match run(&root, &take, &the_plan, Some(1.0)) {
        Err(PassError::Failed(e)) => assert_eq!((e.state.as_str(), e.reason.as_str()), ("unverified:cut-timeout", "the pass did not finish within 1 s (film 3.5 s)")),
        other => panic!("{other:?}"),
    }
    assert_nothing_left(&root);
}

#[test]
fn the_scratch_browser_of_the_mp4_pass_carries_the_blackhole_rule_while_the_pass_runs() {
    // D-19, the running process: the rule is read back from the command line of the browser the pass itself launched (never from a list the code built)
    let _g = serial();
    let root = Root::new("rule");
    let take = seed(&root);
    let the_plan = plan_for("16:9");
    let exe = chrome();
    let line = std::thread::scope(|scope| {
        let handle = scope.spawn(|| chrome_pass(&world(&root, &exe), &take.0, &take.1, take.2, &the_plan, &mut |_, _| {}, None));
        let (_, _, line) = wait_for_the_scratch_browser(&root);
        handle.join().expect("the pass thread").expect("a finished pass");
        line
    });
    let line = line.join(" ");
    // the rule's value holds spaces, so it runs from its flag to the next ` --` or to the page the browser opens
    let from: Vec<usize> = line.match_indices("--host-resolver-rules=").map(|(i, _)| i).collect();
    assert_eq!(from.len(), 1, "exactly one rule flag: {line}");
    let rest = &line[from[0] + "--host-resolver-rules=".len()..];
    let value = rest.split(" --").next().unwrap().trim_end_matches(" about:blank");
    assert_eq!(value, BLACKHOLE_RULE, "the rule in the running process is the blackhole: {line}");
    assert!(!line.contains("--remote-debugging-port") && line.contains("--remote-debugging-pipe"), "{line}");
    assert_nothing_left(&root);
}

/// What a page of this browser can do to a loopback listener: `(the page's own fetch answers, connections after the fetch, connections after the browser itself was sent there)`.
/// The scratch page is a `file:` page iris wrote; its `fetch` is `no-cors`, which a page of any origin may send.
fn reaches(browser: &iris_cdp::Browser, page_uri: &str, hits: &Arc<AtomicU32>, port: u16) -> (String, u32, u32) {
    let b = browser;
    let made = b.call(None, "Target.createTarget", codec::dict(vec![("url", Value::Str(page_uri.to_string()))]), Deadline::after(Duration::from_secs(30))).expect("a target");
    let target = made.get("targetId").and_then(Value::as_str).unwrap().to_string();
    let attached = b.call(None, "Target.attachToTarget", codec::dict(vec![("targetId", Value::Str(target)), ("flatten", Value::Bool(true))]), Deadline::after(Duration::from_secs(30))).expect("a session");
    let session = attached.get("sessionId").and_then(Value::as_str).unwrap().to_string();
    // the page must be the scratch file page before it asks (the target is created on `about:blank` and committed a moment later)
    let deadline = Instant::now() + Duration::from_secs(20);
    while b.page_world_evaluate(&session, "String(location.protocol)", Deadline::after(Duration::from_secs(10))).ok() != Some(Value::Str("file:".to_string())) {
        assert!(Instant::now() < deadline, "the scratch page never loaded");
        std::thread::sleep(Duration::from_millis(50));
    }
    let before = hits.load(Ordering::SeqCst);
    let expression = format!("fetch('http://127.0.0.1:{port}/x', {{mode: 'no-cors'}}).then(function () {{ return 'reached'; }}, function (e) {{ return 'blocked: ' + e.name; }})");
    // a test's own door to its own scratch page (a `file:` page it wrote): the page-world door is a listed site for `src`, and tests are its other user
    let answer = iris_script::pyrepr::str_of(&b.page_world_evaluate(&session, &expression, Deadline::after(Duration::from_secs(20))).expect("the fetch answers"));
    std::thread::sleep(Duration::from_millis(500));
    let after_fetch = hits.load(Ordering::SeqCst) - before;
    // and the browser itself sent to the same address (a top-level request, which Chrome's local-network rules for a page do not touch)
    let _ = b.call(Some(&session), "Page.navigate", codec::dict(vec![("url", Value::Str(format!("http://127.0.0.1:{port}/y")))]), Deadline::after(Duration::from_secs(20)));
    std::thread::sleep(Duration::from_millis(800));
    (answer, after_fetch, hits.load(Ordering::SeqCst) - before)
}

#[test]
fn a_request_the_scratch_page_makes_to_a_loopback_listener_is_never_connected_but_is_from_an_open_browser() {
    let _g = serial();
    let root = Root::new("blackhole");
    // a listener that counts every connection it is offered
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
    // the cut's own browser: neither the page's request nor a navigation of the browser itself reaches the listener
    let sb = ScratchBrowser::open(&world(&root, &exe)).expect("the scratch browser");
    let (answer, after_fetch, connected) = reaches(sb.browser(), sb.page_uri(), &hits, port);
    assert!(answer.starts_with("blocked"), "the page's request must fail, got {answer:?}");
    assert_eq!((after_fetch, connected), (0, 0), "the blackholed scratch browser connected to a loopback listener");
    assert!(sb.reaped(), "the scratch browser is reaped");
    // the control: the SAME page in a browser launched WITHOUT the rule is sent to the listener and connects, so a zero above is the rule's doing and not a listener nobody could reach
    let profile = iris_proc::profile::ProfileDir::create_prefixed(&root.tmp(), "iris-cut-control-").unwrap();
    std::fs::write(profile.path().join("scratch.html"), iris_media::cut::chrome::SCRATCH_PAGE).unwrap();
    let uri = iris_media::cut::chrome::file_uri(&profile.path().join("scratch.html"));
    let open = iris_cdp::Browser::launch(&iris_cdp::LaunchOptions::new(&exe, profile.path())).expect("a browser with no rule");
    let (_answer, _after_fetch, connected) = reaches(&open, &uri, &hits, port);
    assert!(connected >= 1, "the control browser must connect, or the listener proves nothing");
    drop(open);
    drop(profile);
    stop.store(true, Ordering::Relaxed);
    counter.join().unwrap();
    assert_no_process_left(&root);
}
