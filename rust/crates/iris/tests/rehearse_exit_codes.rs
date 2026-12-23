//! P8-44 stage 7, the third Done-when: **`--rehearse` keeps `verdict`, adds `filmed: false` and is never a pass**, and its exit code is the frozen Python's, on every exit path the Python has.
//!
//! The oracle is the Python's own recorded answer (`conformance/goldens/`), never a belief about it. Three layers:
//!
//! 1. **The goldens.** Every recorded `record --rehearse` answer (the CLI cases of every owner and the `iris_record` MCP calls that say `rehearse: true`) is read: no answer is a pass or `recorded`;
//!    a `rehearsed` answer says `filmed: false` and keeps the `verdict` key; an exit 0 is a `rehearsed` answer whose verdict is `acted`. That is a property of the Python the port must keep, and it
//!    is asserted over the whole set so a case that moves cannot take the property with it.
//! 2. **The shipped front on a real browser**, over the cases a static page can run: every exit path the Python has that a fixture reaches (all resolved, a missing step, an ambiguous one, a
//!    dismissed dialog, a navigate and a wait, a refused scheme) and the three that never reach a browser (a rehearsal beside `--out`, a variant, a `--chunked`). The case's own fixture, screenplay and
//!    argv are run, and the answer's state, verdict, `filmed`, failed step, the steps' states and resolutions and the EXIT CODE are the golden's, plus the same property as layer 1.
//! 3. **What no static page reaches** (a refused login, the take's own bound) is `take_real.rs` in `iris-ritual`, against the same goldens.
//!
//! **Without a browser the browser tests FAIL and never skip.**
#![cfg(unix)]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use iris_verdict::Value;

static LOCK: Mutex<()> = Mutex::new(());

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).ancestors().nth(3).expect("the checkout").to_path_buf()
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

fn load(path: &Path) -> Value {
    let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    // the Python's own reading (a golden may hold a lone surrogate its `json.dumps` escaped)
    iris_script::pyjson::loads_text(&bytes).unwrap_or_else(|_| panic!("{}: not JSON", path.display()))
}

fn strs(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::List(l)) => l.iter().map(|x| x.as_str().unwrap_or("").to_string()).collect(),
        _ => Vec::new(),
    }
}

/// Every case file under `conformance/cases/<owner>/`, as `(id, case, golden)`.
fn cases() -> Vec<(String, Value, Value)> {
    let mut out = Vec::new();
    let dir = root().join("conformance/cases");
    for owner in std::fs::read_dir(&dir).expect("conformance/cases").flatten() {
        if !owner.path().is_dir() {
            continue;
        }
        for file in std::fs::read_dir(owner.path()).into_iter().flatten().flatten() {
            let path = file.path();
            if !matches!(path.extension(), Some(e) if e == "json") {
                continue;
            }
            // only the cases that rehearse are read: the rest of the 1,800 are no business of this test
            if !std::fs::read_to_string(&path).is_ok_and(|text| text.contains("rehearse")) {
                continue;
            }
            let id = path.file_stem().unwrap().to_string_lossy().into_owned();
            let golden = root().join("conformance/goldens").join(owner.file_name()).join(format!("{id}.json"));
            if golden.exists() {
                out.push((id, load(&path), load(&golden)));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// The properties a rehearsal's answer has, whoever gave it: never a pass word, never `recorded`; `rehearsed` says `filmed: false` and KEEPS the `verdict` key; no film path and no byte count.
fn rehearsal_properties(who: &str, answer: &Value) {
    let state = answer.get("state").and_then(Value::as_str).unwrap_or_else(|| panic!("{who}: no state in {answer:?}"));
    assert!(state != "pass" && state != "recorded" && !state.starts_with("pass"), "{who}: a rehearsal read {state}");
    if state == "rehearsed" {
        assert_eq!(answer.get("filmed"), Some(&Value::Bool(false)), "{who}: a rehearsal that is not `filmed: false`");
        assert!(answer.get("verdict").is_some(), "{who}: a rehearsal that dropped the `verdict` key");
        assert!(matches!(answer.get("verdict"), Some(Value::Str(_))), "{who}: the verdict of a rehearsal is a word, {:?}", answer.get("verdict"));
        assert_eq!(answer.get("out"), Some(&Value::Null), "{who}: a rehearsal wrote a film");
        assert_eq!(answer.get("bytes"), Some(&Value::Null), "{who}: a rehearsal counted film bytes");
        assert_ne!(answer.get("verdict").and_then(Value::as_str), Some("pass"), "{who}: a rehearsal's verdict is a pass");
    }
}

/// Layer 1: the Python's own recorded answers.
#[test]
fn every_recorded_rehearsal_answer_of_the_frozen_python_is_never_a_pass_and_keeps_its_verdict() {
    let mut seen_cli = 0;
    let mut seen_mcp = 0;
    let mut codes = std::collections::BTreeSet::new();
    for (id, case, golden) in cases() {
        let observed = golden.get("observed").expect("a golden's observed answer");
        let argv = strs(case.get("argv"));
        if argv.first().map(String::as_str) == Some("record") && argv.iter().any(|a| a == "--rehearse") {
            let Some(answer) = observed.get("stdout").filter(|a| matches!(a, Value::Dict(_))) else { continue };
            rehearsal_properties(&id, answer);
            let Some(Value::Int(exit)) = observed.get("exit") else { panic!("{id}: no exit code") };
            codes.insert(*exit);
            let state = answer.get("state").and_then(Value::as_str).unwrap_or("");
            if *exit == 0 {
                assert!(state == "rehearsed" && answer.get("verdict").and_then(Value::as_str) == Some("acted"), "{id}: exit 0 over {state} / {:?}", answer.get("verdict"));
            }
            seen_cli += 1;
        }
        // the MCP face: every `iris_record` call that says `rehearse: true` and the answer it got
        if let Some(Value::List(script)) = case.get("script") {
            let answers: Vec<&Value> = match observed.get("messages") {
                Some(Value::List(m)) => m.iter().filter(|m| m.get("method").and_then(Value::as_str) == Some("tools/call")).collect(),
                _ => Vec::new(),
            };
            let calls_in_order: Vec<&Value> = script.iter().filter(|s| s.get("params").and_then(|p| p.get("name")).is_some()).collect();
            for (call, answer) in calls_in_order.iter().zip(&answers) {
                let is_record = call.get("params").and_then(|p| p.get("name")).and_then(Value::as_str) == Some("iris_record");
                let rehearse = call.get("params").and_then(|p| p.get("arguments")).and_then(|a| a.get("rehearse")) == Some(&Value::Bool(true));
                if let (true, true, Some(payload)) = (is_record, rehearse, answer.get("payload").filter(|p| matches!(p, Value::Dict(_)))) {
                    rehearsal_properties(&id, payload);
                    seen_mcp += 1;
                }
            }
        }
    }
    assert!(seen_cli >= 20, "the rehearsal goldens went missing: {seen_cli} found");
    assert!(seen_mcp >= 2, "the MCP rehearsal goldens went missing: {seen_mcp} found");
    assert_eq!(codes.iter().copied().collect::<Vec<_>>(), [0, 1], "a rehearsal exits 0 or 1 and nothing else");
}

/// A static site: `name` is the path `/name`.
struct Site {
    port: u16,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Site {
    fn new(files: Vec<(String, String)>) -> Site {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let thread = std::thread::spawn(move || {
            while !flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut s, _)) => {
                        s.set_nonblocking(false).ok();
                        let mut buf = [0u8; 4096];
                        let n = s.read(&mut buf).unwrap_or(0);
                        let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                        let path = head.split_whitespace().nth(1).unwrap_or("/").split('?').next().unwrap_or("/").trim_start_matches('/').to_string();
                        let (status, body) = match files.iter().find(|(name, _)| *name == path) {
                            Some((_, body)) => ("200 OK", body.clone()),
                            None => ("404 Not Found", "not found".to_string()),
                        };
                        let _ = write!(s, "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                    }
                    Err(_) => std::thread::sleep(std::time::Duration::from_millis(10)),
                }
            }
        });
        Site { port, stop, thread: Some(thread) }
    }
}

impl Drop for Site {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// A private root for one run: `HOME`, `TMPDIR`, the XDG directories and both registries inside it, removed on drop.
struct World {
    root: PathBuf,
}

impl World {
    fn new(tag: &str) -> World {
        let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
        let root = std::env::temp_dir().join(format!("iris-rxc-{tag}-{}-{n:08x}", std::process::id()));
        for d in ["home", "tmp", "state", "cfg"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        World { root }
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn expand(text: &str, w: &World, port: u16) -> String {
    text.replace("$FIXTURE_URL", &format!("http://127.0.0.1:{port}")).replace("$FIXTURE_PORT", &port.to_string()).replace("$TMP", &w.root.to_string_lossy()).replace("$REAL_CHROME", &chrome().to_string_lossy())
}

/// What a case's seeded file holds as text: a string as it is, `{"json": ...}` as JSON.
fn file_text(v: &Value) -> String {
    match v {
        Value::Str(t) => t.clone(),
        Value::Dict(_) => iris_mcp::wire::dumps(v.get("json").expect("a seeded file is text or {json: ...}")),
        other => panic!("{other:?}"),
    }
}

/// Run `id`'s own fixture, screenplay and argv through the shipped front and compare with the frozen Python's golden: exit code, state, verdict, `filmed`, the failed step and the steps'
/// states and resolutions.
fn rehearse_as_the_python_did(id: &str, owner: &str) {
    let case = load(&root().join(format!("conformance/cases/{owner}/{id}.json")));
    let golden = load(&root().join(format!("conformance/goldens/{owner}/{id}.json")));
    let want = golden.get("observed").expect("observed");
    let w = World::new("case");
    let files: Vec<(String, String)> = match case.get("fixture").and_then(|f| f.get("files")) {
        Some(Value::Dict(pairs)) => pairs.iter().map(|(k, v)| (k.clone(), v.as_str().unwrap_or("").to_string())).collect(),
        _ => Vec::new(),
    };
    let site = Site::new(files);
    if let Some(Value::Dict(seeded)) = case.get("state").and_then(|s| s.get("files")) {
        for (path, content) in seeded {
            let path = expand(path, &w, site.port);
            let path = if path.starts_with('/') { PathBuf::from(path) } else { w.root.join(path) };
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, expand(&file_text(content), &w, site.port)).unwrap();
        }
    }
    let argv: Vec<String> = strs(case.get("argv")).iter().map(|a| expand(a, &w, site.port)).collect();
    let needs_browser = matches!(case.get("needs"), Some(Value::List(l)) if !l.is_empty());
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_iris"));
    cmd.args(&argv)
        .current_dir(&w.root)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", w.root.join("home"))
        .env("TMPDIR", w.root.join("tmp"))
        .env("XDG_CONFIG_HOME", w.root.join("cfg"))
        .env("XDG_STATE_HOME", w.root.join("state"))
        .env("IRIS_SESSIONS", w.root.join("state/sessions.json"))
        .env("IRIS_STATE", w.root.join("state/servers.json"))
        .env("IRIS_BROWSER_SLOTS", "2");
    cmd.env("IRIS_CHROME", if needs_browser { chrome() } else { PathBuf::from("/nonexistent") });
    let out = cmd.output().expect("the front binary runs");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let ours = iris_state::json::loads(stdout.trim().as_bytes()).unwrap_or_else(|e| panic!("{id}: stdout is not JSON ({e:?}): {stdout}"));
    let theirs = want.get("stdout").expect("the golden's stdout");
    let code = i64::from(out.status.code().unwrap_or(-1));
    assert_eq!(Some(&Value::Int(code)), want.get("exit"), "{id}: the exit code is not the frozen Python's\n{stdout}");
    for key in ["state", "verdict", "filmed", "failed_step", "out", "bytes"] {
        assert_eq!(ours.get(key), theirs.get(key), "{id}: `{key}`\n{stdout}");
    }
    let column = |answer: &Value, key: &str| -> Vec<String> {
        match answer.get("steps") {
            Some(Value::List(rows)) => rows.iter().map(|r| r.get(key).and_then(Value::as_str).unwrap_or("-").to_string()).collect(),
            _ => Vec::new(),
        }
    };
    for key in ["state", "resolution"] {
        assert_eq!(column(&ours, key), column(theirs, key), "{id}: the steps' `{key}`\n{stdout}");
    }
    rehearsal_properties(id, &ours);
    // a rehearsal wrote no film: nothing with a film's name is anywhere in the private root
    let stray: Vec<_> = walk(&w.root).into_iter().filter(|p| p.extension().is_some_and(|e| e == "mp4")).collect();
    assert!(stray.is_empty(), "{id}: a rehearsal wrote {stray:?}");
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(walk(&p));
        } else {
            out.push(p);
        }
    }
    out
}

/// All resolved (exit 0), a step that finds nothing (exit 1, `fail:locator`), an ambiguous one (exit 1), a dialog the rehearsal dismissed (exit 1 over a verdict `acted`), a navigate and a wait that
/// resolve (exit 0) and a refused scheme (exit 1): the six exit paths a page can reach, each against the answer the frozen Python recorded.
#[test]
fn the_shipped_front_exits_as_the_frozen_python_does_on_every_path_a_page_can_reach() {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    for id in [
        "bt-rh-a-clean-rehearsal-films-and-writes-nothing",
        "bt-rh-a-renamed-button-is-missing-and-the-rest-not-attempted",
        "bt-rh-an-ambiguous-step-exits-one-and-stops-the-rest",
        "bt-rh-a-ledger-whose-only-event-is-a-dismissed-dialog",
        "bt-wrh-a-rehearsal-resolves-a-navigate-and-a-wait",
        "bt-wrh-a-refused-scheme-is-a-failed-step-and-navigates-nothing",
    ] {
        rehearse_as_the_python_did(id, "P8-44");
    }
}

/// A rehearsal beside a film output, a variant or a chunked take is `refused:screenplay` before any browser, exit 1, and is not `rehearsed` at all.
#[test]
fn a_rehearsal_beside_a_film_output_exits_one_before_a_browser_as_the_frozen_python_does() {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    for id in ["st-cli-record-rehearse-with-out-and-fps", "st-cli-record-rehearse-with-variant", "st-cli-record-rehearse-with-chunked-and-cursor"] {
        rehearse_as_the_python_did(id, "P8-44");
    }
}
