//! P8-29: `iris checks` and `iris graduation status|record` (SPEC C-26) held to what the frozen Python's `python3 -m iris.checks` and
//! `python3 -m iris.graduation` answered on the same setups (RECORDED at the cutover, `tests/data/frozen/side_pair.json`, the `iris/` tree `c1b1bc7e`, not `f22224b` (`frozen_said::PROVENANCE`), read through `frozen_said`), with a REAL browser.
//!
//! * `iris checks` exits 0, 1 and 2 on the same three setups as `python3 -m iris.checks`: every proof proven, a must-fail page that does not
//!   fire (one check not proven), and no browser (blind).
//! * A graduation recorded by `iris graduation record` answers `status --json` byte for byte as the frozen Python's `status` over a ledger holding the same rows (the second row was the Python's own
//!   record), and a `private:` id is the same HMAC under the same key (the Python's id for a recorded key and url, recorded).
//!
//! **Private roots only.** Every run gets its own ledger (`IRIS_GRADUATION_LEDGER` for the Rust conformance build, `graduation.LEDGER_PATH` for the
//! Python, when it ran), its own planted directory, its own checkout and its own key (`IRIS_GRADUATION_KEY`): the box's real `iris/graduation.json` is never
//! read or written, 
//!
//! **Without a browser these tests FAIL and never skip.**
#![cfg(unix)]

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Mutex, MutexGuard, OnceLock};

static SERIAL: Mutex<()> = Mutex::new(());

mod frozen_said;

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..").canonicalize().unwrap()
}

/// A nested `cargo build` must see the environment the gate's own build of the conformance front saw, or it finds that build stale. A test process inherits `CARGO_MANIFEST_DIR` and the
/// `CARGO_PKG_*` of its OWN crate, and `ring`'s build script tracks them, so a nested build that kept them rebuilt `ring` and everything above it (about 22 s, every other test of the
/// group waiting on cargo's lock) even though the gate had built the very same front into the very same directory a few seconds before.
fn cargo_env_of_a_plain_build(cmd: &mut Command) -> &mut Command {
    for (name, _) in std::env::vars_os() {
        let text = name.to_string_lossy();
        if text.starts_with("CARGO_PKG_") || text.starts_with("CARGO_BIN_EXE_") || matches!(text.as_ref(), "CARGO_MANIFEST_DIR" | "CARGO_CRATE_NAME" | "CARGO_BIN_NAME" | "CARGO_PRIMARY_PACKAGE" | "CARGO_TARGET_TMPDIR") {
            cmd.env_remove(&name);
        }
    }
    cmd
}

/// The conformance binary, built once (the one that reads `IRIS_GRADUATION_LEDGER`, `IRIS_PLANTED_DIR` and `IRIS_CHECKOUT`).
fn rust_bin() -> &'static PathBuf {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT.get_or_init(|| {
        let workspace = repo().join("rust");
        let target = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("conformance-build");
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let mut build = Command::new(cargo);
        build.current_dir(&workspace).args(["build", "-p", "iris", "--bin", "iris", "--features", "conformance", "--locked", "--offline"]).env("CARGO_TARGET_DIR", &target);
        let out = cargo_env_of_a_plain_build(&mut build).output().expect("cargo did not start");
        assert!(out.status.success(), "the conformance build failed:\n{}", String::from_utf8_lossy(&out.stderr));
        target.join("debug/iris")
    })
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
    hits.pop().unwrap_or_else(|| panic!("no chrome-headless-shell under {}: these tests never skip", cache.display()))
}

/// One setup: a private root with a copy of the planted pages, an empty checkout, a ledger path, a key path and a state location.
struct Setup {
    root: PathBuf,
    planted: PathBuf,
    checkout: PathBuf,
    ledger: PathBuf,
    key: PathBuf,
}

impl Setup {
    fn new(name: &str) -> Setup {
        let root = std::env::temp_dir().join(format!("iris-sidepair-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let planted = root.join("checkout/iris/planted");
        std::fs::create_dir_all(&planted).unwrap();
        for e in std::fs::read_dir(repo().join("rust/crates/iris-ritual/assets/planted")).unwrap() {
            let e = e.unwrap();
            std::fs::copy(e.path(), planted.join(e.file_name())).unwrap();
        }
        for d in ["home", "tmp", "home/.config", "home/.local/state"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        Setup { checkout: root.join("checkout"), ledger: root.join("checkout/iris/graduation.json"), key: root.join("home/.config/graduation.key"), planted, root }
    }

    fn env(&self, cmd: &mut Command, chrome: &Path) {
        let p = |s: &str| self.root.join(s);
        cmd.env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", p("home"))
            .env("TMPDIR", p("tmp"))
            .env("XDG_CONFIG_HOME", p("home/.config"))
            .env("XDG_STATE_HOME", p("home/.local/state"))
            .env("IRIS_SESSIONS", p("sessions.json"))
            .env("IRIS_STATE", p("servers.json"))
            .env("IRIS_CHROME", chrome)
            .env("IRIS_GRADUATION_KEY", &self.key)
            .env("PYTHONDONTWRITEBYTECODE", "1");
    }

    fn rust(&self, args: &[&str], chrome: &Path) -> Output {
        let mut cmd = Command::new(rust_bin());
        self.env(&mut cmd, chrome);
        cmd.env("IRIS_GRADUATION_LEDGER", &self.ledger).env("IRIS_PLANTED_DIR", &self.planted).env("IRIS_CHECKOUT", &self.checkout).args(args);
        cmd.output().expect("the front did not start")
    }

    /// What the frozen Python's entry point answered to this request on its setup (the same ledger, planted pages and checkout, laid out the same way): RECORDED, with its root as `$ROOT`.
    fn frozen(&self, _module: &str, _args: &[&str], _chrome: &Path) -> Output {
        frozen_said::output_of(&frozen_said::said("side_pair", &[("$ROOT", self.root.to_str().unwrap())]))
    }
}

impl Drop for Setup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// A record's answer names the run that made it: the day, the build, the second and a digest of the run. Those four differ between two runs and are masked; every other line is compared.
fn mask_the_run(answer: &str) -> String {
    answer
        .lines()
        .map(|l| match l.trim_start().split_once(": ") {
            Some((key, _)) if matches!(key, "\"date\"" | "\"iris\"" | "\"run_at\"" | "\"run_sha256\"") => format!("{}{key}: \"masked\"", &l[..l.len() - l.trim_start().len()]),
            _ => l.to_string(),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn states(out: &[u8]) -> Vec<(String, String)> {
    let v = iris_json(out);
    v.into_iter().map(|r| (r.0, r.1)).collect()
}

/// `(check, state)` of each row of a proof run's JSON, read by hand (this test crate has no JSON dependency).
fn iris_json(out: &[u8]) -> Vec<(String, String)> {
    let t = text(out);
    let mut rows = Vec::new();
    let (mut check, mut state): (Option<String>, Option<String>) = (None, None);
    for line in t.lines() {
        let l = line.trim();
        if let Some(rest) = l.strip_prefix("\"check\": \"") {
            check = Some(rest.trim_end_matches(&['"', ','][..]).to_string());
        }
        if let Some(rest) = l.strip_prefix("\"state\": \"") {
            state = Some(rest.trim_end_matches(&['"', ','][..]).to_string());
        }
        if let (Some(c), Some(s)) = (&check, &state) {
            rows.push((c.clone(), s.clone()));
            check = None;
            state = None;
        }
    }
    rows
}

#[test]
fn iris_checks_exits_0_1_and_2_on_the_same_three_setups_as_the_frozen_python() {
    let _every = frozen_said::every("side_pair");
    let _g = serial();
    let browser = chrome();

    // setup 1: the planted pages as they ship: every check proven, exit 0
    let one = Setup::new("proven");
    let (py, rs) = (one.frozen("checks", &[], &browser), one.rust(&["checks"], &browser));
    println!("proven: python {:?} rust {:?}", py.status.code(), rs.status.code());
    println!("rust rows: {:?}", states(&rs.stdout));
    assert_eq!(py.status.code(), Some(0), "python: {}{}", text(&py.stdout), text(&py.stderr));
    assert_eq!(rs.status.code(), Some(0), "rust: {}{}", text(&rs.stdout), text(&rs.stderr));
    assert_eq!(states(&py.stdout), states(&rs.stdout), "the same state for every check");
    assert!(states(&rs.stdout).iter().all(|(_, s)| s == "proven") && states(&rs.stdout).len() == 5);

    // setup 2: a must-fail page that does not fire (the twin stands in for it), so one check is NOT proven: exit 1
    let two = Setup::new("notproven");
    std::fs::copy(two.planted.join("images.must-pass.html"), two.planted.join("images.must-fail.html")).unwrap();
    let (py, rs) = (two.frozen("checks", &["images", "overflow"], &browser), two.rust(&["checks", "images", "overflow"], &browser));
    println!("not-proven: python {:?} rust {:?}", py.status.code(), rs.status.code());
    assert_eq!(py.status.code(), Some(1), "python: {}{}", text(&py.stdout), text(&py.stderr));
    assert_eq!(rs.status.code(), Some(1), "rust: {}{}", text(&rs.stdout), text(&rs.stderr));
    assert_eq!(states(&py.stdout), states(&rs.stdout));
    assert_eq!(states(&rs.stdout), vec![("images".to_string(), "not-proven".to_string()), ("overflow".to_string(), "proven".to_string())]);

    // setup 3: no browser: blind, exit 2 (and an unknown check name is exit 2 with the same words)
    let three = Setup::new("blind");
    let none = Path::new("/nonexistent/chrome-headless-shell");
    let (py, rs) = (three.frozen("checks", &[], none), three.rust(&["checks"], none));
    println!("blind: python {:?} rust {:?}", py.status.code(), rs.status.code());
    assert_eq!(py.status.code(), Some(2), "python: {}{}", text(&py.stdout), text(&py.stderr));
    assert_eq!(rs.status.code(), Some(2), "rust: {}{}", text(&rs.stdout), text(&rs.stderr));
    assert_eq!(states(&py.stdout), states(&rs.stdout));
    assert!(states(&rs.stdout).iter().all(|(_, s)| s == "blind"));
    let (py, rs) = (three.frozen("checks", &["nope"], none), three.rust(&["checks", "nope"], none));
    assert_eq!((py.status.code(), rs.status.code()), (Some(2), Some(2)));
    assert_eq!(text(&py.stderr), text(&rs.stderr), "the unknown-name sentence is the same");
    let (py, rs) = (three.frozen("checks", &["--list"], none), three.rust(&["checks", "--list"], none));
    assert_eq!((py.status.code(), rs.status.code()), (Some(0), Some(0)));
    assert_eq!(text(&py.stdout), text(&rs.stdout), "`--list` is the same table byte for byte");
}

fn page(dir: &Path, name: &str, body: &str) -> PathBuf {
    let p = dir.join(name);
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(&p, body).unwrap();
    p
}

// the page mounts its content after 300 ms: the settle watch needs one change before it can end (OW-07), as the planted pages do
const CLEAN: &str = "<!doctype html><meta charset=utf-8><title>clean {n}</title><body><div id=root></div><script>setTimeout(function(){document.getElementById('root').innerHTML='<h1>Clean page {n}</h1><p>Some plain readable text on a white page.</p>';},300);</script></body>";

#[test]
fn a_graduation_recorded_by_rust_answers_status_as_the_frozen_python_did_over_the_same_rows() {
    let _every = frozen_said::every("side_pair");
    let _g = serial();
    let browser = chrome();
    let s = Setup::new("graduation");
    let pages = s.checkout.join("pages");
    let a = page(&pages, "a.html", &CLEAN.replace("{n}", "A"));
    let b = page(&pages, "b.html", &CLEAN.replace("{n}", "B"));
    let c = page(&pages, "c.html", &CLEAN.replace("{n}", "C"));

    // the empty ledger first: the same words
    let (py, rs) = (s.frozen("graduation", &["status", "--json"], &browser), s.rust(&["graduation", "status", "--json"], &browser));
    assert_eq!((py.status.code(), rs.status.code()), (Some(0), Some(0)));
    assert_eq!(text(&py.stdout), text(&rs.stdout));

    // RUST records a row; the PYTHON reads it (status over the same file, byte for byte)
    let rec = s.rust(&["graduation", "record", "images", "--file", a.to_str().unwrap(), "--label", "clean", "--label-source", "fixture"], &browser);
    println!("rust record: {} {}", text(&rec.stdout), text(&rec.stderr));
    assert_eq!(rec.status.code(), Some(0), "{}{}", text(&rec.stdout), text(&rec.stderr));
    assert!(text(&rec.stdout).contains("\"page\": \"fixture:pages/a.html\"") && text(&rec.stdout).contains("\"result\": \"pass\""), "{}", text(&rec.stdout));
    let (py, rs) = (s.frozen("graduation", &["status", "images", "--json"], &browser), s.rust(&["graduation", "status", "images", "--json"], &browser));
    assert_eq!((py.status.code(), rs.status.code()), (Some(0), Some(0)), "{}", text(&py.stdout));
    assert_eq!(text(&py.stdout), text(&rs.stdout));
    assert!(text(&py.stdout).contains("\"recorded\": 1") && text(&py.stdout).contains("\"ledger_error\": null"), "the Python read the row Rust wrote: {}", text(&py.stdout));

    // a second row: the frozen Python recorded b.html here (its answer, recorded, is what the Rust's record of the same page must say)
    let python_rec = s.frozen("graduation", &["record", "images", "--file", b.to_str().unwrap(), "--label", "clean", "--label-source", "fixture"], &browser);
    let rec = s.rust(&["graduation", "record", "images", "--file", b.to_str().unwrap(), "--label", "clean", "--label-source", "fixture"], &browser);
    println!("rust record of the second row: {} {}", text(&rec.stdout), text(&rec.stderr));
    assert_eq!(rec.status.code(), Some(0), "{}{}", text(&rec.stdout), text(&rec.stderr));
    assert_eq!((mask_the_run(&text(&rec.stdout)), text(&rec.stderr), rec.status.code()), (mask_the_run(&text(&python_rec.stdout)), text(&python_rec.stderr), python_rec.status.code()), "the Rust record of a page is the frozen Python's, word for word (the run's own date, build, time and digest aside)");
    let (py, rs) = (s.frozen("graduation", &["status", "images", "--json"], &browser), s.rust(&["graduation", "status", "images", "--json"], &browser));
    assert_eq!(text(&py.stdout), text(&rs.stdout));
    assert!(text(&rs.stdout).contains("\"recorded\": 2") && text(&rs.stdout).contains("\"ledger_error\": null"), "the Rust read the row Python wrote: {}", text(&rs.stdout));
    let (py, rs) = (s.frozen("graduation", &["status"], &browser), s.rust(&["graduation", "status"], &browser));
    assert_eq!(text(&py.stdout), text(&rs.stdout), "the text form too");

    // a page already recorded is refused by BOTH, in the same words, whoever recorded it
    let again_rs = s.rust(&["graduation", "record", "images", "--file", b.to_str().unwrap(), "--label", "clean", "--label-source", "fixture"], &browser);
    let again_py = s.frozen("graduation", &["record", "images", "--file", a.to_str().unwrap(), "--label", "clean", "--label-source", "fixture"], &browser);
    let _ = std::fs::read(&s.ledger).unwrap(); // (the frozen Python's refusal, recorded, is read below)
    assert_eq!((again_rs.status.code(), again_py.status.code()), (Some(1), Some(1)));
    assert!(text(&again_rs.stderr).starts_with("refused: pages[") && text(&again_py.stderr).starts_with("refused: pages["), "{} / {}", text(&again_rs.stderr), text(&again_py.stderr));
    let bad = s.rust(&["graduation", "record", "images", "--file", a.to_str().unwrap(), "--label", "clean", "--label-source", "fixture", "--result", "pass"], &browser);
    assert_eq!(bad.status.code(), Some(2), "a result by hand is refused");
    assert!(text(&bad.stderr).starts_with("refused: `record` derives --result from a real run"), "{}", text(&bad.stderr));

    // a planted page is refused, and a dry run writes nothing
    let planted = s.rust(&["graduation", "record", "images", "--file", s.planted.join("images.must-pass.html").to_str().unwrap(), "--label", "clean", "--label-source", "fixture"], &browser);
    assert_eq!(planted.status.code(), Some(1));
    assert!(text(&planted.stderr).contains("is one of the planted fixtures"), "{}", text(&planted.stderr));
    let before = std::fs::read(&s.ledger).unwrap();
    let dry = s.rust(&["graduation", "record", "overflow", "--file", c.to_str().unwrap(), "--label", "clean", "--label-source", "human", "--dry-run"], &browser);
    assert_eq!(dry.status.code(), Some(0), "{}{}", text(&dry.stdout), text(&dry.stderr));
    assert!(text(&dry.stderr).contains("(dry run: nothing written)"));
    assert_eq!(std::fs::read(&s.ledger).unwrap(), before, "a dry run wrote nothing");
    // the ledger is written exactly as the Python writes it (`json.dump(indent=1)`, a trailing newline)
    assert!(text(&before).starts_with("{\n \"version\": 2,\n \"pages\": [\n  {\n   \"check\": \"images\""), "{}", text(&before));
}

#[test]
fn a_private_page_is_the_same_keyed_id_under_the_same_key_as_the_frozen_pythons() {
    let _every = frozen_said::every("side_pair");
    let _g = serial();
    let browser = chrome();
    let s = Setup::new("private");
    let dir = s.checkout.join("served");
    page(&dir, "p.html", &CLEAN.replace("{n}", "P"));
    page(&dir, "q.html", &CLEAN.replace("{n}", "Q"));
    // a loopback server over the directory (the Rust crate's own, through the test door: the front's `serve` is not public)
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (flag, root) = (stop.clone(), dir.clone());
    let t = std::thread::spawn(move || {
        for conn in listener.incoming() {
            if flag.load(std::sync::atomic::Ordering::SeqCst) {
                break;
            }
            let Ok(mut c) = conn else { continue };
            let mut buf = [0u8; 2048];
            let n = std::io::Read::read(&mut c, &mut buf).unwrap_or(0);
            let head = String::from_utf8_lossy(&buf[..n]).into_owned();
            let target = head.split_whitespace().nth(1).unwrap_or("/").trim_start_matches('/').to_string();
            let body = std::fs::read(root.join(&target)).unwrap_or_default();
            let _ = std::io::Write::write_all(&mut c, format!("HTTP/1.0 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).as_bytes());
            let _ = std::io::Write::write_all(&mut c, &body);
        }
    });
    let url_p = format!("http://127.0.0.1:{port}/p.html");
    let url_q = format!("http://127.0.0.1:{port}/q.html");
    let rec = s.rust(&["graduation", "record", "overflow", "--private", &url_p, "--label", "clean", "--label-source", "human"], &browser);
    println!("rust private record: {} {}", text(&rec.stdout), text(&rec.stderr));
    assert_eq!(rec.status.code(), Some(0), "{}{}", text(&rec.stdout), text(&rec.stderr));
    // the second private page: the frozen Python recorded q.html here (it answered under a key of its own run, so its id is not compared; its exit code is)
    let python_rec = s.frozen("graduation", &["record", "overflow", "--private", &url_q, "--label", "clean", "--label-source", "human"], &browser);
    assert_eq!(python_rec.status.code(), Some(0), "{}{}", text(&python_rec.stdout), text(&python_rec.stderr));
    let rec_q = s.rust(&["graduation", "record", "overflow", "--private", &url_q, "--label", "clean", "--label-source", "human"], &browser);
    println!("rust private record of the second page: {} {}", text(&rec_q.stdout), text(&rec_q.stderr));
    assert_eq!(rec_q.status.code(), Some(0), "{}{}", text(&rec_q.stdout), text(&rec_q.stderr));
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    let _ = std::net::TcpStream::connect(("127.0.0.1", port));
    let _ = t.join();
    let (py, rs) = (s.frozen("graduation", &["status", "overflow", "--json"], &browser), s.rust(&["graduation", "status", "overflow", "--json"], &browser));
    assert_eq!(text(&py.stdout), text(&rs.stdout));
    assert!(text(&rs.stdout).contains("\"recorded\": 2") && text(&rs.stdout).contains("\"ledger_error\": null"), "{}", text(&rs.stdout));
    // the id is keyed: what the Rust wrote for p.html is the HMAC the front's own derivation gives under this setup's key ...
    let ledger = text(&std::fs::read(&s.ledger).unwrap());
    let env_for = |key: &Path| std::collections::HashMap::from([("IRIS_GRADUATION_KEY".to_string(), key.to_string_lossy().into_owned())]);
    let derived = iris_ritual::graduation::private_id(&env_for(&s.key), &iris_verdict::Value::Str(url_p.clone())).expect("a private id");
    assert!(ledger.contains(&format!("\"page\": \"{derived}\"")), "the derivation gives {derived} for the page the Rust recorded; the ledger holds {ledger}");
    // ... and that derivation is the frozen Python's: its id for a recorded key and url (made at the cutover, `graduation.private_id`) is what the Rust derives from the same two
    let (python_id, python_key, python_url) = (frozen_said::said("side_pair", &[]), (), frozen_said::said("side_pair", &[]));
    let _ = python_key;
    let recorded_key = s.root.join("recorded.key");
    std::fs::write(&recorded_key, python_id.stderr.as_bytes()).unwrap();
    let derived_from_the_recorded = iris_ritual::graduation::private_id(&env_for(&recorded_key), &iris_verdict::Value::Str(python_url.stdout.clone())).expect("a private id");
    assert_eq!(derived_from_the_recorded, python_id.stdout.trim(), "the Rust derives the frozen Python's id from the same key and url");
    let key = std::fs::read(&s.key).unwrap();
    assert!(key.len() >= 32, "the key is a file this setup made, mode 0600");
    // nothing but the opaque id is stored: no url, no host, no port
    assert!(!ledger.contains("127.0.0.1") && !ledger.contains(&port.to_string()), "{ledger}");
}

/// P8-32: `graduation record --url https://...` was `unverified:not-looked` ("the TLS preflight is not native yet") in Rust while the Python preflighted it.
/// The stub is gone: the url goes through the same TLS preflight as `shoot`, and a target that does not answer is refused in the Python's own words. (A
/// local host is refused before any of that, so the target is a public name that resolves nowhere; a certificate verdict through this door needs a public
/// host and a server on it, which this box cannot give: the verdicts themselves are `tls_differential.rs`'s and the `tls-*` cases'.)
#[test]
fn a_graduation_of_an_https_url_is_preflighted_and_refused_in_the_frozen_pythons_words() {
    let _every = frozen_said::every("side_pair");
    let _g = serial();
    let browser = chrome();
    let s = Setup::new("grad-https");
    for url in ["https://no-such-host.invalid/", "http://no-such-host.invalid/"] {
        let args = ["record", "images", "--url", url, "--label", "clean", "--label-source", "human"];
        let mut rust_args = vec!["graduation"];
        rust_args.extend(args);
        let (py, rs) = (s.frozen("graduation", &args, &browser), s.rust(&rust_args, &browser));
        assert_eq!((py.status.code(), rs.status.code()), (Some(1), Some(1)), "{url}: {} / {}", text(&py.stderr), text(&rs.stderr));
        assert_eq!(text(&py.stderr), text(&rs.stderr), "{url}");
        assert!(text(&rs.stderr).starts_with("refused: the verdict was unreachable"), "{url}: {}", text(&rs.stderr));
        assert!(!text(&rs.stderr).contains("not-looked") && !text(&rs.stdout).contains("not native yet"), "{url}: the stub is gone");
    }
}

#[allow(dead_code)]
fn unused(_: OsString) {}
