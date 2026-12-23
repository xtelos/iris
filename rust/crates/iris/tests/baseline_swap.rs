//! D-13 (2026-12-04, formerly Q-2), end to end through the real command lines: a baseline the FROZEN Python recorded (`bin/iris baseline record`, in a private root; its png and sidecar are the
//! recorded files `tests/data/frozen/baseline_swap/py.png` and `py.json`, made at the cutover, the `iris/` tree `c1b1bc7e`, not `f22224b` (`frozen_said::PROVENANCE`)) is diffed by the Rust front when every other environment field matches, a real
//! environment change in it still refuses, a Rust baseline compared by Rust behaves as before, and a Rust-recorded sidecar differs from the Python's in exactly the two fields the Python
//! named when it read one (`iris_version` and `browser_build`: it answered `unverified:baseline-env`; that answer is RECORDED in `tests/data/frozen/baseline_swap/reverse.json`, made by running
//! the frozen `bin/iris baseline compare` over a baseline the Rust front had recorded, and the test reads the two field names out of it and holds the Rust sidecar to them). `py-alt.json` and `py-alt.png`
//! are the baseline the same Python recorded with `IRIS_CHROME` a symlink to the browser. The implementation is read from the stamped version alone (no marker field:
//! the frozen artifact guard recognised a baseline sidecar by exactly three keys, and the Rust sidecar has those three, in the Python's order, so the Python could record over it).
//!
//! Every run of either implementation is in the same private root (`HOME`, `TMPDIR`, the XDG directories, `IRIS_STATE`, `IRIS_SESSIONS`: the baseline store is the
//! `baselines` directory beside the sessions file), against one local page. The browser is the pinned `chrome-headless-shell` (`IRIS_CHROME`, else the Playwright
//! cache): a box without one FAILS, it never skips.
#![cfg(unix)]

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use iris_verdict::Value;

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

/// One local page, served to every request until the process ends.
fn serve() -> u16 {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for tcp in listener.incoming() {
            let Ok(mut tcp) = tcp else { return };
            std::thread::spawn(move || {
                let mut buf = [0u8; 2048];
                let _ = tcp.read(&mut buf);
                let body = "<!doctype html><meta charset=utf-8><title>t</title><style>body{margin:0}.b{width:300px;height:200px;margin:50px;background:#c00}</style><div class=b></div><p>Real text.</p>";
                let _ = tcp.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes());
            });
        }
    });
    port
}

struct World {
    root: PathBuf,
    chrome: PathBuf,
}

impl World {
    fn new(name: &str) -> World {
        let root = std::env::temp_dir().join(format!("iris-baseline-swap-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["home", "tmp", "state", "config"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        World { root, chrome: chrome() }
    }

    fn at(&self, p: &str) -> String {
        self.root.join(p).to_string_lossy().into_owned()
    }

    /// `iris baseline <verb> NAME --url URL --json ...` by the Rust front, with `IRIS_CHROME` as given: `(answer, exit code, the `IRIS_IMPL_LOG` stamp)`.
    fn baseline(&self, chrome: &Path, args: &[&str]) -> (Value, i32, String) {
        let log = self.root.join("impl.log");
        let _ = std::fs::remove_file(&log);
        let out = Command::new(front())
            .arg("baseline")
            .args(args)
            .arg("--json")
            .env_clear()
            .env("HOME", self.at("home"))
            .env("TMPDIR", self.at("tmp"))
            .env("XDG_STATE_HOME", self.at("state"))
            .env("XDG_CONFIG_HOME", self.at("config"))
            .env("IRIS_STATE", self.at("state/servers.json"))
            .env("IRIS_SESSIONS", self.at("state/sessions.json"))
            .env("IRIS_CHROME", chrome)
            .env("IRIS_BROWSER_SLOTS", "2")
            .env("IRIS_IMPL_LOG", &log)
            .env("PATH", "/usr/local/bin:/usr/bin:/bin")
            .current_dir(&self.root)
            .stdin(Stdio::null())
            .output()
            .expect("run iris baseline");
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let value = iris_state::json::loads(text.as_bytes()).unwrap_or_else(|e| panic!("baseline did not answer JSON ({e:?}): {text:?} {}", String::from_utf8_lossy(&out.stderr)));
        (value, out.status.code().unwrap_or(-1), std::fs::read_to_string(&log).unwrap_or_default().trim().to_string())
    }

    /// The baseline the frozen Python recorded under `name` (`py`, or `py-alt` for the one recorded through a symlink to the browser: its png and its sidecar, RECORDED at the cutover, each its own files),
    /// laid down in the baseline store as that `iris baseline record` left it: mode 0600.
    fn the_pythons_baseline(&self, name: &str) {
        use std::os::unix::fs::PermissionsExt;
        let dir = self.root.join("state/baselines");
        std::fs::create_dir_all(&dir).unwrap();
        let from = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/frozen/baseline_swap");
        let sidecar = std::fs::read_to_string(from.join(format!("{name}.json"))).unwrap_or_else(|e| panic!("the frozen Python's recorded baseline {name} is missing: {e}"));
        assert!(sidecar.contains(&format!("\"name\": \"{name}\"")), "the recorded sidecar is the Python's own for {name}: {sidecar}");
        for (file, bytes) in [(format!("{name}.json"), sidecar.into_bytes()), (format!("{name}.png"), std::fs::read(from.join(format!("{name}.png"))).unwrap_or_else(|e| panic!("the frozen Python's recorded baseline {name} is missing: {e}")))] {
            std::fs::write(dir.join(&file), bytes).unwrap();
            std::fs::set_permissions(dir.join(&file), std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    fn sidecar(&self, name: &str) -> String {
        std::fs::read_to_string(self.root.join("state/baselines").join(format!("{name}.json"))).unwrap_or_else(|e| panic!("no sidecar for {name}: {e}"))
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn state(v: &Value) -> &str {
    v.get("state").and_then(Value::as_str).unwrap_or("?")
}

fn drift_fields(v: &Value) -> Vec<String> {
    match v.get("environment") {
        Some(Value::List(l)) => l.iter().filter_map(|d| d.get("field").and_then(Value::as_str).map(str::to_string)).collect(),
        other => panic!("no environment drift in {other:?}"),
    }
}

#[test]
fn a_baseline_the_frozen_python_recorded_is_diffed_by_rust_and_a_real_environment_change_still_refuses() {
    let port = serve();
    let url = format!("http://127.0.0.1:{port}/");
    let w = World::new("d13");
    let real = w.chrome.clone();

    // the frozen Python's recorded baseline (its own sidecar, its own version)
    w.the_pythons_baseline("py");
    let python_sidecar = w.sidecar("py");
    assert!(python_sidecar.contains("\"iris_version\": \"0.3.0.dev0\""), "{python_sidecar}");
    assert_eq!(iris_ritual::baseline::PYTHON_IRIS_VERSION, "0.3.0.dev0", "the constant the Rust compares against is the frozen tree's own version");

    // BEFORE D-13 this was `unverified:baseline-env` naming `iris_version`; now Rust diffs it, answers `visual-match`, and writes nothing to the sidecar
    let (cmp, code, who) = w.baseline(&real, &["compare", "py", "--url", &url]);
    assert_eq!((state(&cmp), code, who.as_str()), ("visual-match", 0, "rust"), "a Python-recorded baseline with every other field equal is diffed: {cmp:?}");
    assert_eq!(cmp.get("changed"), Some(&Value::Int(0)), "{cmp:?}");
    assert_eq!(w.sidecar("py"), python_sidecar, "the sidecar keeps its true version and is not rewritten by a compare");

    // a REAL environment change still refuses, and names that field and never the version: the same Python baseline at another pixel ratio
    let (dpr, code, who) = w.baseline(&real, &["compare", "py", "--url", &url, "--dpr", "2"]);
    assert_eq!((state(&dpr), code, who.as_str()), ("unverified:baseline-env", 1, "rust"), "{dpr:?}");
    assert_eq!(drift_fields(&dpr), ["dpr"], "{dpr:?}");

    // THE FROZEN PYTHON STAMPS NO BROWSER BUILD: its `Browser` has no `binary` attribute, so `browser_build` is `null` in every sidecar it wrote, whichever browser it ran
    // (the same binary reached through a symlink here: still `null`). D-13's "every other field matches" cannot hold a Python stamp to a build it never recorded,
    // so the compare skips the `null` and diffs.
    assert!(python_sidecar.contains("\"browser_build\": null"), "the Python stamps no build: {python_sidecar}");
    let alt_dir = w.root.join("alt");
    std::fs::create_dir_all(&alt_dir).unwrap();
    let alt = alt_dir.join("chrome-headless-shell");
    std::os::unix::fs::symlink(&real, &alt).unwrap();
    w.the_pythons_baseline("py-alt"); // the baseline the frozen Python RECORDED with `IRIS_CHROME` the symlink `alt` stands for (its own files, `py-alt.json` and `py-alt.png`)
    assert!(w.sidecar("py-alt").contains("\"browser_build\": null"), "{}", w.sidecar("py-alt"));
    let (build, code, who) = w.baseline(&real, &["compare", "py-alt", "--url", &url]);
    assert_eq!((state(&build), code, who.as_str()), ("visual-match", 0, "rust"), "{build:?}");
    // a RUST baseline does stamp the build, so another build against it still refuses naming `browser_build` alone
    let (rec_alt, _, _) = w.baseline(&alt, &["record", "rs-alt", "--url", &url]);
    assert_eq!(state(&rec_alt), "recorded", "{rec_alt:?}");
    let (differs, code, who) = w.baseline(&real, &["compare", "rs-alt", "--url", &url]);
    assert_eq!((state(&differs), code, who.as_str()), ("unverified:baseline-env", 1, "rust"), "{differs:?}");
    assert_eq!(drift_fields(&differs), ["browser_build"], "{differs:?}");

    // a Rust baseline compared by Rust, as before
    let (rec3, code, who) = w.baseline(&real, &["record", "rs", "--url", &url]);
    assert_eq!((state(&rec3), code, who.as_str()), ("recorded", 0, "rust"), "{rec3:?}");
    let rust_sidecar = w.sidecar("rs");
    assert!(rust_sidecar.contains(&format!("\"iris_version\": \"{}\"", env!("CARGO_PKG_VERSION"))), "{rust_sidecar}");
    assert!(!rust_sidecar.contains("implementation"), "no marker field: {rust_sidecar}");
    let (same, code, who) = w.baseline(&real, &["compare", "rs", "--url", &url]);
    assert_eq!((state(&same), code, who.as_str()), ("visual-match", 0, "rust"), "{same:?}");

    // the reverse, as the frozen Python answered it when it read this sidecar: RECORDED (`reverse.json`, `bin/iris baseline compare rs` over a baseline the Rust front had recorded), `unverified:baseline-env`
    // naming `iris_version` AND `browser_build`. The two names come out of the recording, and the values the Python read from the Rust sidecar are held to this run's.
    let reverse = recorded_reverse();
    let answer = reverse.get("compare").and_then(|c| c.get("answer")).expect("the recorded answer");
    assert_eq!(reverse.get("compare").and_then(|c| c.get("code")), Some(&Value::Int(1)));
    assert_eq!((state(answer), answer.get("arm").and_then(Value::as_str)), ("unverified:baseline-env", Some("unverified:baseline-env")));
    let named = drift_fields(answer);
    let rust_doc = iris_state::json::loads(rust_sidecar.as_bytes()).unwrap();
    let python_doc = iris_state::json::loads(python_sidecar.as_bytes()).unwrap();
    let env_of = |d: &Value| d.get("environment").cloned().expect("an environment block");
    let (rust_env, python_env) = (env_of(&rust_doc), env_of(&python_doc));
    let differs: Vec<String> = ["iris_version", "browser_build", "viewport", "dpr", "swiftshader", "os", "applied"].into_iter().filter(|k| rust_env.get(k) != python_env.get(k)).map(str::to_string).collect();
    assert_eq!(differs, named, "the Rust sidecar differs from the frozen Python's in exactly the fields the Python named when it read one, and in nothing else");
    assert_eq!(named, ["iris_version", "browser_build"], "{answer:?}");
    // what the Python read from the Rust sidecar was the Rust's version and the browser's path, and what it compared them with was its own (`0.3.0.dev0`, `null`: the values of its sidecar)
    let at = |field: &str, key: &str| match answer.get("environment") {
        Some(Value::List(l)) => l.iter().find(|d| d.get("field").and_then(Value::as_str) == Some(field)).and_then(|d| d.get(key)).cloned(),
        _ => None,
    };
    assert_eq!(at("iris_version", "baseline"), Some(Value::Str("$RUST_VERSION".to_string())));
    assert_eq!(rust_env.get("iris_version"), Some(&Value::Str(env!("CARGO_PKG_VERSION").to_string())), "the Rust sidecar's version is the one the recording calls `$RUST_VERSION`");
    assert_eq!(at("browser_build", "baseline"), Some(Value::Str("$CHROME".to_string())));
    assert_eq!(rust_env.get("browser_build"), Some(&Value::Str(real.to_string_lossy().into_owned())), "the Rust sidecar stamps the browser's path, where the recording has `$CHROME`");
    assert_eq!(at("iris_version", "now").as_ref(), python_env.get("iris_version"));
    assert_eq!(at("browser_build", "now").as_ref(), python_env.get("browser_build"));
    // and the frozen Python could record over a Rust sidecar: it is an artifact it recognised, by exactly the three keys the Python's own sidecar has, in its order (a marker key would have made it `refused:out`)
    let keys = |d: &Value| match d {
        Value::Dict(items) => items.iter().map(|(k, _)| k.clone()).collect::<Vec<_>>(),
        other => panic!("{other:?}"),
    };
    assert_eq!(keys(&rust_doc), keys(&python_doc), "the Rust sidecar has the frozen sidecar's three keys and no marker");
    let over = reverse.get("record_over_the_rust_sidecar").expect("the recorded re-record");
    assert_eq!(over.get("state").and_then(Value::as_str), Some("recorded"), "the frozen Python recorded over a Rust sidecar: {over:?}");
}

/// The recorded answer of the frozen Python's `baseline compare` over a Rust-recorded baseline (`reverse.json`).
fn recorded_reverse() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/frozen/baseline_swap/reverse.json");
    let raw = std::fs::read(&path).unwrap_or_else(|e| panic!("the frozen Python's recorded reverse answer {} is missing: {e}", path.display()));
    iris_state::json::loads(&raw).unwrap_or_else(|e| panic!("{} does not parse: {e:?}", path.display()))
}
