//! P8-48c review F2: a browser the box has INSTALLED and iris will not run (its binary hashes to something other than its install receipt) is named by every verb that needs a browser, the way
//! `doctor`, `shoot` and `verify` name it: the tree is said and so is "iris will not run it". Before this, `prove`, `sweep`, `learn`, `record` and `iris checks` rounded the refusal down to
//! "not installed", so an operator told no browser existed was never told one was there and refused. The words for a box with NO browser stay the Python's (the goldens hold them).
//!
//! The real shipped front, an install tree whose binary is a stand-in with the wrong hash (never run), no `IRIS_CHROME`, and a private home with no Playwright cache: the only browser the front can
//! see is the refused one.
#![cfg(unix)]

mod support;

use std::ffi::OsString;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use support::{base_env, os, run, shipped_binary, stamps, tree, with, Tree};

/// A private environment with no browser override, whose data directory holds the refused install. Returns the environment and the refused binary's path.
fn world(t: &Tree) -> (Vec<(&'static str, OsString)>, PathBuf) {
    let home = t.root.join("home");
    let data = t.root.join("data");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(t.root.join("tmp")).unwrap();
    std::fs::create_dir_all(t.root.join("art")).unwrap();
    // iris ships no profile, so the one a `sweep` names is a profile FILE in the private config directory
    let profiles = home.join("c/iris/profiles");
    std::fs::create_dir_all(&profiles).unwrap();
    std::fs::set_permissions(&profiles, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(profiles.join("demo.json"), r#"{"format": 1, "name": "demo", "port": 43020, "routes": ["/"]}"#).unwrap();
    std::fs::set_permissions(profiles.join("demo.json"), std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut env = with(base_env(t), "IRIS_IMPL_LOG", &t.log);
    for (k, v) in [
        ("HOME", home.clone().into_os_string()),
        ("XDG_CONFIG_HOME", home.join("c").into_os_string()),
        ("XDG_STATE_HOME", home.join("s").into_os_string()),
        ("XDG_CACHE_HOME", home.join("k").into_os_string()),
        ("XDG_DATA_HOME", data.clone().into_os_string()),
        ("TMPDIR", t.root.join("tmp").into_os_string()),
        ("IRIS_SESSIONS", t.root.join("sessions.json").into_os_string()),
        ("IRIS_STATE", t.root.join("state").into_os_string()),
        ("IRIS_ARTIFACT_ROOT", t.root.join("art").into_os_string()),
    ] {
        env = with(env, k, v);
    }
    (env, lay_down_refused_install(&data))
}

/// What `iris browser install` leaves, with a binary whose hash is NOT the receipt's: the tree exists, and iris will not run it.
fn lay_down_refused_install(data: &Path) -> PathBuf {
    let build = iris_browser::pin::build_for(iris_browser::pin::Target { os: iris_browser::pin::Os::Linux, arch: iris_browser::pin::Arch::X64 }).unwrap();
    let dir = data.join("iris/browser").join(iris_browser::pin::CHROME_VERSION).join(build.platform);
    std::fs::create_dir_all(&dir).unwrap();
    let binary = dir.join("chrome-headless-shell");
    std::fs::write(&binary, "#!/bin/sh\necho 'not the pinned build'\n").unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(dir.join("INSTALLED.json"), iris_browser::install::receipt_text(iris_browser::pin::CHROME_VERSION, build, build.binary_sha256.unwrap())).unwrap();
    binary
}

/// Run one argv through the shipped front and hold: the Python never ran, the stamp is `rust`, and the answer names the refused tree and says iris will not run it. The fault, or `None`.
fn names_the_refused_tree(t: &Tree, env: &[(&'static str, OsString)], binary: &Path, what: &str, argv: &[&str], code: i32) -> Option<String> {
    let _ = std::fs::remove_file(&t.log);
    let _ = std::fs::remove_file(&t.ran);
    let r = run(&t.front, &t.cwd, &os(argv), env, b"");
    let seen = format!("{}{}", r.out(), r.err());
    if support::sentinel_ran(t) {
        return Some(format!("{what}: the frozen Python ran ({seen})"));
    }
    if stamps(t).as_deref() != Some("rust\n") || r.code != Some(code) {
        return Some(format!("{what}: stamp {:?}, exit {:?}, want rust and {code} ({seen})", stamps(t), r.code));
    }
    if !(seen.contains(&format!("the installed browser {}", binary.display())) && seen.contains("iris will not run it")) {
        return Some(format!("{what}: the answer does not name the refused tree and say iris will not run it: {}", seen.replace('\n', " ")));
    }
    None
}

#[test]
fn every_verb_that_needs_a_browser_names_an_install_tree_it_refuses_and_not_just_that_none_is_installed() {
    let t = tree("refused-tree", &shipped_binary());
    // `iris checks` reads the planted pages beside the binary's checkout
    let planted = t.root.join("iris/planted");
    std::fs::create_dir_all(&planted).unwrap();
    for entry in std::fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../iris-ritual/assets/planted")).unwrap().flatten() {
        std::fs::copy(entry.path(), planted.join(entry.file_name())).unwrap();
    }
    std::fs::write(t.cwd.join("sp.json"), r#"{"format": 5, "header": {"route": "about:blank", "record": {"width": 640, "height": 400}}, "steps": []}"#).unwrap();
    let (env, binary) = world(&t);
    // the controls: `doctor` and `shoot` already name it, so the tree IS refused for the reason the others must now give
    let mut faults: Vec<String> = Vec::new();
    let flow = t.cwd.join("sp.json").to_string_lossy().into_owned();
    for (what, argv, code) in [
        ("doctor", &["doctor", "--json"][..], 1),
        ("shoot", &["shoot", "http://127.0.0.1:9/", "--json"], 1),
        // the five that dropped it
        ("prove", &["prove", "--url", "http://127.0.0.1:9/", "--json"], 1),
        ("sweep", &["sweep", "demo", "--json"], 1),
        ("learn", &["learn", "http://127.0.0.1:9/", "--json"], 1),
        ("record", &["record", flow.as_str(), "--url", "about:blank", "--json", "--rehearse"], 1),
        ("iris checks", &["checks", "contrast"], 2),
    ] {
        faults.extend(names_the_refused_tree(&t, &env, &binary, what, argv, code));
    }
    assert!(faults.is_empty(), "{} of seven verbs do not name the refused install tree:\n{}", faults.len(), faults.join("\n"));
}

#[test]
fn a_box_with_no_browser_at_all_keeps_the_pythons_words() {
    // the other half: nothing installed and no override is the sentence the goldens hold, with no tree named
    let t = tree("no-tree", &shipped_binary());
    let (env, binary) = world(&t);
    std::fs::remove_dir_all(t.root.join("data")).unwrap();
    assert!(!binary.exists());
    for (what, argv) in [("prove", &["prove", "--url", "http://127.0.0.1:9/", "--json"][..]), ("sweep", &["sweep", "demo", "--json"]), ("learn", &["learn", "http://127.0.0.1:9/", "--json"])] {
        let r = run(&t.front, &t.cwd, &os(argv), &env, b"");
        let seen = format!("{}{}", r.out(), r.err());
        assert!(seen.contains("chrome-headless-shell not installed") && !seen.contains("iris will not run it") && !seen.contains("the installed browser"), "{what}: {seen}");
    }
}
