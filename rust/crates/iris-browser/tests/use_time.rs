//! The installed browser is judged at the moment of USE (P8-27): its binary is hashed and compared with the SHA-256 its install receipt
//! recorded, so a binary changed after the install is never run, and a tree that exists and is not usable is a refusal that is never replaced
//! by another browser (invariant I-2).

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use iris_browser::discover::{self, Discovery, Mode};
use iris_browser::install::{self, Use};
use iris_browser::pin::{self, Arch, Build, Os, Target};

const VERSION: &str = "9.9.9.9";
const BODY: &[u8] = b"#!/bin/sh\necho 'Google Chrome for Testing 9.9.9.9'\n";

fn hex(data: &[u8]) -> String {
    use ring::digest::{digest, SHA256};
    digest(&SHA256, data).as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

struct Tree {
    root: PathBuf,
    build: Build,
}

impl Tree {
    fn new(tag: &str, pinned: Option<&'static str>) -> Tree {
        let root = std::env::temp_dir().join(format!("iris-use-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let build = Build { platform: "linux64", status: pin::Status::Verified, url: "https://example.invalid/x.zip", sha256: "0000000000000000000000000000000000000000000000000000000000000000", bytes: 1, top_dir: "top", binary: "chrome-headless-shell", binary_sha256: pinned };
        let dir = install::final_dir(&root, VERSION, &build);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("chrome-headless-shell"), BODY).unwrap();
        fs::set_permissions(dir.join("chrome-headless-shell"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(dir.join("INSTALLED.json"), install::receipt_text(VERSION, &build, &hex(BODY))).unwrap();
        Tree { root, build }
    }

    fn dir(&self) -> PathBuf {
        install::final_dir(&self.root, VERSION, &self.build)
    }

    fn judge(&self) -> Use {
        // a test cannot choose where its temporary directory is, so the shielding rule is off
        install::installed_for_use_with(&self.root, VERSION, &self.build, false)
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn an_intact_install_is_ready_and_a_missing_one_is_not_installed() {
    let t = Tree::new("ready", None);
    assert_eq!(t.judge(), Use::Ready(t.dir().join("chrome-headless-shell")));
    fs::remove_dir_all(t.dir()).unwrap();
    assert_eq!(t.judge(), Use::NotInstalled);
}

#[test]
fn a_binary_changed_after_the_install_is_refused_by_its_hash() {
    let t = Tree::new("tamper", None);
    let mut changed = BODY.to_vec();
    changed.extend_from_slice(b"# something else\n");
    fs::write(t.dir().join("chrome-headless-shell"), &changed).unwrap();
    match t.judge() {
        Use::Refused(why) => {
            assert!(why.contains("hashes to") && why.contains(&hex(&changed)) && why.contains(&hex(BODY)), "{why}");
        }
        other => panic!("a changed binary must be refused, got {other:?}"),
    }
}

#[test]
fn a_receipt_that_cannot_vouch_for_the_binary_is_a_refusal_and_never_a_fall_through() {
    let t = Tree::new("receipt", None);
    fs::write(t.dir().join("INSTALLED.json"), "{}").unwrap();
    assert!(matches!(t.judge(), Use::Refused(_)), "{:?}", t.judge());
    // a pin that records another hash for this binary refuses an install whose receipt agrees with the binary
    let t = Tree::new("pinned", Some("1111111111111111111111111111111111111111111111111111111111111111"));
    assert!(matches!(t.judge(), Use::Refused(_)), "{:?}", t.judge());
}

#[test]
fn a_binary_that_is_a_link_is_refused() {
    let t = Tree::new("link", None);
    let real = t.dir().join("real");
    fs::rename(t.dir().join("chrome-headless-shell"), &real).unwrap();
    std::os::unix::fs::symlink(&real, t.dir().join("chrome-headless-shell")).unwrap();
    assert!(matches!(t.judge(), Use::Refused(_)), "{:?}", t.judge());
}

fn env_for(root: &PathBuf) -> HashMap<String, String> {
    let mut env = HashMap::new();
    env.insert("HOME".to_string(), root.join("home").to_string_lossy().into_owned());
    env.insert("XDG_DATA_HOME".to_string(), root.join("data").to_string_lossy().into_owned());
    env
}

#[test]
fn discovery_counts_the_installed_build_only_in_installed_mode_and_never_replaces_a_refused_one() {
    let root = std::env::temp_dir().join(format!("iris-use-{}-discover", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("home")).unwrap();
    let env = env_for(&root);
    let target = Target { os: Os::Linux, arch: Arch::X64 };
    // nothing installed and no override
    assert_eq!(discover::discover_with(Mode::Installed, None, &env, target), Discovery::Absent);
    // an install that is not the pinned build (its receipt records a hash the pin does not): present, so refused by name in installed mode...
    let build = pin::build_for(target).unwrap();
    let dir = install::final_dir(&root.join("data/iris/browser"), pin::CHROME_VERSION, build);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("chrome-headless-shell"), BODY).unwrap();
    fs::set_permissions(dir.join("chrome-headless-shell"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(dir.join("INSTALLED.json"), install::receipt_text(pin::CHROME_VERSION, build, &hex(BODY))).unwrap();
    match discover::discover_with(Mode::Installed, None, &env, target) {
        Discovery::InstalledRefused { reason } => assert!(reason.contains("not a complete, trusted install"), "{reason}"),
        other => panic!("{other:?}"),
    }
    // ...and invisible in the Python's order, which never looks there
    assert_eq!(discover::discover_with(Mode::PythonParity, None, &env, target), Discovery::Absent);
    assert_eq!(discover::discover(None, &env, target), Discovery::Absent);
    // an explicit override is the human's choice and is used as it is in both modes
    let stub = root.join("stub");
    fs::write(&stub, BODY).unwrap();
    for mode in [Mode::Installed, Mode::PythonParity] {
        let found = discover::discover_with(mode, Some(stub.as_os_str()), &env, target);
        assert!(matches!(found, Discovery::Found { source: discover::Source::Override, .. }), "{mode:?}: {found:?}");
    }
    let _ = fs::remove_dir_all(&root);
}
