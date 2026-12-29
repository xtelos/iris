//! An installed build reached through a link is judged where it really is, whatever shields the link, and what runs is the path that was judged.

use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};

use iris_browser::install::{self, Use};
use iris_browser::pin::{self, Build};
use iris_browser::trust;

const VERSION: &str = "9.9.9.9";
const BODY: &[u8] = b"#!/bin/sh\n";

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// `<top>/home` (0700) holds the link `share` to `<top>/srv/data`, and the install is laid under the link.
struct Linked {
    top: PathBuf,
    build: Build,
}

impl Linked {
    fn new(tag: &str) -> Linked {
        let top = fs::canonicalize(std::env::temp_dir()).unwrap().join(format!("iris-linked-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&top);
        fs::create_dir_all(top.join("home")).unwrap();
        fs::create_dir_all(top.join("srv/data")).unwrap();
        symlink(top.join("srv/data"), top.join("home/share")).unwrap();
        let build = Build { platform: "linux64", status: pin::Status::Verified, url: "https://example.invalid/x.zip", sha256: "0000000000000000000000000000000000000000000000000000000000000000", bytes: 1, top_dir: "top", binary: "chrome-headless-shell", binary_sha256: None };
        let l = Linked { top, build };
        let dir = install::final_dir(&l.root(), VERSION, &l.build);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("chrome-headless-shell"), BODY).unwrap();
        chmod(&dir.join("chrome-headless-shell"), 0o755);
        let hex: String = ring::digest::digest(&ring::digest::SHA256, BODY).as_ref().iter().map(|b| format!("{b:02x}")).collect();
        fs::write(dir.join("INSTALLED.json"), install::receipt_text(VERSION, &l.build, &hex)).unwrap();
        for p in ["", "home", "srv", "srv/data"] {
            chmod(&l.top.join(p), 0o755);
        }
        chmod(&l.top.join("home"), 0o700);
        l
    }

    fn root(&self) -> PathBuf {
        self.top.join("home/share/browser")
    }

    /// Where the install really is.
    fn real_dir(&self) -> PathBuf {
        install::final_dir(&self.top.join("srv/data/browser"), VERSION, &self.build)
    }

    fn judge(&self) -> Use {
        // the shielding rule is ON: the point is what a shield above a link does not cover
        install::installed_for_use_with(&self.root(), VERSION, &self.build, true)
    }
}

impl Drop for Linked {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.top);
    }
}

#[test]
fn an_install_behind_a_link_runs_from_the_path_that_was_judged() {
    let l = Linked::new("ok");
    assert_eq!(l.judge(), Use::Ready(l.real_dir().join("chrome-headless-shell")));
}

#[test]
fn a_target_or_a_directory_above_it_that_others_can_write_is_refused_although_a_private_directory_holds_the_link() {
    for (tag, which) in [("target", "srv/data"), ("above", "srv")] {
        let l = Linked::new(tag);
        chmod(&l.top.join(which), 0o777);
        match l.judge() {
            Use::Refused(why) => assert!(why.contains(&l.top.join(which).display().to_string()), "{tag}: {why}"),
            other => panic!("{tag}: {other:?}"),
        }
        assert!(trust::ancestors_problem(&l.root().join("not-made-yet"), true).is_some(), "{tag}: an install would agree to go there");
    }
}

fn refusal(l: &Linked) -> String {
    match l.judge() {
        Use::Refused(why) => why,
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_refused_install_names_the_path_and_what_is_wrong_and_advises_chmod_only_for_a_write_bit() {
    let l = Linked::new("advice-write");
    chmod(&l.top.join("srv"), 0o777);
    let why = refusal(&l);
    assert!(why.contains(&format!("{} is writable by everyone", l.top.join("srv").display())), "{why}");
    assert!(why.contains("`chmod g-w,o-w` that path, then remove ") && why.contains("run `iris browser install` again") && why.contains("iris will not run it"), "{why}");

    let l = Linked::new("advice-link");
    symlink("/bin/true", l.real_dir().join("planted")).unwrap();
    let why = refusal(&l);
    assert!(why.contains(&format!("{} is a symbolic link", l.real_dir().join("planted").display())), "{why}");
    assert!(why.contains("iris browser install") && why.contains("remove ") && !why.contains("chmod"), "{why}");

    let l = Linked::new("advice-receipt");
    fs::write(l.real_dir().join("INSTALLED.json"), "{}").unwrap();
    let why = refusal(&l);
    assert!(why.contains(&l.real_dir().join("INSTALLED.json").display().to_string()), "{why}");
    assert!(why.contains("iris browser install") && !why.contains("chmod"), "{why}");
}
