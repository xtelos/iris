//! The build Playwright keeps in `~/.cache/ms-playwright` is judged by the layout-trust rule before iris would run it: a build that fails is
//! refused by name and no other one is tried.

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use iris_browser::discover::{self, Discovery, Source};
use iris_browser::pin::{Arch, Os, Target};

struct Cache {
    root: PathBuf,
}

impl Cache {
    fn new(tag: &str) -> Cache {
        let root = std::env::temp_dir().join(format!("iris-pw-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        Cache { root }
    }

    fn build(&self, n: u32) -> PathBuf {
        self.root.join(format!("home/.cache/ms-playwright/chromium_headless_shell-{n}"))
    }

    fn shell(&self, n: u32) -> PathBuf {
        self.build(n).join("chrome-headless-shell-linux64/chrome-headless-shell")
    }

    fn lay(&self, n: u32) {
        fs::create_dir_all(self.shell(n).parent().unwrap()).unwrap();
        fs::write(self.shell(n), "#!/bin/sh\n").unwrap();
        fs::set_permissions(self.shell(n), fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn discover(&self) -> Discovery {
        let env: HashMap<String, String> = HashMap::from([("HOME".to_string(), self.root.join("home").to_string_lossy().into_owned())]);
        discover::discover(None, &env, Target { os: Os::Linux, arch: Arch::X64 })
    }

    fn refusal(&self) -> String {
        match self.discover() {
            Discovery::InstalledRefused { reason } => reason,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }
}

impl Drop for Cache {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn chmod(path: &std::path::Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn a_build_only_its_owner_can_write_is_found() {
    let c = Cache::new("ok");
    c.lay(1);
    let real = fs::canonicalize(c.shell(1)).unwrap();
    assert_eq!(c.discover(), Discovery::Found { path: c.shell(1).to_string_lossy().into_owned(), exec: real.into_os_string(), source: Source::PlaywrightCache });
}

#[test]
fn a_binary_or_a_directory_above_it_that_everybody_can_write_is_refused_by_name() {
    for (tag, which) in [("binary", "home/.cache/ms-playwright/chromium_headless_shell-1/chrome-headless-shell-linux64/chrome-headless-shell"), ("above", "home/.cache")] {
        let c = Cache::new(tag);
        c.lay(1);
        let path = c.root.join(which);
        chmod(&path, 0o777);
        let why = c.refusal();
        assert!(why.contains(&format!("{} is writable by everyone", fs::canonicalize(&path).unwrap().display())), "{tag}: {why}");
    }
}

#[test]
fn a_refused_newest_build_is_not_replaced_by_an_older_one() {
    let c = Cache::new("newest");
    c.lay(1);
    c.lay(2);
    chmod(&c.shell(2), 0o757);
    assert!(c.refusal().contains("chromium_headless_shell-2"));
}

#[test]
fn a_link_inside_the_build_is_refused_and_a_linked_build_directory_runs_what_was_judged() {
    let c = Cache::new("links");
    c.lay(1);
    let elsewhere = c.root.join("elsewhere");
    fs::rename(c.build(1), &elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, c.build(1)).unwrap();
    let real = fs::canonicalize(&elsewhere).unwrap().join("chrome-headless-shell-linux64/chrome-headless-shell");
    assert_eq!(c.discover(), Discovery::Found { path: c.shell(1).to_string_lossy().into_owned(), exec: real.into_os_string(), source: Source::PlaywrightCache });
    std::os::unix::fs::symlink("/bin/true", elsewhere.join("planted")).unwrap();
    assert!(c.refusal().contains("is a symbolic link"));
}

#[test]
fn the_advice_for_a_refused_build_is_to_replace_it_not_to_change_its_permissions() {
    let c = Cache::new("advice");
    c.lay(1);
    chmod(&c.shell(1), 0o757);
    let why = c.refusal();
    let build = fs::canonicalize(c.build(1)).unwrap();
    assert!(why.contains(&format!("delete the build at {}", build.display())) && why.contains("download it again"), "{why}");
    assert!(why.contains("iris browser install") && why.contains("IRIS_CHROME") && !why.contains("chmod"), "{why}");
    // a directory above the build is not part of it: its permission is the thing to correct, and the build is still replaced
    chmod(&c.shell(1), 0o755);
    chmod(&c.root.join("home/.cache"), 0o777);
    let why = c.refusal();
    assert!(why.contains("`chmod g-w,o-w`") && why.contains("delete the build at"), "{why}");
}
