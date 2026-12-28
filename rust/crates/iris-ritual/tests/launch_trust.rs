//! What iris will execute as its browser: a build from Playwright's cache is judged by the layout-trust rule before it is run, and judged
//! again after the wait for a browser slot.
//! No real browser: the planted "browser" is a shell script that leaves a marker file when it is executed.

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::Duration;

use iris_browser::discover::Mode;
use iris_browser::pin::Target;
use iris_ritual::proof::{self, World};
use iris_state::dirs::Platform;

struct Home {
    root: PathBuf,
    env: HashMap<String, String>,
}

impl Home {
    fn new(tag: &str) -> Home {
        let root = std::env::temp_dir().join(format!("iris-launch-trust-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let env = HashMap::from([
            ("HOME".to_string(), root.join("home").to_string_lossy().into_owned()),
            ("IRIS_SESSIONS".to_string(), root.join("state/sessions.json").to_string_lossy().into_owned()),
            ("IRIS_BROWSER_SLOTS".to_string(), "off".to_string()),
        ]);
        let home = Home { root, env };
        fs::create_dir_all(home.shell().parent().unwrap()).unwrap();
        fs::write(home.shell(), format!("#!/bin/sh\n: > '{}'\n", home.marker().display())).unwrap();
        fs::set_permissions(home.shell(), fs::Permissions::from_mode(0o755)).unwrap();
        home
    }

    fn shell(&self) -> PathBuf {
        self.root.join("home/.cache/ms-playwright/chromium_headless_shell-1/chrome-headless-shell-linux64/chrome-headless-shell")
    }

    fn marker(&self) -> PathBuf {
        self.root.join("ran")
    }

    fn launch(&self) -> Result<(), String> {
        let world = World { env: &self.env, chrome_override: None, platform: Platform::current(), target: Target::current(), discovery: Mode::Installed };
        proof::launch(&world, (1280, 800)).map(|_| ()).map_err(|e| e.0)
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn a_trusted_playwright_build_is_executed() {
    // the control: the planted script IS what iris runs, so an absent marker elsewhere means it was not executed
    let home = Home::new("trusted");
    let _ = home.launch();
    assert!(home.marker().exists(), "the planted browser was not executed");
}

#[test]
fn a_playwright_build_everybody_can_write_is_not_executed() {
    let home = Home::new("world");
    fs::set_permissions(home.shell(), fs::Permissions::from_mode(0o757)).unwrap();
    let why = home.launch().expect_err("an untrusted build is refused");
    assert!(why.contains("writable by everyone") && why.contains("chrome-headless-shell"), "{why}");
    assert!(!home.marker().exists(), "the untrusted build was executed");
}

#[test]
fn a_build_that_stops_being_trusted_while_iris_waits_for_a_slot_is_not_executed() {
    let mut home = Home::new("slot");
    home.env.insert("IRIS_BROWSER_SLOTS".to_string(), "1".to_string());
    home.env.insert("IRIS_BROWSER_SLOT_WAIT".to_string(), "60".to_string());
    let slots = iris_proc::slots::slot_dir(&home.root.join("state/sessions.json"));
    let held = iris_proc::slots::acquire(&slots, 1, Duration::from_secs(5)).expect("the test takes the one slot");
    let why = std::thread::scope(|scope| {
        let run = scope.spawn(|| home.launch());
        // long enough for the launch to have judged the build once and to be waiting; a change made too early is refused in other words
        std::thread::sleep(Duration::from_secs(2));
        fs::set_permissions(home.shell(), fs::Permissions::from_mode(0o757)).unwrap();
        drop(held);
        run.join().unwrap().expect_err("the changed build is refused")
    });
    assert!(why.contains("checked again just before the launch") && why.contains("writable by everyone"), "{why}");
    assert!(!home.marker().exists(), "the changed build was executed");
}
