//! Every verb that waits for a browser slot judges the browser again once it holds one. Each is run as the built binary, with a planted
//! script as the Playwright build and the box's one slot held by this test: one test per place a browser is launched from (the one-shot,
//! the one-shot session, the shared start of `prove`, and the scratch browser of `cut` and `doctor --media`).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::time::Duration;

struct Root(PathBuf);

impl Root {
    fn new(tag: &str) -> Root {
        let path = std::env::temp_dir().join(format!("iris-launch-trust-front-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        for d in ["home", "tmp", "state", "artifacts", "w"] {
            fs::create_dir_all(path.join(d)).unwrap();
        }
        let root = Root(fs::canonicalize(&path).unwrap());
        // answers `--version` like a browser; anything else is a launch, and leaves the marker
        fs::create_dir_all(root.shell().parent().unwrap()).unwrap();
        fs::write(root.shell(), format!("#!/bin/sh\n[ \"$1\" = --version ] && echo 'Chrome 1.0' && exit 0\n: > '{}'\n", root.marker().display())).unwrap();
        fs::set_permissions(root.shell(), fs::Permissions::from_mode(0o755)).unwrap();
        root
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }

    fn shell(&self) -> PathBuf {
        self.p("home/.cache/ms-playwright/chromium_headless_shell-1/chrome-headless-shell-linux64/chrome-headless-shell")
    }

    fn marker(&self) -> PathBuf {
        self.p("ran")
    }

    /// Run `iris <args>` while this test holds the one slot, make the build untrusted while it waits, then give the slot up.
    fn run_while_the_build_changes(&self, args: &[&str]) -> Output {
        let slots = iris_proc::slots::slot_dir(&self.p("state/sessions.json"));
        let held = iris_proc::slots::acquire(&slots, 1, Duration::from_secs(5)).expect("the test takes the one slot");
        let child = Command::new(env!("CARGO_BIN_EXE_iris"))
            .args(args)
            .current_dir(self.p("w"))
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.p("home"))
            .env("TMPDIR", self.p("tmp"))
            .env("XDG_CONFIG_HOME", self.p("config"))
            .env("XDG_STATE_HOME", self.p("state"))
            .env("XDG_DATA_HOME", self.p("data"))
            .env("IRIS_SESSIONS", self.p("state/sessions.json"))
            .env("IRIS_STATE", self.p("state/servers.json"))
            .env("IRIS_ARTIFACT_ROOT", self.p("artifacts"))
            .env("IRIS_BROWSER_SLOTS", "1")
            .env("IRIS_BROWSER_SLOT_WAIT", "90")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the front did not start");
        // long enough to have judged the build once and to be waiting; a change made too early is refused in other words
        std::thread::sleep(Duration::from_secs(5));
        fs::set_permissions(self.shell(), fs::Permissions::from_mode(0o757)).unwrap();
        drop(held);
        child.wait_with_output().expect("the front did not finish")
    }

    fn assert_refused(&self, out: &Output) {
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains("checked again just before the launch") && text.contains("writable by everyone"), "{text}{}", String::from_utf8_lossy(&out.stderr));
        assert!(!self.marker().exists(), "the changed build was executed");
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_cut_judges_the_browser_again_after_its_wait_for_a_slot() {
    let root = Root::new("cut");
    let doc = iris_script::pyjson::loads_text(include_bytes!("data/cut-take-fixture.json")).unwrap();
    let take = doc.get("take_base64").and_then(iris_verdict::Value::as_str).unwrap();
    let decoded = Command::new("base64").arg("-d").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().and_then(|mut c| {
        std::io::Write::write_all(&mut c.stdin.take().unwrap(), take.as_bytes())?;
        c.wait_with_output()
    });
    fs::write(root.p("w/take.mp4"), decoded.unwrap().stdout).unwrap();
    fs::write(root.p("w/take.mp4.json"), iris_script::pyrepr::dumps(doc.get("sidecar").unwrap())).unwrap();
    let out = root.run_while_the_build_changes(&["cut", "take.mp4", "--aspect", "9:16", "--out", &root.p("artifacts/o.mp4").to_string_lossy(), "--json"]);
    root.assert_refused(&out);
}

#[test]
fn doctor_media_judges_the_browser_again_after_its_wait_for_a_slot() {
    let root = Root::new("media");
    let out = root.run_while_the_build_changes(&["doctor", "--media", "--json"]);
    root.assert_refused(&out);
}

/// An http server on a loopback port that answers every request with a page, for the preflight the url verbs make before a browser.
fn serve_a_page() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://127.0.0.1:{}/", listener.local_addr().unwrap().port());
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let _ = std::io::Read::read(&mut stream, &mut [0u8; 4096]);
            let _ = std::io::Write::write_all(&mut stream, b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 9\r\nConnection: close\r\n\r\n<p>ok</p>");
        }
    });
    url
}

#[test]
fn shoot_judges_the_browser_again_after_its_wait_for_a_slot() {
    let root = Root::new("shoot");
    let out = root.run_while_the_build_changes(&["shoot", &serve_a_page(), "--allow-host", "example.com", "--json"]);
    root.assert_refused(&out);
    // what was measured before the wait is kept, as a busy refusal keeps it: the target answered, under this rule, with this host added
    let doc = iris_script::pyjson::loads_text(&out.stdout).unwrap();
    assert_eq!(doc.get("preflight").and_then(|p| p.get("ok")), Some(&iris_verdict::Value::Bool(true)), "{doc:?}");
    assert!(doc.get("resolver_rule").and_then(iris_verdict::Value::as_str).is_some_and(|r| r.contains("example.com")), "{doc:?}");
    assert!(doc.get("reason").and_then(iris_verdict::Value::as_str).is_some_and(|r| r.matches("example.com").count() >= 1), "{doc:?}");
}

#[test]
fn a_one_shot_session_judges_the_browser_again_after_its_wait_for_a_slot() {
    let root = Root::new("measure");
    let out = root.run_while_the_build_changes(&["measure", "--url", &serve_a_page(), "--selector", "p", "--json"]);
    root.assert_refused(&out);
}

#[test]
fn prove_judges_the_browser_again_after_its_wait_for_a_slot() {
    let root = Root::new("prove");
    let out = root.run_while_the_build_changes(&["prove", "--url", &serve_a_page(), "--json"]);
    root.assert_refused(&out);
}
