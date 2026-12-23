//! P8-39: the names that were the Python's until the sign-in was native (a `<base>@<sandbox>` copy and the shared remote host's own name) are answered by THIS binary, each as a
//! refusal with the frozen Python's state and exit (`refused:sandbox`, exit 1), before any browser or state exists. These are the unit cases part 1 of the row removed from `route.rs` because they
//! read the real `~/.config/iris/sandboxes.json`: each runs here under a PRIVATE `HOME`, `XDG_CONFIG_HOME` and `XDG_STATE_HOME` with a planted `sandboxes.json`, and the binary is
//! given an EMPTY `PATH` so a hand-off to the Python could not run (a refusal that arrived at all was made here).

#![cfg(unix)]

use std::path::PathBuf;
use std::process::Command;

fn private(name: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("iris-sbxnames-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for d in ["home", "cfg/iris", "state"] {
        std::fs::create_dir_all(root.join(d)).unwrap();
    }
    // iris ships no profile: the "shared remote host" is the host of ONE guarded remote profile file (owner-only directory and file)
    {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        std::fs::DirBuilder::new().mode(0o700).create(root.join("cfg/iris/profiles")).unwrap();
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(root.join("cfg/iris/profiles/remote-demo.json")).unwrap();
        std::io::Write::write_all(
            &mut f,
            br#"{"format": 2, "name": "remote-demo", "port": 443, "routes": ["/app/"], "scheme": "https", "host": "remote-demo.example.test", "remote": true}"#,
        )
        .unwrap();
    }
    // a valid file that declares ONE sandbox (`zz`), so every `remote-demo@<other>` is undeclared and the file itself is well formed
    std::fs::write(
        root.join("cfg/iris/sandboxes.json"),
        r#"{"zz": {"base": "remote-demo", "port": 9443, "spki": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "ca_file": "/nonexistent/ca.pem"}}"#,
    )
    .unwrap();
    root
}

fn run(root: &std::path::Path, argv: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_iris"))
        .args(argv)
        .env_clear()
        .env("PATH", "")
        .env("HOME", root.join("home"))
        .env("XDG_CONFIG_HOME", root.join("cfg"))
        .env("XDG_STATE_HOME", root.join("state"))
        .output()
        .expect("the front binary runs");
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).into_owned())
}

const DEV: &str = "https://remote-demo.example.test:8443/app/";

#[test]
fn a_sandbox_copy_and_the_dev_hosts_name_are_refused_here_for_every_verb_that_took_them() {
    let root = private("refuse");
    let cases: Vec<Vec<&str>> = vec![
        vec!["session", "open", "--repo", "remote-demo@p5", "--json"],
        vec!["session", "open", "--url", DEV, "--hold"],
        vec!["baseline", "record", "x", "--repo", "remote-demo@p5"],
        vec!["baseline", "compare", "x", "--repo", "remote-demo@whatever", "--json"],
        vec!["baseline", "record", "x", "--url", DEV],
        vec!["baseline", "record", "x", "--url", "http://REMOTE-DEMO:8443/"],
        vec!["observe", "--repo", "remote-demo@p5", "--json"],
        vec!["measure", "--repo", "remote-demo@whatever", "--selector", "h1"],
        vec!["look", "--repo", "remote-demo@p5", "--route", "/x"],
        // `look` takes its targets as a set that is not exclusive, so a session beside a sandbox name or the remote host is `refused:sandbox` too
        vec!["look", "--session", "s1", "--repo", "remote-demo@p5", "--route", "/x", "--json"],
        vec!["look", "--session", "s1", "--url", DEV, "--json"],
        vec!["observe", "--url", DEV],
        vec!["measure", "--url", "http://REMOTE-DEMO:8443/", "--selector", "h1"],
        // and a verify of a copy that signs in, the case `signs_in` handed to the Python until P8-39
        vec!["verify", "remote-demo@p5", "/app/", "--json"],
        vec!["verify", "remote-demo@", "/app/", "--json"],
        // P8-48c stage 3 (D-21a): `prove`, `sweep` and `learn` answered a sandbox name and the remote host's own name through the frozen Python until now; the refusals are this binary's
        vec!["prove", "--repo", "remote-demo@p5", "--json"],
        vec!["prove", "--repo", "remote-demo@whatever", "--route", "/app/", "--json"],
        vec!["prove", "--url", DEV, "--json"],
        vec!["sweep", "remote-demo@p5", "--json"],
        vec!["sweep", "remote-demo@whatever"],
        vec!["learn", DEV, "--json"],
        vec!["learn", "http://REMOTE-DEMO:8443/", "--json"],
    ];
    for argv in &cases {
        let (code, stdout) = run(&root, argv);
        assert_eq!(code, 1, "{argv:?}: {stdout}");
        assert!(stdout.contains("refused:sandbox"), "{argv:?}: {stdout}");
    }
    // nothing was created: no session registry, no server state, no artifact, no profile directory
    for d in ["state", "home"] {
        let left: Vec<_> = std::fs::read_dir(root.join(d)).unwrap().flatten().map(|e| e.path()).collect();
        assert!(left.is_empty(), "{d} holds {left:?}");
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_hostile_name_is_refused_here_and_never_echoed_as_a_forged_line() {
    let root = private("hostile");
    let hostile = "remote-demo@p5\u{1b}[31m\u{202e}evil\u{7}\nFORGED";
    for argv in [vec!["verify", hostile, "/app/", "--json"], vec!["sweep", hostile, "--json"], vec!["prove", "--repo", hostile, "--json"]] {
        let (code, stdout) = run(&root, &argv);
        assert_eq!(code, 1, "{argv:?}: {stdout}");
        assert!(stdout.contains("refused:sandbox"), "{argv:?}: {stdout}");
        assert!(!stdout.contains('\u{1b}') && !stdout.contains('\u{202e}') && !stdout.contains("\nFORGED"), "{argv:?}: {stdout:?}");
    }
    let _ = std::fs::remove_dir_all(&root);
}
