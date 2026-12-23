//! A configuration location that cannot be named as text (`XDG_CONFIG_HOME` set to bytes that are not UTF-8), through the real binaries (P8-43 round 2).
//!
//! The frozen Python carries such a path through as surrogate escapes, so for it the location is always nameable; the front cannot, and a Rust read that turned it into the empty
//! string looked in `/profiles` and `/sandboxes.json`. Until P8-48c stage 4 the front handed every such run to the Python; since then it REFUSES BY NAME (D-21b), stricter than the Python and an
//! intended difference. Two doors, both pinned here end to end (the unit tests in `route.rs` pin the decision, these pin its wiring):
//!
//! * the CLI: every verb that reads the profiles directory answers `iris: no configuration location (..)` on stderr, exit 1, stamped `rust`, and the sentinel standing in for the Python never runs;
//! * the MCP server: every one-shot tool that reads the location (`iris_shoot` here) and `iris_open` answer a tool error that names the unnameable location (never a session opened against
//!   `/profiles`, never a decode error over an empty stdout).
#![cfg(unix)]

mod support;

use std::ffi::OsString;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::ffi::OsStringExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use support::{base_env, os, run, sentinel_ran, stamps, tree, with, Tree};

fn front() -> PathBuf {
    assert!(!iris_front::CONFORMANCE_BUILD, "both halves judge the shipped build: run `cargo test` without --features conformance");
    PathBuf::from(env!("CARGO_BIN_EXE_iris"))
}

/// A private environment whose `XDG_CONFIG_HOME` is `bytes` (or a good directory when `None`), with everything else inside the tree and no browser.
fn env_of(t: &Tree, config: Option<&[u8]>) -> Vec<(&'static str, OsString)> {
    let home = t.root.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let mut env = with(base_env(t), "IRIS_IMPL_LOG", &t.log);
    let config = config.map_or_else(|| home.join("c").into_os_string(), |b| OsString::from_vec(b.to_vec()));
    for (k, v) in [
        ("HOME", home.clone().into_os_string()),
        ("XDG_CONFIG_HOME", config),
        ("XDG_STATE_HOME", home.join("s").into_os_string()),
        ("XDG_CACHE_HOME", home.join("k").into_os_string()),
        ("TMPDIR", t.root.clone().into_os_string()),
        ("IRIS_SESSIONS", t.root.join("sessions.json").into_os_string()),
        ("IRIS_STATE", t.root.join("state").into_os_string()),
        ("IRIS_CHROME", OsString::from("/nonexistent")),
    ] {
        env = with(env, k, v);
    }
    env
}

const BAD: &[u8] = b"/srv/cfg-\xff";

#[test]
fn every_guarded_cli_verb_is_refused_by_name_under_a_config_location_that_cannot_be_named() {
    for (verb, argv) in [
        ("prove", &["prove", "--url", "http://127.0.0.1:9/"][..]),
        ("sweep", &["sweep", "app"]),
        ("learn", &["learn", "http://127.0.0.1:9/"]),
        ("baseline", &["baseline", "--url", "http://127.0.0.1:9/", "compare", "b"]),
        ("observe", &["observe", "--url", "http://127.0.0.1:9/"]),
        ("measure", &["measure", "--url", "http://127.0.0.1:9/"]),
        ("look", &["look", "--url", "http://127.0.0.1:9/"]),
        ("session open", &["session", "open", "--url", "http://127.0.0.1:9/"]),
        ("shoot", &["shoot", "http://127.0.0.1:9/"]),
        ("down REPO", &["down", "app"]),
        ("record", &["record", "x.json"]),
    ] {
        let t = tree("config-guard-cli", &front());
        let r = run(&t.front, &t.cwd, &os(argv), &env_of(&t, Some(BAD)), b"");
        assert!(!sentinel_ran(&t), "{verb}: the Python ran (exit {:?}, stdout {:?}, stderr {:?})", r.code, r.out(), r.err());
        assert_eq!(stamps(&t).as_deref(), Some("rust\n"), "{verb}");
        assert_eq!((r.code, r.out().as_str()), (Some(1), ""), "{verb}: exit 1 and nothing on stdout");
        assert_eq!(r.err(), "iris: no configuration location (NotUnicode(\"XDG_CONFIG_HOME\"))\n", "{verb}");
    }
}

#[test]
fn the_same_shoot_with_a_location_that_can_be_named_is_not_handed_over() {
    // the control: the hand-over above is the location's doing, not the verb's (with a browser that does not exist the front answers `refused:no-browser` itself)
    let t = tree("config-guard-control", &front());
    let r = run(&t.front, &t.cwd, &os(&["shoot", "http://127.0.0.1:9/"]), &env_of(&t, None), b"");
    assert!(!sentinel_ran(&t), "a nameable location runs natively: {:?} {:?}", r.out(), r.err());
    assert_eq!(stamps(&t).as_deref(), Some("rust\n"));
}

/// `iris mcp` over its own pipes (the shipped build and its shipped table since the D-16 switch, P8-46, the sentinel as the frozen Python): call one tool and return `(is_error, the reply line)`. The reply is read as text: the
/// pieces asked for are exact substrings, and this crate has no JSON dependency to add.
fn mcp_call(t: &Tree, config: &[u8], tool: &str, args: &str) -> (bool, String) {
    let env = env_of(t, Some(config));
    let mut command = Command::new(&t.front);
    command.arg("mcp").current_dir(&t.cwd).env_clear().stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
    for (k, v) in &env {
        command.env(k, v);
    }
    let mut child = support::spawn(&mut command);
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut ask = |line: String| -> String {
        stdin.write_all(line.as_bytes()).unwrap();
        stdin.write_all(b"\n").unwrap();
        stdin.flush().unwrap();
        let mut got = String::new();
        stdout.read_line(&mut got).unwrap();
        got
    };
    ask(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"guard","version":"1"}}}"#.to_string());
    let doc = ask(format!("{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{{\"name\":\"{tool}\",\"arguments\":{args}}}}}"));
    drop(stdin);
    let _ = child.wait();
    (doc.contains("\"isError\": true"), doc)
}

#[test]
fn the_mcp_open_answers_a_tool_error_that_names_the_location_and_opens_no_session() {
    let t = tree("config-guard-mcp-open", &front());
    let (is_error, text) = mcp_call(&t, BAD, "iris_open", r#"{"url":"http://127.0.0.1:9/"}"#);
    assert!(is_error, "an error result: {text}");
    assert!(text.contains("iris_open failed: OSError: iris: no configuration location (NotUnicode(\\\"XDG_CONFIG_HOME\\\"))"), "{text}");
    assert!(!sentinel_ran(&t), "a held session cannot go to a child: the Python was not run");
    assert!(!t.root.join("sessions.json").exists(), "no session was recorded");
}

#[test]
fn the_mcp_one_shot_shoot_answers_a_tool_error_that_names_the_location() {
    let t = tree("config-guard-mcp-shoot", &front());
    let (is_error, text) = mcp_call(&t, BAD, "iris_shoot", r#"{"url":"http://127.0.0.1:9/"}"#);
    assert!(is_error, "an error result: {text}");
    assert!(text.contains("iris_shoot failed: OSError: iris: no configuration location (NotUnicode(\\\"XDG_CONFIG_HOME\\\"))"), "{text}");
    assert!(!sentinel_ran(&t), "no child Python: {text}");
    assert!(!t.root.join("sessions.json").exists(), "nothing was recorded");
}
