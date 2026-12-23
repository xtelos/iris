//! The front binary, run for real against a stand-in for the frozen Python.
//!
//! The stand-in is a shell script at `<root>/bin/iris` beside `<root>/iris/cli.py`, and the front is copied to
//! `<root>/rust/target/debug/iris` so the layout rule finds it. Since P8-48c stage 2 the SHIPPED table has no Python route (the root entry
//! and every `-h` were the last), so a test that needs the hand-over to the Python runs the CONFORMANCE build and NAMES the entry it hands over
//! by (`IRIS_ROUTE_TABLE=*=python` or `media/remux=python`): each such test claims what it always claimed, that nothing sits between the caller and
//! the Python, and runs the stand-in directly with the same argv, stdin and environment to compare stdout, stderr and the exit code byte for byte.
//! The tests that judge the SHIPPED build (it ignores the table variable, it answers help with no Python above it, it serves `iris mcp`) use the
//! release-shaped binary and say so.
#![cfg(unix)]

mod support;

use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;
use support::{base_env, conformance_binary, os, run, sentinel_ran, shipped_binary, stamps, tree, with};

fn front() -> std::path::PathBuf {
    shipped_binary()
}

/// The conformance build, to be given a table that names the Python for the argv a test hands over.
fn conformance() -> std::path::PathBuf {
    conformance_binary().clone()
}

/// The table every hand-over test names: `*=python`, every parser on the frozen Python (the transparency table of `conformance/README.md`).
const ALL_PYTHON: &str = "*=python";

fn scenarios() -> Vec<(Vec<OsString>, Vec<u8>)> {
    vec![
        // an argv carrying `--help`, and one that a native parser would refuse before it reached the verb (`--aspect x`): handed over whole, the stand-in still sees a full argv
        (os(&["media", "remux", "take.mp4", "o.mp4", "--json", "--help"]), b"".to_vec()),
        (os(&["media", "remux", "take.mp4", "o.mp4", "--aspect", "x", "--json", "--help"]), b"stdin that is not read as arguments\n".to_vec()),
        (os(&["", " ", "a b", "--", "-", "--x=y", "\u{e9}\u{4e2d}\u{1f600}", "'\"`$HOME\\"]), b"\x00\x01\xff binary \r\n".to_vec()),
        (vec![OsString::from_vec(vec![b'f', 0xff, 0xfe, b'x'])], b"".to_vec()),
        (os(&["-h"]), b"".to_vec()),
        (os(&["bogus"]), b"".to_vec()),
        (os(&[]), b"x".repeat(300_000)),
        // a verb whose stdin is handed JSON-RPC (it was `mcp` until the D-16 switch): stdin is never read as arguments and reaches the Python untouched
        (os(&["media", "remux", "a.mp4", "b.mp4", "--help"]), b"{\"jsonrpc\":\"2.0\"}\n".to_vec()),
    ]
}

#[test]
fn a_python_routed_invocation_is_the_pythons_own_answer_byte_for_byte() {
    let t = tree("transparent", &conformance());
    for exit in ["0", "1", "2", "3", "70", "255"] {
        for (args, stdin) in scenarios() {
            let mut env = with(with(base_env(&t), "IRIS_ROUTE_TABLE", ALL_PYTHON), "SENTINEL_EXIT", exit);
            env = with(env, "ODD", OsString::from_vec(vec![b'v', 0xff, b'=', b'x']));
            env = with(env, "IRIS_CHROME", "/nonexistent");
            env = with(env, "empty", "");
            let direct = run(&t.sentinel, &t.cwd, &args, &env, &stdin);
            let through = run(&t.front, &t.cwd, &args, &env, &stdin);
            assert_eq!(through.code, direct.code, "exit code for {args:?} at {exit}");
            assert_eq!(through.code, exit.parse::<i32>().ok(), "the exit code is the Python's");
            assert_eq!(through.stdout, direct.stdout, "stdout for {args:?}");
            assert_eq!(through.stderr, direct.stderr, "stderr for {args:?}");
            assert!(String::from_utf8_lossy(&through.stdout).contains(&format!("argv0={}", t.sentinel.display())));
        }
    }
}

#[test]
fn the_environment_the_python_gets_is_the_one_the_front_got() {
    let t = tree("env", &conformance());
    // the table names the hand-over and the override names the stand-in itself, so both variables are real here and the claim stays: the Python is given them untouched, and nothing else is added
    let env = with(with(base_env(&t), "IRIS_ROUTE_TABLE", "media/remux=python"), "IRIS_FRONT_PYTHON", &t.sentinel);
    let direct = run(&t.sentinel, &t.cwd, &os(&["media", "remux", "take.mp4", "o.mp4", "--help"]), &env, b"");
    let through = run(&t.front, &t.cwd, &os(&["media", "remux", "take.mp4", "o.mp4", "--help"]), &env, b"");
    assert_eq!(through.stdout, direct.stdout);
    let out = through.out();
    assert!(out.contains("IRIS_ROUTE_TABLE=media/remux=python") && out.contains(&format!("IRIS_FRONT_PYTHON={}", t.sentinel.display())), "{out}");
    assert!(!out.contains("IRIS_IMPL_LOG"), "the front adds no variable of its own");
}

#[test]
fn a_python_routed_invocation_is_stamped_python_once() {
    let t = tree("stamp-python", &conformance());
    let env = with(with(base_env(&t), "IRIS_IMPL_LOG", &t.log), "IRIS_ROUTE_TABLE", "media/remux=python");
    let r = run(&t.front, &t.cwd, &os(&["media", "remux", "take.mp4", "o.mp4", "--aspect", "x", "--help"]), &env, b"");
    assert_eq!(r.code, Some(0));
    assert_eq!(stamps(&t).as_deref(), Some("python\n"));
    assert!(sentinel_ran(&t));
    assert!(!r.out().contains("python\n--"), "the stamp is never on stdout");
}

#[test]
fn with_the_stamp_variable_unset_nothing_is_written_and_stdout_is_unchanged() {
    let t = tree("stamp-off", &conformance());
    let listing = || {
        let mut names: Vec<String> = std::fs::read_dir(&t.root).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.retain(|n| n != "ran" && n != "impl.log");
        names.sort();
        names
    };
    let before = listing();
    let args = os(&["media", "remux", "take.mp4", "o.mp4", "--json", "--help"]);
    let table = |env: Vec<(&'static str, OsString)>| with(env, "IRIS_ROUTE_TABLE", "media/remux=python");
    let with_log = run(&t.front, &t.cwd, &args, &table(with(base_env(&t), "IRIS_IMPL_LOG", &t.log)), b"");
    std::fs::remove_file(&t.log).unwrap();
    let without = run(&t.front, &t.cwd, &args, &table(base_env(&t)), b"");
    let direct = run(&t.sentinel, &t.cwd, &args, &table(base_env(&t)), b"");
    assert_eq!(without.stdout, direct.stdout, "unset: stdout is the Python's, as if the front were not there");
    assert_eq!(without.stderr, direct.stderr);
    assert!(!t.log.exists(), "unset: no log file appears");
    // the variable only adds its own name to the environment the Python sees: stdout is otherwise the same
    let strip = |s: String| s.lines().filter(|l| !l.starts_with("IRIS_IMPL_LOG=")).collect::<Vec<_>>().join("\n");
    assert_eq!(strip(with_log.out()), strip(without.out()));
    assert_eq!(listing(), before, "the front created nothing else under the tree");
    let empty = run(&t.front, &t.cwd, &args, &table(with(base_env(&t), "IRIS_IMPL_LOG", "")), b"");
    assert_eq!(empty.code, Some(0));
    assert!(!t.log.exists());
}

#[test]
fn a_release_build_ignores_the_row_scoped_table_variable() {
    // the shipped table has no Python route, so what shows a release build NOT reading `IRIS_ROUTE_TABLE` is a table that would hand these argv to the Python if it were read:
    // `*=python` (with `shoot=fail` and `(root)=usage` beside it, the old spelling of the control). The shipped build answers each itself, stamped `rust`, the stand-in never run;
    // the CONFORMANCE build given the same variable hands the same argv to the stand-in (the control that the variable says what the test thinks it says)
    let shipped = tree("release-ignores", &front());
    let conf = tree("release-ignores-conf", &conformance());
    let table = "*=python,shoot=fail,(root)=usage";
    let table = |t: &support::Tree| with(with(base_env(t), "IRIS_IMPL_LOG", &t.log), "IRIS_ROUTE_TABLE", table);
    for (args, code) in [(os(&["bogus"]), 2), (os(&[]), 2), (os(&["-h"]), 0), (os(&["media", "remux", "take.mp4", "o.mp4", "--help"]), 0), (os(&["ports", "nan"]), 2)] {
        let _ = std::fs::remove_file(&shipped.log);
        let _ = std::fs::remove_file(&shipped.ran);
        let r = run(&shipped.front, &shipped.cwd, &args, &table(&shipped), b"");
        assert_eq!(r.code, Some(code), "{args:?}: the front's own exit code, not a forced failure's 70 or the stand-in's 0");
        assert_eq!(stamps(&shipped).as_deref(), Some("rust\n"), "{args:?}");
        assert!(!sentinel_ran(&shipped), "{args:?}: the Python was not run");
    }
    // the control: the same variable, the conformance build. `*=python` is read there (the last entry for a parser wins, so `ports` and the verbs stay the Python's), `(root)=usage` is read and answers
    let _ = std::fs::remove_file(&conf.log);
    let _ = std::fs::remove_file(&conf.ran);
    let r = run(&conf.front, &conf.cwd, &os(&["ports", "nan"]), &table(&conf), b"");
    assert_eq!(stamps(&conf).as_deref(), Some("python\n"), "the conformance build read the table");
    assert!(sentinel_ran(&conf));
    assert_eq!(r.code, Some(0));
}

#[test]
fn a_release_build_ignores_the_python_override_variable() {
    // the shipped table has no Python route, so nothing a release build does runs a program a variable names; what the variable could still change is WHERE THE INSTALL TREE IS, which `cut --gif`
    // read the pinned encoder from (`doctor::checkout`, `cut_cli::vendor_dir`). Since the cutover a release build reads NO tree: it re-hashes the encoder compiled into it, so `IRIS_FRONT_PYTHON`
    // naming another tree changes nothing. That other tree holds a TAMPERED encoder here: the release build never looks, passes its own re-hash and goes on to the take, which is not there
    // (`refused:take`); the conformance build given the same variable reads the other tree (the control that the variable says what the test thinks it says) and refuses `refused:vendor-mismatch`
    let t = tree("release-no-override", &front());
    let other = t.root.join("other");
    for dir in ["bin", "iris"] {
        std::fs::create_dir_all(other.join(dir)).unwrap();
    }
    std::fs::write(other.join("iris/cli.py"), "").unwrap();
    std::fs::write(other.join("bin/iris"), "#!/bin/sh\necho OTHER\nexit 9\n").unwrap();
    support::executable(&other.join("bin/iris"));
    let repo_vendor = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../iris-js/assets");
    for file in ["MANIFEST.json", "gifenc/gifenc.js"] {
        std::fs::create_dir_all(other.join("iris/vendor").join(file).parent().unwrap()).unwrap();
        std::fs::copy(repo_vendor.join(file), other.join("iris/vendor").join(file)).unwrap();
    }
    let victim = other.join("iris/vendor/gifenc/gifenc.js");
    let mut bytes = std::fs::read(&victim).unwrap();
    bytes[5] ^= 0x20;
    std::fs::write(&victim, bytes).unwrap();
    let home = t.root.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let env = with(with(with(base_env(&t), "IRIS_FRONT_PYTHON", other.join("bin/iris")), "HOME", &home), "IRIS_IMPL_LOG", &t.log);
    let argv = os(&["cut", "take.mp4", "--aspect", "1:1", "--out", "o.gif", "--gif", "--json"]);
    let r = run(&t.front, &t.cwd, &argv, &env, b"");
    assert_eq!(r.code, Some(1), "{} {}", r.out(), r.err());
    assert!(r.out().contains("refused:take") && !r.out().contains("refused:vendor-mismatch"), "the release build re-hashes its own encoder and never reads the other tree: {}", r.out());
    assert!(!sentinel_ran(&t) && !r.out().contains("OTHER"), "no program was run, and a variable cannot choose a tree");
    assert_eq!(stamps(&t).as_deref(), Some("rust\n"));
    // the control: the conformance build reads the variable, so the same argv reads the tampered encoder and is refused by the re-hash
    let conf = tree("release-no-override-conf", &conformance());
    let env = with(with(with(base_env(&conf), "IRIS_FRONT_PYTHON", other.join("bin/iris")), "HOME", &home), "IRIS_IMPL_LOG", &conf.log);
    let r = run(&conf.front, &conf.cwd, &argv, &env, b"");
    assert!(r.out().contains("refused:vendor-mismatch") && !r.out().contains("refused:take"), "the conformance build read the other tree: {}", r.out());
}

/// `iris --version`: the crate's version on stdout, exit 0, nothing on stderr, answered by the front with no Python above it and stamped `rust`.
#[test]
fn version_is_answered_by_the_shipped_binary_with_the_crate_version() {
    let t = tree("version", &front());
    std::fs::remove_file(&t.sentinel).unwrap();
    let env = with(base_env(&t), "IRIS_IMPL_LOG", &t.log);
    let want = format!("iris {}\n", env!("CARGO_PKG_VERSION"));
    for flag in ["--version", "--vers"] {
        let _ = std::fs::remove_file(&t.log);
        let r = run(&t.front, &t.cwd, &os(&[flag]), &env, b"");
        assert_eq!(r.code, Some(0), "{flag}: {}", r.err());
        assert_eq!(r.out(), want, "{flag}");
        assert!(r.stderr.is_empty(), "{flag}: {}", r.err());
        assert_eq!(stamps(&t).as_deref(), Some("rust\n"), "{flag}");
    }
    // the root help lists it
    let r = run(&t.front, &t.cwd, &os(&["--help"]), &env, b"");
    assert!(r.out().starts_with("usage: iris [-h] [--version]\n") && r.out().contains("  --version             show program's version number and exit\n"), "{}", r.out());
}

#[test]
fn a_front_with_no_python_above_it_says_so_and_stamps_nothing() {
    // a conformance front told to hand `media remux` to the Python, with no Python above it: named, exit 127, nothing stamped
    let t = tree("no-python", &conformance());
    std::fs::remove_file(&t.sentinel).unwrap();
    let env = with(with(base_env(&t), "IRIS_IMPL_LOG", &t.log), "IRIS_ROUTE_TABLE", "media/remux=python");
    let r = run(&t.front, &t.cwd, &os(&["media", "remux", "take.mp4", "o.mp4", "--help"]), &env, b"");
    assert_eq!(r.code, Some(127));
    assert!(r.err().starts_with("iris: cannot find the Python fallback"), "{}", r.err());
    assert!(r.stdout.is_empty());
    assert!(!t.log.exists(), "nothing answered, so nothing is stamped");
}

/// P8-48c stage 2: help, the root and a usage error are the front's own answers, so the SHIPPED binary answers them with no Python above it (they exited 127 before).
#[test]
fn help_and_the_root_are_answered_by_the_shipped_binary_with_no_python_above_it() {
    use iris_front::grammar::PARSERS;
    let t = tree("help-no-python", &front());
    std::fs::remove_file(&t.sentinel).unwrap();
    let env = with(base_env(&t), "IRIS_IMPL_LOG", &t.log);
    // every parser's own `-h` and `--help`: its text on stdout, exit 0, nothing on stderr, one stamp that says `rust`
    for p in PARSERS {
        for flag in ["-h", "--help", "--hel"] {
            let _ = std::fs::remove_file(&t.log);
            let mut argv: Vec<&str> = p.path.split_whitespace().collect();
            argv.push(flag);
            let r = run(&t.front, &t.cwd, &os(&argv), &env, b"");
            assert_eq!(r.code, Some(0), "{argv:?}: {}", r.err());
            assert_eq!(r.out(), p.help, "{argv:?}");
            assert!(r.stderr.is_empty(), "{argv:?}: {}", r.err());
            assert_eq!(stamps(&t).as_deref(), Some("rust\n"), "{argv:?}");
        }
    }
    // the root: no verb (usage on stdout, exit 2), an unknown verb and a verb with a character outside ASCII (a usage error in UTF-8), a non-UTF-8 argument (the Python's `\udcff`)
    for (argv, code, on_stdout) in [
        (os(&[]), 2, true),
        (os(&["bogus"]), 2, false),
        (os(&["caf\u{e9}"]), 2, false),
        (vec![OsString::from_vec(vec![b'f', 0xff])], 2, false),
        (vec![OsString::from("ports"), OsString::from_vec(vec![0xff])], 2, false),
        // `iris mcp` takes no argument: with a byte that is not UTF-8 it is a usage error, never a server (`mcp::intercept` reads the same decoded argv)
        (vec![OsString::from("mcp"), OsString::from_vec(vec![0xff])], 2, false),
    ] {
        let _ = std::fs::remove_file(&t.log);
        let r = run(&t.front, &t.cwd, &argv, &env, b"");
        assert_eq!(r.code, Some(code), "{argv:?}: {}", r.err());
        assert_eq!(!r.stdout.is_empty(), on_stdout, "{argv:?}");
        assert_eq!(stamps(&t).as_deref(), Some("rust\n"), "{argv:?}");
        assert!(!r.err().contains("cannot find the Python fallback"), "{argv:?}");
    }
    let r = run(&t.front, &t.cwd, &os(&["caf\u{e9}"]), &env, b"");
    assert!(r.err().contains("invalid choice: 'caf\u{e9}' (choose from 'doctor'"), "UTF-8 bytes, not the locale's: {}", r.err());
    let r = run(&t.front, &t.cwd, &[OsString::from_vec(vec![b'f', 0xff])], &env, b"");
    assert!(r.err().contains("invalid choice: 'f\\udcff'") && r.err().is_ascii(), "{}", r.err());
    // an argument that is not UTF-8 reaching a verb's work: refused by name, exit 1, stdout empty (D-21b)
    let r = run(&t.front, &t.cwd, &[OsString::from("profiles"), OsString::from("--repo"), OsString::from_vec(vec![0xff])], &env, b"");
    assert_eq!(r.code, Some(1), "{}", r.err());
    assert!(r.stdout.is_empty() && r.err().starts_with("iris: refused:argument-not-utf8: argument 3 is not valid UTF-8"), "{}", r.err());
    assert!(!sentinel_ran(&t));
}

/// D-16 (P8-46): the shipped table answers `iris mcp` itself, from the shipped build with no routing table named. One tool call, so one stamp, and it says `rust`; the stand-in is never run.
#[test]
fn iris_mcp_is_the_rust_server_in_the_shipped_table_and_stamps_rust_once_per_tool_call() {
    let t = tree("mcp-native", &front());
    let home = t.root.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let mut env = base_env(&t);
    for (k, v) in [
        ("HOME", home.clone().into_os_string()),
        ("XDG_CONFIG_HOME", home.join("c").into_os_string()),
        ("XDG_STATE_HOME", home.join("s").into_os_string()),
        ("XDG_CACHE_HOME", home.join("k").into_os_string()),
        ("TMPDIR", t.root.clone().into_os_string()),
        ("IRIS_SESSIONS", t.root.join("sessions.json").into_os_string()),
        ("IRIS_STATE", t.root.join("state").into_os_string()),
        ("IRIS_IMPL_LOG", t.log.clone().into_os_string()),
    ] {
        env = with(env, k, v);
    }
    let stdin = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{},\"clientInfo\":{\"name\":\"front\",\"version\":\"1\"}}}\n\
{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"iris_sessions\",\"arguments\":{}}}\n";
    let r = run(&t.front, &t.cwd, &os(&["mcp"]), &env, stdin);
    assert_eq!(r.code, Some(0), "{} {}", r.out(), r.err());
    assert_eq!(stamps(&t).as_deref(), Some("rust\n"), "{}", r.out());
    assert!(!sentinel_ran(&t), "the shipped table never hands `iris mcp` to the Python: {}", r.out());
    assert_eq!(r.out().lines().count(), 2, "an initialize reply and a tool reply: {}", r.out());
    assert!(r.out().contains("\"serverInfo\""), "{}", r.out());
}

#[test]
fn the_python_is_started_by_exec_so_it_keeps_the_front_s_pid() {
    // the sentinel reports its own pid to a file; the front does not fork, so a process that signals the pid it spawned
    // (the harness signals an `iris mcp` server by pid; since the D-16 switch that server is the Rust one, so a Python-routed verb carries the exec check) reaches the Python.
    let t = tree("pid", &conformance());
    let script = "#!/bin/sh\necho $$ > \"$SENTINEL_PID\"\n";
    std::fs::write(&t.sentinel, script).unwrap();
    let pidfile = t.root.join("pid");
    let env = with(with(base_env(&t), "SENTINEL_PID", &pidfile), "IRIS_ROUTE_TABLE", "media/remux=python");
    // retried only while the stand-in has not run (the script was written a moment ago in this process: ETXTBSY, see `support::run`)
    for attempt in 0..50 {
        let mut command = std::process::Command::new(&t.front);
        command.args(["media", "remux", "a.mp4", "b.mp4", "--help"]).current_dir(&t.cwd).env_clear().envs(env.iter().map(|(k, v)| (*k, v))).stderr(std::process::Stdio::null());
        let mut child = support::spawn(&mut command);
        let spawned = child.id();
        child.wait().unwrap();
        match std::fs::read_to_string(&pidfile) {
            Ok(pid) => return assert_eq!(pid.trim(), spawned.to_string()),
            Err(_) if attempt < 49 => std::thread::sleep(std::time::Duration::from_millis(20)),
            Err(e) => panic!("the stand-in never ran: {e}"),
        }
    }
}

#[test]
fn a_python_under_a_directory_anyone_can_write_is_refused_by_name_and_never_run() {
    use std::os::unix::fs::PermissionsExt;
    // the layout walk goes up to `/`: a binary under a shared directory must not exec a `bin/iris` somebody could have planted there
    let t = tree("untrusted", &conformance());
    let env = with(with(base_env(&t), "IRIS_IMPL_LOG", &t.log), "IRIS_ROUTE_TABLE", "media/remux=python");
    let chmod = |mode: u32| std::fs::set_permissions(&t.root, std::fs::Permissions::from_mode(mode)).unwrap();
    chmod(0o777);
    let r = run(&t.front, &t.cwd, &os(&["media", "remux", "take.mp4", "o.mp4", "--help"]), &env, b"");
    assert_eq!(r.code, Some(127), "{}", r.err());
    assert!(r.err().starts_with("iris: refusing the Python fallback at "), "{}", r.err());
    assert!(r.err().contains("writable by everyone and not sticky"), "{}", r.err());
    assert!(r.stdout.is_empty());
    assert!(!sentinel_ran(&t), "the planted Python must never run");
    assert!(!t.log.exists(), "nothing answered, so nothing is stamped");
    // the control: the same tree with the sticky bit (what /tmp is) is trusted, and the Python answers
    chmod(0o1777);
    let r = run(&t.front, &t.cwd, &os(&["media", "remux", "take.mp4", "o.mp4", "--help"]), &env, b"");
    assert_eq!(r.code, Some(0), "{}", r.err());
    assert!(sentinel_ran(&t));
}
