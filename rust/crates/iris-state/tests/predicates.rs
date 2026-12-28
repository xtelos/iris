//! Every predicate a reaper acts on, asked of the frozen Python and of the Rust on the same inputs (SPEC C-5: a Python reaper and a
//! Rust reaper must agree about every record).
//!
//! The peer builds the corpus and answers it with the real `iris.session`, `iris.servers`, `iris.procs` and `os.path`; the
//! Rust answers the same questions from the answers' own inputs. A live process is in the corpus: a copy of `cat` named like the
//! browser, started by THIS test and killed by it, so `session._confirmed` and `servers._confirmed` have a true identity to
//! confirm and a hundred ways to forge it.

mod common;

use std::fs;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};

use common::Scratch;
use iris_state::contain::{self, ArtifactsRoot, TempRoot};
use iris_state::identity::{LinuxProc, Procs};
use iris_state::json;
use iris_state::session;
use iris_verdict::Value;

struct Stranger {
    child: std::process::Child,
}

impl Drop for Stranger {
    fn drop(&mut self) {
        let _ = self.child.kill(); // the child this test started, by its own handle
        let _ = self.child.wait();
    }
}

fn answer(op: &str, args: &[Value], tmp: &TempRoot, root: &ArtifactsRoot, procs: &LinuxProc) -> Value {
    let s = |i: usize| args[i].as_str().map(str::to_string);
    let b = |x: bool| Value::Bool(x);
    match op {
        "normpath" => Value::Str(iris_os::path::normalize(&s(0).unwrap())),
        "dirname" => Value::Str(iris_os::path::parent(&s(0).unwrap())),
        "basename" => Value::Str(iris_os::path::file_name(&s(0).unwrap()).to_string()),
        "profile" => b(contain::contain_profile_dir(&s(0).unwrap(), tmp).is_ok()),
        "profile-nonstring" => b(session::contained_profile_dir(Some(&args[0]), tmp).is_some()),
        "artifact" => b(contain::contain_artifact_dir(&s(0).unwrap(), &s(1).unwrap(), root).is_ok()),
        "sid" => b(session::sid_is_valid(&s(0).unwrap())),
        "owner-valid" => b(session::owner_is_valid(&s(0).unwrap())),
        "recorded-owner" => Value::Str(match session::recorded_owner(Some(&args[0])) {
            session::RecordedOwner::Untagged => "untagged".to_string(),
            session::RecordedOwner::Tag(t) => format!("tag:{t}"),
            session::RecordedOwner::Unreadable => "unreadable".to_string(),
        }),
        "holder-label" => Value::Str(session::holder_label(Some(&args[0]))),
        "holder-live" => b(session::holder_is_live(Some(&args[0]), procs)),
        "holder-dead" => b(session::holder_is_dead(Some(&args[0]), procs)),
        "session-confirmed" => b(session::confirmed(&args[0], tmp, procs)),
        "server-confirmed" => b(iris_state::servers::confirmed(&args[0], procs)),
        other => panic!("unknown op {other}"),
    }
}

#[test]
fn rust_and_the_frozen_python_answer_every_predicate_alike() {
    let s = Scratch::new("predicates");
    fs::create_dir_all(s.path("tmp")).unwrap();
    // the profile directories the corpus's confirmable records name: the Rust requires them to be REAL (audit MED-1), the Python
    // only reads their text, so the exact comparison below is made with them present and the missing case after it
    let profile_dirs = ["tmp/iris-session-a", "tmp/iris-session-q", "tmp/iris-session-z"];
    for d in profile_dirs {
        fs::create_dir_all(s.path(d)).unwrap();
    }
    let sessions = s.text("state/sessions.json");
    let shell = s.path("chrome-headless-shell");
    fs::copy("/bin/cat", &shell).or_else(|_| fs::copy("/usr/bin/cat", &shell)).expect("a copy of cat");
    // The stranger's own command line, as a browser's is (ONE string): since P8-18 the Rust will not call a record its own unless the
    // process's command line carries `--user-data-dir=<the recorded text>`. The differential below asks whether Rust and Python agree
    // about every OTHER claim, so the stranger names every raw form of a directory the corpus records (the corpus's raw spellings of
    // a contained directory: the plain one, a trailing slash, a `..` hop). What the command line itself decides is `real_signals.rs`.
    let tmp_text = s.text("tmp");
    let named: String = ["/iris-session-a", "/iris-session-q", "/iris-session-q/", "/x/../iris-session-z", "/iris-session-z"]
        .iter()
        .map(|d| format!(" --user-data-dir={tmp_text}{d}"))
        .collect();
    let argv0 = format!("{}{named}", shell.display());
    let child = Command::new(&shell).arg0(argv0).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("the stranger");
    let pid = child.id();
    let _guard = Stranger { child };
    let procs = LinuxProc::default();
    // A process just spawned has no command line yet: between the fork and the end of its exec `/proc/<pid>/cmdline` reads empty or is the
    // PARENT's, and `/proc/<pid>/exe` can still name the old image. The Rust `confirmed` needs the `--user-data-dir=` in the line and the
    // browser-like exe, so wait, bounded, until both are the stranger's own; a stranger that never gets there is a loud failure here, not a
    // confirmed record that quietly reads false.
    let want_exe = fs::canonicalize(&shell).expect("the stranger's own path");
    let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        // The one reader of a command line the tree allows (the census): the product's own bracketed snapshot.
        let seen = iris_proc::snapshot::read(pid);
        let carries = seen.as_ref().is_some_and(|s| s.names_user_data_dir(&format!("{tmp_text}/iris-session-a")));
        let exe_is_its_own = seen.as_ref().and_then(|s| s.exe.as_deref()).is_some_and(|e| std::path::Path::new(e) == want_exe);
        if carries && exe_is_its_own {
            break;
        }
        assert!(std::time::Instant::now() < until, "the stranger never finished its exec (cmdline carries the profile: {carries}, exe is its own: {exe_is_its_own})");
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    let _exe = procs.exe_of(pid).expect("the stranger has an exe");
    let start = procs.starttime_of(pid).expect("and a start time");

    let tmp_dir = s.text("tmp");
    // what the frozen Python's own predicates answered over the corpus its peer builds (`registry_peer.py predicates`, RECORDED from the frozen tree at the cutover: `tests/data/frozen/predicates.json`).
    // `$S` is this run's scratch directory (`$SU` its upper-cased spelling, which the corpus asks about too), and the two sentinel numbers the stranger's pid and start time: no Python runs here
    let recorded_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/frozen/predicates.json");
    let recorded = fs::read_to_string(&recorded_path).unwrap_or_else(|e| panic!("the frozen Python's recorded answers {} are missing: {e}", recorded_path.display()));
    let dir_text = s.dir.to_string_lossy().into_owned();
    let recorded = recorded.replace("$SU", &dir_text.to_uppercase()).replace("$S", &dir_text).replace("987000001", &pid.to_string()).replace("987000002", &start.to_string());
    let parsed = json::loads(recorded.as_bytes()).expect("the recorded JSON");
    let Some(Value::List(cases)) = parsed.get("cases") else { panic!("cases") };
    assert!(cases.len() > 250, "the corpus is not trivial: {} cases", cases.len());

    let tmp = TempRoot::new(&tmp_dir).unwrap();
    let root = ArtifactsRoot::beside(&sessions);
    let mut wrong = Vec::new();
    let mut by_op: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for case in cases {
        let op = case.get("op").and_then(Value::as_str).unwrap();
        let Some(Value::List(args)) = case.get("args") else { panic!("args") };
        let want = case.get("expected").unwrap();
        let got = answer(op, args, &tmp, &root, &procs);
        *by_op.entry(op.to_string()).or_default() += 1;
        if &got != want {
            wrong.push(format!("{op} {}: python {:?}, rust {:?}", iris_verdict::numeric::py_repr(&Value::List(args.clone())).unwrap_or_default(), want, got));
        }
    }
    assert!(wrong.is_empty(), "{} disagreement(s):\n{}", wrong.len(), wrong.join("\n"));
    // every family was asked, and the true identity confirmed in both (a corpus of only refusals would agree on a bug)
    for op in ["normpath", "profile", "artifact", "sid", "owner-valid", "recorded-owner", "holder-label", "holder-live", "holder-dead", "session-confirmed", "server-confirmed"] {
        assert!(by_op.get(op).copied().unwrap_or(0) >= 5, "{op} was asked {:?} times", by_op.get(op));
    }
    let confirmed_true = cases.iter().filter(|c| matches!(c.get("op").and_then(Value::as_str), Some("session-confirmed" | "server-confirmed")) && c.get("expected") == Some(&Value::Bool(true))).count();
    assert!(confirmed_true >= 4, "the live stranger confirms in the base records and in the mutations that leave it intact: {confirmed_true}");

    // The ruling: the Rust may be stricter than the Python in the safe direction and never looser. With the profile directories
    // GONE the Python still confirms (it reads the text), and the Rust must not: for every session record, Rust-true implies
    // Python-true, and every record the Python confirms is one the Rust declines.
    for d in profile_dirs {
        fs::remove_dir_all(s.path(d)).unwrap();
    }
    let mut declined = 0;
    for case in cases {
        if case.get("op").and_then(Value::as_str) != Some("session-confirmed") {
            continue;
        }
        let Some(Value::List(args)) = case.get("args") else { panic!("args") };
        let rust = answer("session-confirmed", args, &tmp, &root, &procs) == Value::Bool(true);
        let python = case.get("expected") == Some(&Value::Bool(true));
        assert!(!rust || python, "the Rust confirmed what the Python did not: {args:?}");
        if python && !rust {
            declined += 1;
        }
    }
    assert!(declined >= 4, "the Rust declined {declined} records the Python confirms, all for want of a real profile directory");
}
