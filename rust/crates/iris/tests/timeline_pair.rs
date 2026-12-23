//! P8-45 stage 1: `iris timeline validate` (SPEC C-26) side by side with the frozen `python3 -m iris.timeline_schema`, LIVE, over the corpus the differential in `iris-ritual` replays
//! from a recording (`tests/data/timeline-differential.json`): every file the suite's tests and goldens hold, the planted bad ones and the hand-made bytes in ONE run of each
//! (both take many paths and print one block per file), then every argument shape of `main` one run at a time. The two must print the same bytes and exit the same code. The
//! usage line's program name is the one sentence allowed to differ and is swapped before the comparison.
//!
//! No browser is involved. The frozen module's answers are RECORDED (`tests/data/frozen/timeline_pair.json`, one run of the frozen tree at the cutover, the `iris/` tree `c1b1bc7e`, not `f22224b` (`frozen_said::PROVENANCE`), read through `frozen_said`): none runs here.
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use iris_script::pyjson;
use iris_verdict::Value;

mod frozen_said;

const CORPUS: &[u8] = include_bytes!("../../iris-ritual/tests/data/timeline-differential.json");

fn rust(cwd: &Path, args: &[String]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_iris")).current_dir(cwd).arg("timeline").arg("validate").args(args).output().expect("the front did not start")
}

/// What the frozen `python3 -m iris.timeline_schema` printed to this request in its own scratch directory (RECORDED at the cutover, `tests/data/frozen/timeline_pair.json`, the `iris/` tree `c1b1bc7e`, not `f22224b` (`frozen_said::PROVENANCE`); the directory is `$DIR`).
fn python(cwd: &Path, _args: &[String]) -> Output {
    frozen_said::output_of(&frozen_said::said("timeline_pair", &[("$DIR", cwd.to_str().unwrap())]))
}

fn cases() -> Vec<Value> {
    match pyjson::loads(CORPUS).expect("the corpus parses").get("cases") {
        Some(Value::List(l)) => l.clone(),
        other => panic!("{other:?}"),
    }
}

fn s<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str)
}

fn same(label: &str, py: &Output, rs: &Output) {
    let swap = |b: &[u8]| String::from_utf8_lossy(b).replace("usage: python3 -m iris.timeline_schema", "usage: iris timeline validate");
    assert_eq!(py.status.code(), rs.status.code(), "{label}: exit code");
    assert_eq!(swap(&py.stdout), String::from_utf8_lossy(&rs.stdout), "{label}: stdout");
    assert_eq!(swap(&py.stderr), String::from_utf8_lossy(&rs.stderr), "{label}: stderr");
}

fn b64(s: &str) -> Vec<u8> {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let (mut out, mut acc, mut bits) = (Vec::new(), 0u32, 0);
    for c in s.bytes().filter(|c| *c != b'=') {
        acc = (acc << 6) | A.iter().position(|a| *a == c).expect("base64") as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("iris-timeline-pair-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}


#[test]
fn a_word_after_timeline_that_is_not_validate_is_a_usage_error_and_touches_nothing() {
    let dir = scratch("verbs");
    for words in [vec!["timeline"], vec!["timeline", "check", "x.json"], vec!["timeline", "VALIDATE", "x.json"]] {
        let out = Command::new(env!("CARGO_BIN_EXE_iris")).current_dir(&dir).args(&words).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{words:?}");
        assert!(out.stdout.is_empty(), "{words:?}");
        assert_eq!(String::from_utf8_lossy(&out.stderr), "usage: iris timeline validate [--film <take.mp4>] <sidecar.json>...\n", "{words:?}");
    }
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0, "nothing was written");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn every_file_of_the_corpus_is_judged_as_the_frozen_module_judged_it_by_iris_timeline_validate() {
    let _every = frozen_said::every("timeline_pair");
    let dir = scratch("files");
    let mut names = Vec::new();
    for (i, case) in cases().iter().enumerate() {
        if case.get("args") != Some(&Value::List(vec![Value::Str("@FILE@".to_string())])) {
            continue;
        }
        let bytes = match (s(case, "text"), s(case, "b64")) {
            (Some(t), _) => t.as_bytes().to_vec(),
            (None, Some(b)) => b64(b),
            _ => panic!("a case with no body"),
        };
        let name = format!("case-{i:04}.json");
        std::fs::write(dir.join(&name), bytes).unwrap();
        names.push(name);
    }
    assert!(names.len() > 250, "{} files", names.len());
    let (py, rs) = (python(&dir, &names), rust(&dir, &names));
    same("the whole corpus", &py, &rs);
    let accepted = String::from_utf8_lossy(&rs.stdout).matches(": the timeline holds the schema\n").count();
    let rejected = String::from_utf8_lossy(&rs.stdout).matches(" problem(s)\n").count();
    assert!(accepted >= 5 && rejected >= 200, "the corpus has both kinds: {accepted} accepted, {rejected} rejected");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn every_argument_shape_is_answered_as_the_frozen_module_answered_it_one_run_at_a_time() {
    let _every = frozen_said::every("timeline_pair");
    let dir = scratch("args");
    let places = [
        ("@FILE@", dir.join("arg.json")),
        ("@FILM@", dir.join("arg.mp4")),
        ("@NOFILM@", dir.join("no-film.mp4")),
        ("@NOFILE@", dir.join("nothing-here.json")),
        ("@DIR@", dir.join("a-directory")),
    ];
    std::fs::create_dir_all(&places[4].1).unwrap();
    let mut shapes = 0;
    for case in cases() {
        if case.get("args") == Some(&Value::List(vec![Value::Str("@FILE@".to_string())])) {
            continue;
        }
        let id = s(&case, "id").unwrap().to_string();
        match s(&case, "text") {
            Some(t) => std::fs::write(&places[0].1, t).unwrap(),
            None => {
                let _ = std::fs::remove_file(&places[0].1);
            }
        }
        match s(&case, "film_b64") {
            Some(b) => std::fs::write(&places[1].1, b64(b)).unwrap(),
            None => {
                let _ = std::fs::remove_file(&places[1].1);
            }
        }
        let args: Vec<String> = match case.get("args") {
            Some(Value::List(l)) => l
                .iter()
                .map(|a| {
                    let mut t = a.as_str().unwrap().to_string();
                    for (token, path) in &places {
                        t = t.replace(token, path.to_str().unwrap());
                    }
                    t
                })
                .collect(),
            other => panic!("{other:?}"),
        };
        same(&id, &python(&dir, &args), &rust(&dir, &args));
        shapes += 1;
    }
    assert!(shapes >= 15, "{shapes} argument shapes");
    let _ = std::fs::remove_dir_all(dir);
}

