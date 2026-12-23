//! P8-45 stage 1: `iris_ritual::timeline_schema` against the frozen `python3 -m iris.timeline_schema`, over a corpus (`tests/data/timeline-differential.json`, rendered by
//! `tests/timeline_port.py` from the frozen module, and held fresh by `tests/test_timeline_port.py`).
//!
//! Each case is a file (a sidecar the suite's tests or goldens hold, a planted bad one, or hand-made bytes) or an argument shape of `main` (`--film`, no argument, a missing
//! path), with the frozen module's stdout and exit code recorded for it. The Rust `main` must print the same bytes and exit the same code. The one sentence allowed to differ
//! is the usage line's program name (`iris timeline validate`), which is asserted on its own below.
//!
//! The corpus reaches every rejection site of the frozen module (its `sites` table lists each with the cases that reach it, and the Python test fails on a site that none does),
//! so a mutant of one rejection in the Rust fails the case that plants it: see the sweep in `docs/gotchas/recorder-film.md`.

use std::path::{Path, PathBuf};

use iris_ritual::timeline_schema;
use iris_script::pyjson;
use iris_verdict::Value;

fn corpus() -> Value {
    pyjson::loads(include_bytes!("data/timeline-differential.json")).expect("the corpus parses")
}

fn list<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    match v.get(key) {
        Some(Value::List(l)) => l,
        other => panic!("{key}: {other:?}"),
    }
}

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or_else(|| panic!("{key} missing"))
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("iris-timeline-differential-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The bytes of a case's file: its `text`, or its `b64`.
fn body(case: &Value) -> Option<Vec<u8>> {
    if let Some(t) = case.get("text").and_then(Value::as_str) {
        return Some(t.as_bytes().to_vec());
    }
    case.get("b64").and_then(Value::as_str).map(|b| base64(b))
}

fn base64(s: &str) -> Vec<u8> {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0;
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

struct Places {
    file: PathBuf,
    film: PathBuf,
    no_film: PathBuf,
    no_file: PathBuf,
    dir: PathBuf,
}

impl Places {
    fn new(root: &Path) -> Places {
        let dir = root.join("a-directory");
        std::fs::create_dir_all(&dir).unwrap();
        Places { file: root.join("arg.json"), film: root.join("arg.mp4"), no_film: root.join("no-film.mp4"), no_file: root.join("nothing-here.json"), dir }
    }

    fn swap(&self, s: &str) -> String {
        s.replace("@FILE@", self.file.to_str().unwrap())
            .replace("@FILM@", self.film.to_str().unwrap())
            .replace("@NOFILM@", self.no_film.to_str().unwrap())
            .replace("@NOFILE@", self.no_file.to_str().unwrap())
            .replace("@DIR@", self.dir.to_str().unwrap())
    }
}

#[test]
fn every_case_prints_what_the_frozen_module_printed() {
    let c = corpus();
    let cases = list(&c, "cases");
    assert!(cases.len() > 300, "the corpus is not trivially small: {}", cases.len());
    let root = scratch("cases");
    let places = Places::new(&root);
    let mut accepted = 0;
    let mut failures: Vec<String> = Vec::new();
    for case in cases {
        let id = text(case, "id");
        let args: Vec<String> = list(case, "args").iter().map(|a| places.swap(a.as_str().unwrap())).collect();
        if let Some(b) = body(case) {
            std::fs::write(&places.file, b).unwrap();
        } else {
            let _ = std::fs::remove_file(&places.file);
        }
        match case.get("film_b64").and_then(Value::as_str) {
            Some(b) => std::fs::write(&places.film, base64(b)).unwrap(),
            None => {
                let _ = std::fs::remove_file(&places.film);
            }
        }
        let out = timeline_schema::main(&args);
        let (want_out, want_err) = (places.swap(text(case, "stdout")), places.swap(text(case, "stderr")));
        let want_code = match case.get("code") {
            Some(Value::Int(n)) => *n as i32,
            other => panic!("{other:?}"),
        };
        // the usage line names the program: the one allowed difference, so it is compared with the name swapped
        let want_err = want_err.replace("usage: python3 -m iris.timeline_schema", "usage: iris timeline validate");
        if out.stdout != want_out || out.stderr != want_err || out.code != want_code {
            failures.push(format!("{id}: code {} (want {want_code})\n--- got\n{}{}--- want\n{want_out}{want_err}", out.code, out.stdout, out.stderr));
        }
        if want_code == 0 {
            accepted += 1;
        }
    }
    assert!(failures.is_empty(), "{} of {} cases differ; the first:\n{}", failures.len(), cases.len(), failures.iter().take(3).cloned().collect::<Vec<_>>().join("\n"));
    assert!(accepted >= 5, "the corpus holds files the frozen validator accepts: {accepted}");
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn the_site_table_names_a_case_for_every_rejection_site() {
    let c = corpus();
    let sites = list(&c, "sites");
    assert!(sites.len() > 190, "{} sites", sites.len());
    let ids: std::collections::HashSet<&str> = list(&c, "cases").iter().map(|x| text(x, "id")).collect();
    for s in sites {
        let cases = list(s, "cases");
        assert!(!cases.is_empty(), "no case reaches line {:?}: {}", s.get("line"), text(s, "text"));
        for id in cases {
            assert!(ids.contains(id.as_str().unwrap()), "the site table names {id:?}, which is not a case");
        }
    }
}

#[test]
fn the_usage_line_is_the_one_allowed_difference_and_names_this_program() {
    let out = timeline_schema::main(&[]);
    assert_eq!(out.code, 2);
    assert_eq!(out.stdout, "");
    assert_eq!(out.stderr, "usage: iris timeline validate [--film <take.mp4>] <sidecar.json>...\n");
}

#[test]
fn a_problem_line_past_300_characters_is_cut_to_300_and_three_dots() {
    let dir = scratch("long");
    let path = dir.join("long.json");
    std::fs::write(&path, format!("{{\"timeline\": {{\"version\": \"{}\"}}}}", "v".repeat(400))).unwrap();
    let out = timeline_schema::main(&[path.to_str().unwrap().to_string()]);
    let line = out.stdout.lines().find(|l| l.starts_with("  version is")).expect("the version problem");
    assert_eq!(line.chars().count(), 2 + 300 + 3, "{line}");
    assert!(line.ends_with("..."));
    let _ = std::fs::remove_dir_all(dir);
}
