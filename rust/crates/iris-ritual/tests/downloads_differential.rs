//! P8-37: the download name rules against the frozen Python's recorded answers. `tests/downloads_port.py` writes the corpus (hostile names, the answers of the FROZEN
//! `downloads.sanitize_name`, `candidates` and `paths.is_chrome_temp_name`) and the Unicode L/N/M table, and `tests/test_downloads_port.py` fails while either is stale.

use iris_ritual::downloads::{candidates, sanitize_name};
use iris_ritual::downloads_fs::is_chrome_temp_name;
use iris_ritual::unicode_lnm::UNICODE_VERSION;
use iris_verdict::Value;

fn corpus() -> Value {
    let bytes = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/downloads_names.json")).unwrap();
    iris_state::json::loads(&bytes).unwrap()
}

fn rows<'a>(c: &'a Value, key: &str) -> &'a [Value] {
    match c.get(key) {
        Some(Value::List(r)) => r,
        other => panic!("{key}: {other:?}"),
    }
}

fn list(v: &Value) -> &[Value] {
    match v {
        Value::List(l) => l,
        other => panic!("not a list: {other:?}"),
    }
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v:?}"))
}

#[test]
fn the_table_is_the_unicode_version_the_frozen_interpreter_reports() {
    assert_eq!(s(corpus().get("unicode_version").unwrap()), UNICODE_VERSION);
}

#[test]
fn every_recorded_hostile_name_is_sanitised_as_the_frozen_python_sanitises_it() {
    let c = corpus();
    let rows = rows(&c, "sanitize");
    assert!(rows.len() > 1000, "{} rows", rows.len());
    let wrong: Vec<String> = rows
        .iter()
        .filter_map(|r| {
            let (raw, want) = (s(&list(r)[0]), s(&list(r)[1]));
            let got = sanitize_name(Some(raw));
            (got != want).then(|| format!("{raw:?}: rust {got:?}, python {want:?}"))
        })
        .collect();
    assert!(wrong.is_empty(), "{} of {} differ:\n{}", wrong.len(), rows.len(), wrong.iter().take(20).cloned().collect::<Vec<_>>().join("\n"));
}

#[test]
fn a_missing_name_is_download_and_no_answer_is_ever_a_path() {
    assert_eq!(sanitize_name(None), "download");
    for r in rows(&corpus(), "sanitize") {
        let got = sanitize_name(Some(s(&list(r)[0])));
        assert!(!got.is_empty() && !got.contains('/') && !got.contains('\\') && !got.contains('\0') && got != "." && got != ".." && got.len() <= 120 + ".download".len() + 5, "{got:?}");
    }
}

#[test]
fn every_recorded_candidate_sequence_is_the_one_the_frozen_python_tries() {
    let c = corpus();
    let rows = rows(&c, "candidates");
    assert!(rows.len() >= 10);
    for r in rows {
        let r = list(r);
        let name = s(&r[0]);
        let got = candidates(name);
        let head: Vec<&str> = list(&r[1]).iter().map(s).collect();
        let tail: Vec<&str> = list(&r[2]).iter().map(s).collect();
        let n = match &r[3] {
            Value::Int(n) => usize::try_from(*n).unwrap(),
            other => panic!("{other:?}"),
        };
        assert_eq!(got.len(), n, "{name:?}: the count");
        assert_eq!(got.iter().take(head.len()).map(String::as_str).collect::<Vec<_>>(), head, "{name:?}: the first");
        assert_eq!(got.iter().rev().take(tail.len()).rev().map(String::as_str).collect::<Vec<_>>(), tail, "{name:?}: the last");
        assert!(got.iter().skip(1).all(|c| !is_chrome_temp_name(c)), "{name:?}: no NUMBERED candidate has the shape of Chrome's temp file (the name itself is yielded as it is: `sanitize_name` already prefixed it)");
    }
}

#[test]
fn every_recorded_temp_name_shape_is_judged_as_the_frozen_python_judges_it() {
    let c = corpus();
    for r in rows(&c, "temp") {
        let (name, want) = (s(&list(r)[0]), list(r)[1] == Value::Bool(true));
        assert_eq!(is_chrome_temp_name(name), want, "{name:?}");
    }
}
