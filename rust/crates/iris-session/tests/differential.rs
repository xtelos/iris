//! The Rust reader, validator and policy against the frozen Python's recorded answers (`tests/session_port.py` writes the file;
//! `tests/test_session_port.py` keeps it fresh against the Python itself).

use iris_session::hostlist;
use iris_session::localprofiles::{self, Invalid};
use iris_session::policy;
use iris_verdict::Value;

fn corpus() -> Value {
    let bytes = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/differential.json")).unwrap();
    iris_state::json::loads(&bytes).unwrap()
}

fn rows<'a>(c: &'a Value, key: &str) -> &'a [Value] {
    match c.get(key) {
        Some(Value::List(r)) => r,
        other => panic!("{key}: {other:?}"),
    }
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v:?}"))
}

fn refusal(out: &[Value]) -> (Option<String>, String) {
    let key = match &out[1] {
        Value::Null => None,
        v => Some(s(v).to_string()),
    };
    (key, s(&out[2]).to_string())
}

#[test]
fn the_json_decoder_fails_with_the_pythons_words_and_positions() {
    let c = corpus();
    let rows = rows(&c, "json");
    assert!(rows.len() > 50);
    let mut wrong = Vec::new();
    for row in rows {
        let text = s(row.get("text").unwrap());
        let Some(Value::List(out)) = row.get("out") else { panic!() };
        let got = match localprofiles::decode(text.as_bytes()) {
            Ok(_) => vec![Value::Str("ok".into())],
            Err(Invalid { key, why }) => vec![Value::Str("refused".into()), key.map_or(Value::Null, Value::Str), Value::Str(why)],
        };
        if &got != out {
            wrong.push(format!("{text:?}: python {out:?}, rust {got:?}"));
        }
    }
    assert!(wrong.is_empty(), "{} of {} differ:\n{}", wrong.len(), rows.len(), wrong.join("\n"));
}

#[test]
fn the_host_validator_gives_the_pythons_answer_in_both_modes() {
    let c = corpus();
    let mut wrong = Vec::new();
    for row in rows(&c, "hosts") {
        let raw = s(row.get("raw").unwrap());
        for (field, internal) in [("out", false), ("internal", true)] {
            let Some(Value::List(want)) = row.get(field) else { panic!() };
            let got = match hostlist::check(&Value::List(vec![Value::Str(raw.to_string())]), internal, Some(hostlist::MAX_ENTRIES)) {
                Ok(h) => vec![Value::Str("ok".into()), Value::List(h.into_iter().map(Value::Str).collect())],
                Err(e) => vec![Value::Str("refused".into()), Value::Str(e.0)],
            };
            if &got != want {
                wrong.push(format!("{raw:?} (internal={internal}): python {want:?}, rust {got:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{} differ:\n{}", wrong.len(), wrong.join("\n"));
    let mut wrong = Vec::new();
    for row in rows(&c, "host_lists") {
        let value = row.get("value").unwrap();
        let Some(Value::List(want)) = row.get("out") else { panic!() };
        let got = match hostlist::check(value, false, Some(hostlist::MAX_ENTRIES)) {
            Ok(h) => vec![Value::Str("ok".into()), Value::List(h.into_iter().map(Value::Str).collect())],
            Err(e) => vec![Value::Str("refused".into()), Value::Str(e.0)],
        };
        if &got != want {
            wrong.push(format!("{value:?}: python {want:?}, rust {got:?}"));
        }
    }
    assert!(wrong.is_empty(), "{} differ:\n{}", wrong.len(), wrong.join("\n"));
}

#[test]
fn the_scheme_policy_describes_itself_as_the_python_does() {
    let c = corpus();
    for row in rows(&c, "schemes") {
        let env = row.get("env").and_then(Value::as_str);
        assert_eq!(&policy::describe(env), row.get("out").unwrap(), "{env:?}");
    }
}

#[test]
fn a_profile_file_is_accepted_or_refused_exactly_as_the_python_does() {
    let c = corpus();
    let rows = rows(&c, "profiles");
    assert!(rows.len() > 120, "{} profile documents", rows.len());
    let mut wrong = Vec::new();
    for row in rows {
        let text = s(row.get("text").unwrap());
        let stem = s(row.get("stem").unwrap());
        let Some(Value::List(want)) = row.get("out") else { panic!() };
        let result = localprofiles::decode(text.as_bytes()).and_then(|doc| localprofiles::parse(&doc, Some(stem)));
        let got = match result {
            Ok(p) => vec![
                Value::Str("ok".into()),
                Value::Str(p.name),
                Value::Int(p.port),
                Value::Str(p.host),
                Value::List(p.allow_hosts.into_iter().map(Value::Str).collect()),
            ],
            Err(Invalid { key, why }) => vec![Value::Str("refused".into()), key.map_or(Value::Null, Value::Str), Value::Str(why)],
        };
        if &got != want {
            let (wk, ww) = if want[0] == Value::Str("refused".into()) { refusal(want) } else { (None, String::new()) };
            wrong.push(format!("{text:?}\n   python {want:?}\n   rust   {got:?}\n   ({wk:?} {ww})"));
        }
    }
    assert!(wrong.is_empty(), "{} of {} differ:\n{}", wrong.len(), rows.len(), wrong.join("\n"));
}

#[test]
fn a_directory_of_profile_files_is_listed_as_the_python_lists_it_names_that_are_not_utf8_and_lone_surrogates_included() {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let c = corpus();
    let cases = rows(&c, "dirs");
    assert!(cases.len() >= 7);
    for (i, case) in cases.iter().enumerate() {
        let dir = std::env::temp_dir().join(format!("iris-sessionport-{}-{i}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let Some(Value::List(files)) = case.get("files") else { panic!() };
        for f in files {
            let Value::List(pair) = f else { panic!() };
            let hex = s(&pair[0]);
            let name: Vec<u8> = (0..hex.len() / 2).map(|k| u8::from_str_radix(&hex[2 * k..2 * k + 2], 16).unwrap()).collect();
            let path = std::path::Path::new(&dir).join(std::ffi::OsStr::from_bytes(&name));
            let mut fh = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path).unwrap();
            std::io::Write::write_all(&mut fh, s(&pair[1]).as_bytes()).unwrap();
        }
        let table = localprofiles::read(dir.to_str().unwrap());
        let mut got = localprofiles::report(&table);
        if let Value::Dict(items) = &mut got {
            items.retain(|(k, _)| k != "dir");
        }
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(&got, case.get("report").unwrap(), "directory case {i}");
    }
}
