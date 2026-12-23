//! The Rust flow document against the frozen Python's recorded answers (`tests/script_port.py` writes the file;
//! `tests/test_script_port.py` keeps it fresh against the Python itself).

use iris_script::pyjson::{self, LoadError};
use iris_script::pyrepr;
use iris_script::screenplay;
use iris_script::unicode::fold;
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

fn unhex(h: &str) -> Vec<u8> {
    (0..h.len() / 2).map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap()).collect()
}

#[test]
fn json_loads_of_bytes_is_the_pythons_value_or_the_pythons_words() {
    let c = corpus();
    let rows = rows(&c, "raw");
    assert!(rows.len() > 50);
    let mut wrong = Vec::new();
    for row in rows {
        let body = unhex(s(row.get("hex").unwrap()));
        let Some(Value::List(plain)) = row.get("plain") else { panic!() };
        let got: Vec<String> = match pyjson::loads(&body) {
            Ok(v) => vec!["ok".to_string(), pyrepr::repr(&v).unwrap_or_default()],
            Err(LoadError::Recursion) => vec!["recursion".to_string()],
            Err(LoadError::Message(m)) => vec!["message".to_string(), m],
        };
        let want: Vec<String> = match plain[0].as_str().unwrap() {
            "ok" => vec!["ok".to_string(), s(&plain[1]).to_string()],
            "recursion" => vec!["recursion".to_string()],
            _ => vec!["message".to_string(), s(&plain[2]).to_string()],
        };
        if got != want {
            wrong.push(format!("{}: python {want:?}, rust {got:?}", s(row.get("hex").unwrap()).chars().take(40).collect::<String>()));
        }
    }
    assert!(wrong.is_empty(), "{} of {} differ:\n{}", wrong.len(), rows.len(), wrong.join("\n"));
}

#[test]
fn a_flow_on_disk_is_refused_with_the_pythons_sentence() {
    let c = corpus();
    let dir = std::env::temp_dir().join(format!("iris-script-load-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("f.json");
    let path_s = path.to_string_lossy().to_string();
    let mut wrong = Vec::new();
    for row in rows(&c, "raw") {
        std::fs::write(&path, unhex(s(row.get("hex").unwrap()))).unwrap();
        let Some(Value::List(load)) = row.get("load") else { panic!() };
        let got: Vec<String> = match iris_script::flow::load(&path_s) {
            Ok(v) => vec!["ok".to_string(), pyrepr::repr(&v).unwrap_or_default()],
            Err(m) => vec!["refused".to_string(), m.replace(&path_s, "<PATH>")],
        };
        let want: Vec<String> = vec![s(&load[0]).to_string(), s(&load[1]).to_string()];
        if got != want {
            wrong.push(format!("{}: python {want:?}, rust {got:?}", s(row.get("hex").unwrap()).chars().take(40).collect::<String>()));
        }
    }
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(wrong.is_empty(), "{} differ:\n{}", wrong.len(), wrong.join("\n"));
}

#[test]
fn the_validator_and_the_pacing_table_give_the_pythons_answer() {
    let c = corpus();
    let rows = rows(&c, "docs");
    assert!(rows.len() > 100);
    let mut wrong = Vec::new();
    for row in rows {
        let doc = row.get("doc").unwrap();
        let out = row.get("out").unwrap();
        let v = screenplay::validate(doc);
        let want = out.get("validate").unwrap();
        let got = v.to_value();
        // the Python's dict and ours are compared by value and key order
        if pyrepr::dumps_indent2(&got) != pyrepr::dumps_indent2(want) {
            if let (Some(Value::List(a)), Some(Value::List(b))) = (got.get("problems"), want.get("problems")) {
                for (i, (x, y)) in a.iter().zip(b).enumerate() {
                    if x != y {
                        wrong.push(format!("first differing problem #{i}:\n  python {}\n  rust   {}", pyrepr::repr_or_big(y), pyrepr::repr_or_big(x)));
                        break;
                    }
                }
                if a.len() != b.len() {
                    wrong.push(format!("problem counts: python {}, rust {}", b.len(), a.len()));
                }
            }
            wrong.push(format!("validate {}:\n  python {}\n  rust   {}", pyrepr::repr_or_big(doc).chars().take(200).collect::<String>(), pyrepr::repr_or_big(want), pyrepr::repr_or_big(&got)));
        }
        if matches!(doc.get("steps"), Some(Value::List(_)) | None) {
            let pace = Value::List(screenplay::pacing(doc));
            let want_pace = out.get("pacing").unwrap();
            if &pace != want_pace {
                wrong.push(format!("pacing {}:\n  python {}\n  rust   {}", pyrepr::repr_or_big(doc).chars().take(200).collect::<String>(), pyrepr::repr_or_big(want_pace), pyrepr::repr_or_big(&pace)));
            }
        }
        let fp = iris_script::flow::format_problem(doc);
        let want_fp = out.get("format_problem").unwrap();
        if fp.map_or(Value::Null, Value::Str) != *want_fp {
            wrong.push(format!("format_problem {}", pyrepr::repr_or_big(doc).chars().take(200).collect::<String>()));
        }
    }
    assert!(wrong.is_empty(), "{} of {} differ:\n{}", wrong.len(), rows.len(), wrong.join("\n"));
}

#[test]
fn fold_is_the_pythons_nfkc_casefold_and_whitespace_collapse() {
    let c = corpus();
    let mut wrong = Vec::new();
    for row in rows(&c, "fold") {
        let name = s(row.get("name").unwrap());
        for (field, strip) in [("fold", true), ("fold_nostrip", false)] {
            let got = fold(name, strip);
            let want = s(row.get(field).unwrap());
            if got != want {
                wrong.push(format!("{name:?} {field}: python {want:?}, rust {got:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{} differ:\n{}", wrong.len(), wrong.join("\n"));
}
