//! P8-39: `credentials.json` loading and the browser-free half of `signin` through the Rust port and through the frozen Python, answer for answer.
//!
//! The frozen side is `tests/credentials_differential_worker.py`, which imports `iris.credentials` and `iris.signin` and answers every call of every scenario. Both sides read the SAME
//! files under one temporary directory, so the sentences that name a path are equal as written.
//!
//! **Q-8 (OPEN, not answered here):** `credentials.json` honours a RELATIVE `XDG_CONFIG_HOME` where flows, profiles and sandboxes ignore one. The scenario `q8` below pins what the
//! frozen Python does (the relative value is read against the working directory) and the Rust port reproduces it; whether to keep that is the owner's call.
//!
//! No Python runs here: the frozen side is a recording of it (`tests/data/frozen/credentials_differential.json`), and a recording that is missing FAILS the test.

use std::collections::HashMap;

use iris_script::credentials::{self, Failure, Secret};
use iris_script::signin;
use iris_state::dirs::Platform;
use iris_verdict::Value;

const SCENARIOS: &str = r##"[
 {"id": "no file at all", "env": {"HOME": "$TMP/home"}, "cwd": "$TMP", "calls": [
   {"fn": "config_path"}, {"fn": "resolve", "key": "app-dev"}, {"fn": "known"}, {"fn": "passwords"}]},
 {"id": "two keys, a lookup, a typo and the names iris knows", "env": {"HOME": "$TMP/home"}, "cwd": "$TMP",
  "files": {"home/.config/iris/credentials.json": "{\"app-dev\": {\"user\": \"ann\", \"password\": \"ab\\\\cdefg\"}, \"other\": {\"user\": \"bo\", \"password\": \"p&ss\\\"w<rd>\"}, \"bad\": {\"user\": \"x\"}}"},
  "calls": [{"fn": "config_path"}, {"fn": "resolve", "key": "app-dev"}, {"fn": "resolve", "key": "app_dev"}, {"fn": "resolve", "key": "bad"},
            {"fn": "resolve", "key": "it's \"odd\" \u00e9\u202e"}, {"fn": "known"}, {"fn": "passwords"}]},
 {"id": "an entry that is not a credential is a refusal that names the key and never a value", "env": {"HOME": "$TMP/home"}, "cwd": "$TMP",
  "files": {"home/.config/iris/credentials.json": "{\"str\": \"ann:s3cret\", \"blank\": {\"user\": \"\", \"password\": \"p\"}, \"num\": {\"user\": \"u\", \"password\": 12345}, \"empty\": {}, \"nul\": null, \"zero\": 0, \"list\": [1], \"false\": false, \"good\": {\"user\": \"u\", \"password\": \"pw\"}}"},
  "calls": [{"fn": "resolve", "key": "str"}, {"fn": "resolve", "key": "blank"}, {"fn": "resolve", "key": "num"}, {"fn": "resolve", "key": "empty"}, {"fn": "resolve", "key": "nul"},
            {"fn": "resolve", "key": "zero"}, {"fn": "resolve", "key": "list"}, {"fn": "resolve", "key": "false"}, {"fn": "resolve", "key": "good"}, {"fn": "known"}, {"fn": "passwords"}]},
 {"id": "a file that is not JSON raises and never falls back", "env": {"HOME": "$TMP/home"}, "cwd": "$TMP",
  "files": {"home/.config/iris/credentials.json": "{\"a\": "}, "calls": [{"fn": "resolve", "key": "a"}, {"fn": "known"}, {"fn": "passwords"}]},
 {"id": "a document that is not an object", "env": {"HOME": "$TMP/home"}, "cwd": "$TMP",
  "files": {"home/.config/iris/credentials.json": "[1, 2]"}, "calls": [{"fn": "resolve", "key": "a"}, {"fn": "known"}, {"fn": "passwords"}]},
 {"id": "bytes that are not UTF-8 are a ValueError", "env": {"HOME": "$TMP/home"}, "cwd": "$TMP",
  "files_hex": {"home/.config/iris/credentials.json": "7b22a1ff7d"}, "calls": [{"fn": "resolve", "key": "a"}, {"fn": "passwords"}]},
 {"id": "a byte order mark is refused", "env": {"HOME": "$TMP/home"}, "cwd": "$TMP",
  "files_hex": {"home/.config/iris/credentials.json": "efbbbf7b7d"}, "calls": [{"fn": "resolve", "key": "a"}]},
 {"id": "the path is a directory", "env": {"HOME": "$TMP/home"}, "cwd": "$TMP",
  "dirs": ["home/.config/iris/credentials.json"], "calls": [{"fn": "resolve", "key": "a"}, {"fn": "passwords"}]},
 {"id": "a key written twice keeps its first place and its last value", "env": {"HOME": "$TMP/home"}, "cwd": "$TMP",
  "files": {"home/.config/iris/credentials.json": "{\"k\": {\"user\": \"first\", \"password\": \"one\"}, \"z\": {\"user\": \"z\", \"password\": \"zz\"}, \"k\": {\"user\": \"second\", \"password\": \"two\"}}"},
 "calls": [{"fn": "resolve", "key": "k"}, {"fn": "resolve", "key": "q"}, {"fn": "known"}, {"fn": "passwords"}]},
 {"id": "an absolute XDG_CONFIG_HOME wins over HOME", "env": {"HOME": "$TMP/home", "XDG_CONFIG_HOME": "$TMP/xdg/"}, "cwd": "$TMP",
  "files": {"xdg/iris/credentials.json": "{\"k\": {\"user\": \"x\", \"password\": \"from-xdg\"}}", "home/.config/iris/credentials.json": "{\"k\": {\"user\": \"h\", \"password\": \"from-home\"}}"},
  "calls": [{"fn": "config_path"}, {"fn": "resolve", "key": "k"}]},
 {"id": "q8: a RELATIVE XDG_CONFIG_HOME is honoured, against the working directory", "env": {"HOME": "$TMP/home", "XDG_CONFIG_HOME": "rel/cfg"}, "cwd": "$TMP/work",
  "files": {"work/rel/cfg/iris/credentials.json": "{\"k\": {\"user\": \"rel\", \"password\": \"from-relative-xdg\"}}", "home/.config/iris/credentials.json": "{\"k\": {\"user\": \"h\", \"password\": \"from-home\"}}"},
  "calls": [{"fn": "config_path"}, {"fn": "resolve", "key": "k"}, {"fn": "passwords"}]},
 {"id": "q8: an EMPTY XDG_CONFIG_HOME counts as unset, and a trailing slash on HOME is dropped", "env": {"HOME": "$TMP/home/", "XDG_CONFIG_HOME": ""}, "cwd": "$TMP",
  "files": {"home/.config/iris/credentials.json": "{\"k\": {\"user\": \"h\", \"password\": \"from-home\"}}"},
  "calls": [{"fn": "config_path"}, {"fn": "resolve", "key": "k"}]},
 {"id": "the scrubs, over two configured passwords", "env": {"HOME": "$TMP/home"}, "cwd": "$TMP",
  "files": {"home/.config/iris/credentials.json": "{\"a\": {\"user\": \"ann\", \"password\": \"ab\\\\cdefg\"}, \"b\": {\"user\": \"bo\", \"password\": \"p&ss\\\"w<rd>\"}, \"c\": {\"user\": \"cy\", \"password\": \"ab\"}}"},
  "calls": [
   {"fn": "scrub_known", "text": "KeyError('ab\\\\\\\\cdefg') and p&amp;ss&quot;w&lt;rd&gt; and ab and about", "prefixes": false},
   {"fn": "scrub_known", "text": "the field showed ab\\\\cd and p&s and passed", "prefixes": true},
   {"fn": "describe_exception", "text": "boom ab\\\\cdefg\nsecond line \u202e"},
   {"fn": "redact", "text": "typed ab\\\\cdefg, saw ab\\\\c and %61b%5ccdefg", "password": "ab\\\\cdefg"},
   {"fn": "redact", "text": "nothing here", "password": ""},
   {"fn": "scrub_whole", "obj": {"a": ["x ab\\\\cdefg y", 3, null], "ab\\\\cdefg": {"name": "ab\\\\cdefg", "name_digest": "d", "name_chars": 7}}, "secrets": ["ab\\\\cdefg"]},
   {"fn": "scrub_whole", "obj": "nothing", "secrets": []},
   {"fn": "scrub_result", "obj": {"reason": "hunter2-long typed", "login": {"reason": "showed hun", "state": "failed"}, "other": "showed hun"}, "secrets": ["hunter2-long"]},
   {"fn": "scrub_result", "obj": {"login": {"url": "http://x/?p=hunter2%2Dlong"}}, "secrets": ["hunter2-long", "short"]},
   {"fn": "substitute", "doc": {"format": 3, "steps": [{"kind": "act", "value": "{{user}}/{{pass}}"}, {"kind": "check", "expected": "hi {{user}} {{pass}}"}, {"kind": "pause", "seconds": 1}, {"kind": "act", "value": 5}]}, "user": "{{pass}}", "password": "PW"}]}
]"##;

fn hex(h: &str) -> Vec<u8> {
    (0..h.len() / 2).map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap()).collect()
}

fn text(v: Option<&Value>) -> String {
    v.and_then(Value::as_str).unwrap_or_default().to_string()
}

fn list(v: Option<&Value>) -> Vec<Value> {
    match v {
        Some(Value::List(l)) => l.clone(),
        _ => Vec::new(),
    }
}

fn strings(v: Option<&Value>) -> Vec<String> {
    list(v).iter().map(|s| text(Some(s))).collect()
}

fn ok(v: Value) -> Value {
    Value::List(vec![Value::Str("ok".into()), v])
}

fn failed(f: &Failure) -> Value {
    match f {
        Failure::Missing { .. } => Value::List(vec![Value::Str("missing".into()), Value::Str(f.str_of())]),
        Failure::Malformed { .. } => Value::List(vec![Value::Str("malformed".into()), Value::Str(f.str_of())]),
        Failure::Unreadable { class, .. } => Value::List(vec![Value::Str("raised".into()), Value::Str((*class).into()), Value::Str(f.str_of())]),
    }
}

fn strs(items: &[String]) -> Value {
    Value::List(items.iter().map(|s| Value::Str(s.clone())).collect())
}

fn run_call(call: &Value, env: &HashMap<String, String>) -> Value {
    let key = |k: &str| text(call.get(k));
    match text(call.get("fn")).as_str() {
        "config_path" => ok(Value::Str(credentials::config_path(Platform::Linux, env).unwrap())),
        "resolve" => match credentials::resolve(Platform::Linux, env, &key("key")) {
            Ok(c) => ok(Value::List(vec![Value::Str(c.user.clone()), Value::Str(c.password.expose().to_string())])),
            Err(f) => failed(&f),
        },
        "known" => match credentials::known(Platform::Linux, env) {
            Ok(names) => ok(strs(&names)),
            Err(f) => failed(&f),
        },
        "passwords" => ok(Value::List(credentials::passwords(Platform::Linux, env).iter().map(|s| Value::Str(s.expose().to_string())).collect())),
        "scrub_known" => {
            let held = credentials::passwords(Platform::Linux, env);
            ok(Value::Str(signin::scrub_known(&key("text"), call.get("prefixes") == Some(&Value::Bool(true)), &held)))
        }
        "describe_exception" => {
            let held = credentials::passwords(Platform::Linux, env);
            ok(Value::Str(signin::describe_exception("ValueError", &key("text"), &held)))
        }
        "redact" => ok(Value::Str(signin::redact(&key("text"), &Secret::new(key("password"))))),
        "scrub_whole" => {
            let secrets = strings(call.get("secrets"));
            let held: Vec<&str> = secrets.iter().map(String::as_str).collect();
            ok(signin::scrub_whole(call.get("obj").unwrap(), &held))
        }
        "scrub_result" => {
            let secrets = strings(call.get("secrets"));
            let held: Vec<&str> = secrets.iter().map(String::as_str).collect();
            ok(signin::scrub_result(call.get("obj").unwrap(), &held, "login"))
        }
        "substitute" => {
            let doc = call.get("doc").unwrap();
            let out = signin::substitute(doc, &key("user"), &Secret::new(key("password")));
            ok(Value::List(vec![out, Value::Bool(true)]))
        }
        other => panic!("{other}"),
    }
}

#[test]
fn credentials_loading_and_the_sign_in_scrubs_answer_as_the_frozen_python_answers() {
    let dir = std::env::temp_dir().join(format!("iris-cred-diff-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("work")).unwrap();
    let tmp = dir.to_str().unwrap().to_string();
    let expand = |s: &str| s.replace("$TMP", &tmp);
    let scenarios = match iris_state::json::loads(expand(SCENARIOS).as_bytes()).expect("scenarios") {
        Value::List(l) => l,
        other => panic!("{other:?}"),
    };
    // the files of every scenario are written under one tree (each scenario's own `home` is the same directory, so a scenario that does not write
    // a file must not inherit another's: they are removed before the next is made)
    let mut expanded = Vec::new();
    for s in &scenarios {
        let mut s = s.clone();
        if let Value::Dict(items) = &mut s {
            for (k, v) in items.iter_mut() {
                if k == "env" || k == "cwd" {
                    *v = iris_state::json::loads(expand(&iris_script::pyrepr::dumps_indent2(v)).as_bytes()).unwrap();
                }
            }
        }
        expanded.push(s);
    }
    // the worker answers all scenarios in one process, so each scenario's files must exist while ITS calls run: the worker is run once per scenario
    let mut theirs: Vec<Value> = Vec::new();
    let mut ours: Vec<Value> = Vec::new();
    // what the frozen Python's `credentials` and `signin` answered for each scenario, in this order (recorded from the frozen tree: `tests/data/frozen/credentials_differential.json`, `$TMP` this run's
    // directory); no Python runs here, and a recording that is missing or the wrong length FAILS
    let recorded_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/frozen/credentials_differential.json");
    let recorded_text = std::fs::read_to_string(&recorded_path).unwrap_or_else(|e| panic!("the frozen Python's recorded answers {} are missing: {e}", recorded_path.display())).replace("$TMP", &tmp);
    let recorded = match iris_state::json::loads(recorded_text.as_bytes()).expect("the recorded answers parse") {
        Value::List(l) => l,
        other => panic!("{other:?}"),
    };
    assert_eq!(recorded.len(), expanded.len(), "one recorded answer per scenario");
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let mut compared = 0;
    for (n, s) in expanded.iter().enumerate() {
        let home_tree = dir.join("home");
        let _ = std::fs::remove_dir_all(&home_tree);
        let _ = std::fs::remove_dir_all(dir.join("xdg"));
        let _ = std::fs::remove_dir_all(dir.join("work"));
        std::fs::create_dir_all(dir.join("work")).unwrap();
        for d in list(s.get("dirs")) {
            std::fs::create_dir_all(dir.join(text(Some(&d)))).unwrap();
        }
        if let Some(Value::Dict(files)) = s.get("files") {
            for (rel, body) in files {
                let p = dir.join(rel);
                std::fs::create_dir_all(p.parent().unwrap()).unwrap();
                std::fs::write(p, text(Some(body))).unwrap();
            }
        }
        if let Some(Value::Dict(files)) = s.get("files_hex") {
            for (rel, body) in files {
                let p = dir.join(rel);
                std::fs::create_dir_all(p.parent().unwrap()).unwrap();
                std::fs::write(p, hex(&text(Some(body)))).unwrap();
            }
        }
        let answered = recorded[n].clone();
        assert_eq!(answered.get("id"), s.get("id"), "the recorded answer is for this scenario");
        // the Rust side, in the same environment and working directory
        let env: HashMap<String, String> = match s.get("env") {
            Some(Value::Dict(items)) => items.iter().map(|(k, v)| (k.clone(), text(Some(v)))).collect(),
            _ => HashMap::new(),
        };
        std::env::set_current_dir(text(s.get("cwd"))).unwrap();
        let rows: Vec<Value> = list(s.get("calls")).iter().map(|c| run_call(c, &env)).collect();
        let their_rows = list(answered.get("rows"));
        let id = text(s.get("id"));
        assert_eq!(rows.len(), their_rows.len(), "{id}");
        for (i, (mine, theirs_row)) in rows.iter().zip(&their_rows).enumerate() {
            assert_eq!(mine, theirs_row, "scenario {id:?}, call {i} ({})", text(list(s.get("calls"))[i].get("fn")));
            compared += 1;
        }
        theirs.push(answered);
        ours.push(Value::List(rows));
    }
    std::env::set_current_dir(&root).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    eprintln!("credentials differential: {compared} calls over {} scenarios equal to the frozen Python", expanded.len());
    assert!(compared >= 50, "{compared}");
}
