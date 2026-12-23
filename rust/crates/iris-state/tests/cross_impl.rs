//! Rust and the frozen Python on ONE registry file, in both directions (C-5, P8-17 acceptance 1).
//!
//! The pick: a Rust test drives the frozen Python (`tests/py/registry_peer.py`, which calls the real `iris.registry`), and not a
//! Python test driving a Rust binary. The Rust leg of `bin/gate` builds this crate with the pinned toolchain, `--locked`, and
//! proves from what ran that the compiler is the pin; a Python test would have to run cargo itself, outside that proof, and the
//! gate's Python legs run on private state with no cargo environment. Python 3 is on PATH wherever `bin/gate` runs (it is the gate's
//! own interpreter), and a missing one FAILS these tests, never skips them.
//!
//! What is compared is never the Rust against itself: a Python-written file is read by Rust and the Rust answer is judged as
//! `repr()` against the Python's own `repr()` of the same records; a Rust-written file is read by the frozen `Store` and the
//! Python judges it against the corpus it owns. The writer's FORMAT is compared byte for byte against `json.dump(indent=2)`.

mod common;

use std::fs;
use std::path::Path;

use common::{peer, Scratch};
use iris_state::identity::{LinuxProc, Procs};
use iris_state::registry::{Fallback, Kind, Registry, Store};
use iris_state::json;
use iris_verdict::numeric::py_repr;
use iris_verdict::Value;

/// Every record confirms, whatever it says: this is about what a file MEANS, not about which processes are alive.
struct Any(&'static str);

impl Kind for Any {
    fn name(&self) -> &'static str {
        self.0
    }

    fn confirm(&self, _record: &Value) -> bool {
        true
    }
}

fn boot() -> String {
    LinuxProc::default().boot_id().expect("a Linux box has a boot id")
}

fn records_repr(v: &iris_state::registry::View) -> String {
    py_repr(&Value::Dict(v.registry.records().to_vec())).unwrap_or_default()
}

#[test]
fn python_writes_and_rust_reads_every_record_equal_for_sessions_and_servers() {
    for kind in ["sessions", "servers"] {
        let s = Scratch::new(&format!("py2rs-{kind}"));
        let path = s.text(&format!("{kind}.json"));
        let wrote = peer(&s.dir, &["write", kind, &path]);
        assert!(wrote.contains("\"persisted\": true"), "{wrote}");
        let want = peer(&s.dir, &["corpus-repr", kind]);
        let (k, pr) = (Any(if kind == "sessions" { "sessions" } else { "servers" }), LinuxProc::default());
        let view = Store::new(&path, &k, &pr).read();
        assert!(view.persisted && view.fallback.is_none(), "{kind}");
        assert_eq!(view.registry.version, Value::Int(1), "the frozen Python stamps version 1 on a first write");
        assert_eq!(records_repr(&view), want.trim(), "{kind}: every record, in order, with every value");
    }
}

#[test]
fn rust_writes_and_python_reads_every_record_equal_for_sessions_and_servers() {
    for kind in ["sessions", "servers"] {
        let s = Scratch::new(&format!("rs2py-{kind}"));
        // the corpus comes from a file the PYTHON wrote; the Rust re-writes it and the frozen reader judges it against its own copy
        let from_py = s.text("from-python.json");
        peer(&s.dir, &["write", kind, &from_py]);
        let (k, pr) = (Any(if kind == "sessions" { "sessions" } else { "servers" }), LinuxProc::default());
        let read = Store::new(&from_py, &k, &pr).read();
        let rust_path = s.text("from-rust.json");
        let store = Store::new(&rust_path, &k, &pr);
        let res = store.update(|d| {
            for (key, rec) in read.registry.records() {
                d.insert(key, rec.clone());
            }
        });
        assert!(res.persisted);
        assert_eq!(peer(&s.dir, &["verify", kind, &rust_path]).trim(), "ok", "{kind}");
        // and the FORMAT is the Python's, byte for byte (indent, key order, ensure_ascii, float and big-int spelling)
        assert_eq!(fs::read(&rust_path).unwrap(), fs::read(&from_py).unwrap(), "{kind}: the same bytes `json.dump(indent=2)` writes");
    }
}

/// Where the two implementations are allowed to differ, and the direction: Rust refuses a file the Python reads, never the other way.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Expect {
    /// Both read the same thing.
    Equal,
    /// The Python reads it and Rust calls it corrupt (a lone surrogate, nesting past 128): the safe direction.
    RustStricter,
}

fn docs(boot: &str) -> Vec<(String, Vec<u8>, Expect)> {
    let b = |name: &str, text: String| (name.to_string(), text.into_bytes(), Expect::Equal);
    let strict = |name: &str, text: String| (name.to_string(), text.into_bytes(), Expect::RustStricter);
    let w = |records: &str| format!("{{\"boot_id\": \"{boot}\", \"version\": 1, \"sessions\": {records}}}");
    let legacy = |records: &str| format!("{{\"boot_id\": \"{boot}\", \"sessions\": {records}}}");
    let rec = |fields: &str| w(&format!("{{\"a\": {{{fields}}}}}"));
    let mut out = vec![
        b("legacy-empty", legacy("{}")),
        b("v1-empty", w("{}")),
        b("v1-record", rec("\"pid\": 1, \"holder\": null")),
        b("no-holder-key", rec("\"pid\": 1")),
        b("holder-dict", rec("\"pid\": 1, \"holder\": {\"kind\": \"iris mcp\", \"pid\": 7, \"starttime\": 9, \"owner\": \"t\"}")),
        b("floats", rec("\"a\": 1.5, \"b\": 1e16, \"c\": 5e-324, \"d\": -0.0, \"e\": 1E5, \"f\": 1e+5, \"g\": 0.1, \"h\": 123456789.123456789")),
        b("float-overflow", rec("\"a\": 1e400, \"b\": -1e400")),
        b("python-constants", rec("\"a\": NaN, \"b\": Infinity, \"c\": -Infinity")),
        b("big-ints", rec("\"a\": 12345678901234567890123456789, \"b\": -9223372036854775808, \"c\": 9223372036854775807, \"d\": 9223372036854775808, \"e\": -0")),
        b("int-4300-digits", rec(&format!("\"a\": {}", "9".repeat(4300)))),
        b("int-4301-digits", rec(&format!("\"a\": {}", "9".repeat(4301)))),
        b("duplicate-keys", rec("\"a\": 1, \"b\": 2, \"a\": 3")),
        b("escapes", rec("\"a\": \"q\\\"b\\\\s\\/n\\n\\r\\t\\b\\f\\u0001\\u00e9\\u2028\\uD83D\\uDE00\\ufffd\"")),
        b("raw-utf8", rec("\"a\": \"caf\u{e9} \u{1f600} \u{2028} \u{7f}\"")),
        strict("lone-high-surrogate", rec("\"a\": \"\\ud800\"")),
        strict("lone-low-surrogate", rec("\"a\": \"x\\udc00y\"")),
        strict("high-then-non-surrogate", rec("\"a\": \"\\ud800\\u0041\"")),
        b("whitespace", format!(" \t\r\n{{\"boot_id\" :\r\n \"{boot}\" ,\n\"sessions\"\t:{{ }} }}\n\n")),
        b("empty-containers", rec("\"a\": [], \"b\": {}, \"c\": [[]], \"d\": [{}], \"e\": \"\"")),
        b("many-keys-with-repeats", rec(&(0..3000).map(|i| format!("\"k{}\": {i}", i % 700)).collect::<Vec<_>>().join(", "))),
        b("deep-100",rec(&format!("\"d\": {}{}", "[".repeat(100), "]".repeat(100)))),
        strict("deep-140", rec(&format!("\"d\": {}{}", "[".repeat(140), "]".repeat(140)))),
        b("deep-5000", rec(&format!("\"d\": {}{}", "[".repeat(5000), "]".repeat(5000)))),
        b("non-dict-records", w("{\"a\": 5, \"b\": [], \"c\": null, \"d\": \"x\", \"e\": {\"pid\": 1}}")),
        b("kind-is-list", w("[]")),
        b("kind-is-string", w("\"x\"")),
        b("kind-missing", format!("{{\"boot_id\": \"{boot}\", \"version\": 1}}")),
        b("boot-other", format!("{{\"boot_id\": \"not-this-boot\", \"version\": 1, \"sessions\": {{\"a\": {{\"pid\": 1}}}}}}")),
        b("boot-missing", "{\"version\": 1, \"sessions\": {}}".to_string()),
        b("boot-null", "{\"boot_id\": null, \"version\": 1, \"sessions\": {}}".to_string()),
        b("boot-number", "{\"boot_id\": 5, \"sessions\": {}}".to_string()),
        b("extra-top-level-key", format!("{{\"boot_id\": \"{boot}\", \"version\": 1, \"extra\": [1], \"sessions\": {{}}}}")),
        b("top-array", "[]".to_string()),
        b("top-null", "null".to_string()),
        b("top-number", "5".to_string()),
        b("top-string", "\"x\"".to_string()),
        b("empty-file", String::new()),
        b("whitespace-only", "  \n".to_string()),
        b("truncated", format!("{{\"boot_id\": \"{boot}\", \"sessions\": {{\"a\": {{\"pid\"")),
        b("trailing-garbage", format!("{{\"boot_id\": \"{boot}\", \"sessions\": {{}}}} x")),
        b("trailing-comma-object", format!("{{\"boot_id\": \"{boot}\", \"sessions\": {{}},}}")),
        b("trailing-comma-array", rec("\"a\": [1,]")),
        b("single-quotes", "{'boot_id': 'x'}".to_string()),
        b("bom", format!("\u{feff}{{\"boot_id\": \"{boot}\", \"sessions\": {{}}}}")),
        b("two-documents", format!("{{}}{{}}")),
        b("leading-zero", rec("\"a\": 01")),
        b("lone-minus", rec("\"a\": -")),
        b("trailing-dot", rec("\"a\": 1.")),
        b("leading-dot", rec("\"a\": .5")),
        b("plus-sign", rec("\"a\": +1")),
        b("bare-exponent", rec("\"a\": 1e")),
        b("hex", rec("\"a\": 0x10")),
        b("lowercase-nan", rec("\"a\": nan")),
        b("minus-nan", rec("\"a\": -NaN")),
        b("raw-tab-in-string", rec("\"a\": \"x\ty\"")),
        b("raw-newline-in-string", rec("\"a\": \"x\ny\"")),
        b("bad-escape", rec("\"a\": \"\\x41\"")),
        b("short-unicode-escape", rec("\"a\": \"\\u12\"")),
        b("unterminated-string", rec("\"a\": \"x")),
        b("unquoted-key", format!("{{boot_id: \"{boot}\"}}")),
        b("comment", format!("{{\"boot_id\": \"{boot}\", /* c */ \"sessions\": {{}}}}")),
    ];
    for (name, v) in [("v0", "0"), ("v-1", "-1"), ("v2", "2"), ("v3", "3"), ("v-float", "1.0"), ("v2-float", "2.0"), ("v-string", "\"1\""), ("v-true", "true"), ("v-false", "false"),
                      ("v-null", "null"), ("v-list", "[1]"), ("v-dict", "{}"), ("v-huge", "99999999999999999999999999999"), ("v-neg-huge", "-99999999999999999999999999999"),
                      ("v-1e0", "1e0"), ("v-exp", "1E1")] {
        out.push(b(&format!("version-{name}"), format!("{{\"boot_id\": \"{boot}\", \"version\": {v}, \"sessions\": {{\"a\": {{\"pid\": 1}}}}}}")));
    }
    // a newer format may have moved boot_id, so the version is judged first
    out.push(b("version-2-with-other-boot", "{\"boot_id\": \"not-this-boot\", \"version\": 2, \"sessions\": {}}".to_string()));
    out.push(b("version-2-without-boot", "{\"version\": 2}".to_string()));
    out.push(b("version-2-kind-moved", format!("{{\"boot_id\": \"{boot}\", \"version\": 2, \"records\": {{}}}}")));
    out.push(("invalid-utf8".to_string(), vec![b'{', b'"', 0xff, b'"', b':', b'1', b'}'], Expect::Equal));
    out.push(("invalid-utf8-in-string".to_string(), [b"{\"boot_id\": \"".as_slice(), &[0xc3, 0x28], b"\"}"].concat(), Expect::Equal));
    out
}

#[test]
fn the_two_readers_agree_on_every_document_and_rust_is_only_ever_the_stricter() {
    let s = Scratch::new("docs");
    let dir = s.dir.join("docs");
    fs::create_dir(&dir).unwrap();
    let b = boot();
    let docs = docs(&b);
    for (n, (_, bytes, _)) in docs.iter().enumerate() {
        fs::write(dir.join(format!("{n:03}.in")), bytes).unwrap();
    }
    let py: Value = json::loads(peer(&s.dir, &["read-many", "sessions", dir.to_str().unwrap()]).as_bytes()).expect("peer JSON");
    let Value::List(rows) = py else { panic!("peer answers a list") };
    assert_eq!(rows.len(), docs.len());
    let (k, pr) = (Any("sessions"), LinuxProc::default());
    let mut stricter = 0;
    for (n, (name, _, expect)) in docs.iter().enumerate() {
        let row = &rows[n];
        assert_eq!(row.get("name").and_then(Value::as_str), Some(format!("{n:03}.in").as_str()));
        let py_fallback = row.get("fallback").and_then(Value::as_str).map(str::to_string);
        let py_repr_text = row.get("repr").and_then(Value::as_str).unwrap().to_string();
        let view = Store::new(dir.join(format!("{n:03}.in")), &k, &pr).read();
        let rs_fallback = view.fallback.map(|f| f.word().to_string());
        match expect {
            Expect::Equal => {
                assert_eq!(rs_fallback, py_fallback, "{name}: the fallback word");
                assert_eq!(records_repr(&view), py_repr_text, "{name}: the records");
                assert_eq!(view.persisted, py_fallback.is_none(), "{name}: persisted");
            }
            Expect::RustStricter => {
                stricter += 1;
                assert_eq!(rs_fallback.as_deref(), Some("corrupt"), "{name}: Rust refuses it");
                assert!(view.registry.records().is_empty() && !view.persisted, "{name}");
                assert_eq!(py_fallback, None, "{name}: the Python reads it, which is why this is a recorded divergence");
            }
        }
    }
    assert_eq!(stricter, 4, "the recorded divergences are exactly the lone surrogates and the deep nesting");
}

#[test]
fn a_boot_id_mismatch_is_stale_in_both_directions() {
    // sessions AND servers (the row names both)
    for kind in ["sessions", "servers"] {
        let s = Scratch::new(&format!("stale-{kind}"));
        let (k, pr) = (Any(kind), LinuxProc::default());
        // Rust writes a file of ANOTHER boot; the frozen reader calls it stale and reads nothing from it
        let path = s.text(&format!("{kind}.json"));
        let store = Store::new(&path, &k, &pr);
        let mut old = Registry::blank(kind, Some("a-previous-boot".to_string()));
        old.insert("a", Value::dict(vec![("pid".into(), Value::Int(1))]));
        store.write_registry(&old).unwrap();
        let got = json::loads(peer(&s.dir, &["read", kind, &path]).as_bytes()).unwrap();
        assert_eq!(got.get("fallback").and_then(Value::as_str), Some("stale-boot"), "{kind}");
        assert_eq!(got.get("persisted"), Some(&Value::Bool(false)), "{kind}");
        assert_eq!(store.read().fallback, Some(Fallback::StaleBoot), "{kind}");
        // and the reverse: a file the PYTHON wrote of another boot is stale to Rust (the peer's `write` stamps this boot, so the
        // other boot is put in by rewriting the field in the Python's own bytes)
        let py = s.text(&format!("py-{kind}.json"));
        peer(&s.dir, &["write", kind, &py]);
        let theirs = fs::read_to_string(&py).unwrap();
        let other = theirs.replace(&boot(), "00000000-0000-0000-0000-00000000dead");
        assert_ne!(theirs, other, "{kind}: the boot id was in the file");
        fs::write(&py, other).unwrap();
        assert_eq!(Store::new(&py, &k, &pr).read().fallback, Some(Fallback::StaleBoot), "{kind}: Rust reads the Python's stale file as stale");
        let again = json::loads(peer(&s.dir, &["read", kind, &py]).as_bytes()).unwrap();
        assert_eq!(again.get("fallback").and_then(Value::as_str), Some("stale-boot"), "{kind}: and so does the Python");
        // the frozen WRITER replaces it, and Rust then reads the replacement
        let wrote = peer(&s.dir, &["write", kind, &path]);
        assert!(wrote.contains("\"persisted\": true"), "{kind}");
        let view = store.read();
        assert!(view.persisted, "{kind}: Python's replacement of a stale file is a file Rust reads");
        assert_eq!(records_repr(&view), peer(&s.dir, &["corpus-repr", kind]).trim(), "{kind}");
    }
}

#[test]
fn a_no_holder_record_is_the_same_third_state_to_both() {
    for (kind, rows) in [
        ("sessions", [("s1", "cli pid 4242"), ("s2", "no recorded holder"), ("s3", "no recorded holder")]),
        // app has a holder, `app#202` has `"holder": null`, `nohold` has no holder key
        ("servers", [("app", "cli pid 4242"), ("app#202", "no recorded holder"), ("nohold", "no recorded holder")]),
    ] {
        let s = Scratch::new(&format!("holder-{kind}"));
        let path = s.text(&format!("{kind}.json"));
        peer(&s.dir, &["write", kind, &path]);
        let (k, pr) = (Any(kind), LinuxProc::default());
        let view = Store::new(&path, &k, &pr).read();
        for (key, label) in rows {
            let rec = view.registry.get(key).unwrap();
            assert_eq!(iris_state::session::holder_label(rec.get("holder")), label, "{kind} {key}");
            assert_eq!(
                iris_state::session::holder_is_dead(rec.get("holder"), &pr),
                label.starts_with("cli") && !pr.is_alive(4242),
                "{kind} {key}: no holder is NOT a dead holder"
            );
        }
    }
}

#[test]
fn the_blocked_reason_is_the_pythons_sentence_for_a_newer_and_a_corrupt_file() {
    let s = Scratch::new("blocked");
    let (k, pr) = (Any("sessions"), LinuxProc::default());
    for (name, text) in [("newer", format!("{{\"boot_id\": \"{}\", \"version\": 2, \"sessions\": {{}}}}", boot())), ("far", "{\"version\": 99999999999999999999, \"boot_id\": null}".to_string()),
                         ("corrupt", "{".to_string()), ("version-string", format!("{{\"boot_id\": \"{}\", \"version\": \"1\", \"sessions\": {{}}}}", boot()))] {
        let path = s.text(&format!("{name}.json"));
        fs::write(&path, text).unwrap();
        let py = json::loads(peer(&s.dir, &["blocked", "sessions", &path]).as_bytes()).unwrap();
        let rs = Store::new(&path, &k, &pr).blocked_reason();
        assert_eq!(py.as_str().map(str::to_string), rs, "{name}");
        assert!(rs.is_some());
    }
}

#[test]
fn the_frozen_writer_refuses_the_files_rust_refuses_and_leaves_them_as_they_are() {
    let s = Scratch::new("refuse");
    for (name, text) in [("newer", format!("{{\"boot_id\": \"{}\", \"version\": 2, \"sessions\": {{\"x\": {{}}}}}}", boot())), ("corrupt", "{\"a\"".to_string())] {
        let path = s.text(&format!("{name}.json"));
        fs::write(&path, &text).unwrap();
        let out = peer(&s.dir, &["write", "sessions", &path]);
        assert!(out.contains("\"persisted\": false"), "{name}: {out}");
        assert_eq!(fs::read_to_string(&path).unwrap(), text, "{name}: Python left it");
        let (k, pr) = (Any("sessions"), LinuxProc::default());
        assert!(!Store::new(&path, &k, &pr).update(|_| {}).persisted);
        assert_eq!(fs::read_to_string(&path).unwrap(), text, "{name}: and so did Rust");
    }
}

#[test]
fn an_older_python_erases_the_version_and_rust_reads_what_is_left_and_stamps_it_again() {
    let s = Scratch::new("old");
    let path = s.text("sessions.json");
    let (k, pr) = (Any("sessions"), LinuxProc::default());
    let store = Store::new(&path, &k, &pr);
    // a Rust-written v1 file ...
    peer(&s.dir, &["write", "sessions", &path]);
    store.update(|_| {});
    assert!(fs::read_to_string(&path).unwrap().contains("\"version\": 1"));
    // ... rewritten by `registry.py` AS IT WAS BEFORE P8-13 (tests/py/registry_before_p8_13.py, `git show 7a978147~1:iris/registry.py`)
    let out = peer(&s.dir, &["old-update", "sessions", &path]);
    assert!(out.contains("\"persisted\": true"), "{out}");
    assert!(!fs::read_to_string(&path).unwrap().contains("version"), "the older Python erased the field on its first rewrite");
    // The row's Note, handled: the file is a LEGACY file now, and a legacy file reads exactly as it always did ...
    let view = store.read();
    assert!(view.persisted);
    assert_eq!(view.registry.version, Value::Int(1));
    assert_eq!(records_repr(&view), peer(&s.dir, &["corpus-repr", "sessions"]).trim(), "no record was lost with the field");
    // ... and the next Rust write stamps it again.
    store.update(|_| {});
    assert!(fs::read_to_string(&path).unwrap().contains("\"version\": 1"));
}

#[test]
fn the_written_file_is_only_ever_the_three_keys() {
    let s = Scratch::new("keys");
    let path = s.text("servers.json");
    peer(&s.dir, &["write", "servers", &path]);
    let text = fs::read_to_string(&path).unwrap();
    let Value::Dict(top) = json::loads(text.as_bytes()).unwrap() else { panic!() };
    let keys: Vec<&str> = top.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(keys, ["boot_id", "version", "servers"]);
    let _ = Path::new(&path);
}
