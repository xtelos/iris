//! The registry's rules, one by one, with no Python in the room (the cross-implementation tests are `cross_impl.rs`).
//!
//! Each test is a sentence of `registry.py`: a read writes nothing, a writer never writes over a file it cannot read, a version
//! above ours is refused by name and nothing is reaped or released from it, a file with no version reads as it did and is
//! stamped by its next write, the function of an update runs exactly once.

mod common;

use std::cell::{Cell, RefCell};
use std::fs;

use common::{FakeProcs, Scratch};
use iris_state::registry::{Fallback, Kind, Registry, Store, VERSION};
use iris_verdict::Value;

/// A kind whose records confirm when they say `"ok": true`, and that remembers what it was asked to release.
struct Ok_ {
    released: RefCell<Vec<String>>,
}

impl Ok_ {
    fn new() -> Ok_ {
        Ok_ { released: RefCell::default() }
    }
}

impl Kind for Ok_ {
    fn name(&self) -> &'static str {
        "sessions"
    }

    fn confirm(&self, record: &Value) -> bool {
        record.get("ok") == Some(&Value::Bool(true))
    }

    fn release(&self, key: &str, _record: &Value, _live: &[&Value]) {
        self.released.borrow_mut().push(key.to_string());
    }
}

const BOOT: &str = "boot-aaaa";

fn procs() -> FakeProcs {
    FakeProcs::with_boot(BOOT)
}

fn file(boot: &str, version: Option<&str>, records: &str) -> String {
    let v = version.map(|v| format!("\"version\": {v}, ")).unwrap_or_default();
    format!("{{\"boot_id\": \"{boot}\", {v}\"sessions\": {records}}}")
}

fn setup(name: &str, text: Option<&str>) -> (Scratch, std::path::PathBuf) {
    let s = Scratch::new(name);
    let p = s.path("sessions.json");
    if let Some(t) = text {
        fs::write(&p, t).unwrap();
    }
    (s, p)
}

#[test]
fn a_read_writes_nothing_and_creates_nothing() {
    let text = file(BOOT, None, "{\"a\": {\"ok\": false}}");
    let (s, p) = setup("read", Some(&text));
    let (k, pr) = (Ok_::new(), procs());
    let view = Store::new(&p, &k, &pr).read();
    assert!(view.persisted && view.fallback.is_none());
    assert!(view.registry.records().is_empty(), "the unconfirmed record is not in the VIEW");
    assert_eq!(fs::read_to_string(&p).unwrap(), text, "and it is still in the FILE: only a writer drops it");
    assert!(!s.path("sessions.json.lock").exists(), "a read takes no lock");
    assert!(k.released.borrow().is_empty(), "a read releases nothing");
}

#[test]
fn a_missing_file_is_seeded_with_the_version_and_a_legacy_file_is_stamped_by_its_next_write() {
    let (_s, p) = setup("seed", None);
    let (k, pr) = (Ok_::new(), procs());
    let st = Store::new(&p, &k, &pr);
    let v = st.read();
    assert_eq!((v.persisted, v.fallback), (false, Some(Fallback::Missing)));
    let r = st.update(|d| d.insert("a", Value::dict(vec![("ok".into(), Value::Bool(true))])));
    assert!(r.persisted);
    assert_eq!(fs::read_to_string(&p).unwrap(), format!("{{\n  \"boot_id\": \"{BOOT}\",\n  \"version\": 1,\n  \"sessions\": {{\n    \"a\": {{\n      \"ok\": true\n    }}\n  }}\n}}"));

    let legacy = file(BOOT, None, "{\"a\": {\"ok\": true}}");
    fs::write(&p, &legacy).unwrap();
    let view = st.read();
    assert!(view.persisted);
    assert_eq!(view.registry.version, Value::Int(VERSION), "a file with no field reads as version 1");
    assert_eq!(fs::read_to_string(&p).unwrap(), legacy, "and the read did not stamp it");
    st.update(|_| {});
    assert!(fs::read_to_string(&p).unwrap().contains("\"version\": 1"), "the next write does");
}

#[test]
fn a_newer_version_is_refused_by_name_and_nothing_is_written_reaped_or_released() {
    let text = file(BOOT, Some("2"), "{\"forged\": {\"ok\": false}}");
    let (_s, p) = setup("v2", Some(&text));
    let (k, pr) = (Ok_::new(), procs());
    let st = Store::new(&p, &k, &pr);
    let view = st.read();
    assert_eq!((view.persisted, view.fallback), (false, Some(Fallback::UnsupportedVersion)));
    assert!(view.registry.records().is_empty());
    assert!(!st.has_stale(), "there is nothing it is safe to drop from it");
    let ran = Cell::new(0);
    let r = st.update(|_| ran.set(ran.get() + 1));
    assert_eq!((r.persisted, r.fallback), (false, Some(Fallback::UnsupportedVersion)));
    assert_eq!(ran.get(), 1, "the function runs once, on a blank registry");
    assert_eq!(fs::read_to_string(&p).unwrap(), text, "byte for byte");
    assert!(k.released.borrow().is_empty(), "the forged record's directory was not released");
    let why = st.blocked_reason().unwrap();
    assert!(why.contains("format version 2") && why.contains("newer than the 1"), "{why}");
}

#[test]
fn the_version_is_judged_before_the_boot_and_a_bad_one_is_corrupt() {
    // a newer format may have moved boot_id, so a v2 file with another boot is unsupported-version, not stale-boot
    let (_s, p) = setup("order", Some(&file("other-boot", Some("2"), "{}")));
    let (k, pr) = (Ok_::new(), procs());
    assert_eq!(Store::new(&p, &k, &pr).read().fallback, Some(Fallback::UnsupportedVersion));
    for bad in ["0", "-1", "\"1\"", "1.0", "true", "false", "null", "[1]", "{}", "99999999999999999999999999999", "-99999999999999999999999999999"] {
        fs::write(&p, file(BOOT, Some(bad), "{}")).unwrap();
        let want = if bad == "99999999999999999999999999999" { Fallback::UnsupportedVersion } else { Fallback::Corrupt };
        assert_eq!(Store::new(&p, &k, &pr).read().fallback, Some(want), "version {bad}");
    }
}

#[test]
fn a_file_it_cannot_read_is_never_written_over() {
    for (name, text) in [("trunc", "{\"boot_id\": \"x\", \"sess"), ("array", "[]"), ("kind-string", "{\"boot_id\": \"boot-aaaa\", \"sessions\": \"x\"}"),
                         ("empty", ""), ("nan-depth", &"[".repeat(500)), ("lone-surrogate", "{\"boot_id\": \"\\ud800\"}")] {
        let (_s, p) = setup(name, Some(text));
        let (k, pr) = (Ok_::new(), procs());
        let st = Store::new(&p, &k, &pr);
        assert_eq!(st.read().fallback, Some(Fallback::Corrupt), "{name}");
        let r = st.update(|d| d.insert("new", Value::Null));
        assert_eq!((r.persisted, r.fallback), (false, Some(Fallback::Corrupt)), "{name}");
        assert_eq!(fs::read_to_string(&p).unwrap(), text, "{name}: untouched");
        assert!(st.blocked_reason().unwrap().contains("is corrupt"), "{name}");
    }
}

#[test]
fn an_unreadable_path_is_not_a_blank_registry() {
    let s = Scratch::new("dir");
    let p = s.path("sessions.json");
    fs::create_dir(&p).unwrap(); // a DIRECTORY where the file belongs: it exists and cannot be read
    let (k, pr) = (Ok_::new(), procs());
    let st = Store::new(&p, &k, &pr);
    assert_eq!(st.read().fallback, Some(Fallback::Unreadable));
    assert_eq!(st.update(|_| {}).fallback, Some(Fallback::Unreadable));
    // a FILE where a parent directory belongs is "missing": nothing can be at that path
    let q = p.join("below").join("x.json");
    assert_eq!(Store::new(&q, &k, &pr).read().fallback, Some(Fallback::Missing));
}

#[test]
fn another_boots_file_is_discarded_whole_and_releases_nothing() {
    let text = file("some-other-boot", Some("1"), "{\"old\": {\"ok\": false}, \"live\": {\"ok\": true}}");
    let (_s, p) = setup("stale", Some(&text));
    let (k, pr) = (Ok_::new(), procs());
    let st = Store::new(&p, &k, &pr);
    let view = st.read();
    assert_eq!((view.persisted, view.fallback), (false, Some(Fallback::StaleBoot)));
    let r = st.update(|d| d.insert("fresh", Value::dict(vec![("ok".into(), Value::Bool(true))])));
    assert!(r.persisted, "a previous boot's file is REPLACED, unlike a corrupt one");
    assert!(k.released.borrow().is_empty(), "its paths were not handed to something that deletes directories");
    let now = fs::read_to_string(&p).unwrap();
    assert!(now.contains(BOOT) && !now.contains("some-other-boot") && !now.contains("old") && now.contains("fresh"));
}

#[test]
fn a_writer_drops_and_releases_what_it_cannot_confirm_and_keeps_the_version_it_found() {
    // a record that is not a dict is dropped silently; one that is a dict and does not confirm is released
    let text = file(BOOT, Some("1"), "{\"keep\": {\"ok\": true, \"x\": [1, 2.5]}, \"gone\": {\"ok\": false}, \"junk\": 5, \"list\": []}");
    let (_s, p) = setup("reap", Some(&text));
    let (k, pr) = (Ok_::new(), procs());
    let st = Store::new(&p, &k, &pr);
    assert!(st.has_stale());
    let r = st.update(|_| {});
    assert!(r.persisted);
    assert_eq!(*k.released.borrow(), vec!["gone".to_string()]);
    let v = st.read();
    assert_eq!(v.registry.records().len(), 1);
    assert_eq!(v.registry.get("keep").unwrap().get("x"), Some(&Value::List(vec![Value::Int(1), Value::Float(2.5)])));
    assert!(!st.has_stale());
}

#[test]
fn a_rewrite_keeps_boot_version_and_records_and_drops_every_other_top_level_key() {
    let text = "{\"boot_id\": \"boot-aaaa\", \"version\": 1, \"extra\": 7, \"sessions\": {\"a\": {\"ok\": true}}}";
    let (_s, p) = setup("extra", Some(text));
    let (k, pr) = (Ok_::new(), procs());
    Store::new(&p, &k, &pr).update(|_| {});
    let now = fs::read_to_string(&p).unwrap();
    assert!(!now.contains("extra"), "as `Store.reap` does: the file is rebuilt from boot_id, version and the records");
}

#[test]
fn the_function_of_an_update_runs_exactly_once_whatever_fails() {
    let s = Scratch::new("once");
    let blocker = s.path("blocker");
    fs::write(&blocker, "a file").unwrap();
    // the lock cannot even be made: a FILE where its directory belongs
    let (k, pr) = (Ok_::new(), procs());
    let st = Store::new(blocker.join("sub").join("sessions.json"), &k, &pr);
    let ran = Cell::new(0);
    let r = st.update(|d| {
        ran.set(ran.get() + 1);
        d.insert("a", Value::Null);
    });
    assert_eq!((ran.get(), r.persisted, r.fallback), (1, false, None));
    assert!(r.registry.get("a").is_some(), "the mutation stands, returned unpersisted");
    // an ordinary update too
    let st = Store::new(s.path("ok.json"), &k, &pr);
    let ran = Cell::new(0);
    assert!(st.update(|_| ran.set(ran.get() + 1)).persisted);
    assert_eq!(ran.get(), 1);
}

#[test]
fn a_write_is_atomic_and_a_planted_temp_symlink_is_not_written_through() {
    let s = Scratch::new("tmplink");
    let p = s.path("sessions.json");
    let victim = s.path("victim.txt");
    fs::write(&victim, "precious").unwrap();
    std::os::unix::fs::symlink(&victim, s.path("sessions.json.tmp")).unwrap();
    let (k, pr) = (Ok_::new(), procs());
    assert!(Store::new(&p, &k, &pr).update(|_| {}).persisted);
    assert_eq!(fs::read_to_string(&victim).unwrap(), "precious", "the link was replaced, never followed");
    assert!(!s.path("sessions.json.tmp").exists(), "and the rename left no temp file");
}

#[test]
fn registry_value_round_trips_through_to_value() {
    let mut r = Registry::blank("sessions", Some("b".into()));
    r.insert("k", Value::Int(1));
    r.insert("k", Value::Int(2));
    r.insert("j", Value::Null);
    assert_eq!(r.records().len(), 2);
    assert_eq!(r.records()[0].0, "k", "replace keeps the position, as a dict does");
    assert_eq!(r.remove("k"), Some(Value::Int(2)));
}
