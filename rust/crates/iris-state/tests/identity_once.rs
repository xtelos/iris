//! P8-18 decision (2) handed over by P8-17: identity is read ONCE per decision.
//!
//! `hold()` and `confirm()` used to read `/proc` separately (and `confirmation` asked three questions of it, and a teardown four), so a
//! profile directory that appeared between two reads changed the answer mid-decision and a record the first read held could be
//! DROPPED by the second. Now a decision is one `Procs::observe` (one bracketed read of one process) and one `Kind::judge`.

mod common;

use std::cell::Cell;
use std::fs;

use common::{FakeProcs, Scratch};
use iris_state::contain::{ArtifactsRoot, TempRoot};
use iris_state::identity::{Observed, Procs};
use iris_state::json::loads;
use iris_state::registry::{Confirmation, Kind, Store};
use iris_state::session::{confirmation, SessionKind};
use iris_state::teardown::{teardown, NoSignals, Waits};
use iris_verdict::Value;

const BOOT: &str = "boot-aaaa";
const EXE: &str = "/opt/chrome-headless-shell";

/// A fake table that counts how it is asked, and can make a directory appear when a chosen `observe` call is made.
struct Counting {
    inner: FakeProcs,
    observe: Cell<u32>,
    others: Cell<u32>,
    appear_on: Cell<Option<u32>>,
    dir: std::path::PathBuf,
}

impl Counting {
    fn new(dir: std::path::PathBuf) -> Counting {
        Counting { inner: FakeProcs::with_boot(BOOT), observe: Cell::new(0), others: Cell::new(0), appear_on: Cell::new(None), dir }
    }

    fn other(&self) {
        self.others.set(self.others.get() + 1);
    }
}

impl Procs for Counting {
    fn observe(&self, pid: u32) -> Option<Observed> {
        let n = self.observe.get() + 1;
        self.observe.set(n);
        if self.appear_on.get() == Some(n) {
            fs::create_dir_all(&self.dir).unwrap(); // the directory appears DURING this read
        }
        self.inner.observe(pid)
    }

    fn exe_of(&self, pid: u32) -> Option<String> {
        self.other();
        self.inner.exe_of(pid)
    }

    fn starttime_of(&self, pid: u32) -> Option<u64> {
        self.other();
        self.inner.starttime_of(pid)
    }

    fn is_alive(&self, pid: u32) -> bool {
        self.other();
        self.inner.is_alive(pid)
    }

    fn getpgid(&self, pid: u32) -> Option<u32> {
        self.other();
        self.inner.getpgid(pid)
    }

    fn group_alive(&self, pgid: u32) -> bool {
        self.inner.group_alive(pgid)
    }

    fn boot_id(&self) -> Option<String> {
        self.inner.boot_id()
    }
}

struct World {
    s: Scratch,
    dir: std::path::PathBuf,
    procs: Counting,
}

fn world(name: &str) -> World {
    let s = Scratch::new(name);
    fs::create_dir_all(s.path("tmp")).unwrap();
    let dir = s.path("tmp/iris-session-1");
    let procs = Counting::new(dir.clone());
    procs.inner.add_browser(100, EXE, 5000, 100, &dir.to_string_lossy());
    World { s, dir, procs }
}

fn record(w: &World) -> Value {
    loads(
        format!(
            "{{\"pid\": 100, \"pgid\": 100, \"exe\": \"{EXE}\", \"starttime\": 5000, \"url\": \"u\", \"user_data_dir\": \"{}\", \"artifact_dir\": \"{}\", \
             \"opened_at\": 1.0, \"deadline\": 9999999999.0, \"ttl\": 600, \"holder\": null}}",
            w.dir.display(),
            w.s.path("artifacts/s1").display()
        )
        .as_bytes(),
    )
    .unwrap()
}

fn kind<'a>(w: &'a World) -> SessionKind<'a> {
    let tmp = TempRoot::new(&w.s.text("tmp")).unwrap();
    SessionKind::new(&w.procs, tmp, ArtifactsRoot::beside(&w.s.text("sessions.json")))
}

#[test]
fn a_confirmation_is_one_observation_and_asks_nothing_else_of_the_process() {
    let w = world("once-confirm");
    fs::create_dir_all(&w.dir).unwrap();
    let tmp = TempRoot::new(&w.s.text("tmp")).unwrap();
    assert_eq!(confirmation(&record(&w), &tmp, &w.procs), Confirmation::Ours);
    assert_eq!((w.procs.observe.get(), w.procs.others.get()), (1, 0), "one observe, and not one of the separate alive, exe, start and group reads");
}

#[test]
fn a_teardown_decision_is_one_observation_too() {
    let w = world("once-teardown");
    let out = teardown(&record(&w), &w.procs, &NoSignals, Waits::default());
    assert_eq!(out.state.word(), "signal-unavailable", "it decided to signal (and this signaller cannot)");
    assert_eq!(w.procs.observe.get(), 1, "the decision read the process once");
    assert_eq!(w.procs.others.get(), 0, "alive, exe, start time and group all came from that one observation");
}

#[test]
fn the_store_judges_each_record_once_per_read() {
    let w = world("once-store");
    fs::create_dir_all(&w.dir).unwrap();
    let k = kind(&w);
    fs::write(w.s.path("sessions.json"), format!("{{\"boot_id\": \"{BOOT}\", \"version\": 1, \"sessions\": {{\"s1\": {}}}}}", iris_state::json::dumps_indent2(&record(&w)))).unwrap();
    let store = Store::new(w.s.path("sessions.json"), &k, &w.procs);
    let view = store.read();
    assert_eq!(view.registry.records().len(), 1);
    assert_eq!(w.procs.observe.get(), 1, "one read of the process for one record in one read");
    let _ = store.has_stale();
    assert_eq!(w.procs.observe.get(), 2, "has_stale is one more judgement of the one record, not two");
}

#[test]
fn a_directory_that_appears_during_the_decision_cannot_make_the_record_both_unconfirmed_and_unheld() {
    // THE P8-17 BUG SHAPE, as a control: ask `confirm` and then `hold` as the store used to. The directory does not exist at the first
    // read and exists at the second, so the first says "not ours" and the second says "ours, so not held": the record is neither, and a
    // writer would DROP it (and release its directory).
    let w = world("race-old");
    w.procs.appear_on.set(Some(2));
    let k = kind(&w);
    let rec = record(&w);
    let (confirm, hold) = (k.confirm(&rec), k.hold(&rec));
    assert_eq!((confirm, hold), (false, false), "the two-question shape lets a record fall between its answers");

    // the store asks ONCE: the same race ends in one answer, and the record is kept
    let w = world("race-new");
    w.procs.appear_on.set(Some(2)); // the directory would appear during a SECOND read, which the store no longer makes
    let k = kind(&w);
    fs::write(w.s.path("sessions.json"), format!("{{\"boot_id\": \"{BOOT}\", \"version\": 1, \"sessions\": {{\"s1\": {}}}}}", iris_state::json::dumps_indent2(&record(&w)))).unwrap();
    let store = Store::new(w.s.path("sessions.json"), &k, &w.procs);
    let view = store.read();
    let kept = view.registry.records().len() + view.registry.held().len();
    assert_eq!(kept, 1, "the record is in the view or held, never dropped");
    assert_eq!((view.registry.records().len(), view.registry.held().len()), (0, 1), "the directory was absent for the one read there was: held");
    assert_eq!(w.procs.observe.get(), 1);

    // and with the directory absent for the whole decision it is HELD, consistently, and stays in the file after a writer's reap
    let w = world("race-held");
    let k = kind(&w);
    fs::write(w.s.path("sessions.json"), format!("{{\"boot_id\": \"{BOOT}\", \"version\": 1, \"sessions\": {{\"s1\": {}}}}}", iris_state::json::dumps_indent2(&record(&w)))).unwrap();
    let store = Store::new(w.s.path("sessions.json"), &k, &w.procs);
    assert_eq!((store.read().registry.records().len(), store.read().registry.held().len()), (0, 1));
    let _ = store.update(|_| {});
    assert!(fs::read_to_string(w.s.path("sessions.json")).unwrap().contains("\"s1\""), "a held record survives a writer");
}
