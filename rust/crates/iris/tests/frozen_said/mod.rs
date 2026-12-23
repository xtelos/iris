//! What the frozen Python said to a request, as RECORDED from it at the cutover: no Python runs here.
//!
//! WHICH PYTHON: not commit f22224b, the D-7 frozen commit (its `iris/` tree is `f27d54c4fef9`), but the tree the recordings were made from, [`PROVENANCE`]: that commit plus the D-9 and C-10 changes
//! after it (33 files of `iris/` differ, among them `servers.py` and `session.py`). They answer differently: `down demo-2` over a version-2 registry is `not-recorded` at `f22224b` and
//! `state-unreadable` in the recordings. Every recording that has a place for it carries [`PROVENANCE`] in its `_about`, and `tests/frozen_provenance.rs` fails when one does not.
//!
//! A test that used to run `bin/iris` beside the Rust front and compare the two answers keeps its comparison against this recording. The recording is `tests/data/frozen/<stem>.json`: one
//! document, `answers` keyed by `<test thread name>#<nth call>` (libtest runs each test on its own thread named after it, so the key is stable; a `--test-threads=1` run keeps the names),
//! each answer `{code, stdout, stderr}` with the private root the Python ran in written as `$ROOT`. A recording that is missing, or a call it does not hold, FAILS the test (`panic!`): a
//! comparison with nothing to compare to must never pass. The recordings cannot be regenerated once `iris/` is gone, which is why each carries its provenance in `_about`.
//!
//! A test must say how it uses its recorded answers, before the first call: [`every`] (a guard that FAILS the test at its end when a recorded answer of it was never asked, so a shortened
//! loop cannot pass on a prefix) or [`some`] (an opt-out with a reason). A call made without either panics.
#![allow(dead_code)]

use std::cell::Cell;
use std::path::Path;
use std::process::Output;

use iris_state::json;
use iris_verdict::Value;

/// One answer of the frozen Python: its exit code (`None` when a signal ended it) and both streams as text.
#[derive(Clone, Debug, PartialEq)]
pub struct Said {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

/// The tree the recordings were made from, and every recording's `_about` ends with this text (`tests/frozen_provenance.rs` holds each file to it).
pub const PROVENANCE: &str = "the `iris/` git tree c1b1bc7e7a32582b9ac93791f7f3e03fd3148782 and the `bin/iris` blob f2ddb1ef9e516ad8ddac46e119ad5467f8164e28, last changed by b6be8880: the D-7 frozen commit f22224b (its `iris/` tree is f27d54c4fef9904b5d541f785ea47a19a010bd2d) plus the D-9 and C-10 changes after it, so NOT f22224b itself, which answers some requests differently";

thread_local! {
    static CALLS: Cell<usize> = const { Cell::new(0) };
    static DECLARED: Cell<bool> = const { Cell::new(false) };
}

/// The guard [`every`] returns: at its drop (the end of the test) it fails the test when a recorded answer was never asked.
#[must_use = "bind it (`let _every = ...`): a guard dropped at once checks nothing the test goes on to ask"]
pub struct Every {
    stem: String,
}

/// Declare that this test asks for EVERY answer `<stem>.json` holds under its own thread name, and fail it at the end if it did not (a loop that was shortened, a branch that now returns early).
pub fn every(stem: &str) -> Every {
    DECLARED.with(|d| d.set(true));
    Every { stem: stem.to_string() }
}

/// Declare that this test asks for only SOME of its recorded answers, with the reason. An empty reason panics: the opt-out has to be one a reader can judge.
pub fn some(reason: &str) {
    assert!(!reason.trim().is_empty(), "frozen_said::some needs the reason this test leaves recorded answers unasked");
    DECLARED.with(|d| d.set(true));
}

impl Drop for Every {
    fn drop(&mut self) {
        if std::thread::panicking() {
            return;
        }
        let name = std::thread::current().name().unwrap_or("main").to_string();
        let prefix = format!("{name}#");
        let asked = CALLS.with(Cell::get);
        let doc = load(&self.stem);
        let mut recorded: Vec<usize> = match doc.get("answers") {
            Some(Value::Dict(rows)) => rows.iter().filter_map(|(k, _)| k.strip_prefix(&prefix).and_then(|n| n.parse().ok())).collect(),
            _ => Vec::new(),
        };
        recorded.sort_unstable();
        let unasked: Vec<usize> = recorded.into_iter().filter(|n| *n > asked).collect();
        if !unasked.is_empty() {
            panic!(
                "{name} asked for {asked} recorded answer(s) of {}.json and left {} unasked ({prefix}{} ..): a test that no longer asks for them no longer compares them. Ask for them, drop them from the recording with the test, or declare `frozen_said::some(\"reason\")`",
                self.stem,
                unasked.len(),
                unasked[0]
            );
        }
    }
}

/// The key of this call: the name of the thread the test runs on and how many answers it has asked for so far.
pub fn next_key() -> String {
    let n = CALLS.with(|c| {
        c.set(c.get() + 1);
        c.get()
    });
    format!("{}#{n}", std::thread::current().name().unwrap_or("main"))
}

fn text_of(v: Option<&Value>) -> String {
    v.and_then(Value::as_str).unwrap_or_default().to_string()
}

/// The whole recording of `stem` (a missing or unparsable one fails the test).
fn load(stem: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/frozen").join(format!("{stem}.json"));
    let raw = std::fs::read(&path).unwrap_or_else(|e| panic!("the frozen Python's recorded answers {} are missing: {e}", path.display()));
    json::loads(&raw).unwrap_or_else(|e| panic!("{} does not parse: {e:?}", path.display()))
}

/// The recorded row of the next call of `stem` (a missing recording or call fails the test, and so does a call from a test that has not said how it uses its answers).
fn next_row(stem: &str) -> Value {
    assert!(
        DECLARED.with(Cell::get),
        "this test asks for a recorded answer of {stem}.json without saying how it uses them: start it with `let _every = frozen_said::every(\"{stem}\");` (fails when a recorded answer goes unasked) or `frozen_said::some(\"reason\")`"
    );
    let key = next_key();
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/frozen").join(format!("{stem}.json"));
    let doc = load(stem);
    doc.get("answers").and_then(|a| a.get(&key)).cloned().unwrap_or_else(|| panic!("the frozen Python's recording {} has no answer for {key}: the test asked for a call that was not recorded", path.display()))
}

/// The next recorded VALUE of `stem` (how the frozen Python's process ended, or the essence of its answer), as the Debug text the recording run printed for it.
pub fn text(stem: &str) -> String {
    let row = next_row(stem);
    text_of(row.get("text"))
}

/// The next recorded answer of `stem`, with each `$ROOT` (or any other placeholder in `subs`) turned into this run's spelling.
pub fn said(stem: &str, subs: &[(&str, &str)]) -> Said {
    let row = next_row(stem);
    let swap = |s: String| subs.iter().fold(s, |t, (from, to)| t.replace(from, to));
    let code = match row.get("code") {
        Some(Value::Int(n)) => Some(i32::try_from(*n).expect("an exit code")),
        _ => None,
    };
    Said { code, stdout: swap(text_of(row.get("stdout"))), stderr: swap(text_of(row.get("stderr"))) }
}

/// A recorded answer as a finished process's `Output`, for a test that compares `Output`s.
pub fn output_of(s: &Said) -> Output {
    use std::os::unix::process::ExitStatusExt;
    let status = match s.code {
        Some(c) => std::process::ExitStatus::from_raw(c << 8),
        None => std::process::ExitStatus::from_raw(9),
    };
    Output { status, stdout: s.stdout.clone().into_bytes(), stderr: s.stderr.clone().into_bytes() }
}
