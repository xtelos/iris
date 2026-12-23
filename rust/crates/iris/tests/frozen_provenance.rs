//! Every recording of the frozen Python says which Python it is, and says the same thing.
//!
//! The recordings (`rust/crates/*/tests/data/frozen/**.json`, `*-frozen.json`) were first labelled "git `f22224b`", the D-7 frozen commit. They were made from a LATER tree (`iris/` last changed
//! at `b6be8880`, after the D-9 and C-10 changes), which answers some requests differently, so someone who checked out `f22224b` to dispute one would have "corrected" the oracle back to
//! behaviour those changes replaced, and nothing would have gone red. Now each recording's `_about` ends with [`frozen_said::PROVENANCE`] and this test fails on a recording that does not, on a
//! source file that names `f22224b` as where a recording came from, and on a new recording that is neither stamped nor listed with a reason below.
//!
//! The stamp is the tree hash of `iris/` and the blob hash of `bin/iris` (`git rev-parse <commit>:iris`); this test cannot check them against git (the gate runs on an archive copy with no `.git`), so
//! they were checked by hand when written, and `frozen_copies.rs` holds the Rust copies to the tree while it stands.

mod frozen_said;

use std::path::{Path, PathBuf};

use iris_script::pyjson;
use iris_verdict::Value;

fn crates() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").canonicalize().expect("rust/crates")
}

/// Recordings with no place for a stamp, each with why. A file here that is gone, or that has grown an `_about`, fails the test: the list shrinks, it never rots.
const UNSTAMPED: &[(&str, &str)] = &[
    ("iris-ritual/tests/data/frozen/batch_differential.json", "a bare array its reader indexes; made by a `gen_*` script at the cutover"),
    ("iris-ritual/tests/data/frozen/check_differential.json", "a bare array its reader indexes; made by a `gen_*` script at the cutover"),
    ("iris-ritual/tests/data/frozen/flow_differential.json", "a bare array its reader indexes; made by a `gen_*` script at the cutover"),
    ("iris-ritual/tests/data/frozen/navigate_differential.json", "a bare array its reader indexes; made by a `gen_*` script at the cutover"),
    ("iris-ritual/tests/data/frozen/prove_faults.json", "a bare array its reader indexes; made by a dump script at the cutover"),
    ("iris-ritual/tests/data/frozen/tabs_downloads_differential-dl.json", "a bare array its reader indexes; made by a `gen_*` script at the cutover"),
    ("iris-ritual/tests/data/frozen/tabs_downloads_differential-keep.json", "a bare array its reader indexes; made by a `gen_*` script at the cutover"),
    ("iris-ritual/tests/data/frozen/tabs_downloads_differential-plain.json", "a bare array its reader indexes; made by a `gen_*` script at the cutover"),
    ("iris-ritual/tests/data/frozen/uploads_differential-browser.json", "a bare array its reader indexes; made by a `gen_*` script at the cutover"),
    ("iris-ritual/tests/data/frozen/uploads_differential-pure.json", "a bare array its reader indexes; made by a `gen_*` script at the cutover"),
    ("iris-ritual/tests/data/frozen/wait_differential.json", "a bare array its reader indexes; made by a `gen_*` script at the cutover"),
    ("iris-ritual/tests/data/frozen/urljoin_differential.json", "CPython 3.10's `urllib.parse.urljoin`, not this repository's Python; a bare array"),
    ("iris-script/tests/data/frozen/credentials_differential.json", "a bare array its reader indexes; made by a `gen_*` script at the cutover"),
    ("iris-state/tests/data/frozen/outpath_pair-1-1000-rows.json", "a bare array its reader indexes; made by a `gen_*` script at the cutover"),
    ("iris-state/tests/data/frozen/outpath_pair-1-1000-scenarios.json", "a bare array its reader indexes; made by a `gen_*` script at the cutover"),
    ("iris-state/tests/data/frozen/outpath_pair-2-600-rows.json", "a bare array its reader indexes; made by a `gen_*` script at the cutover"),
    ("iris-state/tests/data/frozen/outpath_pair-2-600-scenarios.json", "a bare array its reader indexes; made by a `gen_*` script at the cutover"),
    ("iris-state/tests/data/frozen/predicates.json", "an object of its reader's own keys (`cases`, `dead_pid`) with no `_about`"),
    ("iris-media/tests/data/frozen/cut_normalize_front.json", "one answer document, the shape the test compares, with no `_about`"),
    ("iris/tests/data/frozen/baseline_swap/py.json", "a baseline file the Python WROTE, kept byte for byte (it carries `iris_version`, which is how it is known not to be Rust's)"),
    ("iris/tests/data/frozen/baseline_swap/py-alt.json", "a baseline file the Python WROTE (through a symlink to the browser), kept byte for byte"),
    ("iris/tests/data/frozen/python_take/tour.mp4.json", "a sidecar the Python WROTE, kept byte for byte (it carries `iris_version`)"),
];

/// Every JSON recording: under a `frozen` directory of any crate's `tests/data`, or named `*-frozen.json` there.
fn recordings() -> Vec<PathBuf> {
    fn walk(at: &Path, out: &mut Vec<PathBuf>, under_frozen: bool) {
        let Ok(rd) = std::fs::read_dir(at) else { return };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                let frozen = under_frozen || p.file_name().is_some_and(|n| n == "frozen");
                walk(&p, out, frozen);
            } else if p.extension().is_some_and(|x| x == "json") && (under_frozen || p.file_name().is_some_and(|n| n.to_string_lossy().ends_with("-frozen.json"))) {
                out.push(p);
            }
        }
    }
    let mut out = Vec::new();
    for krate in std::fs::read_dir(crates()).unwrap().flatten() {
        walk(&krate.path().join("tests/data"), &mut out, false);
    }
    out.sort();
    out
}

fn rel(p: &Path) -> String {
    p.strip_prefix(crates()).unwrap().to_string_lossy().into_owned()
}

/// What is wrong with a recording's `_about`, or `None`.
fn about_problem(about: Option<&str>) -> Option<String> {
    let Some(about) = about else { return Some("has no `_about` text".to_string()) };
    let tail = format!(" Provenance: {}.", frozen_said::PROVENANCE);
    if !about.ends_with(&tail) {
        return Some("its `_about` does not end with the provenance stamp (`frozen_said::PROVENANCE`)".to_string());
    }
    if about.contains("git f22224b") || about.contains("git `f22224b`") {
        return Some("its `_about` still says it came from git f22224b".to_string());
    }
    None
}

fn about_of(doc: &Value) -> Option<&str> {
    doc.get("_about").and_then(Value::as_str)
}

#[test]
fn every_recording_carries_the_one_provenance_stamp_or_is_listed_with_its_reason() {
    let all = recordings();
    assert!(all.len() > 40, "found only {} recordings: the walk lost them ({})", all.len(), crates().display());
    let mut stamped = 0;
    let mut bad = Vec::new();
    for p in &all {
        let name = rel(p);
        let raw = std::fs::read(p).unwrap();
        let doc = pyjson::loads_text(&raw).unwrap_or_else(|e| panic!("{name} does not parse: {e:?}"));
        let listed = UNSTAMPED.iter().find(|(f, _)| *f == name);
        match (about_of(&doc), listed) {
            (None, Some(_)) => {}
            (None, None) => bad.push(format!("{name}: a recording with no `_about`; give it one that ends with the stamp, or list it in UNSTAMPED with the reason it cannot have one")),
            (Some(_), Some(_)) => bad.push(format!("{name}: it has an `_about` now, so take it off UNSTAMPED")),
            (about, None) => match about_problem(about) {
                Some(why) => bad.push(format!("{name}: {why}")),
                None => stamped += 1,
            },
        }
    }
    for (f, why) in UNSTAMPED {
        assert!(!why.trim().is_empty());
        assert!(all.iter().any(|p| rel(p) == *f), "UNSTAMPED names {f}, which is not a recording any more: take it off the list");
    }
    assert!(bad.is_empty(), "recordings that do not carry the provenance:\n{}", bad.join("\n"));
    assert!(stamped >= 30, "only {stamped} recordings carry the stamp; the 30 of the cutover are not all here");
}

#[test]
fn the_stamp_names_the_trees_and_says_it_is_not_the_frozen_commit() {
    let s = frozen_said::PROVENANCE;
    for must in ["c1b1bc7e7a32582b9ac93791f7f3e03fd3148782", "f2ddb1ef9e516ad8ddac46e119ad5467f8164e28", "b6be8880", "f27d54c4fef9904b5d541f785ea47a19a010bd2d", "NOT f22224b itself", "D-9", "C-10"] {
        assert!(s.contains(must), "the stamp lost {must}");
    }
}

/// A source file that names git `f22224b` as where a recording came from.
fn old_claim(text: &str) -> Option<usize> {
    text.lines().position(|l| l.contains("git `f22224b`") || l.contains("git f22224b"))
}

#[test]
fn no_source_still_says_a_recording_came_from_git_f22224b() {
    let mut files = Vec::new();
    fn walk(at: &Path, out: &mut Vec<PathBuf>) {
        for e in std::fs::read_dir(at).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                if p.file_name().is_some_and(|n| n == "target" || n == "data") {
                    continue;
                }
                walk(&p, out);
            } else if p.extension().is_some_and(|x| x == "rs") {
                out.push(p);
            }
        }
    }
    walk(&crates(), &mut files);
    let mut bad = Vec::new();
    for f in &files {
        // this file quotes the phrase to forbid it
        if f.ends_with("frozen_provenance.rs") {
            continue;
        }
        let text = std::fs::read_to_string(f).unwrap_or_else(|e| panic!("{}: {e}", f.display()));
        if let Some(n) = old_claim(&text) {
            bad.push(format!("{}:{}", f.display(), n + 1));
        }
    }
    assert!(bad.is_empty(), "these still say the recordings came from git f22224b (they came from `frozen_said::PROVENANCE`):\n{}", bad.join("\n"));
}

// ---------------------------------------------------------------------------------------------------------------------
// controls: each way a recording can drift is caught
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn the_checks_above_catch_each_way_a_label_drifts() {
    let good = format!("What it said (recorded at the cutover). Provenance: {}.", frozen_said::PROVENANCE);
    assert_eq!(about_problem(Some(&good)), None);
    assert!(about_problem(None).is_some(), "no `_about`");
    assert!(about_problem(Some("What it said (git f22224b, recorded at the cutover).")).is_some(), "the old label");
    assert!(about_problem(Some(&format!("{good} Later: git f22224b."))).is_some(), "a stamp that is no longer last");
    let other_tree = good.replace("c1b1bc7e7a32582b9ac93791f7f3e03fd3148782", "0000000000000000000000000000000000000000");
    assert!(about_problem(Some(&other_tree)).is_some(), "a different tree hash");
    assert!(about_problem(Some(&good.replace("so NOT f22224b itself", "so f22224b itself"))).is_some(), "an edited stamp");
    assert!(old_claim("// RECORDED (git `f22224b`, the root)").is_some());
    assert!(old_claim("// RECORDED (the `iris/` tree `c1b1bc7e`, not `f22224b`)").is_none());
}

// ---------------------------------------------------------------------------------------------------------------------
// frozen_said's own promise: a test that leaves a recorded answer unasked fails
// ---------------------------------------------------------------------------------------------------------------------

fn caught(f: impl FnOnce() + std::panic::UnwindSafe) -> Option<String> {
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let r = std::panic::catch_unwind(f);
    std::panic::set_hook(hook);
    r.err().map(|e| e.downcast_ref::<String>().cloned().or_else(|| e.downcast_ref::<&str>().map(|s| (*s).to_string())).unwrap_or_default())
}

#[test]
fn a_test_that_leaves_an_answer_unasked_fails_at_its_end() {
    let msg = caught(|| {
        let _every = frozen_said::every("frozen_said_control");
        let _ = frozen_said::said("frozen_said_control", &[]); // the second recorded answer is never asked
    });
    let msg = msg.expect("a test that asked for 1 of its 2 recorded answers must fail");
    assert!(msg.contains("left 1 unasked") && msg.contains("#2"), "{msg}");
}

#[test]
fn a_test_that_asks_for_every_answer_passes() {
    let _every = frozen_said::every("frozen_said_control");
    assert_eq!(frozen_said::said("frozen_said_control", &[]).stdout, "first");
    assert_eq!(frozen_said::said("frozen_said_control", &[]).stdout, "second");
}

#[test]
fn a_test_that_opts_out_with_a_reason_may_leave_answers_unasked() {
    frozen_said::some("a control: the second answer is left on purpose");
    assert_eq!(frozen_said::said("frozen_said_control", &[]).stdout, "first");
}

#[test]
fn a_call_with_no_declaration_and_an_opt_out_with_no_reason_both_panic() {
    let msg = caught(|| {
        let _ = frozen_said::said("frozen_said_control", &[]);
    })
    .expect("an undeclared call must panic");
    assert!(msg.contains("without saying how it uses them"), "{msg}");
    let msg = caught(|| frozen_said::some("  ")).expect("an opt-out with no reason must panic");
    assert!(msg.contains("needs the reason"), "{msg}");
}
