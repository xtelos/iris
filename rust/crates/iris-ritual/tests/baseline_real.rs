//! P8-33, against the real browser: the baseline store and the in-Chrome diff (`iris_ritual::baseline`).
//!
//! The diff runs in a scratch document, and Chrome is the image decoder (I-9: iris authors no encoder). What these hold: a compare with no baseline writes NOTHING; a
//! baseline taken somewhere else is `unverified:baseline-env` and never a diff; a size mismatch is reported as both dimensions and never rescaled; a changed page is
//! `fail:visual` with the box it changed in and a diff picture written through the out-path door; and a baseline stamped by the Python (its `iris_version` is its own,
//! C-19) is DIFFED when every other environment field matches (D-13, formerly Q-2), while a real environment change in it
//! still refuses and a Rust baseline of another Rust version still refuses naming `iris_version`.
//!
//! **Without a browser these tests FAIL and never skip** (`common::chrome`).

mod common;

use std::path::PathBuf;
use std::time::Duration;

use common::*;
use iris_cdp::{Browser, Deadline, DialogPolicy, LaunchOptions, Page};
use iris_proc::profile::ProfileDir;
use iris_ritual::baseline;
use iris_state::dirs::Env;
use iris_state::outpath::Door;
use iris_verdict::Value;

struct Rig {
    b: Browser,
    page: Page,
    _profile: ProfileDir,
}

fn rig(window: (u32, u32)) -> Rig {
    let profile = ProfileDir::create(&std::env::temp_dir()).expect("profile dir");
    let mut opts = LaunchOptions::new(chrome(), profile.path());
    opts.window = window;
    opts.dialogs = DialogPolicy::Dismiss;
    let b = Browser::launch(&opts).unwrap_or_else(|e| panic!("launch: {e}"));
    let page = b.attach_page(Deadline::after(Duration::from_secs(15))).unwrap_or_else(|e| panic!("attach: {e}"));
    {
        let mut st = b.emulated();
        st.window = Some((i64::from(window.0), i64::from(window.1)));
        st.dpr = Some(1.0);
        st.binary = Some(opts.exe.to_string_lossy().into_owned());
        st.swiftshader = true;
    }
    Rig { b, page, _profile: profile }
}

fn go(r: &Rig, url: &str) {
    r.b.navigate(&r.page, url, Deadline::after(Duration::from_secs(20))).unwrap_or_else(|e| panic!("navigate {url}: {e}"));
    std::thread::sleep(Duration::from_millis(200));
}

struct Home(PathBuf);

impl Env for Home {
    fn get(&self, name: &str) -> Option<String> {
        let at = |leaf: &str| Some(self.0.join(leaf).to_string_lossy().into_owned());
        match name {
            "HOME" => at("home"),
            "IRIS_SESSIONS" => at("state/iris/sessions.json"),
            "TMPDIR" => at("tmp"),
            _ => None,
        }
    }
}

fn page(color: &str) -> String {
    format!("<!doctype html><meta charset=utf-8><title>t</title><style>body{{margin:0;background:#fff}}.b{{width:300px;height:200px;margin:50px;background:{color}}}</style><div class=b></div><p>Real text.</p>")
}

fn state_of(v: &Value) -> &str {
    v.get("state").and_then(Value::as_str).unwrap_or("?")
}

fn dir_entries(d: &PathBuf) -> usize {
    std::fs::read_dir(d).map_or(0, |r| r.count())
}

#[test]
fn a_baseline_is_recorded_deliberately_compared_without_writing_one_and_a_diff_names_what_changed() {
    let _g = serial();
    let me = Private::new("baseline-store");
    let env = Home(me.tmp());
    let door = Door::new(&env);
    let store = me.tmp().join("baselines");
    let dir = store.to_string_lossy().into_owned();
    let r = rig((1280, 800));
    let red = Fixture::start(|_, _| Reply::html(&page("#c00")));
    go(&r, &red.url("/"));
    // NOTHING IS WRITTEN BY A COMPARE: a first compare that stored the baseline and passed would pass forever on its first run, the broken render included
    let none = baseline::compare(&r.b, &r.page, &door, &dir, "home", 8, 0.001, None, 30.0, true);
    assert_eq!(state_of(&none), "unverified:no-baseline", "{none:?}");
    assert_eq!(dir_entries(&store), 0, "no baseline was invented by storing the capture");
    assert_eq!(none.get("tolerance").and_then(|t| t.get("channel")), Some(&Value::Int(8)), "the tolerances ride along");
    // recording is its own act
    let rec = baseline::record(&r.b, &r.page, &door, &dir, "home", true, &[]);
    assert_eq!(state_of(&rec), "recorded", "{rec:?}");
    assert_eq!(dir_entries(&store), 2, "the image and its sidecar stand together");
    let sidecar = std::fs::read_to_string(store.join("home.json")).unwrap();
    for key in baseline::ENVIRONMENT_KEYS.iter().filter(|k| **k != "device") {
        assert!(sidecar.contains(&format!("\"{key}\"")), "the sidecar stamps {key}: {sidecar}");
    }
    // the same page, the same environment: a match with nothing differing
    let same = baseline::compare(&r.b, &r.page, &door, &dir, "home", 8, 0.001, None, 30.0, true);
    assert_eq!(state_of(&same), "visual-match", "{same:?}");
    assert_eq!(same.get("changed"), Some(&Value::Int(0)));
    // a changed page: `fail:visual`, the box it changed in, and the diff picture written through the out-path door
    let blue = Fixture::start(|_, _| Reply::html(&page("#00c")));
    go(&r, &blue.url("/"));
    let diff = store.join("diff.png");
    let failed = baseline::compare(&r.b, &r.page, &door, &dir, "home", 8, 0.001, Some(&diff.to_string_lossy()), 30.0, true);
    assert_eq!(state_of(&failed), "fail:visual", "{failed:?}");
    assert!(matches!(failed.get("changed"), Some(Value::Int(n)) if *n > 50_000), "{failed:?}");
    assert!(matches!(failed.get("bbox"), Some(Value::List(b)) if b.len() == 4), "{failed:?}");
    assert!(std::fs::read(&diff).is_ok_and(|b| b.starts_with(b"\x89PNG")), "the diff picture was written");
    assert_eq!(failed.get("diff_path").and_then(Value::as_str), Some(diff.to_string_lossy().as_ref()));
    // the tolerance is the caller's and is echoed: a fraction that lets every pixel differ turns the same capture into a match, which is why a caller's number is clamped
    let lenient = baseline::compare(&r.b, &r.page, &door, &dir, "home", 255, 1.0, None, 30.0, true);
    assert_eq!(state_of(&lenient), "visual-match", "a tolerance this wide accepts anything: it is what `sane_tolerances` refuses to be handed as infinity");
}

#[test]
fn a_baseline_taken_somewhere_else_is_never_diffed_and_a_size_mismatch_is_reported_as_both_dimensions() {
    let _g = serial();
    let me = Private::new("baseline-env");
    let env = Home(me.tmp());
    let door = Door::new(&env);
    let store = me.tmp().join("baselines");
    let dir = store.to_string_lossy().into_owned();
    let site = Fixture::start(|_, _| Reply::html(&page("#c00")));
    let wide = rig((1280, 800));
    go(&wide, &site.url("/"));
    assert_eq!(state_of(&baseline::record(&wide.b, &wide.page, &door, &dir, "a", true, &[])), "recorded");
    drop(wide);
    // the same page at another viewport: the stamp disagrees, so a diff would measure the environment
    let narrow = rig((800, 600));
    go(&narrow, &site.url("/"));
    let drift = baseline::compare(&narrow.b, &narrow.page, &door, &dir, "a", 8, 0.001, None, 30.0, true);
    assert_eq!(state_of(&drift), "unverified:baseline-env", "{drift:?}");
    let fields: Vec<&str> = match drift.get("environment") {
        Some(Value::List(l)) => l.iter().filter_map(|d| d.get("field").and_then(Value::as_str)).collect(),
        other => panic!("{other:?}"),
    };
    assert_eq!(fields, ["viewport"], "{drift:?}");
    // a size mismatch with the SAME stamp: the stored picture is another size than the capture, never rescaled
    let small = {
        let ((), vp) = baseline_png(&narrow);
        vp
    };
    std::fs::write(store.join("a.png"), &small).unwrap();
    let mut sidecar = iris_state::json::loads(&std::fs::read(store.join("a.json")).unwrap()).unwrap();
    iris_ritual::result::set(&mut sidecar, "environment", baseline::environment(&narrow.b, None));
    std::fs::write(store.join("a.json"), iris_script::pyrepr::dumps_indent2(&sidecar)).unwrap();
    // the stored PNG is 800 x 600 and the stamp says 800 x 600: the capture here is 800 x 600 too, so make the capture another size by comparing at a different window
    let bigger = rig((800, 700));
    go(&bigger, &site.url("/"));
    iris_ritual::result::set(&mut sidecar, "environment", baseline::environment(&bigger.b, None));
    std::fs::write(store.join("a.json"), iris_script::pyrepr::dumps_indent2(&sidecar)).unwrap();
    let mismatch = baseline::compare(&bigger.b, &bigger.page, &door, &dir, "a", 8, 0.001, None, 30.0, true);
    assert_eq!(state_of(&mismatch), "fail:visual", "{mismatch:?}");
    assert_eq!(mismatch.get("dimensions").and_then(|d| d.get("width")), Some(&Value::Int(800)), "{mismatch:?}");
    assert_eq!(mismatch.get("dimensions").and_then(|d| d.get("height")), Some(&Value::Int(700)));
    assert_eq!(mismatch.get("dimensions").and_then(|d| d.get("baseline_height")), Some(&Value::Int(600)));
    assert!(mismatch.get("reason").and_then(Value::as_str).is_some_and(|r| r.contains("will not rescale to compare")));
}

fn baseline_png(r: &Rig) -> ((), Vec<u8>) {
    ((), iris_ritual::visual::screenshot(&r.b, &r.page, 10.0).expect("a capture"))
}

/// The sidecar as the frozen Python writes it: the Python's version in the stamp, and a null browser build (`visual.record` writes `name`, `environment`, `bytes`, which is what this build writes too).
fn as_the_python_wrote_it(sidecar: &mut Value) {
    let mut stamp = sidecar.get("environment").cloned().unwrap();
    iris_ritual::result::set(&mut stamp, "iris_version", Value::Str(baseline::PYTHON_IRIS_VERSION.to_string()));
    // and no browser build: the frozen `Browser` has no `binary` attribute, so `getattr(b, "binary", None)` is `null` in every sidecar it wrote
    iris_ritual::result::set(&mut stamp, "browser_build", Value::Null);
    iris_ritual::result::set(sidecar, "environment", stamp);
}

fn drift_fields(res: &Value) -> Vec<String> {
    match res.get("environment") {
        Some(Value::List(l)) => l.iter().filter_map(|d| d.get("field").and_then(Value::as_str).map(str::to_string)).collect(),
        other => panic!("{other:?}"),
    }
}

/// D-13 (2026-12-04, formerly Q-2). A sidecar the frozen Python wrote carries `iris_version: 0.3.0.dev0`. Under this build it is
/// DIFFED, because the version is compared only between baselines one implementation wrote; the sidecar on disk keeps its true version (the compare writes nothing).
/// A Rust baseline compared by Rust still names `iris_version` when only the version differs, and a Python baseline whose dpr, browser build or viewport differs
/// is refused naming exactly that field and never the version.
#[test]
fn a_baseline_the_python_recorded_is_diffed_and_a_real_environment_change_in_it_still_refuses() {
    let _g = serial();
    let me = Private::new("baseline-d13");
    let env = Home(me.tmp());
    let door = Door::new(&env);
    let store = me.tmp().join("baselines");
    let dir = store.to_string_lossy().into_owned();
    let site = Fixture::start(|_, _| Reply::html(&page("#c00")));
    let r = rig((1280, 800));
    go(&r, &site.url("/"));
    let rec = baseline::record(&r.b, &r.page, &door, &dir, "py", true, &[]);
    assert_eq!(state_of(&rec), "recorded", "{rec:?}");
    let written = iris_state::json::loads(&std::fs::read(store.join("py.json")).unwrap()).unwrap();
    let mut keys: Vec<&str> = match &written {
        Value::Dict(items) => items.iter().map(|(k, _)| k.as_str()).collect(),
        other => panic!("{other:?}"),
    };
    keys.sort_unstable();
    assert_eq!(keys, ["bytes", "environment", "name"], "the sidecar is exactly the three keys the frozen artifact guards recognise");

    // Rust with Rust, the version is the build's own and equal: a match, as before
    let rust_same = baseline::compare(&r.b, &r.page, &door, &dir, "py", 8, 0.001, None, 30.0, true);
    assert_eq!(state_of(&rust_same), "visual-match", "{rust_same:?}");
    // Rust with Rust, another build of Rust: refused naming the version alone (the rule as written, between one implementation's own stamps)
    let mut older_rust = written.clone();
    let mut stamp = older_rust.get("environment").cloned().unwrap();
    iris_ritual::result::set(&mut stamp, "iris_version", Value::Str("0.0.0".to_string()));
    iris_ritual::result::set(&mut older_rust, "environment", stamp);
    std::fs::write(store.join("py.json"), iris_script::pyrepr::dumps_indent2(&older_rust)).unwrap();
    let res = baseline::compare(&r.b, &r.page, &door, &dir, "py", 8, 0.001, None, 30.0, true);
    assert_eq!(state_of(&res), "unverified:baseline-env", "{res:?}");
    assert_eq!(drift_fields(&res), ["iris_version"], "{res:?}");

    // the Python's own sidecar: diffed, and the file on disk keeps the Python's version and is not touched by the compare
    let mut python = written.clone();
    as_the_python_wrote_it(&mut python);
    let python_text = iris_script::pyrepr::dumps_indent2(&python);
    std::fs::write(store.join("py.json"), &python_text).unwrap();
    let res = baseline::compare(&r.b, &r.page, &door, &dir, "py", 8, 0.001, None, 30.0, true);
    assert_eq!(state_of(&res), "visual-match", "a Python-recorded baseline with every other field equal is diffed: {res:?}");
    assert_eq!(res.get("changed"), Some(&Value::Int(0)));
    assert_eq!(std::fs::read_to_string(store.join("py.json")).unwrap(), python_text, "the sidecar keeps its true version");
    assert!(python_text.contains("0.3.0.dev0"));

    // and a changed page under it is a real `fail:visual`, not an environment refusal
    let blue = Fixture::start(|_, _| Reply::html(&page("#00c")));
    go(&r, &blue.url("/"));
    let failed = baseline::compare(&r.b, &r.page, &door, &dir, "py", 8, 0.001, None, 30.0, true);
    assert_eq!(state_of(&failed), "fail:visual", "{failed:?}");
    go(&r, &site.url("/"));

    // a REAL environment change in a Python-recorded sidecar still refuses, each field alone and named
    for (field, changed) in [
        ("dpr", Value::Int(2)),
        ("browser_build", Value::Str("/some/other/chrome-headless-shell".to_string())),
        ("viewport", Value::List(vec![Value::Int(800), Value::Int(600)])),
        ("os", Value::Str("Darwin".to_string())),
        ("swiftshader", Value::Bool(false)),
        ("applied", Value::Str("resize".to_string())),
        ("device", Value::Str("phone".to_string())),
    ] {
        let mut other = python.clone();
        let mut stamp = other.get("environment").cloned().unwrap();
        iris_ritual::result::set(&mut stamp, field, changed);
        iris_ritual::result::set(&mut other, "environment", stamp);
        std::fs::write(store.join("py.json"), iris_script::pyrepr::dumps_indent2(&other)).unwrap();
        let res = baseline::compare(&r.b, &r.page, &door, &dir, "py", 8, 0.001, None, 30.0, true);
        assert_eq!(state_of(&res), "unverified:baseline-env", "{field}: {res:?}");
        assert_eq!(drift_fields(&res), [field], "{field}: the version is never named for a Python sidecar: {res:?}");
    }
}

/// P8-35 round 2 (review LOW 2): a sidecar the frozen Python wrote under a name that held a lone surrogate (an argv byte that is not UTF-8, which Python reads as a surrogate
/// escape) has `"name": "a\udcff"` in it, because `json.dumps` writes the escape. The Python reads it back, so the baseline exists: a compare reads its environment (here the
/// Python's own version, which D-13 lets through, so a diff) and never says `unverified:no-baseline`, which tells the caller to record over a good one; and a
/// deliberate re-record replaces it, because the sidecar is an artifact iris wrote (`refused:out` said it was not). The matching conformance case is
/// `st-sur-baseline-record-over-a-sidecar-with-a-lone-surrogate-name`.
#[test]
fn a_sidecar_the_python_wrote_with_a_lone_surrogate_name_is_a_baseline_that_exists() {
    let _g = serial();
    let me = Private::new("baseline-surrogate-name");
    let env = Home(me.tmp());
    let door = Door::new(&env);
    let store = me.tmp().join("baselines");
    let dir = store.to_string_lossy().into_owned();
    let site = Fixture::start(|_, _| Reply::html(&page("#c00")));
    let r = rig((1280, 800));
    go(&r, &site.url("/"));
    assert_eq!(state_of(&baseline::record(&r.b, &r.page, &door, &dir, "a_", true, &[])), "recorded");
    // the sidecar as the Python writes it: the same document, the Python's version, and a name that is a lone-surrogate ESCAPE (six characters, never a character)
    let mut sidecar = iris_state::json::loads(&std::fs::read(store.join("a_.json")).unwrap()).unwrap();
    as_the_python_wrote_it(&mut sidecar);
    let text = iris_script::pyrepr::dumps_indent2(&sidecar);
    assert!(text.contains("\"name\": \"a_\""), "{text}");
    let python_text = text.replace("\"name\": \"a_\"", "\"name\": \"a\\udcff\"");
    assert!(python_text.contains("a\\udcff"), "the escape is in the file as six characters: {python_text}");
    std::fs::write(store.join("a_.json"), &python_text).unwrap();

    let res = baseline::compare(&r.b, &r.page, &door, &dir, "a_", 8, 0.001, None, 30.0, true);
    assert_eq!(state_of(&res), "visual-match", "the baseline exists, so it is not `no-baseline`, and it is diffed: {res:?}");

    let again = baseline::record(&r.b, &r.page, &door, &dir, "a_", true, &[]);
    assert_eq!(state_of(&again), "recorded", "a sidecar the Python wrote is an artifact iris wrote, so a deliberate re-record replaces it: {again:?}");
    let after = std::fs::read_to_string(store.join("a_.json")).unwrap();
    assert!(!after.contains("udcff"), "the sidecar was replaced: {after}");
}

/// P8-33 review MED-1: THE PAIR STANDS OR FALLS TOGETHER. The frozen `visual.record` judges the image AND the sidecar with `paths.out_check` (the judgement, the
/// overwrite refusal of a write that left the root, the hard-link refusal) before either is written, so a refusal at the sidecar can never come after the image
/// was replaced. Two scenarios, each one that only the second file refuses: an existing `home.json` iris did not write (under `--outside-root`), and a sidecar
/// with a second hard link. In both the image already on disk must be byte-identical afterwards, and no new one may appear.
#[test]
fn a_refusal_at_the_sidecar_leaves_the_image_where_it_was_so_the_pair_is_written_whole_or_not_at_all() {
    let _g = serial();
    let me = Private::new("baseline-pair");
    let env = Home(me.tmp());
    let door = Door::new(&env);
    let r = rig((1280, 800));
    let red = Fixture::start(|_, _| Reply::html(&page("#c00")));
    let blue = Fixture::start(|_, _| Reply::html(&page("#00c")));

    // 1. an existing non-iris sidecar, written outside the root on purpose: the overwrite refusal belongs to the judgement of the PAIR
    let store = me.tmp().join("foreign");
    std::fs::create_dir_all(&store).unwrap();
    std::fs::write(store.join("home.json"), b"{\"project\": \"not an iris artifact\"}").unwrap();
    let dir = store.to_string_lossy().into_owned();
    go(&r, &blue.url("/"));
    let refused = baseline::record(&r.b, &r.page, &door, &dir, "home", true, &[]);
    assert_eq!(state_of(&refused), "refused:out", "{refused:?}");
    assert!(!store.join("home.png").exists(), "the image was written although its sidecar was refused: {refused:?}");
    assert_eq!(std::fs::read(store.join("home.json")).unwrap(), b"{\"project\": \"not an iris artifact\"}", "the foreign file is untouched");

    // 2. a sidecar with a second hard link: an earlier baseline is recorded, then its sidecar is linked, then a changed page is recorded over it
    let linked = me.tmp().join("linked");
    let ldir = linked.to_string_lossy().into_owned();
    go(&r, &red.url("/"));
    assert_eq!(state_of(&baseline::record(&r.b, &r.page, &door, &ldir, "home", true, &[])), "recorded");
    let before = std::fs::read(linked.join("home.png")).unwrap();
    std::fs::hard_link(linked.join("home.json"), linked.join("planted.json")).unwrap();
    go(&r, &blue.url("/"));
    let again = baseline::record(&r.b, &r.page, &door, &ldir, "home", true, &[]);
    assert_eq!(state_of(&again), "refused:out", "{again:?}");
    assert!(again.get("out_error").and_then(Value::as_str).is_some_and(|e| e.contains("hard links")), "{again:?}");
    assert_eq!(std::fs::read(linked.join("home.png")).unwrap(), before, "the old image stands: it was not replaced beside the sidecar that was refused");
}
