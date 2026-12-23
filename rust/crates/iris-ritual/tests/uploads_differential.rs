//! P8-38: the upload door through the Rust port and through the frozen Python over the SAME fixture tree, compared key for key and in key order (I-6, T-18).
//!
//! Part A (`pure`) runs every judging function on the inputs the frozen worker (`tests/uploads_differential_worker.py`) ran them on, and reads those inputs FROM the worker's output
//! so the two lists cannot drift: the cap, the root, the deny list (about 150 names, as a file and as a directory), `check_path` over 40 spellings of a path, `check_paths`, the stage
//! name, `human_roots` and `root_allowed`. Part B (`browser`) runs the verb over one page in a real Chrome twice (here over `RealDrive`, in the worker over the frozen `uploads.upload`),
//! on one fixed port and one private root so every url and path is the same string, and compares each result WHOLE.
//!
//! **What is masked, and why (nothing else is):** (A) a path with an NTFS 8.3 alias component (`NAME~N`) is a credential here and not in the frozen Python, in two halves. (A1) a directory
//! component, because the write door's shared list the deny list reuses carries the rule (P8-30 review F1, `docs/gotchas/cli-mcp-inputs.md` #94). (A2) the final component of a file, which
//! only the upload door judges, because it READS a file that exists and so can be handed an alias (security audit of 2026-12-07, finding 1). Each is masked only where the Rust cause is
//! exactly that rule's sentence, the Python says none, and the input has the shape where the rule looks, and each count is asserted. (B) the CDP backend node id inside a `ref` is Chrome's choice per process; it is compared as a shape (an integer). The lone-surrogate
//! spellings the Python can be handed over MCP are not in the lists (the lists are Rust strings read from the worker's output, and a bare `String` holds none; iris's `Value::Str` holds one as the U+10FFFF stand-in of `string_of`, and
//! `uploads::utf8` that reads it is held by `uploads_door.rs`: `a_lone_surrogate_is_not_a_path_and_not_a_root_and_its_stand_in_spelling_is_never_a_file_name`).
//! **Without a browser Part B FAILS and never skips** (`common::chrome`).

mod common;

use std::fs;
use std::net::TcpListener;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use common::*;
use iris_cdp::{Browser, Deadline, DialogPolicy, LaunchOptions};
use iris_proc::profile::ProfileDir;
use iris_ritual::act::hooks::RealHooks;
use iris_ritual::act::real::{ActState, RealDrive};
use iris_ritual::observe::{self, RefTable};
use iris_ritual::settle::RealClock;
use iris_ritual::uploads::{self, Judge, MIB};
use iris_state::dirs::Platform;
use iris_state::json;
use iris_verdict::Value;

const PAGE: &str = include_str!("data/uploads_page.html");

fn within(secs: u64) -> Deadline {
    Deadline::after(Duration::from_secs(secs))
}

/// The fixture tree: `up/` is the root, `outside/` holds what must stay out, `state/` is iris's own.
fn build(base: &Path) {
    let _ = fs::remove_dir_all(base);
    for d in ["up/sub", "up/secrets", "outside", "state"] {
        fs::create_dir_all(base.join(d)).unwrap();
    }
    let put = |rel: &str, bytes: &[u8]| fs::write(base.join(rel), bytes).unwrap();
    put("up/a.txt", b"aaaa");
    put("up/b.txt", b"bb");
    put("up/sub/c.txt", b"c");
    put("up/.env", b"SECRET=1");
    put("up/id_rsa", b"-----BEGIN-----");
    put("up/secrets/x.txt", b"x");
    put("up/photo.PEM", b"pem");
    put("up/\u{fc}n\u{ef}.txt", b"unicode name");
    put("outside/loot.txt", b"not yours");
    put("outside/loot2.txt", b"also not yours");
    symlink("../outside/loot.txt", base.join("up/link-out")).unwrap();
    symlink("a.txt", base.join("up/link-in")).unwrap();
    symlink("sub", base.join("up/link-dir")).unwrap();
    fs::hard_link(base.join("outside/loot2.txt"), base.join("up/hard")).unwrap();
    let fifo = std::ffi::CString::new(base.join("up/fifo").to_str().unwrap()).unwrap();
    // SAFETY: `mkfifo` is given a NUL-terminated path this test owns.
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    fs::File::create(base.join("up/big.bin")).unwrap().set_len(26 * 1024 * 1024).unwrap();
    fs::File::create(base.join("up/exact.bin")).unwrap().set_len(25 * 1024 * 1024).unwrap();
    fresh_stage(base);
}

/// A second root, `share/alice/up`, under a directory with search and no read (mode 0311): the tree the walk opened `O_RDONLY` and refused (review, 2026-12-07, LOW 1). Only the pure test
/// builds it, and it hands the mode back when it ends ([`Reopen`]).
fn build_search_only(base: &Path) -> Reopen {
    let up = base.join("share/alice/up");
    fs::create_dir_all(up.join("sub")).unwrap();
    fs::write(up.join("a.txt"), b"aaaa").unwrap();
    fs::write(up.join("sub/c.txt"), b"c").unwrap();
    fs::write(up.join(".env"), b"SECRET=1").unwrap();
    symlink("../../../outside/loot.txt", up.join("link-out")).unwrap();
    symlink("a.txt", up.join("link-in")).unwrap();
    let share = base.join("share");
    fs::set_permissions(&share, fs::Permissions::from_mode(0o311)).unwrap();
    Reopen(share)
}

/// Gives a directory its mode back when it drops, pass or panic, so the tree can be removed.
struct Reopen(PathBuf);

impl Drop for Reopen {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
    }
}

fn fresh_stage(base: &Path) {
    let _ = fs::remove_dir_all(base.join("state/artifacts"));
    fs::create_dir_all(base.join("state/artifacts/sX")).unwrap();
    fs::set_permissions(base.join("state/artifacts/sX"), fs::Permissions::from_mode(0o700)).unwrap();
}

fn env_for(name: &str, base: &Path) -> Private {
    let mut private = Private::new(name);
    private.set("IRIS_SESSIONS", &base.join("state/sessions.json").to_string_lossy());
    private.set("IRIS_STATE", &base.join("state/servers.json").to_string_lossy());
    private
}

fn checkout() -> String {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    fs::canonicalize(root).unwrap().to_string_lossy().into_owned()
}

/// The checkout the pure judging is asked about: a path that holds no credential-directory component. The recording's checkout was a path with no such component either (the frozen answer for a file
/// under its `flows/` is "iris's own state"), and a real checkout such as `~/.claude/worktrees/x` holds one (`.claude`), which would change the answer for a reason that is the box's.
const NEUTRAL_CHECKOUT: &str = "/srv/iris-checkout";

/// What the frozen Python's `uploads` answered over the fixture tree (recorded from the frozen tree; no Python runs here): `$BASE` is the fixture tree, `$DIR` the private root, `$PORT` the page's
/// port and `$CHECKOUT` the repository root, each in this run's spelling.
fn frozen_answers(mode: &str, base: &Path, port: u16, private: &Private) -> Vec<Value> {
    let (base_s, dir_s, port_s, checkout_s) = (base.to_string_lossy().into_owned(), private.root.to_string_lossy().into_owned(), port.to_string(), NEUTRAL_CHECKOUT.to_string());
    let text = frozen(&format!("uploads_differential-{mode}"), &[("$BASE", base_s.as_str()), ("$DIR", dir_s.as_str()), ("$PORT", port_s.as_str()), ("$CHECKOUT", checkout_s.as_str())]);
    match json::loads(&text).unwrap() {
        Value::List(l) => l,
        other => panic!("{other:?}"),
    }
}

fn list(v: &Value) -> &[Value] {
    match v {
        Value::List(l) => l,
        other => panic!("not a list: {other:?}"),
    }
}

fn text(v: &Value) -> String {
    v.as_str().unwrap_or_else(|| panic!("not text: {v:?}")).to_string()
}

fn opt_text(v: &Option<String>) -> Value {
    v.as_ref().map_or(Value::Null, |s| Value::Str(s.clone()))
}

fn checked(c: &uploads::Checked) -> Value {
    Value::List(vec![Value::Str(c.real.clone()), Value::Str(c.base.clone()), Value::Int(c.size)])
}

/// A map over a worker's recorded inputs: the Rust answer for each, in the shape the worker wrote.
fn answer(step: &str, input: &Value, judge: &Judge<'_>, real_root: &str, search_only_root: &str) -> Value {
    match step {
        "cap" => {
            let given = if matches!(input, Value::Null) { None } else { Some(input) };
            let (mb, note) = uploads::cap_mb(given);
            Value::List(vec![Value::Int(mb), opt_text(&note)])
        }
        "roots" => match judge.check_root(&text(input), None, None, None) {
            Ok(real) => Value::List(vec![Value::Str(real), Value::Null]),
            Err(why) => Value::List(vec![Value::Null, Value::Str(why)]),
        },
        "credential_cause_file" | "credential_cause_dir" => opt_text(&judge.credential_cause(&text(input), step.ends_with("dir"), None)),
        "check_path" => match judge.check_path(input, real_root, 25 * MIB, None) {
            Ok(c) => Value::List(vec![checked(&c), Value::Null]),
            Err(why) => Value::List(vec![Value::Null, why]),
        },
        "check_path_search_only" => match judge.check_path(input, search_only_root, 25 * MIB, None) {
            Ok(c) => Value::List(vec![checked(&c), Value::Null]),
            Err(why) => Value::List(vec![Value::Null, why]),
        },
        "check_paths" => {
            let args = list(input);
            let cap = match &args[1] {
                Value::Int(i) => *i,
                other => panic!("{other:?}"),
            };
            match judge.check_paths(Some(&args[0]), real_root, cap, None) {
                Ok(items) => Value::List(vec![Value::List(items.iter().map(checked).collect()), Value::Null]),
                Err(why) => Value::List(vec![Value::List(vec![]), why]),
            }
        }
        "stage_name" => Value::Str(uploads::stage_name(&text(input))),
        "human_roots" => {
            let mut env = std::collections::HashMap::new();
            if let Some(Value::Str(v)) = input.get("IRIS_UPLOAD_ROOTS") {
                env.insert("IRIS_UPLOAD_ROOTS".to_string(), v.clone());
            }
            let (roots, notes) = judge.human_roots(&env);
            Value::List(vec![Value::List(roots.into_iter().map(Value::Str).collect()), Value::List(notes.into_iter().map(Value::Str).collect())])
        }
        "root_allowed" => {
            let args = list(input);
            let roots: Vec<String> = list(&args[1]).iter().map(text).collect();
            Value::Bool(uploads::root_allowed(&text(&args[0]), &roots))
        }
        "constants" => Value::List(vec![
            Value::Int(uploads::MAX_FILES as i64),
            Value::Int(uploads::MIN_ROOT_DEPTH as i64),
            Value::Int(uploads::STAGE_TOTAL_BYTES),
            Value::Int(uploads::DEFAULT_MAX_MB),
            Value::Int(uploads::MIN_MB),
            Value::Int(uploads::MAX_MB),
            Value::Str(uploads::not_allowed_reason()),
            uploads::off_result(),
        ]),
        other => panic!("a step the worker wrote and this test does not know: {other}"),
    }
}

#[test]
fn every_judging_function_answers_as_the_frozen_python_does_over_the_same_inputs() {
    let base = std::env::temp_dir().join(format!("iris-up-diff-pure-{}", std::process::id()));
    build(&base);
    let _reopen = build_search_only(&base);
    let private = env_for("up-diff-pure", &base);
    let theirs = frozen_answers("pure", &base, 0, &private);
    let judge = Judge::new(&private.env, Platform::Linux, Some(NEUTRAL_CHECKOUT.to_string()));
    let real_root = judge.check_root(&base.join("up").to_string_lossy(), None, None, None).expect("the fixture root");
    let search_only_root = judge.check_root(&base.join("share/alice/up").to_string_lossy(), None, None, None).expect("the search-only root");
    let (mut compared, mut steps, mut masked, mut masked_leaf) = (0, 0, 0, 0);
    let mut failures: Vec<String> = Vec::new();
    for step in &theirs {
        let name = text(step.get("step").unwrap());
        let inputs = list(step.get("input").unwrap());
        let results = list(step.get("result").unwrap());
        assert_eq!(inputs.len(), results.len(), "{name}");
        steps += 1;
        for (input, want) in inputs.iter().zip(results) {
            let got = answer(&name, input, &judge, &real_root, &search_only_root);
            compared += 1;
            // MASK A: the 8.3 rule the Rust door has and the Python lacks, in its two halves. (A1) a DIRECTORY component shaped `NAME~N`: the write door's shared list. (A2) the FINAL component of a
            // file, which only the upload door judges (a file it reads can be an alias, one a write is about to create cannot; audit 2026-12-07, finding 1). Each is exact: the Rust cause is that
            // rule's own sentence, the Python says none, and the input has the shape where the rule looks.
            let shaped = |c: &str| c.contains('~');
            let a1 = matches!((&got, want), (Value::Str(g), Value::Null) if g.starts_with("a startup, key or system location (an NTFS 8.3 short name") && text(input).split('/').any(shaped));
            let a2 = matches!((&got, want), (Value::Str(g), Value::Null) if g.starts_with("a name shaped like an NTFS 8.3 short name") && text(input).rsplit('/').next().is_some_and(shaped));
            if a1 || a2 {
                eprintln!("MASKED {name} {input:?}");
                masked += 1;
                masked_leaf += usize::from(a2);
                continue;
            }
            if &got != want {
                failures.push(format!("{name}: input {input:?}\n  rust:   {got:?}\n  python: {want:?}"));
            }
        }
    }
    drop(_reopen);
    let _ = fs::remove_dir_all(&base);
    assert!(failures.is_empty(), "{} of {compared} answers differ:\n{}", failures.len(), failures.join("\n"));
    assert_eq!(steps, 11, "the worker's steps");
    assert_eq!(masked - masked_leaf, 5, "the NTFS 8.3 DIRECTORY inputs the Rust door refuses and the frozen Python admits (3 names, as a file and as a directory, less the one the Python's leaf rules already catch)");
    assert_eq!(masked_leaf, 1, "the NTFS 8.3 FINAL-component input (`KEYS~1.TXT` as a file) the Rust upload door refuses and the frozen Python admits");
    eprintln!("pure: {} answers over {steps} functions equal to the frozen Python, {masked} masked (NTFS 8.3: {masked_leaf} of them a final component, stricter in Rust)", compared - masked);
}

struct Rig<'a> {
    browser: Browser,
    page: iris_cdp::Page,
    state: ActState,
    refs: RefTable,
    env: &'a Private,
    root: String,
    stage: String,
    _profile: ProfileDir,
}

impl<'a> Rig<'a> {
    fn new(base: &Path, port: u16, private: &'a Private) -> Rig<'a> {
        let profile = ProfileDir::create(&std::env::temp_dir()).expect("profile dir");
        let mut opts = LaunchOptions::new(chrome(), profile.path());
        opts.dialogs = DialogPolicy::Hold;
        opts.window = (1280, 800);
        let browser = Browser::launch(&opts).unwrap_or_else(|e| panic!("launch: {e}"));
        {
            let mut st = browser.emulated();
            st.window = Some((1280, 800));
            st.dpr = Some(1.0);
        }
        let page = browser.attach_page(within(15)).unwrap_or_else(|e| panic!("attach: {e}"));
        assert!(browser.discover_targets(&page.target_id, within(5)), "Chrome took target discovery");
        browser.navigate(&page, &format!("http://127.0.0.1:{port}/"), within(20)).expect("navigate");
        browser.evidence_arm();
        let mut refs = RefTable::default();
        observe::observe(&browser, &page, &mut refs, observe::DEFAULT_BUDGET, observe::TIMEOUT, 0.0, None, &RealClock::new());
        let root = Judge::new(&private.env, Platform::Linux, Some(checkout())).check_root(&base.join("up").to_string_lossy(), None, None, None).expect("root");
        let stage = base.join("state/artifacts/sX").to_string_lossy().into_owned();
        Rig { browser, page, state: ActState::default(), refs, env: private, root, stage, _profile: profile }
    }

    fn token(&self, name: &str) -> String {
        self.refs.observed().iter().find(|r| r.name.contains(name)).unwrap_or_else(|| panic!("no ref named {name:?}")).token.clone()
    }

    fn upload(&mut self, token: &str, paths: &[String]) -> Value {
        let raws = Value::List(paths.iter().map(|p| Value::Str(p.clone())).collect());
        let judge = Judge::new(&self.env.env, Platform::Linux, Some(checkout()));
        let mut hooks = RealHooks::new(&self.env.env);
        let mut d = RealDrive::new(&self.browser, &self.page, &mut self.state);
        judge.upload(&mut d, &self.refs, token, Some(&raws), &self.root, 25 * MIB, Some("blackhole"), None, 10.0, &self.stage, &mut hooks).expect("a step")
    }
}

/// The steps of the worker's `STEPS`, in order: (label, the input's aria-label, the paths).
fn steps(base: &Path) -> Vec<(&'static str, &'static str, Vec<String>)> {
    let s = |v: &[&str]| v.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();
    let outside = format!("{}/outside/loot.txt", base.display());
    vec![
        ("one", "Pick one", s(&["a.txt"])),
        ("one again", "Pick one", s(&["a.txt"])),
        ("many", "Pick many", s(&["a.txt", "b.txt"])),
        ("two into one", "Pick one", s(&["a.txt", "b.txt"])),
        ("disabled", "Pick off", s(&["a.txt"])),
        ("directory input", "Pick dir", s(&["a.txt"])),
        ("text input", "Plain text", s(&["a.txt"])),
        ("dotenv", "Pick many", s(&[".env"])),
        ("id_rsa", "Pick many", s(&["id_rsa"])),
        ("secrets dir", "Pick many", s(&["secrets/x.txt"])),
        ("dotdot", "Pick many", s(&["../outside/loot.txt"])),
        ("absolute outside", "Pick many", vec![outside]),
        ("link out", "Pick many", s(&["link-out"])),
        ("link in", "Pick many", s(&["link-in"])),
        ("missing", "Pick many", s(&["missing.txt"])),
        ("directory", "Pick many", s(&["sub"])),
        ("hard link", "Pick many", s(&["hard"])),
        ("fifo", "Pick many", s(&["fifo"])),
        ("too large", "Pick many", s(&["big.bin"])),
        ("none given", "Pick many", vec![]),
        ("too many", "Pick many", vec!["a.txt".to_string(); 9]),
        ("second entry bad", "Pick many", s(&["a.txt", "missing.txt"])),
        ("rewritten", "Pick rw", s(&["a.txt"])),
        ("cleared", "Pick clr", s(&["a.txt"])),
        ("removed", "Pick rm", s(&["a.txt"])),
    ]
}

fn scenario(base: &Path, port: u16, private: &Private) -> Vec<Value> {
    let mut rig = Rig::new(base, port, private);
    let mut out = Vec::new();
    for (label, name, paths) in steps(base) {
        let token = rig.token(name);
        let res = rig.upload(&token, &paths);
        out.push(Value::Dict(vec![("step".into(), Value::Str(label.into())), ("result".into(), res)]));
    }
    // the ref outlives its element
    let token = rig.token("Plain text");
    rig.browser.page_world_evaluate(&rig.page.session, "document.getElementById('txt').remove()", within(10)).expect("remove");
    let res = rig.upload(&token, &["a.txt".to_string()]);
    out.push(Value::Dict(vec![("step".into(), Value::Str("stale".into())), ("result".into(), res)]));
    out.push(Value::Dict(vec![("step".into(), Value::Str("off".into())), ("result".into(), uploads::off_result())]));
    // last: the dialog it raises stays open (a held session never answers one)
    let token = rig.token("Pick dlg");
    let res = rig.upload(&token, &["a.txt".to_string()]);
    out.push(Value::Dict(vec![("step".into(), Value::Str("dialog".into())), ("result".into(), res)]));
    out
}

/// THE ONE MASK: a `ref`'s `backend_node_id` is Chrome's number for a node in THIS browser process, so it is compared as "an integer on both sides".
fn mask(v: &Value) -> Value {
    match v {
        Value::List(l) => Value::List(l.iter().map(mask).collect()),
        Value::Dict(d) => Value::Dict(
            d.iter()
                .map(|(k, v)| if k == "backend_node_id" && matches!(v, Value::Int(_)) { (k.clone(), Value::Str("<node>".into())) } else { (k.clone(), mask(v)) })
                .collect(),
        ),
        other => other.clone(),
    }
}

#[test]
fn the_verb_answers_over_one_page_as_the_frozen_python_does_in_every_outcome() {
    let _g = serial();
    let port = TcpListener::bind(("127.0.0.1", 0)).unwrap().local_addr().unwrap().port();
    let base = std::env::temp_dir().join(format!("iris-up-diff-page-{}", std::process::id()));
    build(&base);
    let private = env_for("up-diff-page", &base);
    let mine = {
        let _site = Fixture::start_on(port, |_, _| Reply::html(PAGE));
        let out = scenario(&base, port, &private);
        std::thread::sleep(Duration::from_millis(300));
        out
    };
    let theirs = frozen_answers("browser", &base, port, &private);
    let _ = fs::remove_dir_all(&base);
    assert_eq!(mine.len(), theirs.len(), "the same number of steps");
    let mut failures = Vec::new();
    for (m, t) in mine.iter().zip(&theirs) {
        let (m, t) = (mask(m), mask(t));
        if m != t {
            failures.push(format!("step {:?} differs:\n  rust:   {m:?}\n  python: {t:?}", m.get("step")));
        }
    }
    assert!(failures.is_empty(), "{} of {} steps differ:\n{}", failures.len(), mine.len(), failures.join("\n"));
    eprintln!("browser: {} steps equal to the frozen Python", mine.len());
}
