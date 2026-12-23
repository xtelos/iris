//! P8-30: the out-path door held to the frozen `iris/paths.py` on the same scenarios, tree against tree.
//!
//! The frozen Python was run as a PEER (`tests/py/outpath_peer.py`, which called the real `iris.paths`; its answers are RECORDED, no Python runs here) on a list of scenarios the peer
//! itself generates (a seeded fuzz over environments, artifact-root states, links, hard links, FIFOs, sensitive names and case-folding
//! spellings, plus the hand-written ones the 20 `security-out-path` cases name). Each scenario is a fresh directory. The Rust side builds
//! the SAME tree, runs `iris_state::outpath::Door`, and the two rows must be EQUAL: the judgement (error, target, escaped, matched root),
//! the error string of the write, what `named_out` says, and the whole tree afterwards (names, kinds, modes, contents, link counts).
//! A write the Rust makes that the Python did not (or the reverse) is a difference of the TREE, so it cannot hide behind equal strings.
//!
//! Every write lands under the scenario's own directory (the generator keeps `..` to two and never combines the human lift with a system
//! directory); a missing `python3` FAILS these tests, never skips them.

mod common;

use std::collections::HashMap;
use std::ffi::CString;
use std::fs;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use common::Scratch;
use iris_state::json;
use iris_state::outpath::Door;
use iris_verdict::Value;

/// The scenarios run one at a time: each changes the process's working directory.
static CWD: Mutex<()> = Mutex::new(());

fn s(v: &str) -> Value {
    Value::Str(v.to_string())
}

fn opt(v: Option<String>) -> Value {
    v.map_or(Value::Null, Value::Str)
}

fn list<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    match v.get(key) {
        Some(Value::List(l)) => l,
        _ => &[],
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2).map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap()).collect()
}

fn fill(text: &str, t: &str) -> String {
    text.replace("$T", t)
}

fn setup(ops: &[Value], t: &str) {
    for op in ops {
        let Value::List(op) = op else { panic!("an op is a list") };
        let a = |i: usize| match &op[i] {
            Value::Str(x) => fill(x, t),
            other => panic!("{other:?}"),
        };
        let kind = a(0).replace(t, "$T");
        let parent = |p: &str| fs::create_dir_all(Path::new(p).parent().unwrap()).unwrap();
        let mode = |i: usize| match op.get(i) {
            Some(Value::Int(m)) => Some(u32::try_from(*m).unwrap()),
            _ => None,
        };
        match kind.as_str() {
            "dir" => {
                fs::create_dir_all(a(1)).unwrap();
                if let Some(m) = mode(2) {
                    fs::set_permissions(a(1), fs::Permissions::from_mode(m)).unwrap();
                }
            }
            "file" => {
                parent(&a(1));
                fs::write(a(1), unhex(&a(2))).unwrap();
                if let Some(m) = mode(3) {
                    fs::set_permissions(a(1), fs::Permissions::from_mode(m)).unwrap();
                }
            }
            "symlink" => {
                parent(&a(1));
                symlink(a(2), a(1)).unwrap();
            }
            "hardlink" => {
                parent(&a(1));
                fs::hard_link(a(2), a(1)).unwrap();
            }
            "fifo" => {
                parent(&a(1));
                let c = CString::new(a(1)).unwrap();
                // SAFETY: `c` is a NUL-terminated path that outlives the call.
                assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o666) }, 0, "mkfifo");
            }
            "chmod" => fs::set_permissions(a(1), fs::Permissions::from_mode(mode(2).unwrap())).unwrap(),
            other => panic!("{other}"),
        }
    }
}

fn snapshot(dir: &Path, t: &str, rows: &mut Vec<Value>) {
    let mut names: Vec<String> = fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    names.sort();
    let mut dirs = Vec::new();
    for name in &names {
        let full = dir.join(name);
        let st = fs::symlink_metadata(&full).unwrap();
        let rel = full.strip_prefix(t).unwrap().to_string_lossy().into_owned();
        let ft = st.file_type();
        let row = if ft.is_symlink() {
            vec![s(&rel), s("link"), s(&fs::read_link(&full).unwrap().to_string_lossy().replace(t, "$T"))]
        } else if ft.is_dir() {
            dirs.push(full.clone());
            vec![s(&rel), s("dir"), s(&format!("{:o}", st.mode() & 0o7777))]
        } else if ft.is_file() {
            let body = fs::read(&full).unwrap();
            vec![s(&rel), s("file"), s(&hex(&body[..body.len().min(200_000)])), s(&format!("{:o}", st.mode() & 0o7777)), Value::Int(i64::try_from(st.nlink()).unwrap())]
        } else if std::os::unix::fs::FileTypeExt::is_fifo(&ft) {
            vec![s(&rel), s("fifo")]
        } else {
            vec![s(&rel), s("other")]
        };
        rows.push(Value::List(row));
    }
    for d in dirs {
        snapshot(&d, t, rows);
    }
}

fn rust_row(base: &Path, n: usize, sc: &Value) -> Value {
    let t = base.join(format!("s{n}")).to_string_lossy().into_owned();
    fs::create_dir_all(&t).unwrap();
    setup(list(sc, "setup"), &t);
    let env: HashMap<String, String> = match sc.get("env") {
        Some(Value::Dict(d)) => d.iter().map(|(k, v)| (k.clone(), fill(v.as_str().unwrap(), &t))).collect(),
        _ => HashMap::new(),
    };
    let cwd = fill(sc.get("cwd").and_then(Value::as_str).unwrap_or("$T"), &t);
    fs::create_dir_all(&cwd).unwrap();
    std::env::set_current_dir(&cwd).unwrap();
    let path = fill(sc.get("path").and_then(Value::as_str).unwrap(), &t);
    let flag = |k: &str| sc.get(k) == Some(&Value::Bool(true));
    let (outside, directory) = (flag("outside_root"), flag("directory"));
    let extra: Vec<String> = list(sc, "extra_roots").iter().map(|x| fill(x.as_str().unwrap(), &t)).collect();
    let door = Door::new(&env);
    let back = |text: String| text.replace(&t, "$T");
    let j = door.judge(&path, directory, outside, &extra);
    let mut row = vec![("judge".to_string(), Value::List(vec![opt(j.error.map(&back)), opt(j.target.map(&back)), Value::Bool(j.escaped), opt(j.matched.map(&back))]))];
    let mode = sc.get("mode").and_then(Value::as_str).unwrap_or("");
    // `out_check` (P8-33 review round 3): what a pair writer asks of BOTH files before it writes either; it touches nothing, so it is read before the write
    let sample = unhex(sc.get("data_hex").and_then(Value::as_str).unwrap_or(""));
    row.push(("check".to_string(), opt(door.out_check(&path, &sample, outside, &extra).map(&back))));
    if mode == "write" {
        let data = unhex(sc.get("data_hex").and_then(Value::as_str).unwrap_or(""));
        let err = door.write_out(&path, &data, outside, &extra);
        let named = if err.is_none() {
            let n = door.named_out(&path, outside, false, &extra);
            let mut d = vec![("out".to_string(), s(&back(n.out)))];
            if n.outside_root {
                d.push(("outside_root".to_string(), Value::Bool(true)));
            }
            if let Some(note) = n.note {
                d.push(("note".to_string(), s(&back(note))));
            }
            Value::Dict(d)
        } else {
            Value::Null
        };
        row.push(("error".to_string(), opt(err.map(&back))));
        row.push(("named".to_string(), named));
    } else if mode == "prepare" {
        row.push(("error".to_string(), opt(door.prepare_out(&path, directory, outside, &extra).map(&back))));
    }
    if mode == "write" || mode == "prepare" {
        std::env::set_current_dir(base).unwrap();
        let mut rows = Vec::new();
        snapshot(Path::new(&t), &t, &mut rows);
        row.push(("tree".to_string(), Value::List(rows)));
    }
    std::env::set_current_dir(base).unwrap();
    Value::Dict(row)
}

/// A tree may hold a directory made unwritable by a scenario: make everything removable before the scratch is.
fn unlock(dir: &Path) {
    if let Ok(rd) = fs::read_dir(dir) {
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        for e in rd.flatten() {
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                unlock(&e.path());
            }
        }
    }
}

struct Cleanup(PathBuf);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = std::env::set_current_dir(std::env::temp_dir());
        unlock(&self.0);
    }
}

fn compare(seed: u32, count: u32) -> usize {
    let _serial = CWD.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let scratch = Scratch::new(&format!("outpath-{seed}"));
    let _unlock = Cleanup(scratch.dir.clone());
    let base = scratch.dir.canonicalize().unwrap();
    let rs_base = base.join("rs");
    fs::create_dir_all(&rs_base).unwrap();
    // the scenarios the frozen peer's seeded fuzz generated (`outpath_peer.py gen SEED COUNT`) and the rows the frozen `iris.paths` answered over each (`outpath_peer.py DIR FILE`), both RECORDED from
    // the frozen tree at the cutover (`tests/data/frozen/outpath_pair-SEED-COUNT-{scenarios,rows}.json`): no Python runs here, and a recording that is missing fails the test
    let recorded = |kind: &str| {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("tests/data/frozen/outpath_pair-{seed}-{count}-{kind}.json"));
        fs::read_to_string(&path).unwrap_or_else(|e| panic!("the frozen Python's recorded answers {} are missing: {e}", path.display()))
    };
    let (scenarios, want) = (recorded("scenarios"), recorded("rows"));
    let (Ok(Value::List(scenarios)), Ok(Value::List(want))) = (json::loads(scenarios.as_bytes()), json::loads(want.as_bytes())) else { panic!("the peer's output is a JSON list") };
    assert_eq!(scenarios.len(), want.len());
    let (mut wrote, mut refused, mut only_the_check) = (0, 0, 0);
    let mut bad = Vec::new();
    for (n, sc) in scenarios.iter().enumerate() {
        let got = rust_row(&rs_base, n, sc);
        if got != want[n] {
            bad.push(format!("scenario {n}: {}\n  python: {:?}\n  rust:   {:?}", json::dumps_indent(sc, 0).replace('\n', ""), want[n], got));
        }
        // a refusal only `out_check` makes (the overwrite and the hard link): the ones the pair of a baseline needs before either write
        if matches!(want[n].get("check"), Some(Value::Str(_))) && matches!(want[n].get("judge"), Some(Value::List(j)) if j.first() == Some(&Value::Null)) {
            only_the_check += 1;
        }
        match want[n].get("error") {
            Some(Value::Null) => wrote += 1,
            Some(_) => refused += 1,
            None => {}
        }
    }
    assert!(bad.is_empty(), "{} of {} scenarios differ from the frozen Python:\n{}", bad.len(), scenarios.len(), bad.iter().take(6).cloned().collect::<Vec<_>>().join("\n"));
    assert!(wrote > count as usize / 20 && refused > count as usize / 20, "the corpus must reach both outcomes (wrote {wrote}, refused {refused})");
    assert!(only_the_check > 0, "the corpus must reach a refusal that only `out_check` makes (an overwrite or a hard link), or the check is held to nothing");
    scenarios.len()
}

#[test]
fn the_door_is_the_pythons_over_a_seeded_corpus() {
    let n = compare(1, 1000) + compare(2, 600);
    assert!(n >= 1600, "{n}");
}
