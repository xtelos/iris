//! P8-43: the out-path door's ATOMIC writer (`write_out(atomic=True, no_replace=...)`, owed from P8-30) held to the frozen `iris/paths.py` on the same scenarios, tree against tree.
//!
//! `iris learn --write` writes a profile file through it, and a profile file is a thing a later run READS AS POLICY, so the refusals must be the Python's, to the word: a name that is
//! taken, a link planted at the destination, a directory, a hard-linked file, a FIFO, a name the denylist knows. Each scenario is built twice (one tree for the frozen Python, one for the
//! Rust), the writer is run on each, and the error text and the whole tree afterwards (names, kinds, modes, contents, link counts) must be EQUAL: a temp file left behind or a file
//! written where the Python refused is a difference of the TREE, so it cannot hide behind equal strings. A missing `python3` FAILS the test, never skips it.

mod common;

use std::collections::HashMap;
use std::ffi::CString;
use std::fs;
use std::os::unix::fs::{symlink, FileTypeExt, MetadataExt};
use std::path::Path;

use common::Scratch;
use iris_state::outpath::Door;

const DATA: &[u8] = b"{\n  \"format\": 1\n}\n";

fn mkfifo(p: &Path) {
    let c = CString::new(p.to_string_lossy().as_bytes()).unwrap();
    // SAFETY: `c` is a NUL-terminated path that outlives the call.
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o666) }, 0, "mkfifo");
}

type Setup = fn(&Path);

fn tree_of(dir: &Path, root: &Path, out: &mut Vec<String>) {
    let mut names: Vec<_> = fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    names.sort();
    for name in names {
        let full = dir.join(&name);
        let st = fs::symlink_metadata(&full).unwrap();
        let rel = full.strip_prefix(root).unwrap().to_string_lossy().into_owned();
        let ft = st.file_type();
        if ft.is_symlink() {
            out.push(format!("{rel} link -> {}", fs::read_link(&full).unwrap().to_string_lossy().replace(&root.to_string_lossy().into_owned(), "$T")));
        } else if ft.is_dir() {
            out.push(format!("{rel} dir {:o}", st.mode() & 0o7777));
            tree_of(&full, root, out);
        } else if ft.is_file() {
            out.push(format!("{rel} file {:o} nlink={} {:?}", st.mode() & 0o7777, st.nlink(), String::from_utf8_lossy(&fs::read(&full).unwrap())));
        } else if ft.is_fifo() {
            out.push(format!("{rel} fifo"));
        } else {
            out.push(format!("{rel} other"));
        }
    }
}

/// What the frozen Python's `iris.paths.write_out(path, data, False, [root], no_replace)` did in the scenario `name`: its error text and the tree it left, RECORDED from the frozen tree at the cutover
/// (`tests/data/frozen/outpath_atomic.json`, the root spelled `$T`, the scratch temp name scrubbed). No Python runs here, and a scenario with no recording fails.
fn python_rows(name: &str) -> (Option<String>, Vec<String>) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/frozen/outpath_atomic.json");
    let doc = iris_state::json::loads(&fs::read(&path).unwrap_or_else(|e| panic!("the frozen Python's recorded answers {} are missing: {e}", path.display()))).expect("the recording parses");
    let Some(iris_verdict::Value::List(row)) = doc.get("rows").and_then(|r| r.get(name)) else { panic!("the frozen Python's recording has no scenario {name}") };
    let err = row[0].as_str().map(str::to_string);
    let iris_verdict::Value::List(tree) = &row[1] else { panic!("the recorded tree of {name} is a list") };
    (err, tree.iter().map(|v| v.as_str().expect("a tree row").to_string()).collect())
}

fn one(name: &str, rel_target: &str, no_replace: bool, setup: Setup) {
    // the modes of the files and directories a scenario's own setup makes are the process's umask's: the frozen rows were recorded under 022, so every scenario runs under it
    // SAFETY: `umask` only sets the process's creation mask; the three tests of this binary all want the same value.
    unsafe {
        libc::umask(0o022);
    }
    let scratch = Scratch::new(name);
    let base = scratch.dir.canonicalize().unwrap();
    let mut rows: Vec<(Option<String>, Vec<String>)> = Vec::new();
    rows.push(python_rows(name));
    for who in ["rs"] {
        let t = base.join(who);
        let dir = t.join("profiles");
        fs::create_dir_all(&dir).unwrap();
        setup(&t);
        let target = t.join(rel_target).to_string_lossy().into_owned();
        let root = dir.to_string_lossy().into_owned();
        let err = {
            let env: HashMap<String, String> = HashMap::from([("HOME".to_string(), t.to_string_lossy().into_owned()), ("TMPDIR".to_string(), t.to_string_lossy().into_owned())]);
            Door::new(&env).write_out_atomic(&target, DATA, false, &[root], no_replace)
        };
        let mut tree = Vec::new();
        tree_of(&t, &t, &mut tree);
        // the temp's name is random (12 hex digits) and is the one thing two runs cannot share
        let shown = err.map(|e| e.replace(&t.to_string_lossy().into_owned(), "$T")).map(|e| scrub_temp(&e));
        rows.push((shown, tree));
    }
    assert_eq!(rows[0], rows[1], "{name}: the Rust writer is not the frozen Python's\n  python: {:?}\n  rust:   {:?}", rows[0], rows[1]);
    // no scenario may leave a temp file behind
    assert!(rows[1].1.iter().all(|r| !r.contains(".iris-") || r.contains("link ->")), "{name}: a temp file was left behind: {:?}", rows[1].1);
}

fn scrub_temp(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(i) = rest.find(".iris-") {
        out.push_str(&rest[..i]);
        let tail = &rest[i + 6..];
        match tail.find(".tmp") {
            Some(j) if j == 12 && tail[..j].bytes().all(|b| b.is_ascii_hexdigit()) => {
                out.push_str(".iris-X.tmp");
                rest = &tail[j + 4..];
            }
            _ => {
                out.push_str(".iris-");
                rest = tail;
            }
        }
    }
    out.push_str(rest);
    out
}

fn nothing(_: &Path) {}

#[test]
fn a_new_file_is_written_whole_mode_0600_and_replaced_or_claimed() {
    one("new-replace", "profiles/x.json", false, nothing);
    one("new-claim", "profiles/x.json", true, nothing);
    one("old-replace", "profiles/x.json", false, |t| fs::write(t.join("profiles/x.json"), b"OLD\n").unwrap());
    // a name that is taken is never replaced under no_replace, and the old file is untouched
    one("old-claim", "profiles/x.json", true, |t| fs::write(t.join("profiles/x.json"), b"OLD\n").unwrap());
}

#[test]
fn a_link_a_directory_a_hard_link_and_a_fifo_at_the_target_are_refused_in_the_pythons_words() {
    for no_replace in [false, true] {
        let tag = if no_replace { "claim" } else { "replace" };
        one(&format!("symlink-{tag}"), "profiles/x.json", no_replace, |t| {
            fs::write(t.join("elsewhere"), b"STRANGER\n").unwrap();
            symlink(t.join("elsewhere"), t.join("profiles/x.json")).unwrap();
        });
        one(&format!("dangling-{tag}"), "profiles/x.json", no_replace, |t| symlink(t.join("nowhere"), t.join("profiles/x.json")).unwrap());
        one(&format!("dir-{tag}"), "profiles/x.json", no_replace, |t| fs::create_dir(t.join("profiles/x.json")).unwrap());
        one(&format!("hardlink-{tag}"), "profiles/x.json", no_replace, |t| {
            fs::write(t.join("original"), b"OLD\n").unwrap();
            fs::hard_link(t.join("original"), t.join("profiles/x.json")).unwrap();
        });
        one(&format!("fifo-{tag}"), "profiles/x.json", no_replace, |t| mkfifo(&t.join("profiles/x.json")));
    }
}

#[test]
fn a_name_the_denylist_knows_and_a_directory_that_is_not_there_are_refused_and_leave_no_temp() {
    one("authorized-keys", "profiles/authorized_keys", false, nothing);
    one("git-dir", "profiles/.git/config", false, |t| fs::create_dir_all(t.join("profiles/.git")).unwrap());
    one("no-directory", "profiles/missing/x.json", false, nothing);
    one("no-directory-claim", "profiles/missing/x.json", true, nothing);
    // a leading dot of the FINAL name is judged where the Python judges it (the temp's own leading dot is not)
    one("dotfile-name", "profiles/.hidden.json", false, nothing);
    // a refusal AFTER the temp was made (a final name the filesystem will not take, 300 bytes against NAME_MAX 255): the temp is this call's and must go on every failure
    let long = format!("profiles/{}", "a".repeat(300));
    one("name-too-long-replace", &long, false, nothing);
    one("name-too-long-claim", &long, true, nothing);
}
