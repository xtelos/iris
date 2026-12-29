//! The census (P8-18, SPEC I-3: "no code path enumerates processes by name"): no Rust source file in the tree finds a process by
//! its name, a command line or a `comm`, and none sends a signal 0.
//!
//! What it reads is every `*.rs` under `rust/crates/*/src` and `rust/crates/*/tests` (this file excepted: it names what it forbids).
//! A line that is only a comment is ignored; anything else that matches a rule is a failure naming the file, the line and the rule.
//!
//! The rules, and the one exception each is allowed:
//!
//! * `pgrep`, `pkill`, `killall`, `pidof`, a spawned `ps`: forbidden everywhere. Not one of them is a way to answer "which process
//!   is mine": a name matches a stranger (`chrome-headless-shell` is run by other tools on this box).
//! * a path ending `/comm`, or the word `"comm"`: forbidden everywhere (`/proc/<pid>/comm` is truncated to 15 bytes and is whatever
//!   the process says it is).
//! * a path ending `/cmdline`: only `iris-os/src/linux/snapshot.rs` reads one, for ONE recorded pid it was handed (the check that a
//!   recorded browser's own command line names the recorded profile directory; P8-18, `docs/gotchas/sessions-processes-state.md`).
//! * listing `/proc` (`read_dir` on it): only `iris-os/src/linux/snapshot.rs`, which asks by
//!   process GROUP number, never by name, and only to decide whether a group is empty. It also walks PARENT LINKS from one
//!   recorded leader (`descendants_in`, P8-32: the children a dev server moved out of its group), reading `stat` and nothing else.
//! * `iris-os/src/linux/marked.rs` is the one more that lists `/proc` and reads command lines: it asks for the processes that carry a random folder THIS run of
//!   iris made and handed to an app it launched (a detached service outlives its parent links and its group), never for a name.
//! * `libc::kill(`: only `iris-os/src/linux/sys.rs`, whose one caller refuses a group below 2 and takes a `Sig` that has no zero. `killpg`
//!   and a `kill -0` are forbidden everywhere.
//! * the slot pool (`iris-proc/src/slots.rs`, and the directory and lock calls under it in `iris-os/src/linux/files.rs` and
//!   `flock.rs`) names no signal and no pidfd at all: a pid it reads from `/proc/locks` is displayed.
//!
//! A planted violation fails it (`a_planted_enumeration_fails_the_census`), so a census that scanned nothing would not pass.

use std::fs;
use std::path::{Path, PathBuf};

const FORBIDDEN_EVERYWHERE: &[(&str, &str)] = &[
    ("pgrep", "pgrep finds a process by name"),
    ("pkill", "pkill signals processes by name"),
    ("killall", "killall signals processes by name"),
    ("pidof", "pidof finds a process by name"),
    ("Command::new(\"ps\")", "ps lists processes"),
    ("/comm\"", "a process's comm is a truncated name, never an identity"),
    ("\"comm\"", "a process's comm is a truncated name, never an identity"),
    ("killpg", "a group is signalled through iris_proc::sys::kill_group only"),
    ("kill -0", "a signal 0 is not a liveness probe"),
    ("kill -s 0", "a signal 0 is not a liveness probe"),
];

/// `(needle, why, files allowed to contain it, as paths relative to the crates directory)`.
const FILE_RULES: &[(&str, &str, &[&str])] = &[
    ("/cmdline\"", "only the snapshot reads one command line, for one recorded pid", &["iris-os/src/linux/snapshot.rs", "iris-os/src/linux/marked.rs"]),
    ("libc::kill(", "only sys.rs sends a plain kill, to a group of at least two", &["iris-os/src/linux/sys.rs"]),
];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            if p.file_name().is_some_and(|n| n == "target") {
                continue;
            }
            rust_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

fn is_comment(line: &str) -> bool {
    line.trim_start().starts_with("//")
}

/// Does this line list `/proc` (a `read_dir` whose argument is the proc root)?
fn lists_proc(line: &str) -> bool {
    line.contains("read_dir(") && (line.contains("\"/proc\"") || line.contains("self.root") || line.to_lowercase().contains("proc_root"))
}

const LISTS_PROC_BY_GROUP: &[&str] = &["iris-os/src/linux/snapshot.rs", "iris-os/src/linux/marked.rs"];

const SIGNALS_NOTHING: &[&str] = &["iris-proc/src/slots.rs", "iris-os/src/linux/files.rs", "iris-os/src/linux/flock.rs"];

/// Every violation under `crates` (the directory that holds the crates), as `file:line: rule`.
fn scan(crates: &Path) -> Vec<String> {
    let mut files = Vec::new();
    let Ok(crate_dirs) = fs::read_dir(crates) else { return vec![format!("{}: cannot be read", crates.display())] };
    for c in crate_dirs.flatten() {
        for sub in ["src", "tests"] {
            rust_files(&c.path().join(sub), &mut files);
        }
    }
    let mut found = Vec::new();
    for file in &files {
        let rel = file.strip_prefix(crates).unwrap().to_string_lossy().replace('\\', "/");
        if rel == "iris-proc/tests/census.rs" {
            continue;
        }
        let text = fs::read_to_string(file).unwrap_or_default();
        for (n, line) in text.lines().enumerate() {
            if is_comment(line) {
                continue;
            }
            let mut at = |why: &str| found.push(format!("{rel}:{}: {why}", n + 1));
            for (needle, why) in FORBIDDEN_EVERYWHERE {
                if line.contains(needle) {
                    at(why);
                }
            }
            for (needle, why, allowed) in FILE_RULES {
                if line.contains(needle) && !allowed.contains(&rel.as_str()) {
                    at(why);
                }
            }
            if lists_proc(line) && !LISTS_PROC_BY_GROUP.contains(&rel.as_str()) {
                at("lists /proc outside the group scan");
            }
            if SIGNALS_NOTHING.contains(&rel.as_str()) && ["signal", "pidfd", "kill"].iter().any(|w| line.to_lowercase().contains(w)) {
                at("the slot pool signals nothing and names no pidfd");
            }
        }
    }
    found
}

fn crates_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf()
}

#[test]
fn no_source_file_in_the_tree_enumerates_processes_by_name() {
    let dir = crates_dir();
    let violations = scan(&dir);
    assert!(violations.is_empty(), "{}", violations.join("\n"));
    // and it really read the tree: the files the rules name exist and were scanned
    for must in ["iris-os/src/linux/snapshot.rs", "iris-os/src/linux/marked.rs", "iris-os/src/linux/sys.rs", "iris-os/src/linux/files.rs", "iris-os/src/linux/flock.rs", "iris-proc/src/slots.rs", "iris-state/src/identity.rs"] {
        assert!(dir.join(must).is_file(), "{must}");
    }
}

fn plant(files: &[(&str, &str)]) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let root = std::env::temp_dir().join(format!("iris-census-plant-{}-{}", std::process::id(), NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
    let _ = fs::remove_dir_all(&root);
    for (rel, text) in files {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
    }
    root
}

#[test]
fn a_planted_enumeration_fails_the_census() {
    let clean = plant(&[("x/src/ok.rs", "// pgrep is mentioned only in a comment\nfn f() { let _ = std::fs::read_to_string(\"/proc/1/stat\"); }\n")]);
    assert_eq!(scan(&clean), Vec::<String>::new(), "a comment and a stat read are not an enumeration");
    for (what, line, expect) in [
        ("a pgrep", "fn f() { std::process::Command::new(\"pgrep\"); }", "pgrep"),
        ("a pkill", "fn f() { run(\"pkill -f chrome-headless-shell\"); }", "pkill"),
        ("a comm read", "fn f() { let _ = std::fs::read_to_string(format!(\"/proc/{}/comm\", 1)); }", "comm"),
        ("a command line scan", "fn f() { let _ = std::fs::read(format!(\"/proc/{}/cmdline\", 1)); }", "command line"),
        ("a /proc listing", "fn f() { for _ in std::fs::read_dir(\"/proc\").unwrap() {} }", "lists /proc"),
        ("a /proc listing by the constant", "fn f() { for _ in std::fs::read_dir(snapshot::PROC_ROOT).unwrap() {} }", "lists /proc"),
        ("a plain kill", "fn f() { unsafe { libc::kill(1, 15) }; }", "plain kill"),
        ("a killpg", "fn f() { unsafe { libc::killpg(1, 15) }; }", "group"),
        ("a ps", "fn f() { std::process::Command::new(\"ps\"); }", "ps lists"),
    ] {
        let dir = plant(&[("x/src/bad.rs", &format!("{line}\n"))]);
        let got = scan(&dir);
        assert!(got.iter().any(|v| v.contains(expect) && v.starts_with("x/src/bad.rs:1:")), "{what}: {got:?}");
        let _ = fs::remove_dir_all(&dir);
    }
    // the allowlist is by PATH: the same text in a same-named file of another crate is still a violation
    let elsewhere = plant(&[("other/src/snapshot.rs", "fn f() { let _ = std::fs::read(format!(\"/proc/{}/cmdline\", 1)); }\n"), ("other/src/sys.rs", "fn g() { unsafe { libc::kill(1, 15) }; }\n")]);
    assert_eq!(scan(&elsewhere).len(), 2, "{:?}", scan(&elsewhere));
    // and the slot pool may not signal
    let slots = plant(&[("iris-proc/src/slots.rs", "fn f() { pidfd_send_signal(); }\n")]);
    assert!(scan(&slots).iter().any(|v| v.contains("slot pool")), "{:?}", scan(&slots));
    for d in [clean, elsewhere, slots] {
        let _ = fs::remove_dir_all(d);
    }
}
