//! P8-33: `iris_ritual::emulation` is the ONE door to `Emulation.*` (the Python's `tests/test_variants.py::TestAHelperOwnsTheOnlyDoor`). Every emulation call iris
//! makes goes through it, so the claim "this binary honours it" is made, measured and read back in one place. A second module that spells an `Emulation.` command
//! out is a second place that can apply one and never read it back.

use std::fs;
use std::path::{Path, PathBuf};

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn no_module_but_the_emulation_door_sends_an_emulation_command() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    for entry in fs::read_dir(&crates).expect("the crates directory").flatten() {
        rust_files(&entry.path().join("src"), &mut files);
    }
    assert!(files.len() > 100, "the walk found the source: {}", files.len());
    let mut hits = Vec::new();
    for file in files {
        let name = file.to_string_lossy().into_owned();
        // the door itself, and the protocol bindings the generator writes from the pinned protocol
        if name.ends_with("iris-ritual/src/emulation.rs") || name.ends_with("iris-cdp/src/generated.rs") {
            continue;
        }
        for (n, line) in fs::read_to_string(&file).unwrap_or_default().lines().enumerate() {
            let code = line.trim_start();
            if !code.starts_with("//") && code.contains("\"Emulation.") {
                hits.push(format!("{name}:{}: {code}", n + 1));
            }
        }
    }
    assert!(hits.is_empty(), "an Emulation command outside the one door:\n{}", hits.join("\n"));
}
