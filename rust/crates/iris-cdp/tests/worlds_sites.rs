//! The page-world door's call sites are a CLOSED list (SPEC I-7; `worlds.MAIN_WORLD_SITES` in the frozen Python, and
//! `tests/test_worlds.py::TestEveryPageReadingSiteIsClassified`). Every function in `rust/crates/*/src` that calls
//! `.page_world(` or `.page_world_evaluate(` must be named in `iris_cdp::worlds::MAIN_WORLD_SITES` with its reason, and every name
//! listed there must still be a site. A planted violation fails the scan, so a scan that read nothing would not pass.
//!
//! What it reads is the source text, line by line: a call is a line that is not a comment and contains the call, and its function
//! is the nearest `fn <name>(` above it. That is the same level of rigour as the frozen Python's AST walk for the shapes this
//! codebase writes, and a call hidden behind a macro or a re-exported alias is the residual (named in the gotcha).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use iris_cdp::worlds::MAIN_WORLD_SITES;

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

fn fn_name(line: &str) -> Option<String> {
    let at = line.find("fn ")?;
    let before = &line[..at];
    if !(before.is_empty() || before.ends_with(' ') || before.ends_with('(')) || before.trim_start().starts_with("//") {
        return None;
    }
    let rest = &line[at + 3..];
    let end = rest.find(|c: char| !(c.is_alphanumeric() || c == '_'))?;
    (end > 0 && rest[end..].starts_with(['(', '<'])).then(|| rest[..end].to_string())
}

/// `(file relative to crates, function)` for every call of the page-world door under `crates/*/src`.
fn sites(crates: &Path) -> BTreeSet<(String, String)> {
    sites_of(crates, &[".page_world(", ".page_world_evaluate("])
}

/// `(file relative to crates, function)` for every line under `crates/*/src` that is not a comment and contains one of `needles`.
fn sites_of(crates: &Path, needles: &[&str]) -> BTreeSet<(String, String)> {
    let mut files = Vec::new();
    for c in fs::read_dir(crates).into_iter().flatten().flatten() {
        rust_files(&c.path().join("src"), &mut files);
    }
    let mut found = BTreeSet::new();
    for f in files {
        let rel = f.strip_prefix(crates).unwrap().to_string_lossy().replace('\\', "/");
        let text = fs::read_to_string(&f).unwrap_or_default();
        let lines: Vec<&str> = text.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            if line.trim_start().starts_with("//") || !needles.iter().any(|n| line.contains(n)) {
                continue;
            }
            let owner = lines[..=i].iter().rev().find_map(|l| fn_name(l)).unwrap_or_else(|| "(no function)".into());
            found.insert((rel.clone(), owner));
        }
    }
    found
}

fn violations(crates: &Path, listed: &[&str]) -> Vec<String> {
    let found = sites(crates);
    let mut out = Vec::new();
    for (file, owner) in &found {
        if !listed.contains(&owner.as_str()) {
            out.push(format!("{file}: `{owner}` evaluates in the page's world and is not in MAIN_WORLD_SITES"));
        }
    }
    for name in listed {
        if !found.iter().any(|(_, o)| o == name) {
            out.push(format!("MAIN_WORLD_SITES lists `{name}`, which is no longer a site of the page-world door"));
        }
    }
    out
}

fn crates_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf()
}

#[test]
fn every_call_of_the_page_world_door_is_a_listed_site_and_every_listed_site_is_one() {
    let listed: Vec<&str> = MAIN_WORLD_SITES.iter().map(|(n, _)| *n).collect();
    let bad = violations(&crates_dir(), &listed);
    assert!(bad.is_empty(), "{}", bad.join("\n"));
    assert!(MAIN_WORLD_SITES.iter().all(|(_, why)| why.len() > 20), "each site carries its reason");
    // it read the tree: the door's own wrapper is among what it found
    assert!(sites(&crates_dir()).iter().any(|(f, o)| f == "iris-cdp/src/worlds.rs" && o == "page_world_evaluate"));
}

#[test]
fn a_planted_unlisted_call_and_a_stale_listing_both_fail() {
    let root = std::env::temp_dir().join(format!("iris-worlds-plant-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("x/src")).unwrap();
    fs::write(root.join("x/src/a.rs"), "fn sneaky(b: &Browser) {\n    b.page_world_evaluate(s, \"1\", d);\n}\n// fn commented() { b.page_world(a) }\nfn ok(b: &Browser) {\n    b.page_world(None, m, p, d);\n}\n").unwrap();
    let bad = violations(&root, &["ok", "gone"]);
    assert_eq!(bad.len(), 2, "{bad:?}");
    assert!(bad[0].contains("`sneaky`"), "{bad:?}");
    assert!(bad[1].contains("`gone`"), "{bad:?}");
    let _ = fs::remove_dir_all(&root);
}

// -- the scratch sender (P8-44 security INFO-1) -----------------------------------------------------------------------------------------
//
// `ScratchSender` sends `Runtime.evaluate` with NO context id to a session, which is the page-world door's own refusal stepped around on purpose
// (the compositor's scratch document is iris's own and holds no page script). The sender is bound to ONE session when it is minted, so the
// scratch's id is named once, at the site that mints it, and this scan holds those sites to a closed list the way `MAIN_WORLD_SITES` holds the
// page-world door: a function that mints one and is not in `SCRATCH_SENDER_SITES` fails, and so does a listing that is no longer a site.

const SCRATCH_NEEDLES: &[&str] = &[".scratch_sender(", ".send_scratch("];

fn scratch_violations(crates: &Path, listed: &[(&str, &str, &str)]) -> Vec<String> {
    let found = sites_of(crates, SCRATCH_NEEDLES);
    let mut out = Vec::new();
    for (file, owner) in &found {
        if !listed.iter().any(|(f, o, _)| f == file && o == owner) {
            out.push(format!("{file}: `{owner}` mints a scratch sender (a `Runtime.evaluate` with no context id) and is not in SCRATCH_SENDER_SITES"));
        }
    }
    for (file, owner, _) in listed {
        if !found.iter().any(|(f, o)| f == file && o == owner) {
            out.push(format!("SCRATCH_SENDER_SITES lists `{owner}` in {file}, which no longer mints a scratch sender"));
        }
    }
    out
}

#[test]
fn every_function_that_mints_a_scratch_sender_is_a_listed_site_and_every_listed_site_is_one() {
    let bad = scratch_violations(&crates_dir(), iris_cdp::worlds::SCRATCH_SENDER_SITES);
    assert!(bad.is_empty(), "{}", bad.join("\n"));
    assert!(iris_cdp::worlds::SCRATCH_SENDER_SITES.iter().all(|(_, _, why)| why.len() > 20), "each site carries its reason");
    // it read the tree: the take's relay is the one site today
    assert!(sites_of(&crates_dir(), SCRATCH_NEEDLES).iter().any(|(f, o)| f == "iris-ritual/src/relay.rs" && o == "start"));
}

#[test]
fn a_planted_unlisted_scratch_sender_and_a_stale_listing_both_fail() {
    let root = std::env::temp_dir().join(format!("iris-scratch-plant-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("x/src")).unwrap();
    fs::write(
        root.join("x/src/a.rs"),
        "fn sneaky(b: &Browser, page: &Page) {\n    let s = b.scratch_sender(&page.session);\n}\nfn also(b: &Browser) {\n    b.send_scratch(sid, \"1\", d);\n}\n// fn commented() { b.scratch_sender(a) }\nfn ok(b: &Browser) {\n    let s = b.scratch_sender(comp);\n}\n",
    )
    .unwrap();
    let bad = scratch_violations(&root, &[("x/src/a.rs", "ok", "a listed site with a reason"), ("x/src/a.rs", "gone", "a listing that is stale")]);
    assert_eq!(bad.len(), 3, "{bad:?}");
    assert!(bad.iter().any(|b| b.contains("`sneaky`")) && bad.iter().any(|b| b.contains("`also`")) && bad.iter().any(|b| b.contains("`gone`")), "{bad:?}");
    // a listing under another file's name does not cover the function
    assert_eq!(scratch_violations(&root, &[("y/src/a.rs", "ok", "a listing under another file")]).len(), 4);
    let _ = fs::remove_dir_all(&root);
}
