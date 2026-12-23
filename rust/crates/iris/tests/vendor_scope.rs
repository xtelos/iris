//! P8-47 stage 2: the vendored GIF encoder and the cut are never on a verdict path, and this scan is what keeps it so. The Rust counterpart of `tests/test_vendor_scope.py` and of the pin in
//! `tests/test_cut.py` that the MCP server never loads the cut.
//!
//! A recording is never evidence and nothing optional may create a second path to a verdict. The encoder (`iris/vendor/gifenc/gifenc.js`) is third-party code that runs in a scratch browser, so the
//! structural rule is the one `dependency_graph.rs` holds for the media crate as a whole, in two more directions:
//!
//! 1. ONLY `iris-media/src/cut/vendor.rs` names the encoder's file, its directory or its pin (the SHA-256 literal), and only that module and `cut/front.rs` (its one caller) name its loader;
//! 2. neither `iris-mcp` (the MCP server's crate) nor anything under `crates/iris/src/mcp/` depends on the media crate or names it, and in the front crate only `cut_cli.rs` names it, so no
//!    verb but `cut` (CLI only, no `iris_cut` tool) can reach the cut or the audio door.
//!
//! It is a SCAN of source text, and says so: a name built at run time passes it (the Python test's own list of what a scan misses applies), so the manifest edge (`iris-mcp`'s resolved dependencies,
//! from `cargo metadata`) is checked beside it, and each rule is shown to bite by a planted violation judged by the same scanner.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use iris_verdict::Value;

fn crates_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").canonicalize().expect("rust/crates")
}

/// Every `.rs` file under `dir`, recursively, as `(path relative to rust/crates, text)`.
fn rust_files(dir: &Path, root: &Path, out: &mut Vec<(String, String)>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            if p.file_name().is_some_and(|n| n == "target") {
                continue;
            }
            rust_files(&p, root, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push((p.strip_prefix(root).unwrap().to_string_lossy().into_owned(), std::fs::read_to_string(&p).unwrap_or_default()));
        }
    }
}

/// The SOURCE trees of the workspace (`crates/*/src`): what ships. A test names the pin to check it, and is not what the rule is about.
fn sources() -> Vec<(String, String)> {
    let root = crates_dir();
    let mut out = Vec::new();
    for e in std::fs::read_dir(&root).unwrap().flatten() {
        let src = e.path().join("src");
        if src.is_dir() {
            rust_files(&src, &root, &mut out);
        }
    }
    assert!(out.len() > 100, "the scan found only {} source files", out.len());
    out
}

/// What names the encoder's file, directory or pin.
const ENCODER_NAMES: &[&str] = &["ab1ff6a05a05ddb85f642ae4c3f96d9e69e56fcfc472982172b088344e0fdb59", "gifenc/gifenc.js", "vendor/gifenc", "iris/vendor", "GIFENC_REL"];
/// What names its loader (the one call that reads and re-hashes it).
const LOADER_NAMES: &[&str] = &["load_gifenc", "load_pinned", "cut::vendor", "vendor::"];

const ENCODER_HOME: &[&str] = &["iris-media/src/cut/vendor.rs"];
const LOADER_HOMES: &[&str] = &["iris-media/src/cut/vendor.rs", "iris-media/src/cut/front.rs"];

/// The files of `files` that name one of `names` and are not in `allowed` (a path is matched whole, with `/` for the separator).
fn naming<'a>(files: &'a [(String, String)], names: &[&str], allowed: &[&str]) -> Vec<&'a str> {
    files.iter().filter(|(p, t)| names.iter().any(|n| t.contains(n)) && !allowed.contains(&p.as_str())).map(|(p, _)| p.as_str()).collect()
}

/// The two front modules that may name the media crate: `cut_cli.rs` (P8-47) and `media_cli.rs` (`iris media remux`, P8-48 stage 2). Both are CLI only; no tool reaches either.
const FRONT_MEDIA_HOMES: &[&str] = &["iris/src/cut_cli.rs", "iris/src/media_cli.rs"];

fn the_front_names_the_media_crate(files: &[(String, String)]) -> Vec<&str> {
    files.iter().filter(|(p, t)| p.starts_with("iris/src/") && !FRONT_MEDIA_HOMES.contains(&p.as_str()) && (t.contains("iris_media") || t.contains("iris-media"))).map(|(p, _)| p.as_str()).collect()
}

fn the_mcp_names_the_media_crate(files: &[(String, String)]) -> Vec<&str> {
    files
        .iter()
        .filter(|(p, t)| (p.starts_with("iris-mcp/") || p.starts_with("iris/src/mcp/")) && (t.contains("iris_media") || t.contains("iris-media") || t.contains("audio_in")))
        .map(|(p, _)| p.as_str())
        .collect()
}

#[test]
fn only_the_vendor_module_names_the_encoder_and_only_it_and_the_front_door_name_its_loader() {
    let files = sources();
    assert_eq!(naming(&files, ENCODER_NAMES, ENCODER_HOME), Vec::<&str>::new(), "a module other than `cut/vendor.rs` names the encoder's file or pin");
    assert_eq!(naming(&files, LOADER_NAMES, LOADER_HOMES), Vec::<&str>::new(), "a module other than `cut/vendor.rs` and `cut/front.rs` names the encoder's loader");
    // the scan is not vacuous: it finds the home on every name it looks for
    for n in ENCODER_NAMES.iter().filter(|n| **n != "iris/vendor") {
        assert!(files.iter().any(|(p, t)| ENCODER_HOME.contains(&p.as_str()) && t.contains(n)), "the home does not name {n}: the scan would pass over a rename");
    }
    assert!(files.iter().any(|(p, t)| p == "iris-media/src/cut/front.rs" && t.contains("load_gifenc")));
}

#[test]
fn neither_the_mcp_server_nor_a_front_module_but_the_cut_names_the_media_crate() {
    let files = sources();
    assert_eq!(the_mcp_names_the_media_crate(&files), Vec::<&str>::new(), "the MCP server names the media crate: the cut is CLI only");
    assert_eq!(the_front_names_the_media_crate(&files), Vec::<&str>::new(), "a front module other than `cut_cli.rs` and `media_cli.rs` names the media crate");
    assert!(files.iter().any(|(p, t)| p == "iris/src/cut_cli.rs" && t.contains("iris_media")), "the cut's own entry names the media crate (the scan is live)");
    assert!(files.iter().any(|(p, t)| p == "iris/src/media_cli.rs" && t.contains("iris_media")), "`media remux`'s own entry names the media crate (the scan is live)");
    // the MCP's sources are a real tree: the scan looked at them
    assert!(files.iter().filter(|(p, _)| p.starts_with("iris/src/mcp/")).count() >= 5);
    assert!(files.iter().filter(|(p, _)| p.starts_with("iris-mcp/")).count() >= 3);
}

/// P8-48 stage 3: `iris doctor --media` launches a browser, and `crate::doctor` is what the MCP server's `iris_doctor` runs, so that module (and the report builder it holds) never names the media
/// crate or the media check. The route reaches the check through `media_cli`, so the plain doctor can never start one, whatever an MCP call's arguments say.
fn doctor_names_the_media_check(files: &[(String, String)]) -> bool {
    files.iter().any(|(p, t)| p == "iris/src/doctor.rs" && (t.contains("iris_media") || t.contains("iris-media") || t.contains("doctor_media") || t.contains("media_cli")))
}

#[test]
fn the_plain_doctor_the_mcp_server_runs_names_no_media_check_and_the_scan_bites() {
    let files = sources();
    assert!(files.iter().any(|(p, t)| p == "iris/src/doctor.rs" && t.contains("fn report")), "the scan reads the plain doctor");
    assert!(!doctor_names_the_media_check(&files), "doctor.rs names the media crate or the media check: the MCP `iris_doctor` could reach a browser launch");
    assert!(files.iter().any(|(p, t)| p == "iris/src/route.rs" && t.contains("media_cli::doctor")), "the route is where `--media` is handed over (the scan is live)");
    for body in ["use iris_media::doctor_media;", "crate::media_cli::doctor(&parsed, d)", "// doctor_media"] {
        let mut planted = files.clone();
        planted.retain(|(p, _)| p != "iris/src/doctor.rs");
        planted.push(("iris/src/doctor.rs".to_string(), body.to_string()));
        assert!(doctor_names_the_media_check(&planted), "the scan went over: {body}");
    }
}

#[test]
fn each_rule_bites_on_a_planted_violation() {
    let clean: Vec<(String, String)> = vec![
        ("iris-media/src/cut/vendor.rs".to_string(), "const PIN: &str = \"ab1ff6a05a05ddb85f642ae4c3f96d9e69e56fcfc472982172b088344e0fdb59\"; // gifenc/gifenc.js".to_string()),
        ("iris-media/src/cut/front.rs".to_string(), "use super::vendor::load_gifenc;".to_string()),
        ("iris/src/cut_cli.rs".to_string(), "use iris_media::cut;".to_string()),
        ("iris/src/media_cli.rs".to_string(), "use iris_media::ffmpeg::pipeline::remux;".to_string()),
        ("iris/src/mcp/mod.rs".to_string(), "pub fn serve() {}".to_string()),
        ("iris-mcp/src/lib.rs".to_string(), "pub fn tools() {}".to_string()),
    ];
    assert!(naming(&clean, ENCODER_NAMES, ENCODER_HOME).is_empty() && naming(&clean, LOADER_NAMES, LOADER_HOMES).is_empty());
    assert!(the_mcp_names_the_media_crate(&clean).is_empty() && the_front_names_the_media_crate(&clean).is_empty());
    // the spellings a careless edit would use: the path, the pin, the loader, the directory
    for (path, body, which) in [
        ("iris-ritual/src/x.rs", "let p = \"iris/vendor/gifenc/gifenc.js\";", "path"),
        ("iris-session/src/x.rs", "const P: &str = \"ab1ff6a05a05ddb85f642ae4c3f96d9e69e56fcfc472982172b088344e0fdb59\";", "pin"),
        ("iris-media/src/cut/plan.rs", "let d = \"gifenc/gifenc.js\";", "a cut module other than the vendor module"),
        ("iris/src/verify_cli.rs", "iris_media::cut::vendor::load_gifenc(dir)", "loader"),
        ("iris-media/src/audio_in.rs", "use crate::cut::vendor::load_pinned;", "loader from the audio door"),
    ] {
        let mut files = clean.clone();
        files.push((path.to_string(), body.to_string()));
        let hit = naming(&files, ENCODER_NAMES, ENCODER_HOME).len() + naming(&files, LOADER_NAMES, LOADER_HOMES).len();
        assert!(hit > 0, "the {which} spelling went unseen: {body}");
    }
    for (path, body) in [("iris/src/mcp/tools.rs", "use iris_media::audio_in;"), ("iris-mcp/src/lib.rs", "// iris-media is not here"), ("iris/src/mcp/x.rs", "crate::cut_cli::decide")] {
        let mut files = clean.clone();
        files.push((path.to_string(), body.to_string()));
        let hit = !the_mcp_names_the_media_crate(&files).is_empty();
        assert_eq!(hit, !body.starts_with("crate::"), "{path}: {body}");
    }
    let mut files = clean.clone();
    files.push(("iris/src/record_cli.rs".to_string(), "use iris_media::cut::args::gif_delay_cs;".to_string()));
    assert_eq!(the_front_names_the_media_crate(&files), vec!["iris/src/record_cli.rs"]);
}

/// `package name -> the package names it depends on` from the `resolve` graph of `cargo metadata` (every kind of dependency, every target).
fn workspace_graph() -> BTreeMap<String, BTreeSet<String>> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let root = crates_dir().join("..");
    let out = Command::new(cargo).args(["metadata", "--locked", "--offline", "--format-version", "1"]).current_dir(&root).output().expect("cargo metadata did not start");
    assert!(out.status.success(), "cargo metadata failed (a failure is never a pass): {}", String::from_utf8_lossy(&out.stderr));
    let meta = iris_script::pyjson::loads(&out.stdout).expect("cargo metadata printed JSON");
    let list = |v: Option<&Value>| match v {
        Some(Value::List(items)) => items.clone(),
        _ => Vec::new(),
    };
    let names: BTreeMap<String, String> = list(meta.get("packages")).iter().filter_map(|p| Some((p.get("id")?.as_str()?.to_string(), p.get("name")?.as_str()?.to_string()))).collect();
    let mut graph: BTreeMap<String, BTreeSet<String>> = names.values().map(|n| (n.clone(), BTreeSet::new())).collect();
    for node in list(meta.get("resolve").and_then(|r| r.get("nodes"))) {
        let Some(from) = node.get("id").and_then(Value::as_str).and_then(|id| names.get(id)) else { continue };
        for dep in list(node.get("deps")) {
            if let Some(to) = dep.get("pkg").and_then(Value::as_str).and_then(|id| names.get(id)) {
                graph.entry(from.clone()).or_default().insert(to.clone());
            }
        }
    }
    graph
}

fn reaches(graph: &BTreeMap<String, BTreeSet<String>>, from: &str, to: &str) -> bool {
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut stack = vec![from];
    while let Some(n) = stack.pop() {
        if n == to {
            return true;
        }
        if seen.insert(n) {
            stack.extend(graph.get(n).into_iter().flatten().map(String::as_str));
        }
    }
    false
}

#[test]
fn the_mcp_crate_does_not_reach_the_media_crate_through_cargo() {
    let graph = workspace_graph();
    assert!(graph.contains_key("iris-mcp") && graph.contains_key("iris-media") && graph.contains_key("iris"), "the workspace has the three crates");
    assert!(!reaches(&graph, "iris-mcp", "iris-media"), "iris-mcp reaches the media crate: the cut would be on the server's path");
    // the front reaches it (the cut's entry), which is the control that the walk sees an edge when there is one
    assert!(reaches(&graph, "iris", "iris-media"), "the front depends on the media crate through `cut_cli`");
    // and nothing in the media crate's own graph is a crate that is not already in the lock for another reason (the media crate adds no codec, muxer or image crate)
    let media: BTreeSet<&String> = graph.get("iris-media").into_iter().flatten().collect();
    for banned in ["gif", "image", "png", "hound", "mp4", "opus", "ffmpeg-next", "symphonia", "lewton", "claxon", "minimp3", "flac"] {
        assert!(!media.iter().any(|d| d.as_str() == banned), "the media crate depends on {banned}");
    }
}
