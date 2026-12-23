//! The dependency-graph test of invariant I-8 (SPEC I-8, C-25, C-35): **no verdict crate depends, directly or through another crate, on recording or
//! post-production code.** A recording is never evidence, and the way that stays true after the port is that the code which films, encodes, muxes and cuts
//! cannot even be NAMED from the code that judges: a verdict crate that could call it could let a film move a verdict.
//!
//! THE GRAPH IS CARGO'S OWN, not a reading of manifest text: `cargo metadata --locked --offline --format-version 1` and its `resolve` graph, which is what
//! Cargo will link. Every way of naming a dependency is therefore an edge whatever it looks like in the file: `path = "..."`, `{ workspace = true }` and
//! `x.workspace = true` (resolved through `[workspace.dependencies]`), an inline or a dotted table, a renamed key (`package = "..."`), a crate outside
//! `rust/crates/`, and any table (`[dependencies]`, `[dev-dependencies]`, `[build-dependencies]`, `[target.'cfg(..)'.dependencies]`): a test that links a media
//! crate is an edge too. A text scan found only `path = "..."` in a crate's own manifest, so `iris-media = { workspace = true }` walked past it.
//! Nothing is compiled. A `cargo metadata` that fails (a lockfile that needs an update, a registry not in the cache) fails the test, never passes it.
//!
//! * the VERDICT crates are `iris-verdict`, `iris-ritual`, `iris-observe` (when it exists), `iris-session`, `iris-state` and `iris-script` (the neutral crate of
//!   C-25: the media crate depends on it, never the reverse);
//! * the RECORDING and POST-PRODUCTION crates are named by prefix, so a crate added later under any of these names is judged the day it appears:
//!   `iris-media`, `iris-record`, `iris-cut`, `iris-mp4`, `iris-ffmpeg`, `iris-audio`, `iris-encode`, `iris-vtt`.
//!
//! `motion`, `filmstrip` and `recurrence` are verdict-side (C-35): they are modules of `iris-ritual`, so no crate here stands for them.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

use iris_verdict::Value;

/// The crates that judge.
const VERDICT: &[&str] = &["iris-verdict", "iris-ritual", "iris-observe", "iris-session", "iris-state", "iris-script"];

/// What recording and post-production crates are called, by prefix.
const MEDIA_PREFIXES: &[&str] = &["iris-media", "iris-record", "iris-cut", "iris-mp4", "iris-ffmpeg", "iris-audio", "iris-encode", "iris-vtt"];

fn is_media(name: &str) -> bool {
    MEDIA_PREFIXES.iter().any(|p| name.starts_with(p))
}

/// `package name -> the package names it depends on`, from the `resolve` graph of a `cargo metadata` document (`--format-version 1`). Every kind of
/// dependency counts (normal, dev, build) on every target, because `cargo metadata` resolves without a platform filter. Two versions of one name share an
/// entry: that can only add an edge, which is the safe way for a guard to be wrong.
fn graph_of_metadata(meta: &Value) -> BTreeMap<String, BTreeSet<String>> {
    let list = |v: Option<&Value>| match v {
        Some(Value::List(items)) => items.clone(),
        _ => Vec::new(),
    };
    let names: BTreeMap<String, String> = list(meta.get("packages"))
        .iter()
        .filter_map(|p| Some((p.get("id")?.as_str()?.to_string(), p.get("name")?.as_str()?.to_string())))
        .collect();
    let mut graph: BTreeMap<String, BTreeSet<String>> = names.values().map(|n| (n.clone(), BTreeSet::new())).collect();
    for node in list(meta.get("resolve").and_then(|r| r.get("nodes"))) {
        let Some(from) = node.get("id").and_then(Value::as_str).and_then(|id| names.get(id)) else { continue };
        for dep in list(node.get("deps")) {
            if let Some(to) = dep.get("pkg").and_then(Value::as_str).and_then(|id| names.get(id)) {
                if to != from {
                    graph.entry(from.clone()).or_default().insert(to.clone());
                }
            }
        }
    }
    graph
}

/// The workspace's resolved graph, from the real `cargo metadata` (the cargo that is running this test, in the workspace root).
fn workspace_graph() -> BTreeMap<String, BTreeSet<String>> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..");
    let out = Command::new(cargo)
        .args(["metadata", "--locked", "--offline", "--format-version", "1"])
        .current_dir(&root)
        .output()
        .expect("cargo metadata could not be started: the dependency-graph test cannot judge anything without it");
    assert!(out.status.success(), "cargo metadata failed, so the I-8 walk has no graph (a failure is never a pass): {}", String::from_utf8_lossy(&out.stderr));
    let meta = iris_script::pyjson::loads(&out.stdout).expect("cargo metadata printed JSON");
    graph_of_metadata(&meta)
}

/// Every chain from a verdict crate to a recording or post-production crate, as `a -> b -> c`. Empty is the invariant.
fn violations(graph: &BTreeMap<String, BTreeSet<String>>) -> Vec<String> {
    let mut found = Vec::new();
    for start in VERDICT.iter().filter(|v| graph.contains_key(**v)) {
        // breadth first, remembering how each crate was reached, so the report names the whole chain
        let mut came: BTreeMap<&str, &str> = BTreeMap::new();
        let mut queue: Vec<&str> = vec![start];
        let mut seen: BTreeSet<&str> = BTreeSet::from([*start]);
        while let Some(at) = queue.first().copied() {
            queue.remove(0);
            for next in graph.get(at).into_iter().flatten() {
                if !seen.insert(next.as_str()) {
                    continue;
                }
                came.insert(next.as_str(), at);
                if is_media(next) {
                    let mut chain = vec![next.as_str()];
                    let mut cur = next.as_str();
                    while let Some(prev) = came.get(cur) {
                        chain.push(prev);
                        cur = prev;
                    }
                    chain.reverse();
                    found.push(chain.join(" -> "));
                }
                queue.push(next);
            }
        }
    }
    found
}

#[test]
fn no_verdict_crate_depends_on_recording_or_post_production_code() {
    let graph = workspace_graph();
    for must in ["iris-verdict", "iris-ritual", "iris-session", "iris-state", "iris-script", "iris-cdp", "iris-media", "iris"] {
        assert!(graph.contains_key(must), "the workspace has no crate {must}: the walk below would be over nothing ({:?})", graph.keys().collect::<Vec<_>>());
    }
    let bad = violations(&graph);
    assert!(bad.is_empty(), "a verdict crate reaches recording or post-production code (I-8, C-35): {bad:#?}");
}

#[test]
fn the_walk_follows_edges_so_a_clean_answer_is_not_vacuous() {
    let graph = workspace_graph();
    // the ritual judge sits on the transport, the transport's closure is not empty, and the front binary reaches the judge
    assert!(graph["iris-ritual"].contains("iris-cdp"), "{:?}", graph["iris-ritual"]);
    assert!(graph["iris"].contains("iris-ritual"), "{:?}", graph["iris"]);
    // the third-party crates are in the graph too (`libc` is a dependency of the front), so a chain through a crates.io crate is walked
    assert!(graph["iris"].contains("libc"), "{:?}", graph["iris"]);
    // the media crate exists since P8-47 (`iris cut`): the front reaches it, it reaches the neutral crate (C-25), and no verdict crate or the neutral crate reaches it, directly or through another crate
    assert!(graph["iris"].contains("iris-media"), "{:?}", graph["iris"]);
    assert!(graph["iris-media"].contains("iris-script"), "{:?}", graph["iris-media"]);
    assert!(!graph["iris-script"].iter().any(|d| is_media(d)));
    assert!(violations(&graph).is_empty(), "{:?}", violations(&graph));
    // the invariant also holds for the front's own dependencies on the verdict side: the verdict crates never name the front
    for v in VERDICT.iter().filter(|v| graph.contains_key(**v)) {
        assert!(!graph[*v].contains("iris"), "{v} depends on the front binary");
    }
}

fn graph_of(edges: &[(&str, &[&str])]) -> BTreeMap<String, BTreeSet<String>> {
    edges.iter().map(|(k, v)| ((*k).to_string(), v.iter().map(|d| (*d).to_string()).collect())).collect()
}

#[test]
fn the_test_fails_when_a_verdict_crate_gains_a_media_edge_direct_or_through_another_crate() {
    let clean = graph_of(&[("iris-ritual", &["iris-cdp", "iris-verdict"]), ("iris-cdp", &[]), ("iris-verdict", &[]), ("iris-media", &["iris-script"]), ("iris-script", &[]), ("iris", &["iris-ritual", "iris-media"])]);
    assert!(violations(&clean).is_empty(), "the front may depend on the media crate, and the media crate on iris-script: {:?}", violations(&clean));
    // the mutant of the row: the judge names the media crate
    let direct = graph_of(&[("iris-ritual", &["iris-cdp", "iris-media"]), ("iris-cdp", &[]), ("iris-media", &["iris-script"]), ("iris-script", &[])]);
    assert_eq!(violations(&direct), vec!["iris-ritual -> iris-media".to_string()]);
    // through another crate, and through a dev-dependency-shaped edge (the walk does not care which table named it)
    let through = graph_of(&[("iris-session", &["iris-state"]), ("iris-state", &["iris-recorder"]), ("iris-recorder", &[])]);
    assert_eq!(violations(&through), vec!["iris-session -> iris-state -> iris-recorder".to_string(), "iris-state -> iris-recorder".to_string()]);
    // the neutral crate must not reach the media side either (C-25)
    let neutral = graph_of(&[("iris-script", &["iris-cut-tool"]), ("iris-cut-tool", &[])]);
    assert_eq!(violations(&neutral), vec!["iris-script -> iris-cut-tool".to_string()]);
    // a crate of an unknown media name is not caught by accident, and one of a known prefix is: the prefixes are the contract
    assert!(is_media("iris-media") && is_media("iris-ffmpeg-sys") && is_media("iris-audio-in") && !is_media("iris-cdp") && !is_media("iris-ritual"));
}

/// A `cargo metadata` document as Cargo prints it for a workspace in which `iris-ritual` inherits `iris-media` from `[workspace.dependencies]`
/// (`iris-media = { workspace = true }`), `iris-state` names a media crate only under a target table, and `iris-session` only in `[dev-dependencies]`. The
/// manifests say none of this with a `path`; the resolve graph says all of it, as Cargo resolves it.
const WORKSPACE_INHERITED: &str = r#"{
 "packages": [
  {"id": "path+file:///w/crates/iris-ritual#0.0.1", "name": "iris-ritual"},
  {"id": "path+file:///w/crates/iris-state#0.0.1", "name": "iris-state"},
  {"id": "path+file:///w/crates/iris-session#0.0.1", "name": "iris-session"},
  {"id": "path+file:///w/media/iris-media#0.0.1", "name": "iris-media"},
  {"id": "registry+https://x#libc@0.2", "name": "libc"}
 ],
 "resolve": {"nodes": [
  {"id": "path+file:///w/crates/iris-ritual#0.0.1", "deps": [
    {"name": "iris_media", "pkg": "path+file:///w/media/iris-media#0.0.1", "dep_kinds": [{"kind": null, "target": null}]},
    {"name": "libc", "pkg": "registry+https://x#libc@0.2", "dep_kinds": [{"kind": null, "target": null}]}]},
  {"id": "path+file:///w/crates/iris-state#0.0.1", "deps": [
    {"name": "iris_media", "pkg": "path+file:///w/media/iris-media#0.0.1", "dep_kinds": [{"kind": null, "target": "cfg(unix)"}]}]},
  {"id": "path+file:///w/crates/iris-session#0.0.1", "deps": [
    {"name": "iris_media", "pkg": "path+file:///w/media/iris-media#0.0.1", "dep_kinds": [{"kind": "dev", "target": null}]}]},
  {"id": "path+file:///w/media/iris-media#0.0.1", "deps": []},
  {"id": "registry+https://x#libc@0.2", "deps": []}
 ]}
}"#;

#[test]
fn the_reader_sees_an_inherited_a_target_specific_and_a_dev_dependency_on_a_crate_outside_crates() {
    let meta = iris_script::pyjson::loads(WORKSPACE_INHERITED.as_bytes()).expect("the fixture is JSON");
    let graph = graph_of_metadata(&meta);
    assert_eq!(graph["iris-ritual"], ["iris-media", "libc"].iter().map(|s| (*s).to_string()).collect());
    assert_eq!(
        violations(&graph),
        vec!["iris-ritual -> iris-media".to_string(), "iris-session -> iris-media".to_string(), "iris-state -> iris-media".to_string()],
        "a workspace-inherited, a dev and a target-specific edge to a crate that is not under crates/ are all edges"
    );
    // a document with no resolve graph yields no edges, and the live test refuses a graph that lacks the crates it must walk (so an empty read is never a pass)
    assert!(graph_of_metadata(&iris_script::pyjson::loads(b"{}").unwrap()).is_empty());
}
