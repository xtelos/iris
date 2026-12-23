//! P8-47 stage 5, D-12a: `cut/RUN_JS.d12.js` is the ONE in-page script of the Rust tree that is not a literal of the frozen Python, and C-12's verbatim rule is exempted for that file by name and by nothing
//! else. This test is the Rust half of `tests/test_js_assets.py` `TestTheOneRustOnlyAsset`: its diff from the frozen `RUN_JS` touches `lagFromWindow`, `rzOpen`, `rzApply`, `rzFrame` and `rzClose` (and the row `rzOpen`
//! writes; `rzFrame` and `rzClose` by the owner's widening of 2026-12-12) and nothing else, the manifest pins it under the decision, the number the note says is the number the script gates on, and every OTHER cut asset is still the frozen text (pinned by hash).
#![cfg(unix)]

use std::path::{Path, PathBuf};

use iris_media::cut::audio::RUN_JS_D12;
use iris_media::cut::notes::RAMP_AUDIO_NOTE;
use iris_script::pyjson;
use iris_verdict::Value;

fn assets() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../iris-js/assets")
}

fn read(rel: &str) -> String {
    std::fs::read_to_string(assets().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

const FUNCTIONS: [&str; 5] = ["lagFromWindow", "rzOpen", "rzApply", "rzFrame", "rzClose"];

/// `(start, end)` of `function name(...) { ... }`: from `function` to its matching `}`.
fn span(text: &str, name: &str) -> (usize, usize) {
    let start = text.find(&format!("function {name}(")).unwrap_or_else(|| panic!("no function {name}"));
    let open = start + text[start..].find('{').expect("a body");
    let mut depth = 0i32;
    for (i, c) in text[open..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return (start, open + i + 1);
                }
            }
            _ => {}
        }
    }
    panic!("no end to function {name}");
}

fn outside(text: &str) -> String {
    let mut text = text.to_string();
    for name in FUNCTIONS {
        let (a, b) = span(&text, name);
        text.replace_range(a..b, &format!("/*{name}*/"));
    }
    text
}

fn sha256(bytes: &[u8]) -> String {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    ctx.update(bytes);
    ctx.finish().as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn the_audio_script_differs_from_the_frozen_one_in_five_functions_and_nowhere_else() {
    let frozen = read("cut/RUN_JS.js");
    assert_ne!(RUN_JS_D12, frozen);
    assert_eq!(outside(RUN_JS_D12), outside(&frozen), "something outside lagFromWindow, rzOpen, rzApply, rzFrame and rzClose changed (D-12a)");
    for name in FUNCTIONS {
        let (a, b) = span(RUN_JS_D12, name);
        let (c, d) = span(&frozen, name);
        assert_ne!(RUN_JS_D12[a..b], frozen[c..d], "{name} did not change");
    }
}

#[test]
fn a_change_outside_the_five_functions_is_seen() {
    let frozen = read("cut/RUN_JS.js");
    for (old, new) in [("function rzMove(t, origin, a) {", "function rzMove(t, origin, a) { /* edited */"), ("RZ_REDO_MS = 8", "RZ_REDO_MS = 9"), ("function draw(now, md) {", "function draw(now, md) { /* edited */")] {
        assert!(RUN_JS_D12.contains(old), "{old}");
        assert_ne!(outside(&RUN_JS_D12.replacen(old, new, 1)), outside(&frozen), "{old}");
    }
}

#[test]
fn the_manifest_pins_the_asset_under_the_decision_and_every_other_cut_asset_by_its_hash() {
    let manifest = pyjson::loads_text(read("MANIFEST.json").as_bytes()).expect("the manifest parses");
    let Some(Value::List(files)) = manifest.get("files") else { panic!("no files") };
    let by = |path: &str| files.iter().find(|e| e.get("path").and_then(Value::as_str) == Some(path)).unwrap_or_else(|| panic!("{path} is not in the manifest"));
    let entry = by("cut/RUN_JS.d12.js");
    assert_eq!(entry.get("decision").and_then(Value::as_str), Some("D-12a"));
    assert_eq!(entry.get("sha256").and_then(Value::as_str), Some(sha256(RUN_JS_D12.as_bytes()).as_str()), "the manifest pins the bytes the binary embeds");
    assert!(entry.get("source").and_then(Value::as_str).is_some_and(|s| s.contains("D-12a")));
    let with_decision: Vec<&str> = files.iter().filter(|e| e.get("decision").is_some()).filter_map(|e| e.get("path").and_then(Value::as_str)).collect();
    assert_eq!(with_decision, ["cut/RUN_JS.d12.js"], "no other asset is exempt from the verbatim rule");
    // every other cut asset: the file is the manifest's hash (C-12), and the frozen script's is the one the no-audio pass runs
    for e in files.iter().filter(|e| e.get("path").and_then(Value::as_str).is_some_and(|p| p.starts_with("cut/") && p != "cut/RUN_JS.d12.js")) {
        let path = e.get("path").and_then(Value::as_str).unwrap();
        assert_eq!(e.get("sha256").and_then(Value::as_str), Some(sha256(&std::fs::read(assets().join(path)).unwrap()).as_str()), "{path}");
    }
}

#[test]
fn the_numbers_the_note_says_are_the_numbers_the_script_gates_on() {
    let number = |name: &str| -> u32 {
        let at = RUN_JS_D12.find(&format!("{name} = ")).unwrap_or_else(|| panic!("no {name}")) + name.len() + 3;
        RUN_JS_D12[at..].split([',', ';']).next().unwrap().trim().parse().unwrap_or_else(|_| panic!("{name} is a whole number of ms"))
    };
    let (unstable, target) = (number("RZ_UNSTABLE_MS"), number("RZ_TARGET_MS"));
    assert!(RAMP_AUDIO_NOTE.contains(&format!("spread wider than {unstable} ms")), "the note names another spread than the script's {unstable} ms");
    assert!(RAMP_AUDIO_NOTE.contains(&format!("more than {target} ms from the delay")), "the note names another disagreement than the script's {target} ms");
}

#[test]
fn the_script_still_ends_in_its_one_placeholder_and_holds_no_other_percent() {
    assert!(RUN_JS_D12.ends_with("})(%s)"));
    assert_eq!(RUN_JS_D12.matches('%').count(), 1, "the percent format is applied once, to the config");
}
