//! The protocol pin and the generated file (P8-19, SPEC C-8): the protocol JSON is pinned by SHA-256 to a commit of
//! `ChromeDevTools/devtools-protocol`, `src/generated.rs` is exactly what the generator writes from it, and the names iris speaks
//! are all real commands and events of that protocol.

use std::fs;
use std::path::{Path, PathBuf};

use iris_cdp_gen::{check_pin, generate, used_names, Inputs};
use iris_state::json;
use iris_verdict::Value;

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf()
}

fn read(rel: &str) -> Vec<u8> {
    fs::read(dir().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

fn text(rel: &str) -> String {
    String::from_utf8(read(rel)).unwrap_or_else(|_| panic!("{rel} is UTF-8"))
}

fn provenance() -> Result<String, String> {
    let (b, j) = (read("protocol/browser_protocol.json"), read("protocol/js_protocol.json"));
    check_pin(&text("protocol/PIN.json"), &[("browser_protocol.json", &b), ("js_protocol.json", &j)])
}

fn generated_from(used: &str) -> String {
    let (b, j) = (text("protocol/browser_protocol.json"), text("protocol/js_protocol.json"));
    generate(&Inputs { protocol: [&b, &j], used, provenance: &provenance().expect("the pin holds") }).expect("generation")
}

#[test]
fn the_protocol_files_are_the_pinned_bytes() {
    let prov = provenance().expect("the protocol files match the SHA-256 in PIN.json");
    assert!(prov.contains("5b82e4146109d501a5463d78e9d10a232bf8d476") && prov.contains("151.0.7922.34"), "{prov}");
}

#[test]
fn a_changed_byte_in_a_protocol_file_fails_the_pin() {
    let (mut b, j) = (read("protocol/browser_protocol.json"), read("protocol/js_protocol.json"));
    b[1000] ^= 1;
    assert!(check_pin(&text("protocol/PIN.json"), &[("browser_protocol.json", &b), ("js_protocol.json", &j)]).is_err());
}

#[test]
fn generated_rs_is_exactly_what_the_generator_writes_and_the_generator_is_reproducible() {
    let fresh = generated_from(&text("protocol/used.txt"));
    assert_eq!(fresh, generated_from(&text("protocol/used.txt")), "two runs, two outputs");
    let on_disk = text("src/generated.rs");
    assert!(on_disk == fresh, "src/generated.rs is stale or hand edited: run `cargo run -p iris-cdp-gen -- write` ({} bytes on disk, {} generated)", on_disk.len(), fresh.len());
}

#[test]
fn an_edit_to_the_used_names_changes_the_output_so_the_freshness_test_would_fail() {
    let used = text("protocol/used.txt");
    let without: String = used.lines().filter(|l| *l != "Page.navigate").map(|l| format!("{l}\n")).collect();
    assert_ne!(generated_from(&without), text("src/generated.rs"));
}

fn names_of(doc: &Value, section: &str) -> Vec<String> {
    let Some(Value::List(domains)) = doc.get("domains") else { return vec![] };
    let mut out = Vec::new();
    for d in domains {
        let dom = d.get("domain").and_then(Value::as_str).unwrap_or("");
        if let Some(Value::List(items)) = d.get(section) {
            out.extend(items.iter().filter_map(|i| i.get("name").and_then(Value::as_str)).map(|n| format!("{dom}.{n}")));
        }
    }
    out
}

/// Every line of used.txt is a command or an event of the pinned protocol, and `generated.rs` has a type for each.
#[test]
fn every_used_name_is_a_real_command_or_event_with_a_generated_type() {
    let mut real = std::collections::BTreeSet::new();
    let mut domains = std::collections::BTreeSet::new();
    for f in ["protocol/browser_protocol.json", "protocol/js_protocol.json"] {
        let doc = json::loads(&read(f)).unwrap();
        for s in ["commands", "events"] {
            real.extend(names_of(&doc, s));
        }
        if let Some(Value::List(ds)) = doc.get("domains") {
            domains.extend(ds.iter().filter_map(|d| d.get("domain").and_then(Value::as_str)).map(str::to_string));
        }
    }
    let used = used_names(&text("protocol/used.txt")).unwrap();
    assert_eq!(used.len(), 89, "86 names the frozen Python quotes and 3 the Rust code needs");
    let generated = text("src/generated.rs");
    for (d, n) in &used {
        let full = format!("{d}.{n}");
        assert!(real.contains(&full), "{full} is not in the pinned protocol");
        assert!(generated.contains(&format!("\"{full}\"")), "{full} has no generated type");
    }
    // the frozen Python quoted 86 real `Domain.name` literals (P8-02, reproduced while its tree stood: every one of them is in used.txt) and used.txt adds exactly the three names this crate's own code
    // needs. The tree is retired, so the count and the three names stand as the list's own literals, and a name added or dropped from used.txt is a red line here
    let listed: std::collections::BTreeSet<String> = used.iter().map(|(d, n)| format!("{d}.{n}")).collect();
    for own in ["Browser.close", "Browser.getVersion", "Page.screencastVisibilityChanged"] {
        assert!(listed.contains(own), "{own} is one of the three names this crate needs itself");
    }
    assert_eq!(listed.len(), 86 + 3, "used.txt: the 86 names the frozen Python quoted and the crate's own three");
}

/// F3 of the P8-19 review: the raw door's page-world refusal is a list, so the list is checked against the protocol. Every command of
/// the pinned protocol whose parameters carry a script source, an expression, a function, a condition or a script id is either judged
/// by the door (`iris_cdp::worlds::judged_methods`) or named here with why it needs no judging: it reads or caches script text, it
/// acts on an object id (which carries its own world), or the parameter named like script is not script at all. A re-pin that adds
/// a script-running command lands in neither list and fails here.
#[test]
fn every_script_running_method_of_the_protocol_is_judged_by_the_raw_door() {
    const NEEDS_NO_JUDGING: &[(&str, &str)] = &[
        ("Debugger.getScriptSource", "reads text"),
        ("Debugger.searchInContent", "reads text"),
        ("Debugger.getPossibleBreakpoints", "`restrictToFunction` is a flag"),
        ("Debugger.enable", "`maxScriptsCacheSize` is a size"),
        ("Debugger.setBlackboxedRanges", "a script id, no code runs"),
        ("Debugger.disassembleWasmModule", "reads"),
        ("Debugger.getWasmBytecode", "reads"),
        ("Page.produceCompilationCache", "caches, runs nothing"),
        ("Page.setFontFamilies", "`forScripts` is a script (writing system) NAME"),
        ("Input.dispatchKeyEvent", "`code` is a key code"),
        ("Input.synthesizePinchGesture", "`gestureSourceType` is a device"),
        ("Input.synthesizeScrollGesture", "`gestureSourceType` is a device"),
        ("Input.synthesizeTapGesture", "`gestureSourceType` is a device"),
        ("Network.enable", "a size"),
        ("Network.configureDurableMessages", "a size"),
        ("Network.setCookie", "`sourceScheme` is a cookie attribute"),
        ("Network.emulateNetworkConditionsByRule", "a rule"),
        ("Emulation.setPressureSourceOverrideEnabled", "a sensor source"),
        ("Emulation.setPressureStateOverride", "a sensor source"),
        ("Fetch.fulfillRequest", "`responseCode` is an HTTP status"),
        ("Fetch.continueResponse", "`responseCode` is an HTTP status"),
        ("Overlay.highlightSourceOrder", "an overlay config"),
        ("SmartCardEmulation.reportError", "`resultCode`"),
        ("BluetoothEmulation.simulateGATTOperationResponse", "`code` is a status"),
        ("BluetoothEmulation.simulateCharacteristicOperationResponse", "`code` is a status"),
        ("BluetoothEmulation.simulateDescriptorOperationResponse", "`code` is a status"),
        ("BluetoothEmulation.addDescriptor", "a uuid"),
        ("BluetoothEmulation.removeDescriptor", "an id"),
    ];
    let judged = iris_cdp::worlds::judged_methods();
    let words = ["expression", "function", "source", "script", "code", "condition", "javascript", "eval"];
    let mut hits = Vec::new();
    for f in ["protocol/browser_protocol.json", "protocol/js_protocol.json"] {
        let doc = json::loads(&read(f)).unwrap();
        let Some(Value::List(domains)) = doc.get("domains") else { panic!() };
        for d in domains {
            let dom = d.get("domain").and_then(Value::as_str).unwrap();
            let Some(Value::List(cmds)) = d.get("commands") else { continue };
            for c in cmds {
                let Some(Value::List(params)) = c.get("parameters") else { continue };
                let hit = params.iter().any(|p| p.get("name").and_then(Value::as_str).is_some_and(|n| words.iter().any(|w| n.to_lowercase().contains(w))));
                if hit {
                    hits.push(format!("{dom}.{}", c.get("name").and_then(Value::as_str).unwrap()));
                }
            }
        }
    }
    assert!(hits.len() >= 40, "the scan found the protocol's commands: {}", hits.len());
    let mut unjudged = Vec::new();
    for h in &hits {
        if !judged.contains(&h.as_str()) && !NEEDS_NO_JUDGING.iter().any(|(m, _)| m == h) {
            unjudged.push(h.clone());
        }
    }
    assert!(unjudged.is_empty(), "a command that takes script or an expression is neither judged by the raw door nor listed as harmless: {unjudged:?}");
    for m in &judged {
        assert!(hits.iter().any(|h| h == m) || *m == "Runtime.globalLexicalScopeNames" || *m == "DOM.resolveNode" || *m == "Runtime.addBinding", "{m} is judged but is no longer a protocol method that takes script");
    }
}
