//! The 28-tool table against the pinned golden (P8-40 Done-when: "the schema hash equals the pinned golden and tool descriptions are byte-equal to Python's"),
//! and the two-direction pin of `tests/test_safety_contract.py` (I-10): a tool that changes anything claims nothing, and the five-tool read-only set is contract.

use iris_mcp::table::{check_call, table};
use iris_ritual::graduation::sha256_hex;
use iris_script::pyjson;
use iris_verdict::{pystr, Value};

/// `tests/test_mcp_diet.py` `GOLDEN_SCHEMA_SHA256`.
const GOLDEN_SCHEMA_SHA256: &str = "e71b0537afe3018303496057ff72433d8b9b4d49dc5d5e7ce9efb4f46b9da4fc";

fn contract() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../conformance/contract/mcp.json");
    pyjson::loads_text(&std::fs::read(path).expect("conformance/contract/mcp.json")).expect("it parses")
}

/// `strip_descriptions`, then `json.dumps(sort_keys=True, separators=(",", ":"))` (ensure_ascii), as `tests/test_mcp_diet.py::schema_hash` writes it.
fn canonical(v: &Value, out: &mut String, strip: bool) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Int(n) => out.push_str(&n.to_string()),
        Value::BigInt(d) => out.push_str(d),
        Value::Float(f) => out.push_str(&pystr::float_repr(*f)),
        Value::Str(s) => {
            out.push('"');
            out.push_str(&pystr::json_inner(s, true));
            out.push('"');
        }
        Value::List(items) => {
            out.push('[');
            for (n, x) in items.iter().enumerate() {
                if n > 0 {
                    out.push(',');
                }
                canonical(x, out, strip);
            }
            out.push(']');
        }
        Value::Dict(pairs) => {
            let mut sorted: Vec<&(String, Value)> = pairs.iter().filter(|(k, _)| !(strip && k == "description")).collect();
            // Python sorts keys by code point; Rust's `str` order is by byte, which is the same order for UTF-8
            sorted.sort_by(|a, b| a.0.cmp(&b.0));
            out.push('{');
            for (n, (k, x)) in sorted.into_iter().enumerate() {
                if n > 0 {
                    out.push(',');
                }
                out.push('"');
                out.push_str(&pystr::json_inner(k, true));
                out.push_str("\":");
                canonical(x, out, strip);
            }
            out.push('}');
        }
    }
}

fn schema_hash(tools: &Value) -> String {
    let mut s = String::new();
    canonical(tools, &mut s, true);
    sha256_hex(s.as_bytes())
}

#[test]
fn the_schema_hash_equals_the_pinned_golden() {
    assert_eq!(schema_hash(&table().list()), GOLDEN_SCHEMA_SHA256);
    // and the contract extract names the same hash, so the two pins cannot drift apart
    assert_eq!(contract().get("schema_hash").and_then(Value::as_str), Some(GOLDEN_SCHEMA_SHA256));
}

#[test]
fn the_hash_is_sensitive_to_what_it_pins_and_blind_to_a_description() {
    let t = table();
    let mut reworded = t.list();
    if let Value::List(items) = &mut reworded {
        for item in items.iter_mut() {
            item.insert("description", Value::Str("reworded".to_string()));
        }
    }
    assert_eq!(schema_hash(&reworded), GOLDEN_SCHEMA_SHA256, "descriptions are outside the hash");
    let mut dropped = t.list();
    if let Value::List(items) = &mut dropped {
        items.pop();
    }
    assert_ne!(schema_hash(&dropped), GOLDEN_SCHEMA_SHA256, "a dropped tool moves it");
}

#[test]
fn every_descriptor_is_byte_equal_to_the_contract_extract_in_the_pythons_order() {
    let contract = contract();
    let Some(Value::List(entries)) = contract.get("tools") else { panic!("tools") };
    let ours = table();
    assert_eq!(entries.len(), 28);
    assert_eq!(ours.tools.len(), 28);
    for (entry, tool) in entries.iter().zip(&ours.tools) {
        let theirs = entry.get("tool").expect("the contract keeps each full descriptor");
        assert_eq!(entry.get("name").and_then(Value::as_str), Some(tool.name.as_str()), "the order is the Python's");
        // the extract writes its keys sorted and the Python lists them in insertion order: the document is the same one
        let (mut a, mut b) = (String::new(), String::new());
        canonical(theirs, &mut a, false);
        canonical(&tool.descriptor, &mut b, false);
        assert_eq!(a, b, "{} differs from the frozen Python's descriptor", tool.name);
        assert_eq!(
            theirs.get("description").and_then(Value::as_str),
            tool.descriptor.get("description").and_then(Value::as_str),
            "{}: the description is the Python's text byte for byte",
            tool.name
        );
    }
}

#[test]
fn exactly_five_tools_claim_read_only_each_with_the_full_triple_and_no_other_carries_annotations() {
    let contract = contract();
    let Some(Value::List(want)) = contract.get("read_only_tools") else { panic!("read_only_tools") };
    let want: Vec<&str> = want.iter().filter_map(Value::as_str).collect();
    let t = table();
    let mut got = t.read_only_names();
    got.sort_unstable();
    let mut want_sorted = want.clone();
    want_sorted.sort_unstable();
    assert_eq!(got, want_sorted, "the 5-tool set is contract (I-10)");
    for tool in &t.tools {
        let annotations = tool.descriptor.get("annotations");
        if tool.read_only {
            let a = annotations.expect("a read-only tool carries the triple");
            assert_eq!(a.get("readOnlyHint"), Some(&Value::Bool(true)));
            assert_eq!(a.get("idempotentHint"), Some(&Value::Bool(true)));
            assert_eq!(a.get("openWorldHint"), Some(&Value::Bool(false)));
        } else {
            assert!(annotations.is_none(), "{} changes something and claims nothing: no annotations key at all", tool.name);
        }
    }
}

fn params(json: &str) -> Value {
    pyjson::loads_text(json.as_bytes()).unwrap()
}

#[test]
fn the_dispatch_checks_say_what_the_frozen_server_says() {
    let t = table();
    let err = |p: &str| check_call(t, &params(p)).err().expect("a refusal");
    assert_eq!(err("[1]"), "params must be an object");
    assert_eq!(err(r#"{"name":"iris_doctor","arguments":[1]}"#), "arguments must be an object");
    assert_eq!(err(r#"{"name":["x"]}"#), "name must be a string, got list");
    assert!(err(r#"{"name":"nope"}"#).starts_with("unknown tool 'nope'; known: iris_act, iris_baseline, iris_check,"), "{}", err(r#"{"name":"nope"}"#));
    assert!(err(r#"{}"#).starts_with("unknown tool None; known: "));
    assert_eq!(err(r#"{"name":"iris_ports"}"#), "iris_ports requires argument 'port'");
    assert_eq!(
        err(r#"{"name":"iris_act","arguments":{"session":"s1","verb":"zoom"}}"#),
        format!("iris_act: 'zoom' is not a known verb (the vocabulary is closed); choose one of: {}", enum_of("iris_act", "verb"))
    );
    assert!(err(r#"{"name":"iris_act","arguments":{"session":"s1","verb":7}}"#).contains("'7' is not a known verb"));
    // the falsy `arguments` are the empty object, so a tool with nothing required passes
    assert!(check_call(t, &params(r#"{"name":"iris_doctor","arguments":0}"#)).is_ok());
    assert!(check_call(t, &params(r#"{"name":"iris_doctor"}"#)).is_ok());
}

fn enum_of(tool: &str, prop: &str) -> String {
    let t = table().get(tool).unwrap();
    t.enums.iter().find(|(p, _)| p == prop).unwrap().1.join(", ")
}
