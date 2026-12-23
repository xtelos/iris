//! The six faults of `prove` against the frozen Python's `prove.FAULTS`, dumped from `iris/prove.py` BY RUNNING IT once at the cutover (`tests/data/frozen/prove_faults.json`, the recording this test reads; no Python runs here): every script, probe, sentence and flag of
//! every fault, byte for byte. A fault's script is what every fault does to every page, so a same-length edit (`++n > 100` to `++n > 900`, `, 50)` to `, 90)`, `jsx?` to `jsy?`)
//! must be a red test here and not a silent difference from the oracle (P8-41 review round 1: the old test checked three of the scripts by length alone).

use iris_ritual::prove::{self, FAULTS};
use iris_verdict::Value;

mod servers_support;
use servers_support::parse_json;

/// `sorted(prove.FAULTS.items())`, one row per fault with every key the dict can carry (an absent one is `null` or `false`).
/// The script the recording was made with (kept as its provenance: it needs the retired frozen tree and is never run).
#[allow(dead_code)]
const DUMP: &str = r#"
import json
from iris import prove
KEYS = {"breaks", "expect", "arm", "script", "block", "applies", "took", "took_empty", "needs_bounce", "unbitten"}
rows = []
for name, f in sorted(prove.FAULTS.items()):
    extra = set(f) - KEYS
    assert not extra, "a fault key the Rust fault does not carry: %s %s" % (name, sorted(extra))
    rows.append({"name": name, "breaks": f["breaks"], "expect": f["expect"], "arm": f.get("arm"), "script": f.get("script"), "block": list(f.get("block", ())),
                 "applies": f.get("applies"), "took": f.get("took"), "took_empty": bool(f.get("took_empty", False)), "needs_bounce": bool(f.get("needs_bounce", False)),
                 "unbitten": f.get("unbitten")})
print(json.dumps(rows))
"#;

/// What the frozen `prove.FAULTS` held, dumped by the script above and RECORDED from the frozen tree at the cutover (`tests/data/frozen/prove_faults.json`): no Python runs here.
fn frozen() -> Vec<Value> {
    match parse_json(std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/frozen/prove_faults.json")).expect("the frozen Python's recorded answers are missing (a differential with nothing to differ from must fail, never pass)").trim()) {
        Value::List(rows) => rows,
        other => panic!("{other:?}"),
    }
}

fn opt(v: Option<&str>) -> Value {
    v.map_or(Value::Null, |s| Value::Str(s.to_string()))
}

#[test]
fn every_fault_is_the_frozen_pythons_byte_for_byte() {
    let rows = frozen();
    assert_eq!(rows.len(), 6, "the Python has six faults");
    assert_eq!(FAULTS.len(), rows.len());
    for (ours, py) in FAULTS.iter().zip(&rows) {
        let name = py.get("name").and_then(Value::as_str).expect("a name");
        assert_eq!(ours.name, name, "the report order is `sorted(FAULTS)`");
        let mine = Value::dict(vec![
            ("name".into(), Value::Str(ours.name.into())),
            ("breaks".into(), Value::Str(ours.breaks.into())),
            ("expect".into(), Value::Str(ours.expect.into())),
            ("arm".into(), opt(ours.arm)),
            ("script".into(), opt(ours.script)),
            ("block".into(), Value::List(ours.block.iter().map(|b| Value::Str((*b).into())).collect())),
            ("applies".into(), opt(ours.applies)),
            ("took".into(), opt(ours.took)),
            ("took_empty".into(), Value::Bool(ours.took_empty)),
            ("needs_bounce".into(), Value::Bool(ours.needs_bounce)),
            ("unbitten".into(), opt(ours.unbitten)),
        ]);
        let Value::Dict(items) = py else { panic!("{py:?}") };
        for (key, want) in items {
            assert_eq!(mine.get(key), Some(want), "{name}: {key}");
        }
    }
}

#[test]
fn the_probes_wrap_the_predicate_the_way_the_python_formats_it() {
    // `'JSON.stringify(!!(%s))' % probe`: the wrapper is an asset, the predicate is the fault's
    let canvas = prove::fault("dead-canvas").expect("a fault");
    assert_eq!(prove::can_bite_script(canvas).as_deref(), Some("JSON.stringify(!!(document.querySelectorAll('canvas').length > 0))"));
    let hidden = prove::fault("hidden-content").expect("a fault");
    assert_eq!(prove::took_hold_script(hidden).as_deref(), Some("JSON.stringify(!!(getComputedStyle(document.body).visibility === 'hidden'))"));
    let thrown = prove::fault("thrown-error").expect("a fault");
    assert_eq!((prove::can_bite_script(thrown), prove::took_hold_script(thrown)), (None, None), "a fault with no probe sends none");
}
