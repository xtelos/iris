//! P8-30: the readiness read of a role and name (`presence::read_role`) against the frozen Python's `presence.read`, over the corpus
//! `tests/presence_port.py` records (`tests/data/presence.json`; `tests/test_presence_port.py` keeps it fresh against the Python itself). Every
//! scenario is an accessibility tree (frames, nodes, what paints, what cannot be asked) and a spec; every row the Rust answers differently is listed
//! whole, never summarised.

use std::collections::HashMap;

use iris_cdp::CdpError;
use iris_ritual::ax::{self, Snap};
use iris_ritual::presence::{self, Source};
use iris_verdict::Value;

struct Scripted {
    frames: Vec<(String, String, bool, Vec<Value>)>,
    no_frame_tree: bool,
    tree_error: bool,
    paints: Vec<i64>,
    errors: Vec<i64>,
}

impl Scripted {
    fn snap(&self) -> Result<Snap, String> {
        let listed: Vec<(String, String)> = if self.no_frame_tree { Vec::new() } else { self.frames.iter().map(|f| (f.0.clone(), f.1.clone())).collect() };
        let by_id: HashMap<&str, &(String, String, bool, Vec<Value>)> = self.frames.iter().map(|f| (f.0.as_str(), f)).collect();
        ax::assemble(&listed, &mut |frame| {
            if self.tree_error {
                return Err(CdpError::Refused("no tree".to_string()));
            }
            let f = match frame {
                Some(id) => by_id[id],
                None => &self.frames[0],
            };
            if !f.2 {
                return Err(CdpError::Refused(format!("frame {} will not answer", f.0)));
            }
            Ok(Some(f.3.clone()))
        })
        .map_err(|e| ax::py_text(&e))
    }
}

impl Source for Scripted {
    fn observe(&mut self) -> Result<Snap, String> {
        self.snap()
    }

    fn context(&mut self) -> Result<Snap, String> {
        self.snap()
    }

    fn paints(&mut self, backend: i64) -> Result<bool, String> {
        if self.errors.contains(&backend) {
            return Err(format!("cannot read node {backend}"));
        }
        Ok(self.paints.contains(&backend))
    }
}

fn s(v: &Value, k: &str) -> String {
    v.get(k).and_then(Value::as_str).unwrap_or_else(|| panic!("{k} in {v:?}")).to_string()
}

fn ints(v: &Value, k: &str) -> Vec<i64> {
    match v.get(k) {
        Some(Value::List(l)) => l.iter().map(|x| if let Value::Int(n) = x { *n } else { panic!("{x:?}") }).collect(),
        other => panic!("{k}: {other:?}"),
    }
}

/// `presence_port.expand` then `presence_port._ax`.
fn ax_nodes(nodes: &[Value]) -> Vec<Value> {
    let mut flat: Vec<Value> = Vec::new();
    for n in nodes {
        if let Some(g) = n.get("gen") {
            let count = if let Some(Value::Int(c)) = g.get("count") { *c } else { panic!() };
            let base = if let Some(Value::Int(b)) = g.get("base") { *b } else { panic!() };
            for i in 0..count {
                flat.push(Value::Dict(vec![("role".into(), Value::Str(s(g, "role"))), ("name".into(), Value::Str(s(g, "fmt").replace("%d", &i.to_string()))), ("backend".into(), Value::Int(base + i))]));
            }
        } else {
            flat.push(n.clone());
        }
    }
    flat.iter()
        .enumerate()
        .map(|(i, n)| {
            let mut d: Vec<(String, Value)> = vec![
                ("nodeId".into(), Value::Str(i.to_string())),
                ("ignored".into(), Value::Bool(matches!(n.get("ignored"), Some(Value::Bool(true))))),
                ("role".into(), Value::Dict(vec![("type".into(), Value::Str("role".into())), ("value".into(), Value::Str(s(n, "role")))])),
                ("name".into(), Value::Dict(vec![("type".into(), Value::Str("computedString".into())), ("value".into(), Value::Str(n.get("name").and_then(Value::as_str).unwrap_or("").to_string()))])),
            ];
            let mut props: Vec<Value> = Vec::new();
            if matches!(n.get("disabled"), Some(Value::Bool(true))) {
                props.push(Value::Dict(vec![("name".into(), Value::Str("disabled".into())), ("value".into(), Value::Dict(vec![("type".into(), Value::Str("boolean".into())), ("value".into(), Value::Bool(true))]))]));
            }
            if let Some(c) = n.get("checked") {
                props.push(Value::Dict(vec![("name".into(), Value::Str("checked".into())), ("value".into(), Value::Dict(vec![("type".into(), Value::Str("tristate".into())), ("value".into(), c.clone())]))]));
            }
            d.push(("properties".into(), Value::List(props)));
            if let Some(Value::Int(b)) = n.get("backend") {
                d.push(("backendDOMNodeId".into(), Value::Int(*b)));
            }
            if let Some(v) = n.get("value") {
                d.push(("value".into(), Value::Dict(vec![("type".into(), Value::Str("string".into())), ("value".into(), v.clone())])));
            }
            Value::Dict(d)
        })
        .collect()
}

#[test]
fn the_readiness_read_of_a_role_and_name_is_the_pythons_over_every_recorded_listing() {
    let bytes = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/presence.json")).unwrap();
    let Value::List(rows) = iris_state::json::loads(&bytes).unwrap() else { panic!("a list of scenarios") };
    assert!(rows.len() > 800, "{}", rows.len());
    let mut wrong = Vec::new();
    for row in &rows {
        let sc = row.get("scenario").unwrap();
        let expect = row.get("expect").unwrap();
        let Some(Value::List(frames)) = sc.get("frames") else { panic!() };
        let frames = frames
            .iter()
            .map(|f| {
                let Some(Value::List(nodes)) = f.get("nodes") else { panic!() };
                (s(f, "id"), s(f, "url"), matches!(f.get("readable"), Some(Value::Bool(true))), ax_nodes(nodes))
            })
            .collect();
        let mut src = Scripted {
            frames,
            no_frame_tree: matches!(sc.get("no_frame_tree"), Some(Value::Bool(true))),
            tree_error: matches!(sc.get("tree_error"), Some(Value::Bool(true))),
            paints: ints(sc, "paints"),
            errors: ints(sc, "errors"),
        };
        let spec = sc.get("spec").unwrap();
        let nth = match spec.get("nth") {
            Some(Value::Int(n)) => Some(*n),
            _ => None,
        };
        let got = presence::read_role(&mut src, &s(spec, "role"), &s(spec, "name"), nth, 1.0);
        let want_met = matches!(expect.get("met"), Some(Value::Bool(true)));
        let want_complete = match expect.get("complete") {
            Some(Value::Bool(b)) => Some(*b),
            _ => None,
        };
        let want_matches = match expect.get("matches") {
            Some(Value::Int(n)) => Some(*n),
            _ => None,
        };
        if got.met != want_met || got.reason != s(expect, "reason") || got.complete != want_complete || got.matches != want_matches {
            wrong.push(format!("{} {}\n   rust:   met={} complete={:?} matches={:?} {}\n   python: met={} complete={:?} matches={:?} {}", s(spec, "role"), s(spec, "name").chars().take(40).collect::<String>(), got.met, got.complete, got.matches, got.reason, want_met, want_complete, want_matches, s(expect, "reason")));
        }
    }
    assert!(wrong.is_empty(), "{} of {} differ:\n{}", wrong.len(), rows.len(), wrong.iter().take(12).cloned().collect::<Vec<_>>().join("\n"));
}
