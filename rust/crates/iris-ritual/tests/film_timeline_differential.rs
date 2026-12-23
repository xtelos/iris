//! P8-45 review round 1 (F1): `film_timeline::timeline` against the frozen `recorder._timeline`, over `tests/data/film-timeline-differential.json` (rendered by `tests/film_timeline_port.py` from the
//! frozen recorder, and held fresh by `tests/test_film_timeline_port.py`).
//!
//! WHY THIS EXISTS: the conformance comparator reads key SETS (`conformance/harness/compare.py`), so no golden can see the ORDER a timeline's keys are written in, and the Q-10 rule holds order Exact.
//! `Value` is an ordered list of pairs and its equality is ordered, so this test sees what a case cannot: a step that did not run once wrote `caption` and `zoom` before `regions`, and nothing
//! noticed. Each case is the inputs of `_timeline` as plain data and the timeline the frozen function built from them (with the two steps `_film_take` applies once the film is known: the film's gaps
//! and the span check). The Rust builds it from the same data and the two must be equal AS ORDERED JSON, so the key order, the keys and every value are the frozen ones.

use std::collections::HashMap;

use iris_ritual::film_timeline::{self, Facts, StillRec};
use iris_ritual::marks::{Entry, MarkRec};
use iris_ritual::timeline_film;
use iris_script::pyjson;
use iris_verdict::Value;

fn corpus() -> Value {
    pyjson::loads(include_bytes!("data/film-timeline-differential.json")).expect("the corpus parses")
}

fn get<'a>(v: &'a Value, key: &str) -> &'a Value {
    v.get(key).unwrap_or_else(|| panic!("no {key} in {v:?}"))
}

fn list<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    match v.get(key) {
        Some(Value::List(l)) => l,
        other => panic!("{key}: {other:?}"),
    }
}

/// The corpus spells a non-finite float as `{"$float": "nan" | "inf" | "-inf"}`.
fn decode(v: &Value) -> Value {
    match v {
        Value::Dict(items) if items.len() == 1 && v.get("$float").is_some() => match v.get("$float").and_then(Value::as_str) {
            Some("nan") => Value::Float(f64::NAN),
            Some("inf") => Value::Float(f64::INFINITY),
            Some("-inf") => Value::Float(f64::NEG_INFINITY),
            other => panic!("a float tag {other:?}"),
        },
        Value::List(l) => Value::List(l.iter().map(decode).collect()),
        Value::Dict(items) => Value::dict(items.iter().map(|(k, x)| (k.clone(), decode(x))).collect()),
        other => other.clone(),
    }
}

fn int(v: &Value) -> i64 {
    match v {
        Value::Int(i) => *i,
        other => panic!("not an int: {other:?}"),
    }
}

fn float(v: &Value) -> f64 {
    match v {
        Value::Int(i) => *i as f64,
        Value::Float(f) => *f,
        other => panic!("not a number: {other:?}"),
    }
}

fn opt_str(v: &Value) -> Option<String> {
    v.as_str().map(str::to_string)
}

fn opt_int(v: &Value) -> Option<i64> {
    match v {
        Value::Int(i) => Some(*i),
        _ => None,
    }
}

fn opt_float(v: &Value) -> Option<f64> {
    match v {
        Value::Null => None,
        other => Some(float(other)),
    }
}

fn entry_of(v: &Value) -> Entry {
    Entry {
        name: get(v, "name").as_str().unwrap().to_string(),
        source: get(v, "source").as_str().unwrap().to_string(),
        installed: get(v, "installed") == &Value::Bool(true),
        reason: opt_str(get(v, "reason")),
        node: opt_int(get(v, "node")),
        track: opt_float(get(v, "track")),
    }
}

/// `recorder._Facts` from its corpus form.
fn facts_of(f: &Value) -> Facts {
    let mut facts = Facts::default();
    if let Some(Value::List(steps)) = f.get("doc_steps") {
        facts.doc_steps = steps.clone();
    }
    if let Some(Value::List(wh)) = f.get("frame") {
        facts.frame = Some((int(&wh[0]), int(&wh[1])));
    }
    for pair in list_or_empty(f, "reads") {
        let Value::List(p) = pair else { panic!("a pair") };
        let n = int(&p[0]);
        if let Some(t @ Value::Dict(_)) = p[1].get("target") {
            facts.targets.insert(n, t.clone());
        }
        if let Some(Value::List(rs)) = p[1].get("regions") {
            facts.regions.insert(n, rs.clone());
        }
    }
    for t in list_or_empty(f, "frames") {
        let Value::List(t) = t else { panic!("a triple") };
        facts.frames.insert((int(&t[0]), t[1].as_str().unwrap().to_string()), int(&t[2]));
    }
    if let Some(Value::List(z)) = f.get("zooms") {
        facts.zooms = z.clone();
    }
    if let Some(Value::List(t)) = f.get("trace") {
        facts.trace = Some(t.clone());
    }
    facts.trace_why = f.get("trace_why").and_then(opt_str_ref);
    facts.trace_capped = f.get("trace_capped") == Some(&Value::Bool(true));
    for pair in list_or_empty(f, "marks") {
        let Value::List(p) = pair else { panic!("a pair") };
        let rec = &p[1];
        let entries = match get(rec, "entries") {
            Value::List(es) => es.iter().map(entry_of).collect(),
            other => panic!("{other:?}"),
        };
        let bank = match get(rec, "bank") {
            Value::Null => None,
            other => Some(other.clone()),
        };
        facts.marks.insert(int(&p[0]), MarkRec { entries, info: None, bank, bank_why: opt_str(get(rec, "bank_why")), group: String::new() });
    }
    facts.film_origin_ms = f.get("film_origin_ms").and_then(|v| opt_float(v));
    for pair in list_or_empty(f, "stills") {
        let Value::List(p) = pair else { panic!("a pair") };
        let r = &p[1];
        facts.stills.insert(
            int(&p[0]),
            StillRec {
                png: None,
                taken: get(r, "png") == &Value::Bool(true),
                reason: opt_str(get(r, "reason")),
                scale_asked: int(get(r, "scale_asked")),
                width: opt_int(get(r, "width")),
                height: opt_int(get(r, "height")),
                dpr: opt_float(get(r, "dpr")),
                bytes: opt_int(get(r, "bytes")),
                sha256: opt_str(get(r, "sha256")),
                seconds: opt_float(get(r, "seconds")),
            },
        );
    }
    facts
}

fn opt_str_ref(v: &Value) -> Option<String> {
    opt_str(v)
}

fn list_or_empty<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    match v.get(key) {
        Some(Value::List(l)) => l,
        _ => &[],
    }
}

/// What `_film_take` does with a timeline once the film is known, minus the `film` block (built inline there, held by `film_take_real`'s order check): the gaps, then the span check with no container.
fn built(case: &Value) -> Value {
    let steps = list(case, "steps");
    let sent: Vec<(i64, String, f64)> = list(case, "sent")
        .iter()
        .map(|t| {
            let Value::List(t) = t else { panic!("a triple") };
            (int(&t[0]), t[1].as_str().unwrap().to_string(), float(&t[2]))
        })
        .collect();
    let bank = decode(get(case, "bank"));
    let bank = match &bank {
        Value::Null => None,
        other => Some(other),
    };
    let why = get(case, "why").as_str();
    let facts = facts_of(&decode(get(case, "facts")));
    let mut timeline = film_timeline::timeline(steps, &sent, bank, why, &facts);
    let film_bank = decode(get(case, "film_bank"));
    let film_bank = match &film_bank {
        Value::Null => None,
        other => Some(other),
    };
    let span = opt_float(get(case, "span"));
    if let Value::Dict(items) = timeline_film::film_gap_block(film_bank, span) {
        for (k, v) in items {
            timeline.insert(&k, v);
        }
    }
    let mut clock = timeline.get("clock").cloned().unwrap_or(Value::Null);
    clock.insert("span_check", timeline_film::span_check(span, None));
    timeline.insert("clock", clock);
    timeline
}

/// The first place two values differ, naming the path, and saying so when it is only the ORDER of the keys.
fn first_difference(path: &str, got: &Value, want: &Value) -> Option<String> {
    match (got, want) {
        (Value::Dict(g), Value::Dict(w)) => {
            let gk: Vec<&str> = g.iter().map(|(k, _)| k.as_str()).collect();
            let wk: Vec<&str> = w.iter().map(|(k, _)| k.as_str()).collect();
            if gk != wk {
                let (mut a, mut b) = (gk.clone(), wk.clone());
                a.sort_unstable();
                b.sort_unstable();
                let what = if a == b { "the same keys in a different ORDER" } else { "different keys" };
                return Some(format!("{path}: {what}\n    got  {gk:?}\n    want {wk:?}"));
            }
            g.iter().zip(w).find_map(|((k, gv), (_, wv))| first_difference(&format!("{path}.{k}"), gv, wv))
        }
        (Value::List(g), Value::List(w)) => {
            if g.len() != w.len() {
                return Some(format!("{path}: {} items, want {}", g.len(), w.len()));
            }
            g.iter().zip(w).enumerate().find_map(|(i, (gv, wv))| first_difference(&format!("{path}[{i}]"), gv, wv))
        }
        _ if got == want => None,
        _ => Some(format!("{path}: got {got:?}, want {want:?}")),
    }
}

#[test]
fn every_timeline_is_the_frozen_one_with_its_keys_in_the_frozen_order() {
    let c = corpus();
    let cases = list(&c, "cases");
    assert!(cases.len() >= 35, "the corpus is not trivially small: {}", cases.len());
    let mut failures = Vec::new();
    for case in cases {
        let label = get(case, "label").as_str().unwrap();
        let got = built(case);
        let want = decode(get(case, "got"));
        if let Some(d) = first_difference("timeline", &got, &want) {
            failures.push(format!("{label}: {d}"));
        }
    }
    assert!(failures.is_empty(), "{} of {} cases differ:\n{}", failures.len(), cases.len(), failures.join("\n"));
}

/// A corpus that never reached a branch proves nothing about it: each key a row can carry, and each state of the optional ones, appears in at least one case.
#[test]
fn the_corpus_reaches_every_row_shape_it_claims_to() {
    let c = corpus();
    let mut shapes: HashMap<&str, usize> = HashMap::new();
    let mut tick = |k: &'static str| *shapes.entry(k).or_default() += 1;
    for case in list(&c, "cases") {
        let t = get(case, "got");
        for row in list(t, "steps") {
            tick(if get(row, "ran") == &Value::Bool(true) { "ran" } else { "not-ran" });
            for key in ["ramp", "opened_pages", "opened_pages_total", "download"] {
                if row.get(key).is_some() {
                    tick(match key {
                        "ramp" => "ramp",
                        "opened_pages" => "opened_pages",
                        "opened_pages_total" => "opened_pages_total",
                        _ => "download",
                    });
                }
            }
            if get(row, "ran") == &Value::Bool(false) && row.get("ramp").is_some() {
                tick("not-ran-with-ramp");
            }
            if let Some(cap) = row.get("caption").filter(|v| matches!(v, Value::Dict(_))) {
                tick(if cap.get("place").is_some() { "caption-with-place" } else { "caption" });
            }
            for (key, name) in [("zoom", "zoom"), ("target", "target"), ("motion", "motion"), ("still", "still")] {
                if matches!(row.get(key), Some(Value::Dict(_))) {
                    tick(name);
                }
            }
            if matches!(row.get("regions"), Some(Value::List(l)) if !l.is_empty()) {
                tick("regions");
            }
            if row.get("still_reason").is_some_and(|v| !matches!(v, Value::Null)) {
                tick("still-reason");
            }
        }
        if matches!(get(t, "chapters"), Value::List(l) if !l.is_empty()) {
            tick("chapters");
        }
        if matches!(get(t, "marks"), Value::List(l) if !l.is_empty()) {
            tick("marks");
        }
        if matches!(get(get(t, "cursor"), "clicks"), Value::List(l) if !l.is_empty()) {
            tick("clicks");
        }
        if matches!(get(get(t, "cursor"), "thinned"), Value::Bool(true)) {
            tick("thinned-cursor");
        }
        if matches!(get(t, "film_gaps"), Value::List(l) if !l.is_empty()) {
            tick("film-gaps");
        }
        if matches!(get(t, "film_gaps"), Value::Null) {
            tick("film-gaps-null");
        }
    }
    for want in [
        "ran", "not-ran", "ramp", "not-ran-with-ramp", "opened_pages", "opened_pages_total", "download", "caption", "caption-with-place", "zoom", "target", "motion", "still", "regions", "still-reason", "chapters", "marks",
        "clicks", "thinned-cursor", "film-gaps", "film-gaps-null",
    ] {
        assert!(shapes.get(want).copied().unwrap_or(0) > 0, "no case reaches {want}: {shapes:?}");
    }
}
