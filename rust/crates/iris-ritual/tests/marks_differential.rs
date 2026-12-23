//! P8-45 stage 3: the `mark` step key (`iris_ritual::marks`), held against the frozen Python over `tests/data/marks-differential.json` (rendered by `tests/marks_port.py` from `iris/marks.py`, and held
//! fresh by `tests/test_marks_port.py`).
//!
//! * `strings`: every sentence the module names, and the SHA-256 of the page-side engine (106 KB the observer lives in);
//! * `to_film`: a page time mapped onto the film's clock, over readings that are and are not numbers;
//! * `specs` and `refused`: what a step's `mark` block becomes, and the entry each mark keeps;
//! * `rows`: the timeline's `marks` rows over a grid of banks (seen, not seen, lost, a window that ran out, a track thinned, a clock that cannot be mapped);
//! * `calls`: the REAL `marks.install` and `marks.read` against a script: the same expressions, in the same order, with the same per-call bounds, answering the same entries and info.
//!
//! No browser: the page is a script. What the page-side engine DOES is held by `film_take_real.rs` (a take whose marks are seen, not seen and tracked, judged by both validators) and by the
//! `timeline` cases of P8-45.

use std::collections::HashMap;

use iris_ritual::act::{Drive, Raise, R};
use iris_ritual::graduation::sha256_hex;
use iris_ritual::marks::{self, Entry, Info, Resolved};
use iris_script::pyjson;
use iris_verdict::Value;

fn corpus() -> Value {
    pyjson::loads(include_bytes!("data/marks-differential.json")).expect("the corpus parses")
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

fn get<'a>(v: &'a Value, key: &str) -> &'a Value {
    v.get(key).unwrap_or_else(|| panic!("no {key} in {v:?}"))
}

fn str_of<'a>(v: &'a Value, key: &str) -> &'a str {
    get(v, key).as_str().unwrap_or_else(|| panic!("{key} is not a string in {v:?}"))
}

fn finite(v: &Value) -> Option<f64> {
    match v {
        Value::Int(i) => Some(*i as f64),
        Value::Float(f) if f.is_finite() => Some(*f),
        _ => None,
    }
}

fn opt_str(v: &Value) -> Option<String> {
    v.as_str().map(str::to_string)
}

fn entry_of(v: &Value) -> Entry {
    Entry {
        name: str_of(v, "name").to_string(),
        source: str_of(v, "source").to_string(),
        installed: get(v, "installed") == &Value::Bool(true),
        reason: opt_str(get(v, "reason")),
        node: match get(v, "node") {
            Value::Int(i) => Some(*i),
            _ => None,
        },
        track: finite(get(v, "track")),
    }
}

fn entry_value(e: &Entry) -> Value {
    Value::dict(vec![
        ("name".into(), Value::Str(e.name.clone())),
        ("source".into(), Value::Str(e.source.clone())),
        ("installed".into(), Value::Bool(e.installed)),
        ("reason".into(), e.reason.clone().map_or(Value::Null, Value::Str)),
        ("node".into(), e.node.map_or(Value::Null, Value::Int)),
        ("track".into(), e.track.map_or(Value::Null, Value::Float)),
    ])
}

fn resolved_of(v: &Value) -> Resolved {
    let mut out: Resolved = HashMap::new();
    if let Value::Dict(items) = v {
        for (name, pair) in items {
            let Value::List(p) = pair else { panic!("a pair") };
            out.insert(name.clone(), (if let Value::Int(i) = &p[0] { Some(*i) } else { None }, opt_str(&p[1])));
        }
    }
    out
}

fn frame_of(v: &Value) -> Option<(i64, i64)> {
    match v {
        Value::List(l) if l.len() == 2 => match (&l[0], &l[1]) {
            (Value::Int(w), Value::Int(h)) => Some((*w, *h)),
            other => panic!("a frame {other:?}"),
        },
        _ => None,
    }
}

#[test]
fn the_sentences_and_the_engine_are_the_frozen_modules() {
    let c = corpus();
    let s = get(&c, "strings");
    assert_eq!(marks::SHIELD_WHY, str_of(s, "SHIELD_WHY"));
    assert_eq!(marks::NOT_INSTALLED_WHY, str_of(s, "NOT_INSTALLED_WHY"));
    assert_eq!(marks::NO_OBSERVER_WHY, str_of(s, "NO_OBSERVER_WHY"));
    assert_eq!(marks::NO_CLOCK_WHY, str_of(s, "NO_CLOCK_WHY"));
    assert_eq!(marks::ADD_NODE, str_of(s, "add_node"));
    for (cause, table, got) in [
        ("LOST_WHY", get(s, "LOST_WHY"), marks::lost_why as fn(&str) -> Option<&'static str>),
        ("LOST_AFTER_SEEN_WHY", get(s, "LOST_AFTER_SEEN_WHY"), marks::lost_after_seen_why as fn(&str) -> Option<&'static str>),
    ] {
        let Value::Dict(items) = table else { panic!("{cause}") };
        assert_eq!(items.len(), 4, "{cause} names four causes");
        for (k, v) in items {
            assert_eq!(got(k), v.as_str(), "{cause}[{k}]");
        }
        assert_eq!(got("anything else"), None);
    }
    let n = get(s, "numbers");
    assert_eq!(get(n, "MIN_GAP_MS"), &Value::Int(marks::MIN_GAP_MS));
    assert_eq!(get(n, "IDLE_GAP_MS"), &Value::Int(marks::IDLE_GAP_MS));
    assert_eq!(get(n, "BACKOFF"), &Value::Int(marks::BACKOFF));
    assert_eq!(get(n, "HARD_STOP_MS"), &Value::Int(marks::HARD_STOP_MS));
    let engine = marks::engine();
    let want = get(s, "engine");
    assert_eq!(Value::Int(engine.len() as i64), *get(want, "len"), "the engine's length");
    assert_eq!(sha256_hex(engine.as_bytes()), str_of(want, "sha256"), "the engine's SHA-256");
    assert!(!engine.contains("%(") && !engine.contains("/*@iris:"), "every hole is filled and every marker expanded");
}

#[test]
fn a_page_time_is_mapped_onto_the_film_clock_as_the_frozen_function_does() {
    let c = corpus();
    let rows = list(&c, "to_film");
    assert!(rows.len() > 600);
    let mut mapped = 0;
    for row in rows {
        let (page, origin, film) = (decode(get(row, "page")), decode(get(row, "origin")), decode(get(row, "film")));
        let want = decode(get(row, "got"));
        let got = marks::to_film(&page, &origin, &film).map_or(Value::Null, Value::Float);
        assert_eq!(got, want, "to_film({page:?}, {origin:?}, {film:?})");
        mapped += usize::from(got != Value::Null);
    }
    assert!(mapped > 60, "the grid must reach the readings that map too: {mapped}");
}

#[test]
fn a_block_becomes_the_page_side_spec_and_the_entry_the_frozen_function_gives() {
    let c = corpus();
    let rows = list(&c, "specs");
    assert!(rows.len() > 40);
    for row in rows {
        let (wanted, resolved) = (decode(get(row, "wanted")), resolved_of(get(row, "resolved")));
        let (specs, entries) = marks::specs(&wanted, &resolved);
        assert_eq!(Value::List(specs), decode(get(row, "specs")), "specs of {wanted:?} with {resolved:?}");
        assert_eq!(Value::List(entries.iter().map(entry_value).collect()), decode(get(row, "entries")), "entries of {wanted:?} with {resolved:?}");
    }
}

#[test]
fn a_refused_block_carries_the_reason_in_each_entry() {
    let c = corpus();
    for row in list(&c, "refused") {
        let (wanted, why) = (decode(get(row, "wanted")), str_of(row, "why"));
        let got = Value::List(marks::refused(&wanted, why).iter().map(entry_value).collect());
        assert_eq!(got, decode(get(row, "got")), "refused({wanted:?}, {why:?})");
    }
}

#[test]
fn the_timeline_rows_are_the_frozen_rows_over_every_state_of_a_bank() {
    let c = corpus();
    let rows = list(&c, "rows");
    assert!(rows.len() > 200);
    let mut seen_states = std::collections::BTreeSet::new();
    for row in rows {
        let label = str_of(row, "label");
        let entries: Vec<Entry> = list(row, "entries").iter().map(entry_of).collect();
        let bank = decode(get(row, "bank"));
        let origin = finite(&decode(get(row, "origin")));
        let stamped = finite(get(row, "stamped"));
        let got = marks::rows(
            match get(row, "n") {
                Value::Int(n) => *n,
                other => panic!("{other:?}"),
            },
            str_of(row, "step_id"),
            &entries,
            if matches!(bank, Value::Null) { None } else { Some(&bank) },
            get(row, "bank_why").as_str(),
            origin,
            frame_of(get(row, "frame")),
            stamped,
        );
        assert_eq!(Value::List(got.clone()), decode(get(row, "rows")), "rows of {label}");
        for r in &got {
            seen_states.insert(format!("{:?}", r.get("seen")));
        }
    }
    assert_eq!(seen_states.len(), 3, "the grid reaches seen, not seen and could-not-say: {seen_states:?}");
}

// ---------------------------------------------------------------------------------------------------------------- the page as a script

/// What the world's `probe` and the node call answered, in order, and what they were asked.
struct Script {
    answers: Vec<Value>,
    asked: Vec<Value>,
    engine: String,
    pending_node: i64,
}

impl Script {
    fn next(&mut self, op: &str, mut record: Vec<(String, Value)>) -> R<Value> {
        record.push(("op".to_string(), Value::Str(op.to_string())));
        self.asked.push(Value::dict(record));
        assert!(!self.answers.is_empty(), "the script ran out: {:?}", self.asked);
        let answer = self.answers.remove(0);
        match answer.get("$raises").and_then(Value::as_str) {
            Some(message) if matches!(answer, Value::Dict(ref items) if items.len() == 1) => Err(Raise::browser(message.to_string())),
            _ => Ok(answer),
        }
    }
}

impl Drive for Script {
    fn call(&mut self, method: &str, params: Option<Value>, timeout: Option<f64>, _kw: &[(&str, Value)]) -> R<Value> {
        match method {
            "Runtime.callFunctionOn" => {
                let params = params.expect("params");
                let args: Vec<Value> = match params.get("arguments") {
                    Some(Value::List(l)) => l.iter().map(|a| a.get("value").cloned().unwrap_or(Value::Null)).collect(),
                    _ => vec![],
                };
                let record = vec![
                    ("node".to_string(), Value::Int(self.pending_node)),
                    ("fn".to_string(), params.get("functionDeclaration").cloned().unwrap_or(Value::Null)),
                    ("timeout".to_string(), timeout.map_or(Value::Null, Value::Float)),
                    ("args".to_string(), Value::List(args)),
                ];
                let got = self.next("on_element", record)?;
                Ok(Value::dict(vec![("result".into(), Value::dict(vec![("value".into(), Value::Str(iris_script::pyrepr::dumps(&got)))]))]))
            }
            _ => Ok(Value::dict(vec![])),
        }
    }
    fn probe(&mut self, expression: &str, timeout: f64, main: bool) -> R<Value> {
        assert!(!main, "a mark's call is made in the isolated world");
        let record = vec![
            ("expression".to_string(), Value::Str(expression.replace(&self.engine, "<ENGINE>"))),
            ("timeout".to_string(), Value::Float(timeout)),
        ];
        self.next("probe", record)
    }
    fn resolve_node(&mut self, backend_node_id: i64, _timeout: f64, main: bool) -> R<Value> {
        assert!(!main, "a mark's node is resolved into the isolated world");
        self.pending_node = backend_node_id;
        Ok(Value::dict(vec![("object".into(), Value::dict(vec![("objectId".into(), Value::Str("obj".into()))]))]))
    }
    fn pump(&mut self, _seconds: f64, _stop_when: bool, _buffer: bool) -> R<()> {
        Ok(())
    }
    fn binding_calls(&mut self, _name: &str) -> Vec<String> {
        vec![]
    }
    fn held_input(&self) -> Option<Value> {
        None
    }
    fn set_held_input(&mut self, _record: Option<Value>) {}
    fn target_id(&self) -> Option<String> {
        None
    }
    fn pending_dialog(&self) -> Option<Value> {
        None
    }
    fn monotonic(&mut self) -> f64 {
        0.0
    }
    fn time(&mut self) -> f64 {
        0.0
    }
    fn sleep(&mut self, _seconds: f64) {}
    fn urandom(&mut self, n: usize) -> Vec<u8> {
        vec![0; n]
    }
}

#[test]
fn install_and_read_send_the_frozen_expressions_in_order_with_the_same_bounds() {
    let c = corpus();
    let calls = list(&c, "calls");
    assert!(calls.len() > 25);
    let engine = marks::engine();
    let (mut installs, mut reads) = (0, 0);
    for call in calls {
        let label = str_of(call, "label");
        if str_of(call, "op") == "abort" {
            // `_abort` is private: every failed install above ends in it, and the expression it sends is compared there
            continue;
        }
        let answers: Vec<Value> = list(call, "answers").iter().map(decode).collect();
        let mut script = Script { answers, asked: vec![], engine: engine.clone(), pending_node: 0 };
        match str_of(call, "op") {
            "install" => {
                installs += 1;
                let wanted = decode(get(call, "wanted"));
                let resolved = resolved_of(get(call, "resolved"));
                let timeout = finite(get(call, "timeout"));
                let (entries, info) = marks::install(&mut script, str_of(call, "group"), &wanted, &resolved, timeout);
                assert_eq!(Value::List(entries.iter().map(entry_value).collect()), decode(get(call, "entries")), "{label}: the entries");
                let info_v = info.map_or(Value::Null, |Info { origin, now }| Value::dict(vec![("origin".into(), Value::Float(origin)), ("now".into(), Value::Float(now))]));
                assert_eq!(info_v, decode(get(call, "info")), "{label}: the info");
            }
            "read" => {
                reads += 1;
                let timeout = finite(get(call, "timeout"));
                let (bank, why) = marks::read(&mut script, str_of(call, "group"), timeout);
                assert_eq!(bank.unwrap_or(Value::Null), decode(get(call, "bank")), "{label}: the bank");
                assert_eq!(why.as_deref(), get(call, "why").as_str(), "{label}: the reason");
            }
            other => panic!("{other}"),
        }
        assert_eq!(Value::List(script.asked.clone()), decode(get(call, "asked")), "{label}: what the page was asked");
        assert_eq!(Value::Int(script.answers.len() as i64), *get(call, "left"), "{label}: answers left unread");
    }
    assert!(installs > 15 && reads > 10, "{installs} installs, {reads} reads");
}
