//! P8-28: the settle windows and budgets are read from ONE table (`iris_ritual::consts`), and that table is held to the frozen Python value by
//! value: `tests/data/settle-contract.json` is written from the live Python modules (`conformance/tools/settle_contract.py`), and
//! `tests/test_settle_contract.py` holds that file to the Python. C-11: no row changes a window, so a test fails on ONE changed value.
//!
//! Also here: every page script the settle watch sends is assembled from the pinned assets (P8-15) and equals, byte for byte, the script the frozen
//! Python sends; the pass slice of a budget equals the Python's arithmetic; and the network arm is scoped with the plan's EFFECTIVE hosts, so a
//! host a profile made reachable is a host whose failure counts (`network_scope`: the live `netwatch.collect` over synthetic events).

use iris_cdp::log::EventData;
use iris_ritual::consts::{self, Const};
use iris_ritual::netwatch;
use iris_ritual::plan;
use iris_ritual::scripts;
use iris_ritual::settle;
use iris_session::localprofiles::Table;
use iris_verdict::{pystr, Value};

fn contract() -> Value {
    let bytes = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/settle-contract.json")).unwrap();
    iris_state::json::loads(&bytes).unwrap()
}

fn shown(c: &Const) -> (&'static str, Value) {
    match c {
        Const::Int(n) => ("int", Value::Int(*n)),
        Const::Float(f) => ("float", Value::Str(pystr::float_repr(*f))),
        Const::Str(s) => ("str", Value::Str((*s).to_string())),
        Const::List(l) => ("list", Value::List(l.iter().map(|s| Value::Str((*s).to_string())).collect())),
    }
}

#[test]
fn every_constant_of_the_table_equals_the_frozen_pythons_and_the_python_has_none_the_table_lacks() {
    let c = contract();
    let Some(Value::Dict(want)) = c.get("constants") else { panic!("no constants") };
    let table = consts::table();
    for (name, value) in &table {
        let row = c.get("constants").and_then(|m| m.get(name)).unwrap_or_else(|| panic!("{name} is not in the Python's contract"));
        let (kind, shown) = shown(value);
        assert_eq!(row.get("kind").and_then(Value::as_str), Some(kind), "{name}: the Python holds a different TYPE (2 is not 2.0)");
        assert_eq!(row.get("value"), Some(&shown), "{name}: the Rust table says {shown:?}, the frozen Python says {:?}", row.get("value"));
    }
    let ours: Vec<&str> = table.iter().map(|(n, _)| *n).collect();
    for (name, _) in want {
        assert!(ours.contains(&name.as_str()), "the Python has {name} and the Rust table does not");
    }
    assert_eq!(ours.len(), want.len());
}

#[test]
fn the_poll_jitter_is_the_pythons_range_and_the_text_limits_are_the_verdict_crates() {
    let c = contract();
    let j = c.get("poll_jitter_factor").unwrap();
    assert_eq!(j.get("low"), Some(&Value::Float(consts::POLL_JITTER_LOW)));
    assert_eq!(j.get("high"), Some(&Value::Float(consts::POLL_JITTER_HIGH)));
    assert_eq!(consts::URL_LIMIT as usize, iris_verdict::text::URL_LIMIT);
    assert_eq!(consts::CONSOLE_LIMIT as usize, iris_verdict::text::CONSOLE_LIMIT);
}

#[test]
fn a_changed_value_fails_this_test() {
    // the control of the table test: a table with one value moved is NOT equal to the contract
    let c = contract();
    let mut moved = consts::table();
    let at = moved.iter().position(|(n, _)| *n == "observe._STABLE_WINDOW").unwrap();
    moved[at].1 = Const::Float(consts::STABLE_WINDOW + 0.25);
    let (name, value) = &moved[at];
    let row = c.get("constants").and_then(|m| m.get(name)).unwrap();
    assert_ne!(row.get("value"), Some(&shown(value).1), "a window moved by a quarter second must not equal the Python's");
}

fn expression(name: &str) -> String {
    let c = contract();
    c.get("expressions").and_then(|e| e.get(name)).and_then(Value::as_str).unwrap_or_else(|| panic!("no expression {name}")).to_string()
}

#[test]
fn every_script_the_watch_sends_is_the_frozen_pythons_byte_for_byte() {
    assert_eq!(scripts::content_digest(), expression("content_digest"));
    assert_eq!(scripts::canvas_paint(), expression("canvas_paint"));
    assert_eq!(scripts::pierce_count(consts::NODE_LIMIT), expression("pierce_count"));
    assert_eq!(scripts::TOP_ELEMENT_COUNT, expression("top_element_count"));
    // what `evaluate_with` SENDS when it has closed roots to hand in, recorded from the live function (`cdpdom.wrap` is sent by nobody here)
    assert_eq!(scripts::closed_evaluate_declaration("X"), expression("closed_evaluate_declaration"));
}

#[test]
fn the_pass_slice_of_a_budget_is_the_pythons_arithmetic_where_the_floor_binds_and_where_it_does_not() {
    // `max(_window_for(budget), _SETTLE_INTERVAL * 4)`: the floor of four poll intervals binds for any budget under 2.4 s (--settle 1, 1.5, 2).
    let c = contract();
    let Some(Value::Dict(rows)) = c.get("pass_budget") else { panic!("no pass_budget") };
    assert!(rows.len() >= 6);
    for (budget, want) in rows {
        let b: f64 = budget.parse().unwrap();
        assert_eq!(Some(pystr::float_repr(settle::pass_budget(b)).as_str()), want.as_str(), "the pass slice of a {budget}s budget");
    }
    assert!(rows.iter().any(|(b, _)| b == "1.0") && rows.iter().any(|(b, _)| b == "3.0"), "the floor binds at 1 and does not at 3");
}

fn strs(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::List(l)) => l.iter().map(|x| x.as_str().unwrap().to_string()).collect(),
        other => panic!("not a list: {other:?}"),
    }
}

/// What the network arm answers over a case's events when scoped with `hosts`, in the shape the contract writes the Python's answer.
fn network_answer(case: &Value, hosts: &[String]) -> Value {
    let events: Vec<EventData> = match case.get("events") {
        Some(Value::List(l)) => l
            .iter()
            .map(|e| EventData { method: e.get("method").and_then(Value::as_str).unwrap().to_string(), session: None, params: e.get("params").cloned().unwrap() })
            .collect(),
        _ => panic!("no events"),
    };
    let refs: Vec<&EventData> = events.iter().collect();
    let target = case.get("target").and_then(Value::as_str).unwrap();
    let n = netwatch::collect(&refs, 0, target, consts::NETWORK_DEFAULT_POLICY, &[], hosts, &[]);
    let failures = n
        .failures
        .iter()
        .map(|f| Value::List(vec![f.url.clone().map_or(Value::Null, Value::Str), f.status.flatten().map_or(Value::Null, Value::Int), Value::Str(f.reason.clone())]))
        .collect();
    Value::Dict(vec![
        ("state".to_string(), Value::Str(n.state)),
        ("reason".to_string(), Value::Str(n.reason)),
        ("counted".to_string(), Value::Int(n.counted)),
        ("total".to_string(), Value::Int(n.total)),
        ("failures".to_string(), Value::List(failures)),
    ])
}

/// The one profile the recorded cases need: an app on `localhost:3000` that allows one third-party host. It is a profile file here (the plan reads its host, port and
/// `allow_hosts`).
fn empty_profiles() -> Table {
    let mut t = Table { dir: String::new(), state: "ok", note: None, profiles: Default::default(), apps: Default::default(), invalid: Vec::new(), powered: Vec::new(), listing_cut: false };
    t.profiles.insert(
        "demo".to_string(),
        iris_session::localprofiles::Profile { name: "demo".into(), port: 3000, host: "localhost".into(), allow_hosts: vec!["*.clerk.accounts.dev".into()], ..Default::default() },
    );
    t
}

/// Dicts compare by key, not by order (the JSON file sorts its keys).
fn same(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Dict(x), Value::Dict(y)) => x.len() == y.len() && x.iter().all(|(k, v)| y.iter().any(|(k2, v2)| k == k2 && same(v, v2))),
        _ => a == b,
    }
}

#[test]
fn the_network_arm_is_scoped_with_the_plans_effective_hosts_as_the_frozen_python_scopes_it() {
    // `cli.cmd_shoot` hands `preflight.plan(...)[2]` (the profile serving the origin UNION the call's list) to `ritual.verify(allow_hosts=...)`, which
    // gives it to `netwatch.collect(also_hosts=...)`. This builds the same list with `plan::plan` over one profile file (`empty_profiles`), and
    // holds the arm's answer on each case to the live Python's, field by field.
    let c = contract();
    let Some(Value::List(cases)) = c.get("network_scope") else { panic!("no network_scope") };
    assert!(cases.len() >= 24);
    let profiles = plan::effective_profiles(&empty_profiles());
    let mut caught_by_the_scope = 0;
    for case in cases {
        let name = case.get("name").and_then(Value::as_str).unwrap();
        let target = case.get("target").and_then(Value::as_str).unwrap();
        let call = strs(case.get("call_hosts"));
        let p = plan::plan(target, true, &call, false, &profiles).unwrap();
        assert_eq!(p.effective, strs(case.get("effective")), "{name}: the effective hosts of the plan");
        let want = case.get("want").unwrap();
        let got = network_answer(case, &p.effective);
        assert!(same(&got, want), "{name}:\n  rust   {got:?}\n  python {want:?}");
        // the control: the CALL's list alone (what the arm used before this was fixed) answers differently on some cases, and wrongly
        let alone = network_answer(case, &call);
        if alone.get("state").and_then(Value::as_str) == Some("network-clean") && want.get("state").and_then(Value::as_str) == Some("fail:network") {
            caught_by_the_scope += 1;
        }
    }
    assert!(caught_by_the_scope >= 4, "the corpus must hold failures the call's list alone reads as clean ({caught_by_the_scope})");
}
