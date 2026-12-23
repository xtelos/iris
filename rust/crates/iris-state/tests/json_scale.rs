//! The parse is linear in the number of keys (security audit LOW-5).
//!
//! `Value::insert` scans for a repeated key, so an object of n keys cost O(n^2): 100,000 keys took 47 s in a release build, under the
//! exclusive lock, blocking every writer on the box. CPython parses the same file in milliseconds. The semantics stay CPython's: a
//! repeated key keeps its FIRST position and takes its LAST value.

use std::time::{Duration, Instant};

use iris_state::json::loads;
use iris_verdict::Value;

#[test]
fn a_registry_with_a_great_many_keys_parses_in_linear_time() {
    let n = 40_000;
    let mut text = String::from("{\"boot_id\": null, \"sessions\": {");
    for i in 0..n {
        if i > 0 {
            text.push(',');
        }
        text.push_str(&format!("\"k{i}\": 0"));
    }
    text.push_str("}}");
    let t = Instant::now();
    let v = loads(text.as_bytes()).unwrap();
    let took = t.elapsed();
    let Some(Value::Dict(records)) = v.get("sessions") else { panic!("sessions") };
    assert_eq!(records.len(), n);
    // quadratic: about 20 s in this crate's debug build at 40,000 keys; linear: well under one second
    assert!(took < Duration::from_secs(5), "{n} keys took {took:?}: the duplicate-key handling is not linear");
}

#[test]
fn a_repeated_key_keeps_its_first_place_and_its_last_value_at_scale() {
    let mut text = String::from("{");
    for i in 0..3000 {
        text.push_str(&format!("\"k{}\": {i},", i % 1000));
    }
    text.push_str("\"z\": null}");
    let Value::Dict(items) = loads(text.as_bytes()).unwrap() else { panic!() };
    assert_eq!(items.len(), 1001);
    for (i, (k, v)) in items.iter().take(1000).enumerate() {
        assert_eq!(k, &format!("k{i}"), "first position");
        assert_eq!(v, &Value::Int(2000 + i as i64), "last value");
    }
}
