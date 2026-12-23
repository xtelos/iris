//! P8-36: the locator's name comparison and near hint, replayed against the frozen Python (`tests/data/locators-differential.json`, rendered by
//! `tests/data/gen_locators_differential.py` from `iris/locators.py`): `_similarity` over every pair of 43 names (the `difflib` ratio, the count token, the whole word), `name_state` of
//! nine rows under every mode and role form, and `nearest` over the same listing.

use iris_ritual::locators::{name_state, nearest, Work, NEAR_LIMIT};
use iris_state::json;
use iris_verdict::Value;

fn data() -> Value {
    json::loads(include_bytes!("data/locators-differential.json")).expect("the data parses")
}

fn rows(v: &Value, key: &str) -> Vec<Value> {
    match v.get(key) {
        Some(Value::List(l)) => l.clone(),
        _ => panic!("{key}"),
    }
}

#[test]
fn name_state_is_the_pythons_in_every_mode() {
    let mut n = 0;
    for entry in rows(&data(), "name_state") {
        let Value::List(e) = entry else { panic!() };
        let want = match &e[2] {
            Value::Bool(b) => Some(*b),
            Value::Null => None,
            other => panic!("{other:?}"),
        };
        let got = name_state(&e[1], &e[0], None, None);
        assert_eq!(got, want, "name_state {:?} against {:?}", e[0], e[1]);
        n += 1;
    }
    assert!(n > 900, "{n}");
}

#[test]
fn nearest_is_the_pythons_hint() {
    let listing: Vec<Value> = {
        let d = data();
        // the nine rows the generator used, rebuilt from the first name_state entries
        let mut seen: Vec<Value> = vec![];
        for entry in rows(&d, "name_state") {
            let Value::List(e) = entry else { panic!() };
            if !seen.contains(&e[1]) {
                seen.push(e[1].clone());
            }
            if seen.len() == 9 {
                break;
            }
        }
        seen
    };
    let mut n = 0;
    for entry in rows(&data(), "nearest") {
        let Value::List(e) = entry else { panic!() };
        let got = nearest(&listing, &e[0], &[], true, None, NEAR_LIMIT, &mut Work::default());
        assert_eq!(Value::List(got), e[1], "nearest to {:?}", e[0]);
        n += 1;
    }
    assert!(n >= 100, "{n}");
}

#[test]
fn similarity_is_the_pythons_over_every_pair() {
    // `similarity` is private to the module; its result is visible through `nearest` for the pairs a listing can hold, and the 43 x 43 table is replayed there
    let names: Vec<String> = {
        let mut v: Vec<String> = vec![];
        for entry in rows(&data(), "similarity") {
            let Value::List(e) = entry else { panic!() };
            if let Value::Str(a) = &e[0] {
                if !v.contains(a) {
                    v.push(a.clone());
                }
            }
        }
        v
    };
    assert_eq!(names.len(), 43);
    let mut checked = 0;
    for entry in rows(&data(), "similarity") {
        let Value::List(e) = entry else { panic!() };
        let (Value::Str(a), Value::Str(b)) = (&e[0], &e[1]) else { panic!() };
        let want = match &e[2] {
            Value::Float(f) => *f,
            Value::Int(n) => *n as f64,
            other => panic!("{other:?}"),
        };
        let got = iris_ritual::locators::similarity_of(a, b);
        assert!((got - want).abs() < 1e-12, "similarity({a:?}, {b:?}) = {got}, the Python says {want}");
        checked += 1;
    }
    assert_eq!(checked, 43 * 43);
}
