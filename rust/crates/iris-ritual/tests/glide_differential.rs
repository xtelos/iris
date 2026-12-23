//! P8-44: the hand's path replayed against the frozen Python (`tests/data/glide-differential.json`, rendered by `tests/data/gen_glide_differential.py` from `iris/pointer.py`):
//! `glide` over seeds, speeds, sizes and point pairs (every float of every path through a SHA-256 over `repr`), a seeded `Pointer`'s paths over a run of moves, `duration_for`,
//! `path_bounds`, and `math.hypot` (the distance every path hangs on).

use iris_ritual::act::glide::{self, Path, Seed};
use iris_ritual::act::pointer::{Pointer, PointerModel};
use iris_ritual::act::Raise;
use iris_ritual::graduation::sha256_hex;
use iris_state::json;
use iris_verdict::{pystr, Value};

fn data() -> Value {
    json::loads(include_bytes!("data/glide-differential.json")).expect("the data parses")
}

fn list(v: &Value, key: &str) -> Vec<Value> {
    match v.get(key) {
        Some(Value::List(l)) => l.clone(),
        other => panic!("{key}: {other:?}"),
    }
}

fn num(v: &Value) -> f64 {
    match v {
        Value::Int(i) => *i as f64,
        Value::Float(f) => *f,
        other => panic!("not a number: {other:?}"),
    }
}

/// A tagged value: `{"f": "nan"}`, `{"i": "123"}`, `{"s": text}`, `{"other": repr}`, or a bare float.
fn float_of(v: &Value) -> f64 {
    match v.get("f") {
        Some(Value::Str(s)) => match s.as_str() {
            "nan" => f64::NAN,
            "inf" => f64::INFINITY,
            "-inf" => f64::NEG_INFINITY,
            other => panic!("{other}"),
        },
        _ => num(v),
    }
}

fn value_of(v: &Value) -> Value {
    if let Some(Value::Str(s)) = v.get("f") {
        return Value::Float(float_of(&Value::Dict(vec![("f".into(), Value::Str(s.clone()))])));
    }
    if let Some(Value::Str(i)) = v.get("i") {
        return Value::Int(i.parse::<i64>().expect("an int that fits"));
    }
    if let Some(Value::Str(s)) = v.get("s") {
        return Value::Str(s.clone());
    }
    if v.get("other").is_some() {
        // a bool, None or a list: not a number to `clamped`
        return Value::Null;
    }
    v.clone()
}

fn seed_of(v: &Value) -> Seed {
    if let Some(Value::Str(i)) = v.get("i") {
        return Seed::Int(i.parse::<i128>().expect("an int of at most 127 bits"));
    }
    if let Some(Value::Str(r)) = v.get("other") {
        return Seed::Other(r.clone());
    }
    if let Some(Value::Str(t)) = v.get("s") {
        return Seed::Other(format!("'{t}'"));
    }
    if v.get("f").is_some() {
        return Seed::Float(float_of(v));
    }
    match v {
        Value::Float(f) => Seed::Float(*f),
        Value::Int(i) => Seed::Int(i128::from(*i)),
        other => panic!("{other:?}"),
    }
}

fn digest(points: &[(f64, f64, f64)]) -> String {
    let mut text = String::new();
    for (t, x, y) in points {
        text.push_str(&format!("{} {} {}\n", pystr::float_repr(*t), pystr::float_repr(*x), pystr::float_repr(*y)));
    }
    sha256_hex(text.as_bytes())
}

fn same_path(got: &Path, want: &Value, what: &str) {
    assert_eq!(got.points.len() as i64, num(want.get("n").expect("n")) as i64, "{what}: the number of points");
    assert_eq!(got.seconds.to_bits(), float_of(want.get("seconds").expect("seconds")).to_bits(), "{what}: seconds");
    assert_eq!(want.get("overshot"), Some(&Value::Bool(got.overshot)), "{what}: overshot");
    let notes: Vec<Value> = got.adjusted.iter().map(|s| Value::Str(s.clone())).collect();
    assert_eq!(want.get("adjusted"), Some(&Value::List(notes)), "{what}: adjusted");
    if let Some(Value::List(points)) = want.get("points") {
        for (i, (g, w)) in got.points.iter().zip(points).enumerate() {
            let Value::List(w) = w else { panic!() };
            assert_eq!((g.0.to_bits(), g.1.to_bits(), g.2.to_bits()), (num(&w[0]).to_bits(), num(&w[1]).to_bits(), num(&w[2]).to_bits()), "{what}: point {i}: {g:?} against {w:?}");
        }
    }
    assert_eq!(Some(&Value::Str(digest(&got.points))), want.get("digest"), "{what}: the digest of every float");
}

#[test]
fn glide_is_the_pythons_float_for_float() {
    let mut paths = 0;
    let mut errors = 0;
    for case in list(&data(), "glides") {
        let pt = |k: &str| {
            let Some(Value::List(l)) = case.get(k) else { panic!() };
            (float_of(&l[0]), float_of(&l[1]))
        };
        let (a, b) = (pt("a"), pt("b"));
        let what = format!("glide {a:?} to {b:?} seed {:?} speed {:?} size {:?}", case.get("seed"), case.get("speed"), case.get("size"));
        let got = glide::glide(a, b, &seed_of(case.get("seed").unwrap()), &value_of(case.get("speed").unwrap()), &value_of(case.get("size").unwrap()));
        let want = case.get("out").expect("out");
        match (got, want.get("error")) {
            (Ok(p), None) => {
                same_path(&p, want, &what);
                paths += 1;
            }
            (Err(Raise::ValueError(m)), Some(Value::Str(w))) => {
                assert_eq!(&m, w, "{what}");
                errors += 1;
            }
            (got, want) => panic!("{what}: {got:?} against {want:?}"),
        }
    }
    assert!(paths > 1500 && errors == 6, "{paths} paths, {errors} errors");
}

#[test]
fn a_seeded_pointer_traces_the_pythons_paths_over_a_run_of_moves() {
    let mut pointers = 0;
    let mut paths = 0;
    for entry in list(&data(), "pointers") {
        let seed = num(entry.get("seed").expect("seed")) as i64;
        let rows = list(&entry, "rows");
        assert!(matches!(rows[0].get("path"), Some(Value::Null)), "no position, no path");
        let mut p = Pointer::with_seed(seed);
        assert!(p.path_to((1.0, 1.0), 1.0, 24.0).expect("no error").is_none());
        let mut at = 1;
        for point in [(50.0, 60.0), (400.0, 90.0), (400.0, 90.0), (20.5, 700.25), (1500.0, 20.0), (1500.0, 21.0)].iter().enumerate() {
            let (step, point) = point;
            let row = &rows[at];
            let (speed, size) = (1.0 + step as f64 * 0.5, 24.0 + step as f64);
            let got = p.path_to(*point, speed, size).expect("no error");
            assert_eq!(num(row.get("moves").expect("moves")) as i64, p.moves(), "seed {seed} step {step}: moves");
            let derived = match row.get("derived") {
                Some(Value::Int(i)) => i128::from(*i),
                Some(Value::BigInt(s)) => s.parse::<i128>().expect("a 128-bit int"),
                other => panic!("{other:?}"),
            };
            assert_eq!(derived, p.derived_seed(), "seed {seed} step {step}: the derived seed");
            match (&got, row.get("path")) {
                (None, Some(Value::Null)) => {}
                (Some(g), Some(w @ Value::Dict(_))) => {
                    same_path(g, w, &format!("pointer seed {seed} step {step}"));
                    paths += 1;
                }
                other => panic!("seed {seed} step {step}: {other:?}"),
            }
            p.passing((point.0 / 2.0, point.1 / 2.0));
            assert_eq!(p.moves(), num(rows[at + 1].get("passing_moves").expect("passing_moves")) as i64, "passing writes no ledger");
            p.moved_to(*point);
            assert_eq!(p.moves(), num(rows[at + 2].get("moved_moves").expect("moved_moves")) as i64, "moved_to advances the count");
            at += 3;
        }
        pointers += 1;
    }
    assert!(pointers == 7 && paths > 20, "{pointers} pointers, {paths} paths");
}

#[test]
fn duration_and_bounds_are_the_pythons() {
    for row in list(&data(), "durations") {
        let Value::List(r) = row else { panic!() };
        let got = glide::duration_for(num(&r[0]), num(&r[1]), num(&r[2]));
        assert_eq!(got.to_bits(), num(&r[3]).to_bits(), "duration_for({:?}, {:?}, {:?}) = {got}", r[0], r[1], r[2]);
    }
    for row in list(&data(), "bounds") {
        let Value::List(r) = row else { panic!() };
        let pair = |v: &Value| {
            let Value::List(l) = v else { panic!() };
            (num(&l[0]), num(&l[1]))
        };
        let (a, b) = (pair(&r[0]), pair(&r[1]));
        let got = glide::path_bounds(a, b);
        let Value::List(w) = &r[2] else { panic!() };
        let want = (num(&w[0]), num(&w[1]), num(&w[2]), num(&w[3]));
        assert_eq!((got.0.to_bits(), got.1.to_bits(), got.2.to_bits(), got.3.to_bits()), (want.0.to_bits(), want.1.to_bits(), want.2.to_bits(), want.3.to_bits()), "path_bounds({a:?}, {b:?})");
    }
}

#[test]
fn hypot_is_the_pythons_over_seven_thousand_pairs() {
    let mut off = vec![];
    let rows = list(&data(), "hypot");
    for row in &rows {
        let Value::List(r) = row else { panic!() };
        let (x, y, want) = (num(&r[0]), num(&r[1]), num(&r[2]));
        let got = glide::hypot(x, y);
        if got.to_bits() != want.to_bits() {
            off.push((x, y, got, want));
        }
    }
    assert!(rows.len() > 7000);
    // THE CONTROL: libm's `hypot` is not CPython's on this set, which is the reason `glide::hypot` exists (a last-bit difference in the distance moves every point of the path)
    let libm_off = rows
        .iter()
        .filter(|row| {
            let Value::List(r) = row else { panic!() };
            num(&r[0]).hypot(num(&r[1])).to_bits() != num(&r[2]).to_bits()
        })
        .count();
    assert!(libm_off > 20, "libm's hypot differed on {libm_off} of {} pairs when this was measured (49): the control has to bite", rows.len());
    assert!(off.is_empty(), "{} of {} differ, the first: {:?}", off.len(), rows.len(), &off[..off.len().min(5)]);
}
