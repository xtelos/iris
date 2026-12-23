//! The differential: every input the corpus records, through the Rust, against the answer the FROZEN PYTHON gave it.
//!
//! `tests/data/differential.json` holds the inputs (recorded page strings, the P8-09 credential and hostile corpus,
//! recorded numbers, edge numerics) and the Python's answers, produced by running the frozen Python
//! (`tests/verdict_corpus.py`); `tests/test_verdict_port.py` fails the gate when those answers are stale. Nothing here
//! runs Python and nothing here is hand-typed: a difference is a difference from the real oracle.

mod common;

use common::{corpus, parse, tagged, to_value, Diffs, Json};
use iris_verdict::numeric::{self, Cast, Finite, Number, Range};
use iris_verdict::{arms, pystr, text, withhold, Value};

fn s(j: &Json) -> String {
    j.str().to_string()
}

fn strings(j: &Json) -> Vec<String> {
    j.arr().iter().map(s).collect()
}

/// An expected answer that is a string or `null` meaning "the same as the input".
fn expected_text<'a>(j: &'a Json, input: &'a str) -> Option<&'a str> {
    match j {
        Json::Null => Some(input),
        Json::Str(x) => Some(x),
        _ => None,
    }
}

fn is_raise(j: &Json) -> Option<&str> {
    match j {
        Json::Obj(items) if items.len() == 1 && items[0].0 == "x" => Some(items[0].1.str()),
        _ => None,
    }
}

#[test]
fn the_constants_are_the_pythons() {
    let c = corpus();
    let k = c.get("constants").unwrap();
    let words = |key: &str| strings(k.get(key).unwrap());
    let mut d = Diffs::new("constants");
    d.check(s(k.get("redacted").unwrap()) == withhold::REDACTED, || "redacted".into());
    d.check(k.get("short_password").unwrap().as_usize() == withhold::SHORT_PASSWORD, || "short_password".into());
    d.check(k.get("form_floor").unwrap().as_usize() == withhold::FORM_FLOOR, || "form_floor".into());
    d.check(k.get("prefix_floor").unwrap().as_usize() == withhold::PREFIX_FLOOR, || "prefix_floor".into());
    d.check(k.get("depth").unwrap().as_usize() == withhold::DEPTH, || "depth".into());
    d.check(k.get("deep_limit").unwrap().as_usize() == withhold::DEEP_LIMIT, || "deep_limit".into());
    d.check(k.get("cut_form_max").unwrap().as_usize() == withhold::CUT_FORM_MAX, || "cut_form_max".into());
    d.check(words("value_fields") == withhold::VALUE_FIELDS, || "value_fields".into());
    d.check(words("name_derivatives") == withhold::NAME_DERIVATIVES, || "name_derivatives".into());
    let limits = k.get("limits").unwrap();
    for (key, mine) in [
        ("title", text::TITLE_LIMIT),
        ("url", text::URL_LIMIT),
        ("file", text::FILE_LIMIT),
        ("console", text::CONSOLE_LIMIT),
        ("reason", text::REASON_LIMIT),
    ] {
        d.check(limits.get(key).unwrap().as_usize() == mine, || format!("limit {key}"));
    }
    let max_hold = match k.get("max_hold").unwrap() {
        Json::Num(n) => n.parse::<f64>().unwrap(),
        other => panic!("{other:?}"),
    };
    d.check(max_hold == numeric::MAX_HOLD, || "max_hold".into());
    d.check(s(k.get("unknown").unwrap()) == arms::UNKNOWN, || "unknown".into());
    d.check(s(k.get("unproven_check_arm").unwrap()) == arms::UNPROVEN_CHECK_ARM.word(), || "unproven_check_arm".into());
    let sorted = |mut v: Vec<String>| {
        v.sort();
        v
    };
    let mine = |a: &[&str]| sorted(a.iter().map(|x| x.to_string()).collect());
    d.check(sorted(words("not_result_keys")) == mine(&arms::NOT_RESULT_KEYS), || "not_result_keys".into());
    d.check(sorted(words("page_keys")) == mine(&iris_verdict::producers::PAGE_KEYS), || "page_keys".into());
    d.check(sorted(words("page_params")) == mine(&iris_verdict::producers::PAGE_PARAMS), || "page_params".into());
    d.check(sorted(words("source_calls")) == mine(&iris_verdict::producers::SOURCE_CALLS), || "source_calls".into());
    let escapes: Vec<&str> = iris_verdict::producers::Escape::ALL.iter().map(|e| e.name()).collect();
    d.check(sorted(words("escapes")) == mine(&escapes), || "escapes".into());
    // the four registries, word for word, against the generated State table
    for (key, registry) in [
        ("ok_states", vec![iris_verdict::Registry::Success]),
        ("plain_arms", vec![iris_verdict::Registry::Plain, iris_verdict::Registry::PlainAndJudge]),
        ("judge_arms", vec![iris_verdict::Registry::Judge, iris_verdict::Registry::PlainAndJudge]),
        ("state_arms", vec![iris_verdict::Registry::Step]),
    ] {
        let mut from_python = words(key);
        from_python.sort();
        let mut from_rust: Vec<String> =
            iris_verdict::State::ALL.iter().filter(|st| registry.contains(&st.registry())).map(|st| st.word().to_string()).collect();
        from_rust.sort();
        d.check(from_python == from_rust, || format!("registry {key}: {} words in Python, {} in Rust", from_python.len(), from_rust.len()));
    }
    d.finish();
}

#[test]
fn escape_matches_the_python_on_every_recorded_string() {
    let c = corpus();
    let mut d = Diffs::new("escape");
    let mut raises = 0;
    for row in c.get("escape").unwrap().arr() {
        let row = row.arr();
        let input = s(&row[0]);
        let lim: Vec<usize> = row[1].arr().iter().map(Json::as_usize).collect();
        let (l1, l2, l3) = (lim[0], lim[1], lim[2]);
        let listing = text::listing(&input);
        let printable = text::printable(&input, None);
        let outs: Vec<String> = vec![
            listing.into_string(),
            printable.clone().into_string(),
            text::flat(&input, None, false).into_string(),
            text::flat(&input, None, true).into_string(),
            text::bounded_listing(&input, l1).into_string(),
            text::printable(&input, Some(l2)).into_string(),
            text::flat(&input, Some(l3), false).into_string(),
            text::flat(&input, Some(l3), true).into_string(),
            text::cut(&printable, l2).into_string(),
        ];
        let names = ["listing", "printable", "flat", "flat(marks)", "bounded_listing", "printable(limit)", "flat(limit)", "flat(marks, limit)", "cut(printable)"];
        for (i, got) in outs.iter().enumerate() {
            let exp = &row[2].arr()[i];
            if let Some(kind) = is_raise(exp) {
                // The frozen Python raises here (`text._escape_end` indexes past a `\u` run that the end of the string cut
                // short). The Rust answers instead of panicking; what it answers must still be safe to print.
                raises += 1;
                d.check(kind == "IndexError" && pystr::str_is_printable(got), || format!("{input:?} {}: raise {kind}, rust {got:?}", names[i]));
                continue;
            }
            let want = expected_text(exp, &input).expect("a string answer");
            d.check(got == want, || format!("{input:?} limits {lim:?} {}:\n   python {want:?}\n   rust   {got:?}", names[i]));
        }
    }
    eprintln!("escape: {raises} answers are the documented Python IndexError");
    assert!(raises <= 8, "more Python raises than the documented `\\u` run: {raises}");
    d.finish();
}

#[test]
fn cut_matches_the_python() {
    let c = corpus();
    let mut d = Diffs::new("cut");
    for row in c.get("cut").unwrap().arr() {
        let row = row.arr();
        let input = s(&row[0]);
        let limit = row[1].as_usize();
        let got = text::cut_text(&input, limit);
        match is_raise(&row[2]) {
            Some(_) => d.check(false, || format!("{input:?} {limit}: the Python raised, add the case to the documented set")),
            None => {
                let want = expected_text(&row[2], &input).expect("a string answer");
                d.check(got == want, || format!("{input:?} limit {limit}:\n   python {want:?}\n   rust   {got:?}"));
            }
        }
    }
    d.finish();
}

#[test]
fn forms_match_the_python_form_for_form() {
    let c = corpus();
    let mut d = Diffs::new("forms");
    for row in c.get("forms").unwrap().arr() {
        let row = row.arr();
        let secret = s(&row[0]);
        let want = strings(&row[1]);
        let got = withhold::forms(&secret, withhold::DEPTH);
        d.check(got == want, || {
            let missing: Vec<_> = want.iter().filter(|w| !got.contains(w)).take(4).collect();
            let extra: Vec<_> = got.iter().filter(|g| !want.contains(g)).take(4).collect();
            format!("{secret:?}: {} python forms, {} rust; missing {missing:?}, extra {extra:?}", want.len(), got.len())
        });
    }
    d.finish();
}

#[test]
fn scrub_matches_the_python_on_every_recorded_text_and_secret() {
    let c = corpus();
    let mut d = Diffs::new("scrub");
    for row in c.get("scrub").unwrap().arr() {
        let input = s(row.get("t").unwrap());
        let secrets = strings(row.get("s").unwrap());
        let refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
        let prefixes = row.get("p").unwrap().as_bool();
        let below = row.get("b").unwrap().as_usize();
        let want = s(row.get("o").unwrap());
        let got = withhold::scrub(&input, &refs, prefixes, below);
        d.check(got == want, || {
            format!("text {input:?} secrets {secrets:?} prefixes {prefixes} below {below}:\n   python {want:?}\n   rust   {got:?}")
        });
    }
    d.finish();
}

#[test]
fn scrub_deep_and_withhold_detail_match_the_python() {
    let c = corpus();
    let mut d = Diffs::new("scrub_deep");
    for row in c.get("deep").unwrap().arr() {
        let obj = to_value(row.get("o").unwrap());
        let secrets = strings(row.get("s").unwrap());
        let refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
        let vocab = strings(row.get("v").unwrap());
        let vrefs: Vec<&str> = vocab.iter().map(String::as_str).collect();
        let got = withhold::scrub_deep(&obj, &refs, row.get("p").unwrap().as_bool(), row.get("b").unwrap().as_usize(), row.get("k").unwrap().as_bool(), &vrefs);
        let want = to_value(row.get("r").unwrap());
        d.check(got == want, || format!("scrub_deep of {obj:?} with {secrets:?}:\n   python {want:?}\n   rust   {got:?}"));
    }
    d.finish();
    let mut d = Diffs::new("withhold_detail");
    for row in c.get("detail").unwrap().arr() {
        let row = row.arr();
        let detail = to_value(&row[0]);
        let want = to_value(&row[1]);
        let got = withhold::withhold_detail(&detail);
        d.check(got == want, || format!("{detail:?}:\n   python {want:?}\n   rust   {got:?}"));
    }
    d.finish();
}

// ------------------------------------------------------------------------------------------------ numerics

#[derive(Debug)]
enum Out {
    Bool(bool),
    Null,
    Float(f64),
    Int(i64),
    Str(String),
    Pair(Number, Option<String>),
}

fn opt_float(f: Option<numeric::Finite>) -> Out {
    f.map_or(Out::Null, |x| Out::Float(x.get()))
}

fn finite(x: f64) -> Finite {
    Finite::new(x).unwrap()
}

fn range(lo: f64, hi: f64) -> Range {
    Range::new(lo, hi).unwrap()
}

/// The fifteen calls of `tests/verdict_corpus.py: _num_calls`, in its order.
fn numeric_outs(v: &Value) -> Vec<Out> {
    let pair = |c: Result<numeric::Clamp, numeric::BoundsError>| {
        let c = c.expect("the corpus bounds all fit an i64");
        Out::Pair(c.value, c.note)
    };
    vec![
        Out::Bool(numeric::is_finite_number(v)),
        opt_float(numeric::finite_float(v)),
        numeric::coerce_finite(v).map_or(Out::Str("D".into()), |x| Out::Float(x.get())),
        Out::Float(numeric::clamp_finite(v, range(0.0, 30.0), finite(2.0)).get()),
        Out::Float(numeric::clamp_finite(v, range(-1000.0, 1000.0), finite(-0.0)).get()),
        Out::Float(numeric::clamp_finite(v, range(0.0, 1.0), finite(0.5)).get()),
        Out::Int(numeric::clamp_int(v, 1, 3600, 120).get()),
        Out::Int(numeric::clamp_int(v, -5, 5, 0).get()),
        Out::Float(numeric::capped_seconds(v, finite(30.0)).get()),
        Out::Float(numeric::capped_seconds(v, finite(1e6)).get()),
        pair(numeric::clamped("ttl", v, Number::Int(120), Number::Int(1), Number::Int(3600), Cast::Int, true)),
        pair(numeric::clamped("dpr", v, Number::Float(1.0), Number::Float(0.5), Number::Float(4.0), Cast::Float, true)),
        pair(numeric::clamped("x", v, Number::Int(5), Number::Int(0), Number::Int(10), Cast::Float, false)),
        pair(numeric::clamped("budget", v, Number::Float(2.0), Number::Float(0.0), Number::Float(60.0), Cast::Int, true)),
        numeric::hold_problem(v).map_or(Out::Null, Out::Str),
    ]
}

/// A Python float the corpus spelled as `repr`, compared bit for bit (NaN equals NaN, `-0.0` is not `0.0`).
fn same_float(got: f64, repr: &str) -> bool {
    let want: f64 = repr.parse().unwrap_or_else(|_| panic!("bad float {repr}"));
    got.to_bits() == want.to_bits() || (got.is_nan() && want.is_nan())
}

fn same_number(got: &Number, exp: &Json, strict: bool) -> bool {
    let Json::Str(t) = exp else { return false };
    match (got, &t[..1]) {
        (Number::Float(f), "f") => same_float(*f, &t[1..]),
        (Number::Int(i), "i") => t[1..].parse::<i64>() == Ok(*i),
        // Python returned an int where the Rust holds a float (a bound spelled `0` or `1`): equal as numbers, and a zero is +0.0
        (Number::Float(f), "i") if !strict => {
            let n: f64 = t[1..].parse().unwrap();
            *f == n && f.is_sign_positive()
        }
        _ => false,
    }
}

fn same_out(got: &Out, exp: &Json) -> bool {
    match (got, exp) {
        (Out::Bool(a), Json::Bool(b)) => a == b,
        (Out::Null, Json::Null) => true,
        (Out::Float(f), Json::Str(_)) => same_number(&Number::Float(*f), exp, false),
        (Out::Int(i), Json::Str(_)) => same_number(&Number::Int(*i), exp, true),
        (Out::Str(a), Json::Str(b)) => b.strip_prefix('s') == Some(a.as_str()),
        // `hold_problem`'s two sentences, stored as (template, quoted value): `HOLD_TEMPLATES` in tests/verdict_corpus.py,
        // verified there against the Python's own text before it was split
        (Out::Str(a), Json::Arr(p)) => {
            let (head, tail) = match p[0].str() {
                "1" => ("hold must be a finite number of seconds from above 0 up to 10, got ", ""),
                "2" => (
                    "hold must be above 0 and at most 10 seconds, got ",
                    " (it is refused, never clamped: a longer or empty hold is a different act than the one asked for)",
                ),
                other => panic!("unknown hold template {other}"),
            };
            *a == format!("{head}{}{tail}", p[1].str())
        }
        (Out::Pair(v, note), Json::Arr(p)) => {
            same_number(v, &p[0], true)
                && match (note, &p[1]) {
                    (None, Json::Null) => true,
                    (Some(a), Json::Str(b)) => b.strip_prefix('s') == Some(a.as_str()),
                    _ => false,
                }
        }
        _ => false,
    }
}

#[test]
fn numerics_match_the_python_on_every_recorded_number() {
    let c = corpus();
    let calls = [
        "is_finite_number", "finite_float", "coerce_finite", "clamp_finite(0,30,2)", "clamp_finite(-1000,1000,-0.0)", "clamp_finite(0,1,0.5)",
        "clamp_int(1,3600,120)", "clamp_int(-5,5,0)", "capped_seconds(30)", "capped_seconds(1e6)", "clamped(ttl)", "clamped(dpr)", "clamped(x, quiet)",
        "clamped(budget)", "hold_problem",
    ];
    let mut d = Diffs::new("numeric");
    for row in c.get("numeric").unwrap().arr() {
        let row = row.arr();
        let input = tagged(&row[0]);
        let outs = numeric_outs(&input);
        assert_eq!(outs.len(), row[1].arr().len());
        for (i, (got, exp)) in outs.iter().zip(row[1].arr()).enumerate() {
            d.check(same_out(got, exp), || format!("{input:?} {}:\n   python {exp:?}\n   rust   {got:?}", calls[i]));
        }
    }
    d.finish();
}

// -------------------------------------------------------------------------------------------------- arms

#[test]
fn resolve_matches_the_python_on_every_recorded_state() {
    let c = corpus();
    let mut d = Diffs::new("resolve");
    for row in c.get("resolve").unwrap().arr() {
        let row = row.arr();
        let doc = to_value(&row[0]);
        let got = arms::resolve(&doc);
        let ok = match (&got, &row[1]) {
            (arms::Resolution::NotAResult, Json::Str(t)) => t == "NOT_A_RESULT",
            (arms::Resolution::Resolved(arm), Json::Null) => arm.wire().is_none(),
            (arms::Resolution::Resolved(arm), Json::Str(t)) => arm.wire() == Some(t.as_str()),
            _ => false,
        };
        d.check(ok, || format!("{doc:?}:\n   python {:?}\n   rust   {got:?}", row[1]));
    }
    d.finish();
}

#[test]
fn stamp_matches_the_python_on_recorded_results() {
    let c = corpus();
    let mut d = Diffs::new("stamp");
    for row in c.get("stamp").unwrap().arr() {
        let row = row.arr();
        let mut doc = to_value(&row[0]);
        arms::stamp(&mut doc);
        let want = to_value(&row[1]);
        d.check(doc == want, || format!("stamp of {:?}:\n   python {want:?}\n   rust   {doc:?}", row[0]));
    }
    d.finish();
}

#[test]
fn the_corpus_is_big_enough_and_says_so() {
    // The brief: at least 10,000 recorded strings and numbers. The count is the generator's own, in the file.
    let c = corpus();
    let counts = c.get("meta").unwrap().get("counts").unwrap();
    let total = counts.get("total_inputs").unwrap().as_usize();
    assert!(total >= 10_000, "the corpus holds {total} inputs");
    let numeric = c.get("numeric").unwrap().arr().len();
    let escape = c.get("escape").unwrap().arr().len();
    let scrub = c.get("scrub").unwrap().arr().len();
    assert_eq!(numeric, counts.get("numeric_values").unwrap().as_usize());
    assert!(escape > 3000 && scrub > 2000 && numeric > 3000, "escape {escape}, scrub {scrub}, numeric {numeric}");
    let _ = parse("{}");
}
