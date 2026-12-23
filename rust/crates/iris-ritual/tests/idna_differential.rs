//! The Rust IDNA step of the origin comparison against the frozen Python's recorded answers (`tests/idna_port.py` writes the corpus and the tables;
//! `tests/test_where_it_ended.py` keeps them fresh against the Python itself). P8-30 review, review finding 2: nameprep maps U+00DF, a final sigma and the
//! compatibility characters where Chrome's spelling keeps some of them, so an origin compare without it calls two origins one.
//!
//! `idna_exhaustive` is the wide run: `python3 -m tests.idna_port exhaustive /tmp/idna.tsv`, then
//! `IRIS_IDNA_EXHAUSTIVE=/tmp/idna.tsv cargo test -p iris-ritual --test idna_differential -- --ignored` (every code point in five positions and 200,000 seeded
//! sequences, about 5.8 million hosts). It is ignored because the table is not committed.


use iris_ritual::moved::{ended_elsewhere, idna, Elsewhere};
use iris_verdict::Value;

fn corpus() -> Value {
    let bytes = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/idna_differential.json")).unwrap();
    iris_state::json::loads(&bytes).unwrap()
}

fn rows<'a>(c: &'a Value, key: &str) -> &'a [Value] {
    match c.get(key) {
        Some(Value::List(r)) => r,
        other => panic!("{key}: {other:?}"),
    }
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v:?}"))
}

#[test]
fn every_recorded_host_is_spelled_as_the_frozen_python_spells_it() {
    let c = corpus();
    let rows = rows(&c, "idna");
    assert!(rows.len() > 100, "{} rows", rows.len());
    let wrong: Vec<String> = rows
        .iter()
        .filter_map(|r| {
            let (host, want) = (s(r.get("host").unwrap()), s(r.get("out").unwrap()));
            let got = idna(host);
            (got != want).then(|| format!("{host:?}: rust {got:?}, python {want:?}"))
        })
        .collect();
    assert!(wrong.is_empty(), "{} of {} differ:\n{}", wrong.len(), rows.len(), wrong.join("\n"));
}

#[test]
fn every_recorded_pair_is_the_same_or_another_origin_as_the_frozen_python_says() {
    let c = corpus();
    let rows = rows(&c, "elsewhere");
    assert!(rows.len() > 10);
    let mut wrong = Vec::new();
    for r in rows {
        let (asked, ended) = (s(r.get("asked").unwrap()), s(r.get("ended").unwrap()));
        let got = ended_elsewhere(asked, ended);
        let want = match r.get("out").unwrap() {
            Value::Null => None,
            o => Some(Elsewhere { asked: s(o.get("asked").unwrap()).to_string(), ended: s(o.get("ended").unwrap()).to_string() }),
        };
        if got != want {
            wrong.push(format!("{asked:?} vs {ended:?}: rust {got:?}, python {want:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The two spellings review measured with Chrome 151's own output: `new URL('http://straße.example/').host` is `xn--strae-oqa.example`.
#[test]
fn a_host_typed_with_the_deviation_characters_is_not_the_origin_chrome_loaded() {
    assert!(ended_elsewhere("http://stra\u{df}e.example/", "http://xn--strae-oqa.example/").is_some());
    assert!(ended_elsewhere("http://\u{3c2}.example/", "http://xn--3xa.example/").is_some());
    // and what nameprep does make equal stays equal
    assert!(ended_elsewhere("http://stra\u{df}e.example/", "http://strasse.example/").is_none());
    assert!(ended_elsewhere("http://\u{ff41}\u{ff42}\u{ff43}.example/", "http://abc.example/").is_none());
}

fn unhex(h: &str) -> String {
    String::from_utf8((0..h.len() / 2).map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap()).collect()).unwrap()
}

#[test]
#[ignore = "needs the table `python3 -m tests.idna_port exhaustive PATH` writes, named by IRIS_IDNA_EXHAUSTIVE"]
fn idna_exhaustive() {
    let path = std::env::var("IRIS_IDNA_EXHAUSTIVE").expect("IRIS_IDNA_EXHAUSTIVE names the table");
    let text = std::fs::read_to_string(path).unwrap();
    let (mut n, mut wrong) = (0usize, Vec::new());
    for line in text.lines() {
        let (host, out) = line.split_once('\t').unwrap();
        let host = unhex(host);
        // a raise in Python is the host lower-cased, which the Python's own `_idna` returned; the table holds `-` only if `_idna` itself raised
        let want = if out == "-" { None } else { Some(unhex(out)) };
        let got = idna(&host);
        n += 1;
        if want.as_deref() != Some(got.as_str()) && wrong.len() < 40 {
            wrong.push(format!("{host:?}: rust {got:?}, python {want:?}"));
        }
    }
    assert!(wrong.is_empty(), "{} hosts, first differences:\n{}", n, wrong.join("\n"));
    println!("{n} hosts equal");
}
