//! P8-47 stage 4: the GIF reader and the network monitor of `iris_media::cut::gif` against the frozen `iris/cut.py`, over `tests/data/cut-gif-differential.json` (rendered by
//! `tests/data/gen_cut_gif_differential.py` from the frozen module, which says `check` when the file is stale).
//!
//! * `read_gif` over a grid of whole GIFs, every truncation of two of them, a byte corruption at every offset, hand-built extension and table variations and seeded random bytes behind a header: the
//!   dict the frozen reader returns, key for key and in order, a malformed one included, compared EXACTLY;
//! * `resolver_rules_in` over the command-line shapes of `tests/test_cut_gif.py` and 1,800 seeded assemblies (non-UTF-8 bytes, Unicode whitespace and case quirks): the list of rule values, EXACTLY;
//! * `_is_local_url`, `network_urls` and `gif_page_config`.
//!
//! The corpus also lists every error sentence the frozen reader reaches; a sentence this binary cannot say that the frozen one does is a failure here, never a skip.

use iris_media::cut::gif::{gif_page_config, is_local_url, network_urls, read_gif, resolver_rules_in, GifReq};
use iris_script::{pyjson, pyrepr};
use iris_verdict::Value;

fn corpus() -> Value {
    pyjson::loads(include_bytes!("data/cut-gif-differential.json")).expect("the corpus parses")
}

fn list<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    match v.get(key) {
        Some(Value::List(l)) => l,
        other => panic!("{key}: {other:?}"),
    }
}

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or_else(|| panic!("{key} is not text"))
}

fn base64(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    let (mut acc, mut bits) = (0u32, 0);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            other => panic!("not base64: {other}"),
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

/// The first place two values differ, as a path: key ORDER at every depth, an int against a float, floats by their bits.
fn diff(a: &Value, b: &Value, path: &str) -> Option<String> {
    match (a, b) {
        (Value::Float(x), Value::Float(y)) => (x.to_bits() != y.to_bits()).then(|| format!("{path}: {x:?} against {y:?}")),
        (Value::List(x), Value::List(y)) => {
            if x.len() != y.len() {
                return Some(format!("{path}: a list of {} against {}", x.len(), y.len()));
            }
            x.iter().zip(y).enumerate().find_map(|(i, (p, q))| diff(p, q, &format!("{path}[{i}]")))
        }
        (Value::Dict(x), Value::Dict(y)) => {
            let kx: Vec<&String> = x.iter().map(|(k, _)| k).collect();
            let ky: Vec<&String> = y.iter().map(|(k, _)| k).collect();
            if kx != ky {
                return Some(format!("{path}: keys {kx:?} against {ky:?}"));
            }
            x.iter().zip(y).find_map(|((k, p), (_, q))| diff(p, q, &format!("{path}.{k}")))
        }
        (p, q) => (std::mem::discriminant(p) != std::mem::discriminant(q) || p != q).then(|| format!("{path}: {} against {}", pyrepr::dumps(p), pyrepr::dumps(q))),
    }
}

#[test]
fn read_gif_equals_the_frozen_reader_on_every_gif_of_the_corpus() {
    let corpus = corpus();
    let gifs = list(&corpus, "gifs");
    assert!(gifs.len() > 900, "{} gifs", gifs.len());
    let mut kinds: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for case in gifs {
        let data = base64(text(case, "data"));
        let got = read_gif(&data).value();
        let want = case.get("expect").expect("expect");
        if let Some(d) = diff(&got, want, "") {
            panic!("{}: {d} (bytes {})", text(case, "label"), text(case, "data"));
        }
        let kind = match got.get("error") {
            Some(Value::Str(e)) => ["no GIF header", "malformed: a truncated extension", "malformed: a truncated image descriptor", "malformed: a block ran past the end", "malformed: an unknown block", "no trailer", "bytes after the trailer", "no frame"]
                .iter()
                .find(|k| e.starts_with(**k) || e.ends_with(**k))
                .map_or_else(|| format!("other: {e}"), |k| (*k).to_string()),
            _ => "none".to_string(),
        };
        *kinds.entry(kind).or_default() += 1;
    }
    // the corpus reaches every sentence the frozen reader can say, and this binary says each of them (a count of zero is a hole in the corpus or in the port)
    for k in ["no GIF header", "malformed: a truncated extension", "malformed: a truncated image descriptor", "malformed: a block ran past the end", "malformed: an unknown block", "no trailer", "bytes after the trailer", "no frame", "none"] {
        assert!(kinds.get(k).is_some_and(|c| *c > 0), "no case reaches {k}: {kinds:?}");
    }
    assert!(!kinds.keys().any(|k| k.starts_with("other:")), "{kinds:?}");
    // and the corpus's own table of what it reached agrees with what the Rust found, kind for kind
    let reached = corpus.get("reached").expect("reached");
    for (k, c) in &kinds {
        let key = if k == "none" { "None" } else { k.as_str() };
        assert_eq!(reached.get(key), Some(&Value::Int(*c as i64)), "{key}");
    }
}

#[test]
fn resolver_rules_in_equals_the_frozen_reader_on_every_command_line_of_the_corpus() {
    let corpus = corpus();
    let cases = list(&corpus, "cmdlines");
    assert!(cases.len() > 1800, "{} command lines", cases.len());
    let mut with_a_rule = 0;
    for case in cases {
        let raw = base64(text(case, "cmdline"));
        let got = Value::List(resolver_rules_in(&raw).into_iter().map(Value::Str).collect());
        let want = case.get("expect").expect("expect");
        if let Some(d) = diff(&got, want, "") {
            panic!("{d} for {:?}", String::from_utf8_lossy(&raw));
        }
        if matches!(want, Value::List(l) if !l.is_empty()) {
            with_a_rule += 1;
        }
    }
    assert!(with_a_rule > 500, "the corpus reads {with_a_rule} rules");
}

#[test]
fn the_command_line_shapes_of_the_python_tests_are_read_as_they_are() {
    // the shapes `tests/test_cut_gif.py::test_the_resolver_rule_is_read_exactly` pins, restated here against the Rust (the corpus holds the frozen answers for the same bytes)
    let rule = "MAP * ~NOTFOUND";
    let flag = format!("--host-resolver-rules={rule}");
    assert_eq!(resolver_rules_in(format!("/opt/chrome --headless --user-data-dir=/tmp/iris-cut-x {flag} --no-sandbox").as_bytes()), [rule]);
    assert_eq!(resolver_rules_in(format!("/opt/chrome\0--headless\0{flag}\0--no-sandbox\0").as_bytes()), [rule]);
    // MEASURED on this binary: the rule is followed by the start URL in the one rewritten entry
    assert_eq!(resolver_rules_in(format!("/opt/chrome-headless-shell --headless --no-sandbox --remote-debugging-pipe --user-data-dir=/tmp/iris-cut-x {flag} about:blank\0").as_bytes()), [rule]);
    assert_eq!(resolver_rules_in(b"/opt/chrome --host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE * --no-sandbox"), ["MAP * ~NOTFOUND, EXCLUDE *"]);
    for longer in ["--host-resolver-rules=MAP * ~NOTFOUND EXCLUDE * about:blank", "--host-resolver-rules=MAP * ~NOTFOUND x y", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE * about:blank", "--host-resolver-rules=MAP * ~NOTFOUND,MAP a b about:blank"] {
        assert_ne!(resolver_rules_in(longer.as_bytes()), [rule], "{longer}");
    }
    assert_eq!(resolver_rules_in(format!("/opt/chrome {flag} --x --host-resolver-rules=MAP * 127.0.0.1").as_bytes()), [rule.to_string(), "MAP * 127.0.0.1".to_string()]);
    assert!(resolver_rules_in(b"/opt/chrome --headless").is_empty());
}

#[test]
fn is_local_url_and_network_urls_equal_the_frozen_ones() {
    let corpus = corpus();
    for case in list(&corpus, "urls") {
        let url = case.get("url").expect("url");
        let page = case.get("page").and_then(Value::as_str);
        let want = matches!(case.get("expect"), Some(Value::Bool(true)));
        assert_eq!(is_local_url(url, page), want, "{} against {page:?}", pyrepr::dumps(url));
    }
    for case in list(&corpus, "events") {
        let Some(Value::List(events)) = case.get("events") else { panic!("events") };
        let got = Value::List(network_urls(events).into_iter().map(Value::Str).collect());
        if let Some(d) = diff(&got, case.get("expect").expect("expect"), "") {
            panic!("{d} for {}", pyrepr::dumps(case.get("events").unwrap()));
        }
    }
}

#[test]
fn gif_page_config_equals_the_frozen_one() {
    let corpus = corpus();
    for case in list(&corpus, "configs") {
        let r = case.get("req").expect("req");
        let int = |k: &str| match r.get(k) {
            Some(Value::Int(i)) => *i,
            other => panic!("{k}: {other:?}"),
        };
        let secs = match case.get("film_seconds") {
            Some(Value::Float(x)) => *x,
            Some(Value::Int(i)) => *i as f64,
            other => panic!("{other:?}"),
        };
        let got = gif_page_config(&GifReq { frames: int("frames"), width: int("width"), height: int("height"), delay_cs: int("delay_cs") }, secs);
        if let Some(d) = diff(&got, case.get("expect").expect("expect"), "") {
            panic!("{d}");
        }
    }
}
