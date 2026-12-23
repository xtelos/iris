//! P8-48 stage 1: the pure functions of `iris_media::ffmpeg` against the frozen `iris/ffmpeg.py`, over `tests/data/ffmpeg-differential.json` (rendered by `tests/data/gen_ffmpeg_differential.py` from the
//! frozen module, which says `python3 rust/crates/iris-media/tests/data/gen_ffmpeg_differential.py check` when the file is stale).
//!
//! Families: `parse_listing` (real 7.0.2 and ms-playwright listings, hand-made ones for every branch of the three regexes, a seeded fuzz of single lines), `_decide`, `build_argv`, `argv_shape`, `_sniff`,
//! `_reason_of`, `public` and `_blank`. Each is called with data only; the Rust must give the same names, the same error sentences and the same JSON in the same key order. The corpus also lists every
//! statement of those functions with the number of cases that reach it; a statement no case reaches and the corpus does not name unreachable fails here.

use std::collections::BTreeSet;

use iris_media::ffmpeg::argv::{argv_shape_by_name, build_argv_by_name, sniff};
use iris_media::ffmpeg::child::reason_of;
use iris_media::ffmpeg::detect::{blank, decide, parse_listing_with, public, Caps, Detected, Identity, Lists, Located};
use iris_media::ffmpeg::{Bounds, Use};
use iris_script::{pyjson, pyrepr};
use iris_verdict::Value;

fn corpus() -> Value {
    pyjson::loads(include_bytes!("data/ffmpeg-differential.json")).expect("the corpus parses")
}

fn get<'a>(v: &'a Value, key: &str) -> &'a Value {
    v.get(key).unwrap_or_else(|| panic!("no {key} in {}", pyrepr::dumps(v).chars().take(200).collect::<String>()))
}

fn list<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    match v.get(key) {
        Some(Value::List(l)) => l,
        other => panic!("{key}: {other:?}"),
    }
}

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    get(v, key).as_str().unwrap_or_else(|| panic!("{key} is not text"))
}

fn int(v: &Value) -> i64 {
    match v {
        Value::Int(i) => *i,
        other => panic!("{other:?}"),
    }
}

fn strings(v: &Value) -> Vec<String> {
    match v {
        Value::List(l) => l.iter().map(|s| s.as_str().expect("a string").to_string()).collect(),
        other => panic!("{other:?}"),
    }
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

fn fail(family: &str, case: &Value, want: &Value, got: &Value) -> String {
    let short = |v: &Value| pyrepr::dumps(v).chars().take(400).collect::<String>();
    format!("{family}: {}\n  python: {}\n  rust:   {}", short(case), short(want), short(got))
}

#[test]
fn parse_listing_names_what_the_frozen_function_names() {
    let c = corpus();
    let cases = list(&c, "parse_listing");
    assert!(cases.len() >= 900, "{} listings", cases.len());
    let mut bad = Vec::new();
    let mut real = 0;
    for case in cases {
        let max = match get(case, "max_names") {
            Value::Null => 5000,
            Value::Int(n) => *n as usize,
            other => panic!("{other:?}"),
        };
        let got = parse_listing_with(text(case, "raw"), max);
        let got_v = got.map_or(Value::Null, |s| Value::List(s.into_iter().map(Value::Str).collect()));
        if &got_v != get(case, "out") {
            bad.push(fail("parse_listing", &Value::Str(text(case, "id").to_string()), get(case, "out"), &got_v));
        }
        if text(case, "id").starts_with("real:") {
            real += 1;
        }
    }
    assert!(real >= 5, "the corpus carries the real listings: {real}");
    assert!(bad.is_empty(), "{} of {} differ:\n{}", bad.len(), cases.len(), bad.iter().take(5).cloned().collect::<Vec<_>>().join("\n"));
}

#[test]
fn a_real_filters_listing_has_no_rule_line_and_still_reads() {
    let c = corpus();
    let real = list(&c, "real");
    let filters: Vec<&Value> = real.iter().filter(|r| text(r, "id").ends_with("-filters")).collect();
    assert_eq!(filters.len(), 2, "a 7.0.2 static build and the ms-playwright build");
    for r in filters {
        let raw = text(r, "raw");
        assert!(!raw.lines().any(|l| l.trim_start().starts_with("--")), "a `-filters` listing has no rule line: {}", text(r, "id"));
        let names = parse_listing_with(raw, 5000).expect("read by the filter-row shape");
        assert!(names.contains("volume") || names.contains("format"), "{}: {names:?}", text(r, "id"));
    }
    let big = real.iter().find(|r| text(r, "id") == "real:ffmpeg-7.0.2-static:-filters").expect("the 7.0.2 listing");
    let names = parse_listing_with(text(big, "raw"), 5000).unwrap();
    assert!(names.contains("loudnorm") && names.contains("aformat"), "{} names", names.len());
    // and the other four listings of that build, which do have one
    let demuxers = parse_listing_with(text(real.iter().find(|r| text(r, "id") == "real:ffmpeg-7.0.2-static:-demuxers").unwrap(), "raw"), 5000).unwrap();
    assert!(demuxers.contains("mp4") && demuxers.contains("wav"), "{} demuxers", demuxers.len());
}

fn set_of(state: &str, key: &str, c: &Value) -> Option<BTreeSet<String>> {
    let all = strings(get(get(c, "all_of"), key));
    match state {
        "none" => None,
        "empty" => Some(BTreeSet::new()),
        "all" => Some(all.into_iter().collect()),
        "near" => Some(strings(get(c, "near")).into_iter().collect()),
        "extra" => Some(all.into_iter().chain(["junk1".to_string(), "junk2".to_string()]).collect()),
        other => {
            let only = other.strip_prefix("only:").unwrap_or_else(|| panic!("{other}"));
            Some(BTreeSet::from([only.to_string()]))
        }
    }
}

#[test]
fn decide_names_what_each_use_lacks_as_the_frozen_function_does() {
    let c = corpus();
    let cases = list(&c, "decide");
    assert!(cases.len() >= 3000, "{} combinations", cases.len());
    let mut bad = Vec::new();
    for case in cases {
        let l = get(case, "lists");
        let pick = |key: &str| l.get(key).and_then(Value::as_str).and_then(|s| set_of(s, key, &c));
        let lists = Lists { demuxers: pick("demuxers"), muxers: pick("muxers"), decoders: pick("decoders"), encoders: pick("encoders"), filters: pick("filters") };
        let (caps, missing) = decide(&lists);
        let got = Value::Dict(vec![
            ("caps".into(), Value::Dict(Use::ALL.iter().map(|u| (u.name().to_string(), Value::Bool(caps.get(*u)))).collect())),
            ("missing".into(), Value::Dict(missing.iter().map(|(u, g)| (u.name().to_string(), Value::List(g.iter().map(|s| Value::Str(s.clone())).collect()))).collect())),
        ]);
        if &got != get(case, "out") {
            bad.push(fail("decide", l, get(case, "out"), &got));
        }
    }
    assert!(bad.is_empty(), "{} of {} differ:\n{}", bad.len(), cases.len(), bad.iter().take(5).cloned().collect::<Vec<_>>().join("\n"));
}

fn outcome(result: Result<Vec<String>, iris_media::ffmpeg::argv::ArgvError>) -> Value {
    match result {
        Ok(v) => Value::Dict(vec![("ok".into(), Value::List(v.into_iter().map(Value::Str).collect()))]),
        Err(e) => Value::Dict(vec![("error".into(), Value::Str(e.to_string()))]),
    }
}

#[test]
fn build_argv_builds_and_refuses_as_the_frozen_function_does() {
    let c = corpus();
    let cases = list(&c, "build_argv");
    assert!(cases.len() >= 200, "{} cases", cases.len());
    let mut bad = Vec::new();
    for case in cases {
        let a = strings(get(case, "args"));
        let got = outcome(build_argv_by_name(&a[0], &a[1], &a[2], &a[3], &a[4]));
        if &got != get(case, "out") {
            bad.push(fail("build_argv", get(case, "args"), get(case, "out"), &got));
        }
    }
    assert!(bad.is_empty(), "{} of {} differ:\n{}", bad.len(), cases.len(), bad.iter().take(5).cloned().collect::<Vec<_>>().join("\n"));
}

#[test]
fn the_typed_door_builds_the_same_argv_the_by_name_door_does() {
    use iris_media::ffmpeg::argv::{argv_shape, build_argv, Demuxer};
    for u in Use::ALL {
        for d in Demuxer::ALL {
            let typed = build_argv(u, "/x/ffmpeg", "/w/s", "/w/r", d).unwrap();
            assert_eq!(typed, build_argv_by_name(u.name(), "/x/ffmpeg", "/w/s", "/w/r", d.name()).unwrap());
            assert_eq!(argv_shape(u, d), argv_shape_by_name(u.name(), d.name()).unwrap());
        }
    }
}

#[test]
fn argv_shape_names_the_template_as_the_frozen_function_does() {
    let c = corpus();
    let cases = list(&c, "argv_shape");
    assert!(cases.len() >= 50, "{} cases", cases.len());
    let mut bad = Vec::new();
    for case in cases {
        let a = strings(get(case, "args"));
        let got = outcome(argv_shape_by_name(&a[0], &a[1]));
        if &got != get(case, "out") {
            bad.push(fail("argv_shape", get(case, "args"), get(case, "out"), &got));
        }
    }
    assert!(bad.is_empty(), "{} of {} differ:\n{}", bad.len(), cases.len(), bad.iter().take(5).cloned().collect::<Vec<_>>().join("\n"));
}

#[test]
fn sniff_names_the_demuxer_the_frozen_function_names() {
    let c = corpus();
    let cases = list(&c, "sniff");
    assert!(cases.len() >= 5000, "{} heads", cases.len());
    let mut bad = Vec::new();
    let mut named = 0;
    for case in cases {
        let head = base64(text(case, "head"));
        let use_ = Use::parse(text(case, "use")).expect("a use");
        let got = sniff(&head, use_).map_or(Value::Null, |d| Value::Str(d.name().to_string()));
        named += usize::from(got != Value::Null);
        if &got != get(case, "out") {
            bad.push(fail("sniff", case, get(case, "out"), &got));
        }
    }
    assert!(named > 300, "the corpus names demuxers as well as refusing: {named}");
    assert!(bad.is_empty(), "{} of {} differ:\n{}", bad.len(), cases.len(), bad.iter().take(5).cloned().collect::<Vec<_>>().join("\n"));
}

#[test]
fn reason_of_bounds_and_escapes_a_childs_stderr_as_the_frozen_function_does() {
    let c = corpus();
    let cases = list(&c, "reason_of");
    let mut bad = Vec::new();
    for case in cases {
        let got = Value::Str(reason_of(&Bounds::default(), &base64(text(case, "stderr"))));
        if &got != get(case, "out") {
            bad.push(fail("reason_of", case, get(case, "out"), &got));
        }
    }
    assert!(bad.is_empty(), "{} of {} differ:\n{}", bad.len(), cases.len(), bad.iter().take(5).cloned().collect::<Vec<_>>().join("\n"));
}

fn static_of(v: &Value, allowed: &[&'static str]) -> &'static str {
    let s = v.as_str().expect("text");
    allowed.iter().copied().find(|a| *a == s).unwrap_or_else(|| panic!("{s} is not one of {allowed:?}"))
}

fn identity_of(v: &Value) -> Option<Identity> {
    if *v == Value::Null {
        return None;
    }
    let n = |k: &str| match get(v, k) {
        Value::Int(i) => *i as i128,
        Value::BigInt(s) => s.parse::<i128>().unwrap(),
        other => panic!("{other:?}"),
    };
    Some(Identity { dev: n("dev") as u64, ino: n("ino") as u64, size: n("size") as u64, mtime_ns: n("mtime_ns") as i64 })
}

fn opt_text(v: &Value) -> Option<String> {
    v.as_str().map(str::to_string)
}

fn detected_of(found: &Value) -> Detected {
    let caps = get(found, "capabilities");
    let flag = |k: &str| matches!(get(caps, k), Value::Bool(true));
    let missing = match get(found, "missing") {
        Value::Dict(d) => d.iter().map(|(k, v)| (Use::parse(k).expect("a use"), strings(v))).collect(),
        other => panic!("{other:?}"),
    };
    Detected {
        available: matches!(get(found, "available"), Value::Bool(true)),
        state: static_of(get(found, "state"), &["ok", "absent", "will-not-run", "unidentified", "unprobed"]),
        path: opt_text(get(found, "path")),
        source: static_of(get(found, "source"), &["env", "PATH"]),
        version: opt_text(get(found, "version")),
        version_line: opt_text(get(found, "version_line")),
        identity: identity_of(get(found, "identity")),
        capabilities: Caps { remux: flag("remux"), loudnorm: flag("loudnorm"), aac: flag("aac") },
        missing,
        demuxers: strings(get(found, "demuxers")).into_iter().collect(),
        reason: opt_text(get(found, "reason")),
    }
}

#[test]
fn public_prints_a_detection_as_the_frozen_function_does_key_for_key() {
    let c = corpus();
    let cases = list(&c, "public");
    assert!(cases.len() >= 5);
    for case in cases {
        let got = public(&detected_of(get(case, "found")));
        assert_eq!(&got, get(case, "out"), "{}", text(case, "id"));
        // key ORDER is held too, which `Value`'s equality already compares for a dict; say it once
        assert_eq!(pyrepr::dumps(&got), pyrepr::dumps(get(case, "out")), "{}", text(case, "id"));
    }
}

#[test]
fn blank_answers_for_an_absent_or_unprobed_binary_as_the_frozen_function_does() {
    let c = corpus();
    let cases = list(&c, "blank");
    assert!(cases.len() >= 8);
    for case in cases {
        let l = get(case, "loc");
        let loc = Located { path: opt_text(get(l, "path")), source: static_of(get(l, "source"), &["env", "PATH"]), identity: identity_of(get(l, "identity")), reason: opt_text(get(l, "reason")) };
        let got = blank(&loc, static_of(get(case, "state"), &["absent", "will-not-run", "unidentified", "unprobed"]), text(case, "reason").to_string());
        assert_eq!(got, detected_of(get(case, "found")), "{}", text(case, "state"));
        assert_eq!(&public(&got), get(case, "public"), "{}", text(case, "state"));
    }
}

#[test]
fn every_statement_of_the_frozen_functions_is_reached_or_named_unreachable() {
    let c = corpus();
    let unreachable: Vec<i64> = list(&c, "unreachable").iter().map(|u| int(get(u, "line"))).collect();
    assert!(unreachable.len() <= 2, "the table of unreachable sites grew: {unreachable:?}");
    for u in list(&c, "unreachable") {
        assert!(!text(u, "reason").is_empty());
    }
    let sites = list(&c, "sites");
    assert!(sites.len() >= 70, "{} sites listed", sites.len());
    let missing: Vec<String> = sites.iter().filter(|s| int(get(s, "cases")) == 0 && !unreachable.contains(&int(get(s, "line")))).map(|s| format!("line {} ({}): {}", int(get(s, "line")), text(s, "fn"), text(s, "text"))).collect();
    assert!(missing.is_empty(), "no case reaches: {missing:?}");
    let stale: Vec<i64> = sites.iter().filter(|s| int(get(s, "cases")) > 0 && unreachable.contains(&int(get(s, "line")))).map(|s| int(get(s, "line"))).collect();
    assert!(stale.is_empty(), "named unreachable, yet reached: {stale:?}");
    // the functions the sites cover are the ones the Rust ports
    let fns: BTreeSet<&str> = sites.iter().map(|s| text(s, "fn")).collect();
    for f in ["parse_listing", "_decide", "_checked_path", "build_argv", "argv_shape", "_sniff", "_reason_of", "public", "_blank"] {
        assert!(fns.contains(f), "{f}");
    }
}
