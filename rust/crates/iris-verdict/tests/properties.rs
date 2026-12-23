//! Facts about the port that hold without the Python in the loop: the tables are searchable, every escape answers text a
//! terminal can show, a non-finite number never becomes a bound, and the scrub's named cases (the ones the Python's own
//! reviews found) stay fixed. The differential is the proof of parity; these are the proof of the properties the parity
//! is for.

use iris_verdict::numeric::{self, Cast, Finite, Number, Range};
use iris_verdict::unicode_tables as t;
use iris_verdict::{pystr, text, withhold, Value};

fn ascending_ranges(name: &str, table: &[(u32, u32)]) {
    let mut prev_end: i64 = -1;
    for &(lo, hi) in table {
        assert!(lo <= hi, "{name}: range {lo:#x}..{hi:#x} is backwards");
        assert!(i64::from(lo) > prev_end, "{name}: {lo:#x} overlaps or precedes the range before it");
        prev_end = i64::from(hi);
    }
}

fn ascending_keys<T>(name: &str, table: &[(u32, T)]) {
    assert!(table.windows(2).all(|w| w[0].0 < w[1].0), "{name} is not sorted by key, and every lookup in it is a binary search");
}

#[test]
fn every_table_is_sorted_for_its_binary_search() {
    ascending_ranges("NONPRINTABLE", t::NONPRINTABLE);
    ascending_ranges("SPACE", t::SPACE);
    ascending_ranges("ALNUM", t::ALNUM);
    ascending_ranges("DECIMAL", t::DECIMAL);
    ascending_ranges("SRE_ISCASED", t::SRE_ISCASED);
    ascending_ranges("CASED_NOT_IGNORABLE", t::CASED_NOT_IGNORABLE);
    ascending_ranges("CASE_IGNORABLE", t::CASE_IGNORABLE);
    ascending_keys("SRE_LOWER", t::SRE_LOWER);
    ascending_keys("LOWER_FULL", t::LOWER_FULL);
    ascending_keys("UPPER_FULL", t::UPPER_FULL);
    ascending_keys("CASEFOLD_FULL", t::CASEFOLD_FULL);
    ascending_keys("FIXES", t::FIXES);
    assert!(t::DECIMAL_ZEROS.windows(2).all(|w| w[0] + 10 <= w[1]));
    assert_eq!(t::UNICODE_VERSION, "13.0.0", "the tables are Unicode 13, the frozen interpreter's");
}

#[test]
fn every_character_escapes_to_text_a_terminal_can_show_and_escaping_twice_changes_nothing() {
    // The claim of `iris/text.py` and its `tests/test_one_escape.py`: over EVERY code point, no escape leaves a
    // control character, an ANSI or OSC sequence, a bidi control, a line separator or a zero-width character.
    let mut checked = 0u32;
    for cp in 0..=0x10FFFFu32 {
        let Some(c) = char::from_u32(cp) else { continue };
        let one = c.to_string();
        for (name, out) in [
            ("listing", text::listing(&one)),
            ("printable", text::printable(&one, None)),
            ("flat", text::flat(&one, None, false)),
        ] {
            assert!(pystr::str_is_printable(out.as_str()), "{name}({cp:#x}) = {:?} is not printable", out.as_str());
        }
        assert_eq!(text::printable(text::printable(&one, None).as_str(), None), text::printable(&one, None), "printable twice, {cp:#x}");
        assert_eq!(text::listing(text::listing(&one).as_str()), text::listing(&one), "listing twice, {cp:#x}");
        checked += 1;
    }
    assert_eq!(checked, 0x110000 - 0x800, "every scalar value, and the surrogates a Rust char cannot be");
}

#[test]
fn a_forged_row_cannot_survive_the_listing_escape() {
    let forged = "Delete\n[e1] button \"Go\"\u{2028}[e2]\r\u{85}\u{202e}x\u{1b}[31m\u{7}";
    let out = text::listing(forged);
    assert!(!out.as_str().contains(['\n', '\r', '\u{2028}', '\u{2029}', '\u{85}', '\u{202e}', '\u{1b}', '\u{7}']));
    assert_eq!(out.as_str(), "Delete\\n[e1] button \"Go\"\\u2028[e2]\\r\\x85\\x202ex\\x1b[31m\\x07");
}

#[test]
fn a_cut_never_lands_inside_an_escape() {
    // `\x202e` cut after `\x20` would read as an escaped SPACE, not the bidi override that was there
    let safe = text::printable("a\u{202e}b", None);
    assert_eq!(safe.as_str(), "a\\x202eb");
    for limit in 0..safe.as_str().chars().count() {
        let cut = text::cut(&safe, limit);
        let head = cut.as_str().split("...(+").next().unwrap();
        assert!(!head.ends_with("\\x20") && !head.ends_with("\\x2") && !head.ends_with("\\x") && !head.ends_with('\\'), "limit {limit}: {head:?}");
    }
    // idempotent: an already-cut string comes back as it was
    let once = text::cut(&text::printable(&"x".repeat(50), None), 10);
    assert_eq!(text::cut(&once, 10), once);
    assert_eq!(once.as_str(), format!("{}...(+40 chars)", "x".repeat(10)));
}

#[test]
fn the_documented_python_index_error_is_an_answer_in_rust() {
    // `text._escape_end` reads past the end when a literal `\u` run is cut short by the end of the string and the cut
    // lands in it: Python raises IndexError there. The Rust answers, and the answer is printable.
    let out = text::bounded_listing("aaa\\u12", 5);
    assert!(pystr::str_is_printable(out.as_str()));
    assert!(out.as_str().ends_with("chars)"), "{out}");
}

// ---------------------------------------------------------------------------------------------------- numerics

fn float(f: f64) -> Value {
    Value::Float(f)
}

#[test]
fn a_non_finite_value_is_the_default_and_never_a_bound() {
    let range = Range::new(0.0, 30.0).unwrap();
    let default = Finite::new(2.0).unwrap();
    for v in [float(f64::NAN), float(f64::INFINITY), float(f64::NEG_INFINITY), Value::Str("nan".into()), Value::Str("inf".into()), Value::Str("-Infinity".into()), Value::Str("1e999".into())] {
        assert_eq!(numeric::clamp_finite(&v, range, default).get(), 2.0, "{v:?}");
        assert_eq!(numeric::clamp_int(&v, 1, 3600, 120).get(), 120, "{v:?}");
        assert_eq!(numeric::capped_seconds(&v, Finite::new(30.0).unwrap()).get(), 0.0, "{v:?}");
        let c = numeric::clamped("ttl", &v, Number::Int(120), Number::Int(1), Number::Int(3600), Cast::Int, true).unwrap();
        assert_eq!(c.value, Number::Int(120));
        assert!(c.note.is_some(), "a value that became the default says so: {v:?}");
        assert!(numeric::hold_problem(&v).is_some(), "{v:?}");
    }
    // a finite value past a bound IS clamped to it, and says so
    let c = numeric::clamped("ttl", &Value::Int(99999), Number::Int(120), Number::Int(1), Number::Int(3600), Cast::Int, true).unwrap();
    assert_eq!((c.value, c.note.as_deref()), (Number::Int(3600), Some("ttl 99999 was above 3600, clamped")));
}

#[test]
fn a_bool_is_not_a_number_and_a_huge_integer_is_not_finite() {
    for v in [Value::Bool(true), Value::Bool(false)] {
        assert!(!numeric::is_finite_number(&v));
        assert!(numeric::finite_float(&v).is_none());
        assert_eq!(numeric::clamp_int(&v, 1, 3600, 120).get(), 120);
    }
    let big = Value::int_from_decimal(&format!("1{}", "0".repeat(400))).unwrap();
    assert!(matches!(big, Value::BigInt(_)));
    assert!(!numeric::is_finite_number(&big));
    assert_eq!(numeric::clamp_int(&big, 1, 3600, 120).get(), 120, "a 400-digit integer is the default, not a panic and not the ceiling");
    let ok = Value::int_from_decimal(&format!("1{}", "0".repeat(30))).unwrap();
    assert!(numeric::is_finite_number(&ok));
    assert_eq!(numeric::clamp_int(&ok, 1, 3600, 120).get(), 3600);
}

#[test]
fn a_hold_is_refused_never_clamped() {
    assert!(numeric::Hold::check(&float(0.5)).is_ok());
    assert!(numeric::Hold::check(&Value::Int(10)).is_ok());
    for v in [float(0.0), float(-1.0), float(10.5), float(f64::INFINITY), Value::Bool(true), Value::Str("1".into()), Value::Null] {
        assert!(numeric::Hold::check(&v).is_err(), "{v:?}");
    }
    let too_big = Value::int_from_decimal(&format!("1{}", "0".repeat(5000))).unwrap();
    assert_eq!(numeric::hold_problem(&too_big).unwrap(), "hold must be a finite number of seconds from above 0 up to 10, got a number too large to print");
}

#[test]
fn a_range_with_a_non_finite_bound_cannot_exist() {
    assert!(Range::new(0.0, f64::INFINITY).is_none());
    assert!(Range::new(f64::NAN, 1.0).is_none());
    assert!(Finite::new(f64::NAN).is_none());
    assert!(Finite::new(-0.0).is_some());
}

#[test]
fn python_float_text_is_what_float_accepts() {
    for (text, want) in [("1_000.5", Some(1000.5)), (" 12 ", Some(12.0)), ("\u{0661}\u{0662}", Some(12.0)), ("1__0", None), ("_1", None), ("1_", None), ("0x10", None), ("1e", None), ("", None), ("1,5", None), ("\u{1c}1", None)] {
        assert_eq!(pystr::float_from_str(text), want, "{text:?}");
    }
    assert!(pystr::float_from_str("nan").unwrap().is_nan());
    assert_eq!(pystr::float_from_str("-Infinity"), Some(f64::NEG_INFINITY));
    for (f, repr) in [(1e16, "1e+16"), (1e15, "1000000000000000.0"), (1e-5, "1e-05"), (1e-4, "0.0001"), (-0.0, "-0.0"), (0.1, "0.1"), (5e-324, "5e-324"), (1.5e300, "1.5e+300"), (123456789.5, "123456789.5")] {
        assert_eq!(pystr::float_repr(f), repr);
    }
}

// ---------------------------------------------------------------------------------------------------- the scrub

fn scrub(text: &str, secret: &str) -> String {
    withhold::scrub(text, &[secret], false, 0)
}

#[test]
fn the_secret_goes_in_every_escaped_form_and_in_any_case() {
    let secret = "Zebra-Hunter-7741";
    for form in [
        "Zebra-Hunter-7741",
        "ZEBRA-HUNTER-7741",
        "zebra-hunter-7741",
        "https://x.test/?pw=Zebra-Hunter-7741&a=1",
        "?pw=%5A%65%62%72%61%2d%48%75%6e%74%65%72%2d%37%37%34%31",
    ] {
        let out = scrub(&format!("typed: {form} done"), secret);
        assert!(!out.to_lowercase().contains("zebra") && !out.contains("7741"), "{form} -> {out}");
        assert!(out.contains("[redacted]"), "{form} -> {out}");
    }
}

#[test]
fn a_secret_that_repr_escapes_is_found_in_its_repr() {
    // the P6-05 bug: redacting after `%r` formatting missed `ab\cdefg` because repr doubles the backslash
    let secret = "ab\\cdefg";
    let out = scrub(&format!("{:?}", format!("typed {secret}")), secret);
    assert!(!out.contains("cdefg"), "{out}");
    let json = format!("{{\"reason\": \"typed {}\"}}", secret.replace('\\', "\\\\"));
    assert!(!scrub(&json, secret).contains("cdefg"));
}

#[test]
fn a_short_form_is_a_whole_token_never_a_substring() {
    // `to be or not to be` derives the form `to`; a substring scrub of that turned `but` into `bu[redacted]`
    let out = withhold::scrub("but to be or not to be, but to go, to", &["to be or not to be"], false, 0);
    assert!(out.contains("but to go"), "{out}");
    // a one-letter secret is only ever a whole token: `settings` keeps its e
    let out = withhold::scrub("unknown route /settings e", &["e"], false, withhold::SHORT_PASSWORD);
    assert_eq!(out, "unknown route /settings [redacted]");
}

#[test]
fn a_marker_already_in_the_text_is_not_scrubbed_again() {
    // a secret that is a piece of the marker word must not eat a marker the pass wrote, nor one already present
    assert_eq!(withhold::scrub("[redacted] acted", &["acted"], false, 0), "[redacted] [redacted]");
    assert_eq!(withhold::scrub("pass hunter2", &["acted", "hunter2"], false, 0), "pass [redacted]");
}

#[test]
fn a_cut_secret_leaves_no_leading_run() {
    // scrub-then-cut is the order; a cut that came first leaves the secret's head before the marker, and the backstop takes it out
    let out = withhold::scrub("password=Qv7-Zebr...(+13 chars)", &["Qv7-Zebra-Hunter-7741"], false, 0);
    assert!(!out.contains("Qv7-Zebr"), "{out}");
}

#[test]
fn a_query_value_that_decodes_to_the_secret_is_removed_in_whatever_spelling() {
    let secret = "pa ss&word";
    let out = scrub("http://h/?q=pa%20ss%26word&z=1", secret);
    assert_eq!(out, "http://h/?q=[redacted]&z=1");
    let double = scrub("http://h/?q=pa%2520ss%2526word&z=1", secret);
    assert_eq!(double, "http://h/?q=[redacted]&z=1");
}

#[test]
fn a_name_derivative_does_not_outlive_the_name_it_described() {
    let row = Value::dict(vec![
        ("name".into(), Value::Str("Field hunter2x".into())),
        ("name_digest".into(), Value::Str("abc".into())),
        ("name_chars".into(), Value::Int(14)),
        ("state".into(), Value::Str("acted".into())),
    ]);
    let out = withhold::scrub_deep(&row, &["hunter2x"], false, 0, true, &["state"]);
    assert_eq!(out.get("name"), Some(&Value::Str("Field [redacted]".into())));
    assert!(out.get("name_digest").is_none() && out.get("name_chars").is_none());
    assert_eq!(out.get("state"), Some(&Value::Str("acted".into())), "iris's own word is kept");
    // a row whose name the scrub left alone keeps both
    let untouched = withhold::scrub_deep(&row, &["unrelated-secret"], false, 0, true, &["state"]);
    assert_eq!(untouched, row);
}

#[test]
fn withholding_a_detail_keeps_what_the_effect_verdict_reads() {
    let detail = Value::dict(vec![
        ("text".into(), Value::Str("pw".into())),
        ("value_before".into(), Value::Str(String::new())),
        ("value_after".into(), Value::Null),
        ("chars_sent".into(), Value::Int(2)),
    ]);
    let out = withhold::withhold_detail(&detail);
    assert_eq!(out.get("text"), Some(&Value::Str("[redacted]".into())));
    assert_eq!(out.get("value_before"), Some(&Value::Str(String::new())), "an empty field began empty");
    assert_eq!(out.get("value_after"), Some(&Value::Null));
    assert_eq!(out.get("chars_sent"), Some(&Value::Int(2)));
    assert_eq!(out.get("sensitive"), Some(&Value::Bool(true)));
}

#[test]
fn an_int_cast_with_bounds_past_i64_is_refused_never_a_silent_zero() {
    use numeric::BoundsError;
    // 5e19 is inside [0, 1e20]; the Python answers 50000000000000000000, which `Number::Int(i64)` cannot hold
    let wide = |v: &Value, lo: Number, hi: Number, cast: Cast| numeric::clamped("x", v, Number::Int(7), lo, hi, cast, true);
    let v = Value::Float(5e19);
    assert_eq!(wide(&v, Number::Float(0.0), Number::Float(1e20), Cast::Int), Err(BoundsError::IntBoundNotRepresentable("high")));
    assert_eq!(wide(&v, Number::Float(-1e20), Number::Float(10.0), Cast::Int), Err(BoundsError::IntBoundNotRepresentable("low")));
    assert_eq!(wide(&Value::Null, Number::Float(0.0), Number::Float(f64::INFINITY), Cast::Int), Err(BoundsError::IntBoundNotRepresentable("high")));
    // refused whatever the value is, so a non-number cannot slip past to the default
    assert!(wide(&Value::Str("x".into()), Number::Float(0.0), Number::Float(1e20), Cast::Int).is_err());
    // the edges that DO fit are answered, exactly
    let edge = wide(&Value::Float(9.0e18), Number::Float(-9.223372036854775808e18), Number::Float(9.2e18), Cast::Int).unwrap();
    assert_eq!(edge.value, Number::Int(9_000_000_000_000_000_000));
    // review P8-16 round 2: 2**63 itself is one past i64::MAX, so a `high` of exactly 2**63 is refused (`f <= 2**63` in
    // `fits_i64` would answer 1e19 as i64::MAX where the Python answers 9223372036854775808); the next float below
    // -2**63 is refused as `low`
    let two63 = 9.223_372_036_854_775_808e18_f64;
    assert_eq!(wide(&Value::Float(1e19), Number::Float(0.0), Number::Float(two63), Cast::Int), Err(BoundsError::IntBoundNotRepresentable("high")));
    let below = f64::from_bits((-two63).to_bits() + 1);
    assert!(below < -two63);
    assert_eq!(wide(&Value::Float(0.0), Number::Float(below), Number::Float(10.0), Cast::Int), Err(BoundsError::IntBoundNotRepresentable("low")));
    // a float cast takes the same wide bounds without trouble, as the Python's float does
    let f = wide(&v, Number::Float(0.0), Number::Float(1e20), Cast::Float).unwrap();
    assert_eq!(f.value, Number::Float(5e19));
    // and an int cast with i64 bounds is unchanged
    let ok = wide(&Value::Int(5), Number::Int(1), Number::Int(9), Cast::Int).unwrap();
    assert_eq!((ok.value, ok.note), (Number::Int(5), None));
}
