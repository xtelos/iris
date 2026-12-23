//! P8-45 stage 2: the pure half of direction, held float for float against the frozen Python over `tests/data/direction-differential.json` (rendered by `tests/direction_port.py` from the frozen
//! modules, and held fresh by `tests/test_direction_port.py`).
//!
//! * `crop_for` and `why_no_crop` (`direction.crop_for`, `recorder._why_no_crop`): the crop a zoom is framed on and the sentence for each refusal;
//! * `zoom_request`, `caption_for`, `caption_place_for`, `round_or_none` and `rect_row`: what a step asks and what a zoom row carries;
//! * `cues` and `webvtt` (`iris/vtt.py`): the cues of a timeline, what was left out and why, and the text of the file;
//! * `build_rect` (`regions.build_rect`) with the line boxes of a wrapped text range;
//! * `cards` (`direction.cards`, P8-45 stage 4): the title, the end card and the clamped `card_seconds` of a header block, over every text a caption can be and every value a clamp can see (the
//!   screenplay validator refuses most of them before a take, so the clamp is held here), and the card pushes of `recorder._Direction`.
//!
//! A mutant of any branch of these functions fails the case that reaches it (see the sweep in `docs/gotchas/direction.md`).

use iris_ritual::direction::{self, ZoomOn};
use iris_ritual::{regions, vtt};
use iris_script::pyjson;
use iris_verdict::Value;

fn corpus() -> Value {
    pyjson::loads(include_bytes!("data/direction-differential.json")).expect("the corpus parses")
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

fn float_of(v: &Value) -> f64 {
    match decode(v) {
        Value::Float(f) => f,
        Value::Int(i) => i as f64,
        other => panic!("a number: {other:?}"),
    }
}

fn opt_num(v: &Value) -> Option<f64> {
    match v {
        Value::Int(i) => Some(*i as f64),
        Value::Float(f) if f.is_finite() => Some(*f),
        _ => None,
    }
}

#[test]
fn crop_for_is_the_frozen_functions_float_for_float() {
    let c = corpus();
    let rows = list(&c, "crop_for");
    assert!(rows.len() > 4000);
    let mut crops = 0;
    for row in rows {
        let (rect, factor) = (decode(row.get("rect").unwrap()), float_of(row.get("factor").unwrap()));
        let want = decode(row.get("crop").unwrap());
        assert!(want.get("$raises").is_none(), "the frozen module raised on {rect:?} {factor}: the Rust has no such input");
        let got = direction::crop_for(&rect, factor).map_or(Value::Null, direction::crop_value);
        assert_eq!(got, want, "crop_for({rect:?}, {factor})");
        crops += usize::from(got != Value::Null);
    }
    assert!(crops > 300, "the grid must reach the crops too: {crops}");
}

#[test]
fn why_no_crop_is_the_frozen_sentence_for_each_refusal() {
    let c = corpus();
    let rows = list(&c, "why_no_crop");
    let mut starts = std::collections::BTreeSet::new();
    for row in rows {
        let (source, rect, factor) = (row.get("source").and_then(Value::as_str).unwrap(), decode(row.get("rect").unwrap()), float_of(row.get("factor").unwrap()));
        let want = row.get("why").and_then(Value::as_str).unwrap_or_else(|| panic!("the frozen module raised: {row:?}"));
        assert_eq!(direction::why_no_crop(source, &rect, factor), want, "why_no_crop({source}, {rect:?}, {factor})");
        starts.insert(want.chars().take(24).collect::<String>());
    }
    assert!(starts.len() >= 6, "the four refusals and the no-rectangle sentence, for two sources: {starts:?}");
}

#[test]
fn a_zoom_ask_a_caption_and_a_zoom_rows_numbers_are_the_frozen_ones() {
    let c = corpus();
    for row in list(&c, "zoom_request") {
        let step = decode(row.get("step").unwrap());
        let want = decode(row.get("ask").unwrap());
        let got = direction::zoom_request(&step).map_or(Value::Null, |a| {
            let on = match a.on {
                ZoomOn::Changed => Value::Str("changed".into()),
                ZoomOn::Locator(l) => l,
            };
            Value::dict(vec![("on".into(), on), ("factor".into(), Value::Float(a.factor)), ("seconds".into(), Value::Float(a.seconds))])
        });
        // the frozen module returns the numbers as Python floats; an integer ask is clamped to a float by both
        assert_eq!(got, normalise(&want), "zoom_request({step:?})");
    }
    for row in list(&c, "caption_for") {
        let step = decode(row.get("step").unwrap());
        assert_eq!(direction::caption_for(&step).map_or(Value::Null, Value::Str), row.get("caption").cloned().unwrap(), "caption_for({step:?})");
        assert_eq!(direction::caption_place_for(&step).map_or(Value::Null, Value::Str), row.get("place").cloned().unwrap(), "caption_place_for({step:?})");
    }
    for row in list(&c, "round_or_none") {
        let (value, places) = (decode(row.get("value").unwrap()), match row.get("places") {
            Some(Value::Int(p)) => *p as usize,
            other => panic!("{other:?}"),
        });
        assert_eq!(direction::round_or_none(&value, places), decode(row.get("got").unwrap()), "round_or_none({value:?}, {places})");
    }
    for row in list(&c, "rect_row") {
        let rect = decode(row.get("rect").unwrap());
        assert_eq!(direction::rect_row(&rect), decode(row.get("got").unwrap()), "rect_row({rect:?})");
    }
}

/// An ask's numbers are floats in the Rust whatever the corpus holds for a whole number.
fn normalise(v: &Value) -> Value {
    match v {
        Value::Dict(_) if v.get("factor").is_some() => {
            let mut out = v.clone();
            for k in ["factor", "seconds"] {
                if let Some(Value::Int(i)) = v.get(k) {
                    out.insert(k, Value::Float(*i as f64));
                }
            }
            out
        }
        other => other.clone(),
    }
}

#[test]
fn the_vtt_cues_what_is_left_out_and_the_file_are_the_frozen_ones() {
    let c = corpus();
    for row in list(&c, "vtt") {
        let tl = decode(row.get("timeline").unwrap());
        let (found, omitted) = vtt::cues(&tl);
        let want_cues: Vec<Value> = list(row, "cues").iter().map(decode).collect();
        let got_cues: Vec<Value> = found
            .iter()
            .map(|c| Value::dict(vec![("id".into(), Value::Str(c.id.clone())), ("start_ms".into(), Value::Int(c.start_ms)), ("end_ms".into(), Value::Int(c.end_ms)), ("text".into(), Value::Str(c.text.clone()))]))
            .collect();
        assert_eq!(got_cues, want_cues, "cues of {tl:?}");
        assert_eq!(omitted, list(row, "omitted").iter().map(decode).collect::<Vec<_>>(), "omitted of {tl:?}");
        assert_eq!(vtt::webvtt(&tl), row.get("webvtt").and_then(Value::as_str).unwrap(), "webvtt of {tl:?}");
    }
}

#[test]
fn build_rect_with_line_boxes_is_the_frozen_functions() {
    let c = corpus();
    let (mut rects, mut wrapped) = (0, 0);
    for row in list(&c, "build_rect") {
        let a = decode(row.get("args").unwrap());
        let pair = |k: &str| match a.get(k) {
            Some(Value::List(l)) if l.len() == 2 => (opt_num(&l[0]), opt_num(&l[1])),
            other => panic!("{k}: {other:?}"),
        };
        let frame = match a.get("frame") {
            Some(Value::List(l)) => match (&l[0], &l[1]) {
                (Value::Int(w), Value::Int(h)) => (*w, *h),
                other => panic!("{other:?}"),
            },
            other => panic!("{other:?}"),
        };
        let full = a.get("full").filter(|f| !matches!(f, Value::Null));
        let lines = match a.get("lines") {
            Some(Value::Int(n)) => Some(*n),
            _ => None,
        };
        let line_boxes = a.get("line_boxes").filter(|f| !matches!(f, Value::Null));
        let got = regions::build_rect_lines(a.get("box").unwrap_or(&Value::Null), pair("view"), pair("scroll"), a.get("dpr").and_then(opt_num), frame, full, lines, line_boxes);
        let want_rect = decode(row.get("rect").unwrap());
        match got {
            Ok(rect) => {
                assert_eq!(rect, want_rect, "build_rect({a:?})");
                assert_eq!(row.get("why"), Some(&Value::Null));
                rects += 1;
                wrapped += usize::from(rect.get("rects").is_some());
            }
            Err(why) => {
                assert_eq!(want_rect, Value::Null, "build_rect({a:?}) refused: {why}");
                assert_eq!(row.get("why").and_then(Value::as_str), Some(why.as_str()), "build_rect({a:?})");
            }
        }
    }
    assert!(rects > 60 && wrapped >= 4, "rects {rects}, wrapped {wrapped}");
}

#[test]
fn the_pushes_and_the_rows_are_what_the_real_direction_class_sends_and_records() {
    let c = corpus();
    let (mut zoomed, mut refused) = (0, 0);
    for row in list(&c, "pushes") {
        let op = row.get("op").and_then(Value::as_str).unwrap();
        match op {
            "caption" => {
                let text = row.get("text").and_then(Value::as_str);
                assert_eq!(Value::List(vec![Value::Str(direction::caption_expression(text))]), row.get("sent").cloned().unwrap(), "caption {text:?}");
            }
            "reset" => {
                let seconds = float_of(row.get("seconds").unwrap());
                assert_eq!(Value::List(vec![Value::Str(direction::reset_expression(seconds))]), row.get("sent").cloned().unwrap(), "reset {seconds}");
            }
            "card" => {
                let text = row.get("text").and_then(Value::as_str);
                let on = row.get("on") == Some(&Value::Bool(true));
                // a card goes up only when direction is on, and only a non-empty text is listed
                let sent = if on { vec![Value::Str(direction::card_expression(text))] } else { vec![] };
                assert_eq!(Value::List(sent), row.get("sent").cloned().unwrap(), "card {text:?} on={on}");
                let listed: Vec<Value> = match text {
                    Some(t) if on && !t.is_empty() => vec![Value::Str(t.to_string())],
                    _ => vec![],
                };
                assert_eq!(Value::List(listed), row.get("cards").cloned().unwrap(), "the cards listed for {text:?} on={on}");
            }
            "changed-rect" => assert_eq!(Value::List(vec![Value::Str(direction::changed_rect_expression())]), row.get("asked").cloned().unwrap()),
            "zoom" => {
                let (rect, factor, seconds) = (decode(row.get("rect").unwrap()), float_of(row.get("factor").unwrap()), float_of(row.get("seconds").unwrap()));
                let source = row.get("source").and_then(Value::as_str).unwrap();
                let n = match row.get("n") {
                    Some(Value::Int(n)) => *n,
                    other => panic!("{other:?}"),
                };
                let want = row.get("got").unwrap();
                assert!(want.get("raises").is_none(), "the real class raised on {rect:?}");
                let (expression, zoom_row) = direction::plan_zoom(n, &rect, factor, seconds, source);
                let sent = Value::List(expression.iter().cloned().map(Value::Str).collect());
                assert_eq!(sent, want.get("sent").cloned().unwrap(), "sent for zoom({rect:?}, {factor}, {seconds}, {source})");
                assert_eq!(Value::List(vec![decode(&zoom_row)]), decode(want.get("zooms").unwrap()), "row for zoom({rect:?}, {factor}, {seconds}, {source})");
                assert_eq!(expression.is_some(), want.get("took") == Some(&Value::Bool(true)));
                if expression.is_some() {
                    zoomed += 1;
                } else {
                    refused += 1;
                }
            }
            "refuse" => {
                let rect = decode(row.get("rect").unwrap());
                let (factor, seconds) = (decode(row.get("factor").unwrap()), decode(row.get("seconds").unwrap()));
                let num = |v: &Value| match v {
                    Value::Null => None,
                    other => Some(float_of(other)),
                };
                let got = direction::refused_row(3, row.get("why").and_then(Value::as_str).unwrap(), row.get("source").and_then(Value::as_str).unwrap(), (!matches!(rect, Value::Null)).then_some(&rect), num(&factor), num(&seconds));
                assert_eq!(decode(&got), decode(row.get("row").unwrap()), "refused row {row:?}");
            }
            other => panic!("an op {other}"),
        }
    }
    assert!(zoomed > 50 && refused > 300, "zoomed {zoomed}, refused {refused}");
}

#[test]
fn the_cards_of_a_header_and_the_clamp_of_card_seconds_are_the_frozen_functions() {
    let c = corpus();
    let (mut titled, mut ended, mut clamped_low, mut clamped_high, mut defaulted) = (0, 0, 0, 0, 0);
    for row in list(&c, "cards") {
        let head = decode(row.get("head").unwrap());
        let Some(Value::List(want)) = row.get("got") else { panic!("{row:?}") };
        let (title, end, seconds) = direction::cards(&head);
        let text = |v: Option<String>| v.map_or(Value::Null, Value::Str);
        assert_eq!(text(title.clone()), want[0], "the title of {head:?}");
        assert_eq!(text(end.clone()), want[1], "the end card of {head:?}");
        let frozen = float_of(&want[2]);
        assert_eq!(seconds.to_bits(), frozen.to_bits(), "card_seconds of {head:?}: {seconds} against the frozen {frozen}");
        titled += i32::from(title.is_some());
        ended += i32::from(end.is_some());
        clamped_low += i32::from(seconds == 0.0 && head.get("card_seconds").is_some_and(|v| matches!(v, Value::Int(i) if *i < 0) || matches!(v, Value::Float(f) if *f < 0.0)));
        clamped_high += i32::from(seconds == direction::MAX_CARD_SECONDS && head.get("card_seconds").is_some_and(|v| matches!(v, Value::Int(i) if *i > 30) || matches!(v, Value::Float(f) if *f > 30.0)));
        defaulted += i32::from(seconds == direction::DEFAULT_CARD_SECONDS);
    }
    assert!(titled > 40 && ended > 40 && clamped_low > 4 && clamped_high > 4 && defaulted > 8, "titled {titled}, ended {ended}, low {clamped_low}, high {clamped_high}, default {defaulted}");
}
