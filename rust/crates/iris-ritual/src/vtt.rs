//! `iris/vtt.py` (P8-45 stage 2): a WebVTT file from the timeline's captions. Pure text, no I/O.
//!
//! [`webvtt`] is the whole of it: the sidecar `timeline` in, the text of `<out-stem>.vtt` out, or `""` where there is nothing to say. `write_take::store_vtt` writes it through the one out-path
//! door; this module opens nothing. One cue per step that carried a caption, spanning THE CAPTION'S OWN `start` and `end` (never the step's), and NOTHING IS GUESSED: a caption with no start or end,
//! a span that is zero or negative once rounded to a millisecond, a time that is not a finite non-negative number, and a caption with no text is left out, and the file's first NOTE block says
//! which and why. The text is escaped (`text.flat(marks=True)`, then the few dangerous characters spelled `\xNN`, then cut at [`CAPTION_LIMIT`], then `&`, `<`, `>` as references), because a `.vtt`
//! is read by software that treats it as markup. A recording is never evidence and neither is this file.

use iris_verdict::{text, Value};

/// `vtt.CAPTION_LIMIT`.
pub const CAPTION_LIMIT: usize = 500;
/// `vtt.ID_LIMIT`.
pub const ID_LIMIT: usize = 64;
/// `vtt.MAX_SECONDS`: a thousand hours.
pub const MAX_SECONDS: f64 = 3_600_000.0;
/// `vtt.NOTE_NAMES`.
pub const NOTE_NAMES: usize = 20;
/// `vtt.SIGNATURE`: the first lines of every file iris writes.
pub const SIGNATURE: &str = "WEBVTT\n\nNOTE\niris: written from the sidecar timeline (steps[].caption start and end, seconds of film). A navigation aid, never evidence.\n";
/// `vtt.DERIVED_FROM`.
pub const DERIVED_FROM: &str = "the sidecar timeline: steps[].caption start and end, in seconds of film on the compositor's clock. A navigation aid, never evidence.";

/// One cue: `{id, start_ms, end_ms, text}`.
#[derive(Clone, Debug, PartialEq)]
pub struct Cue {
    pub id: String,
    pub start_ms: i64,
    pub end_ms: i64,
    pub text: String,
}

fn finite(v: &Value) -> Option<f64> {
    match v {
        Value::Int(i) => Some(*i as f64),
        Value::Float(f) if f.is_finite() => Some(*f),
        _ => None,
    }
}

/// `vtt._ms`: whole milliseconds of `value` seconds, or `None` where it is not a finite time in range.
fn ms(value: &Value) -> Option<i64> {
    let v = finite(value)?;
    if !(0.0..=MAX_SECONDS).contains(&v) {
        return None;
    }
    Some((v * 1000.0).round_ties_even() as i64)
}

/// `vtt.stamp(ms)`: `HH:MM:SS.mmm`. Hours do not wrap.
#[must_use]
pub fn stamp(ms: i64) -> String {
    let (h, rest) = (ms.div_euclid(3_600_000), ms.rem_euclid(3_600_000));
    let (m, rest) = (rest / 60_000, rest % 60_000);
    format!("{h:02}:{m:02}:{:02}.{:03}", rest / 1000, rest % 1000)
}

/// `vtt._dangerous(ch)`: a C1 control, a lone surrogate (never a Rust char) and the bidi embeddings, overrides and isolates.
fn dangerous(c: char) -> bool {
    let o = c as u32;
    (0x80..=0x9F).contains(&o) || (0x202A..=0x202E).contains(&o) || (0x2066..=0x2069).contains(&o)
}

fn spell(line: &str) -> String {
    line.chars().map(|c| if dangerous(c) { format!("\\x{:02x}", c as u32) } else { c.to_string() }).collect()
}

/// `vtt.cue_text(raw)`: a caption as one safe cue payload line, or `""` where nothing is left.
#[must_use]
pub fn cue_text(raw: &str) -> String {
    let safe = spell(&text::flat(raw, None, true).into_string());
    if safe.is_empty() {
        return String::new();
    }
    text::cut_text(&safe, CAPTION_LIMIT).replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

fn n_of(row: &Value) -> Option<i64> {
    match row.get("n") {
        Some(Value::Int(n)) if *n >= 0 => Some(*n),
        _ => None,
    }
}

fn label(row: &Value, index: usize, taken: &mut Vec<String>) -> String {
    let base: String = match row.get("id") {
        Some(Value::Str(raw)) => raw.chars().map(|c| if c.is_ascii_alphanumeric() || "_.:-".contains(c) { c } else { '_' }).take(ID_LIMIT).collect(),
        _ => String::new(),
    };
    let base = if base.trim_matches('_').is_empty() {
        match n_of(row) {
            Some(n) => format!("step-{n}"),
            None => format!("cue-{}", index + 1),
        }
    } else {
        base
    };
    let (mut label, mut k) = (base.clone(), 1);
    while taken.contains(&label) {
        k += 1;
        let suffix = format!("-{k}");
        let keep: String = base.chars().take(ID_LIMIT.saturating_sub(suffix.chars().count())).collect();
        label = format!("{keep}{suffix}");
    }
    taken.push(label.clone());
    label
}

/// `vtt.cues(timeline)`: `(cues, omitted)`; `omitted` is `[{id, reason}]` for each caption that could not be cued. Never invents a time.
#[must_use]
pub fn cues(timeline: &Value) -> (Vec<Cue>, Vec<Value>) {
    let Some(Value::List(steps)) = timeline.get("steps") else { return (vec![], vec![]) };
    let (mut found, mut omitted, mut taken): (Vec<((i64, i64, usize), Cue)>, Vec<Value>, Vec<String>) = (vec![], vec![], vec![]);
    let skip = |id: &str, why: &str| Value::dict(vec![("id".into(), Value::Str(id.to_string())), ("reason".into(), Value::Str(why.to_string()))]);
    for (index, row) in steps.iter().enumerate() {
        if !matches!(row, Value::Dict(_)) || matches!(row.get("caption"), None | Some(Value::Null)) {
            continue;
        }
        let id = label(row, index, &mut taken);
        let Some(cap @ Value::Dict(_)) = row.get("caption") else {
            omitted.push(skip(&id, "the caption is not {text, start, end}"));
            continue;
        };
        let shown = match cap.get("text") {
            Some(Value::Str(body)) => cue_text(body),
            _ => String::new(),
        };
        if shown.is_empty() {
            omitted.push(skip(&id, "the caption has no text"));
            continue;
        }
        let (start, end) = (cap.get("start").filter(|v| !matches!(v, Value::Null)), cap.get("end").filter(|v| !matches!(v, Value::Null)));
        let (Some(start), Some(end)) = (start, end) else {
            omitted.push(skip(&id, &format!("no {} time", if start.is_none() { "start" } else { "end" })));
            continue;
        };
        let (Some(s), Some(e)) = (ms(start), ms(end)) else {
            omitted.push(skip(&id, "a time that is not a finite number of seconds"));
            continue;
        };
        if e <= s {
            omitted.push(skip(&id, "the caption ends no later than it starts"));
            continue;
        }
        found.push(((s, n_of(row).unwrap_or(i64::MAX), index), Cue { id, start_ms: s, end_ms: e, text: shown }));
    }
    found.sort_by_key(|(k, _)| *k);
    (found.into_iter().map(|(_, c)| c).collect(), omitted)
}

fn note(omitted: &[Value]) -> String {
    if omitted.is_empty() {
        return SIGNATURE.to_string();
    }
    let named_of = |o: &Value| format!("{} ({})", o.get("id").and_then(Value::as_str).unwrap_or(""), o.get("reason").and_then(Value::as_str).unwrap_or(""));
    let mut named: Vec<String> = omitted.iter().take(NOTE_NAMES).map(named_of).collect();
    if omitted.len() > NOTE_NAMES {
        named.push(format!("and {} more", omitted.len() - NOTE_NAMES));
    }
    format!("{SIGNATURE}Left out, no time guessed: {}.\n", named.join("; "))
}

/// `vtt.webvtt(timeline)`: the WebVTT text for a timeline, or `""` where no caption could be cued (so nothing is written).
#[must_use]
pub fn webvtt(timeline: &Value) -> String {
    let (found, omitted) = cues(timeline);
    if found.is_empty() {
        return String::new();
    }
    let mut blocks = vec![note(&omitted)];
    for cue in &found {
        blocks.push(format!("{}\n{} --> {}\n{}\n", cue.id, stamp(cue.start_ms), stamp(cue.end_ms), cue.text));
    }
    blocks.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(n: i64, id: &str, text: &str, start: Value, end: Value) -> Value {
        Value::dict(vec![
            ("n".into(), Value::Int(n)),
            ("id".into(), Value::Str(id.into())),
            ("caption".into(), Value::dict(vec![("text".into(), Value::Str(text.into())), ("start".into(), start), ("end".into(), end)])),
        ])
    }

    fn timeline(rows: Vec<Value>) -> Value {
        Value::dict(vec![("steps".into(), Value::List(rows))])
    }

    #[test]
    fn a_caption_with_a_span_is_one_cue_and_the_markup_is_escaped() {
        let t = timeline(vec![row(1, "step-1", "a <b> & c", Value::Float(1.5), Value::Float(62.0))]);
        let want = format!("{SIGNATURE}\nstep-1\n00:00:01.500 --> 00:01:02.000\na &lt;b&gt; &amp; c\n");
        assert_eq!(webvtt(&t), want);
    }

    #[test]
    fn what_cannot_be_cued_is_named_and_never_guessed() {
        let t = timeline(vec![
            row(1, "a", "x", Value::Null, Value::Float(2.0)),
            row(2, "b", "x", Value::Float(2.0), Value::Float(2.0)),
            row(3, "c", "", Value::Float(1.0), Value::Float(2.0)),
            row(4, "d", "ok", Value::Float(1.0), Value::Float(2.0)),
        ]);
        let (found, omitted) = cues(&t);
        assert_eq!(found.len(), 1);
        let reasons: Vec<&str> = omitted.iter().filter_map(|o| o.get("reason").and_then(Value::as_str)).collect();
        assert_eq!(reasons, ["no start time", "the caption ends no later than it starts", "the caption has no text"]);
        assert!(webvtt(&t).contains("Left out, no time guessed: a (no start time); b (the caption ends no later than it starts); c (the caption has no text)."));
    }

    #[test]
    fn two_steps_with_one_id_get_a_suffix_and_a_long_text_is_cut_with_the_cut_said() {
        let long = "x".repeat(600);
        let t = timeline(vec![row(1, "s", &long, Value::Float(0.0), Value::Float(1.0)), row(2, "s", "y", Value::Float(1.0), Value::Float(2.0))]);
        let (found, _) = cues(&t);
        assert_eq!(found[1].id, "s-2");
        assert!(found[0].text.ends_with("...(+100 chars)"));
    }

    #[test]
    fn a_stamp_does_not_wrap_its_hours() {
        assert_eq!(stamp(360_000_000), "100:00:00.000");
    }
}
