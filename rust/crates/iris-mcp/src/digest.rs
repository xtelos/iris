//! `digest.guard`: the output budget guard ("never silently slice"), applied to every tool payload before it becomes the text of a result.
//!
//! A payload whose `json.dumps` is within the cap (`IRIS_MCP_MAX_CHARS`, 40000 by default) is returned as it is. Past it the answer is a summary that SAYS it
//! was cut: `truncated`, the sizes, a preview, and the fields an MCP consumer decides on kept at the top level (`verdict`, `state`, `reason`, `url`, the batch
//! counters, the rows of a step batch in short form and `arm`), so a refusal never survives only as text inside a preview string.

use iris_ritual::graduation::sha256_hex;
use iris_verdict::{text, Value};

use crate::wire;

pub const ENV: &str = "IRIS_MCP_MAX_CHARS";
pub const DEFAULT_MAX: usize = 40000;
const CARRIED: [&str; 4] = ["verdict", "state", "reason", "url"];
const CARRIED_BATCH: [&str; 6] = ["stopped_at", "steps_total", "steps_run", "session_verdict", "session_worst_step", "session_steps"];
const CARRIED_ROW: [&str; 4] = ["n", "state", "verb", "arm"];
const ROWS_MAX: usize = 50;
const REASON_MAX: usize = 2000;
const URL_MAX: usize = 2000;
const URL_HEAD_MAX: usize = 200;

fn chars_prefix(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// `_bounded_url`: the escaped url, and whether it was cut.
fn bounded_url(raw: &str) -> (String, bool) {
    let esc = text::printable(raw, None).into_string();
    let chars: Vec<char> = esc.chars().collect();
    if chars.len() <= URL_MAX {
        return (esc, false);
    }
    let find = |needle: &str| esc.find(needle).map(|b| esc[..b].chars().count());
    let cut = if let Some(at) = find("://") {
        let start = at + 3;
        (start..chars.len()).find(|&i| matches!(chars[i], '/' | '?' | '#')).unwrap_or(chars.len())
    } else {
        find(":").map_or(0, |i| i + 1)
    };
    let head: String = chars[..cut.min(URL_HEAD_MAX)].iter().collect();
    let digest12 = &sha256_hex(raw.as_bytes())[..12];
    (format!("{head}...(+{} chars, sha256 {digest12})", chars.len() - head.chars().count()), true)
}

fn short(v: Option<&Value>) -> Value {
    match v {
        Some(Value::Str(s)) => Value::Str(chars_prefix(s, 80)),
        Some(x @ (Value::Int(_) | Value::BigInt(_) | Value::Float(_) | Value::Bool(_) | Value::Null)) => x.clone(),
        _ => Value::Null,
    }
}

/// The cap this process applies: `IRIS_MCP_MAX_CHARS` as `int()` reads it, else the default. A value that is not an integer is the default here and
/// a raised `ValueError` in the Python (a tool error naming `int()`): the cap is the human's own environment, and a bad one is not a caller's input.
#[must_use]
pub fn cap_chars() -> usize {
    std::env::var(ENV).ok().and_then(|v| v.trim().parse::<i64>().ok()).map_or(DEFAULT_MAX, |n| usize::try_from(n.max(0)).unwrap_or(DEFAULT_MAX))
}

/// `digest.guard(obj, max_chars)`.
#[must_use]
pub fn guard(obj: Value, max_chars: usize) -> Value {
    let blob = wire::dumps(&obj);
    let total = blob.chars().count();
    if total <= max_chars {
        return obj;
    }
    let mut out: Vec<(String, Value)> = vec![
        ("truncated".to_string(), Value::Bool(true)),
        ("total_chars".to_string(), Value::Int(i64::try_from(total).unwrap_or(i64::MAX))),
        ("max_chars".to_string(), Value::Int(i64::try_from(max_chars).unwrap_or(i64::MAX))),
        ("next_steps".to_string(), Value::Str("Re-run the equivalent `iris` CLI command for the full result.".to_string())),
        ("preview".to_string(), Value::Str(chars_prefix(&blob, max_chars))),
    ];
    let mut put = |k: &str, v: Value| match out.iter_mut().find(|(key, _)| key == k) {
        Some(slot) => slot.1 = v,
        None => out.push((k.to_string(), v)),
    };
    if let Value::Dict(_) = &obj {
        for key in CARRIED {
            let Some(Value::Str(value)) = obj.get(key) else { continue };
            let mut value = value.clone();
            if key == "reason" && value.chars().count() > REASON_MAX {
                put("reason_truncated", Value::Bool(true));
                value = chars_prefix(&value, REASON_MAX);
            }
            if key == "url" {
                let (bounded, cut) = bounded_url(&value);
                if cut {
                    put("url_truncated", Value::Bool(true));
                }
                value = bounded;
            }
            put(key, Value::Str(value));
        }
        for key in CARRIED_BATCH {
            match obj.get(key) {
                Some(v @ (Value::Null | Value::Int(_) | Value::BigInt(_))) => put(key, v.clone()),
                Some(Value::Str(s)) if s.chars().count() <= 80 => put(key, Value::Str(s.clone())),
                _ => {}
            }
        }
        if let Some(Value::List(steps)) = obj.get("steps") {
            if !steps.is_empty() && steps.iter().all(|r| matches!(r, Value::Dict(_))) {
                let rows = steps
                    .iter()
                    .take(ROWS_MAX)
                    .map(|r| Value::dict(CARRIED_ROW.iter().filter(|k| r.get(k).is_some()).map(|k| ((*k).to_string(), short(r.get(k)))).collect()))
                    .collect();
                put("steps", Value::List(rows));
                if steps.len() > ROWS_MAX {
                    put("steps_listed", Value::Int(i64::try_from(ROWS_MAX).unwrap_or(50)));
                }
            }
        }
        match obj.get("arm") {
            Some(Value::Null) => put("arm", Value::Null),
            Some(Value::Str(s)) if s.chars().count() <= 80 => put("arm", Value::Str(s.clone())),
            _ => {}
        }
    }
    Value::dict(out)
}

/// The most an `iris_record` answer spends on its `timeline` (`digest.TIMELINE_BUDGET`, P7-34 review): a 20 to 30 step take's timeline alone is over the guard's cap, which would drop `out`, `sidecar` and
/// the ledger into a preview string.
pub const TIMELINE_BUDGET: usize = 12000;

/// `digest.carry_timeline(result, budget, cap)`: `result` with its `timeline` kept whole when it fits, else a summary that says it was cut (`truncated: true`, how many steps, the size, where the full
/// one is). The timeline stays when it is within `budget` AND the whole answer is within `cap`, so a short take loses nothing. `in_sidecar` is null for a take that wrote no sidecar (`--out ""`), whose
/// full timeline was then not kept anywhere. The CLI's result and the sidecar are never touched; this is a copy.
#[must_use]
pub fn carry_timeline(result: Value, budget: usize, cap: usize) -> Value {
    let Some(timeline @ Value::Dict(_)) = result.get("timeline") else { return result };
    let blob = wire::dumps(timeline).chars().count();
    if blob <= budget && wire::dumps(&result).chars().count() <= cap {
        return result;
    }
    let sidecar = match result.get("sidecar") {
        Some(Value::Str(path)) if !path.is_empty() => Some(path.clone()),
        _ => None,
    };
    let note = if sidecar.is_some() {
        "the full timeline is under the `timeline` key of the sidecar at `in_sidecar`, and in the result of the equivalent `iris record --json` command"
    } else {
        "this take wrote no sidecar, so the full timeline was not kept; re-record with an `out`, or run the equivalent `iris record --json` command, to get it"
    };
    let steps = match timeline.get("steps") {
        Some(Value::List(l)) => Value::Int(i64::try_from(l.len()).unwrap_or(i64::MAX)),
        _ => Value::Null,
    };
    let summary = Value::dict(vec![
        ("version".to_string(), timeline.get("version").cloned().unwrap_or(Value::Null)),
        ("steps".to_string(), steps),
        ("truncated".to_string(), Value::Bool(true)),
        ("chars".to_string(), Value::Int(i64::try_from(blob).unwrap_or(i64::MAX))),
        ("in_sidecar".to_string(), sidecar.map_or(Value::Null, Value::Str)),
        ("note".to_string(), Value::Str(note.to_string())),
    ]);
    let mut out = result;
    out.insert("timeline", summary);
    out
}

/// The text of a tool result (`_ok`): `json.dumps(digest.guard(arms.stamp(payload)), indent=2)`.
#[must_use]
pub fn result_text(mut payload: Value, max_chars: usize) -> String {
    iris_verdict::arms::stamp(&mut payload);
    iris_state::json::dumps_indent2(&guard(payload, max_chars))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(pairs: Vec<(&str, Value)>) -> Value {
        Value::dict(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
    }

    fn timeline(steps: usize) -> Value {
        let rows = (0..steps).map(|n| d(vec![("n", Value::Int(i64::try_from(n).unwrap())), ("note", Value::Str("x".repeat(50)))])).collect();
        d(vec![("version", Value::Int(1)), ("steps", Value::List(rows))])
    }

    #[test]
    fn a_timeline_inside_its_budget_and_the_cap_is_carried_whole() {
        let v = d(vec![("state", Value::Str("recorded".to_string())), ("timeline", timeline(2)), ("sidecar", Value::Str("/x/f.mp4.json".to_string()))]);
        assert_eq!(carry_timeline(v.clone(), TIMELINE_BUDGET, 40000), v);
        // an answer with no timeline, or a timeline that is not an object, is returned as it is
        let none = d(vec![("state", Value::Str("refused:x".to_string()))]);
        assert_eq!(carry_timeline(none.clone(), TIMELINE_BUDGET, 40000), none);
        let odd = d(vec![("timeline", Value::Str("t".to_string()))]);
        assert_eq!(carry_timeline(odd.clone(), TIMELINE_BUDGET, 40000), odd);
    }

    #[test]
    fn a_long_timeline_is_a_summary_that_says_it_was_cut_and_names_where_the_whole_is() {
        let v = d(vec![("state", Value::Str("recorded".to_string())), ("timeline", timeline(300)), ("sidecar", Value::Str("/x/f.mp4.json".to_string())), ("out", Value::Str("/x/f.mp4".to_string()))]);
        let cut = carry_timeline(v.clone(), TIMELINE_BUDGET, 40000);
        let t = cut.get("timeline").expect("timeline");
        assert_eq!((t.get("truncated"), t.get("steps"), t.get("in_sidecar").and_then(Value::as_str)), (Some(&Value::Bool(true)), Some(&Value::Int(300)), Some("/x/f.mp4.json")));
        assert!(matches!(t.get("chars"), Some(Value::Int(n)) if *n > 12000), "{t:?}");
        // the rest of the answer survives, in its place
        assert_eq!(cut.get("out"), v.get("out"));
        // a take that wrote no sidecar has none to point at
        let bare = d(vec![("timeline", timeline(300)), ("sidecar", Value::Null)]);
        let t = carry_timeline(bare, TIMELINE_BUDGET, 40000);
        assert_eq!(t.get("timeline").and_then(|t| t.get("in_sidecar")), Some(&Value::Null));
        // a small timeline in an answer over the cap is cut too (the cap is the whole answer's)
        let over = d(vec![("timeline", timeline(2)), ("reason", Value::Str("y".repeat(500)))]);
        assert_eq!(carry_timeline(over, TIMELINE_BUDGET, 400).get("timeline").and_then(|t| t.get("truncated")), Some(&Value::Bool(true)));
    }

    /// The frozen `digest.carry_timeline`, over the same answers, byte for byte (`json.dumps` of what it returns against [`wire::dumps`] of ours).
    #[test]
    fn carry_timeline_is_the_frozen_pythons_over_every_shape_it_decides() {
        let cases: Vec<(Value, usize)> = vec![
            (d(vec![("state", Value::Str("recorded".to_string())), ("timeline", timeline(2)), ("sidecar", Value::Str("/x/f.mp4.json".to_string()))]), 40000),
            (d(vec![("state", Value::Str("recorded".to_string())), ("timeline", timeline(300)), ("sidecar", Value::Str("/x/f.mp4.json".to_string())), ("out", Value::Str("/x/f.mp4".to_string()))]), 40000),
            (d(vec![("timeline", timeline(300)), ("sidecar", Value::Null)]), 40000),
            (d(vec![("timeline", timeline(300)), ("sidecar", Value::Str(String::new()))]), 40000),
            (d(vec![("timeline", timeline(2)), ("reason", Value::Str("y".repeat(500)))]), 400),
            (d(vec![("timeline", d(vec![("version", Value::Int(1))]))]), 10),
            (d(vec![("timeline", Value::Str("t".to_string()))]), 10),
            (d(vec![("state", Value::Str("refused:screenplay".to_string()))]), 10),
        ];
        // what the frozen `digest.carry_timeline` returned for each case, as `json.dumps` text: RECORDED from the frozen tree at the cutover (`tests/data/frozen/carry_timeline.json`); no Python runs here
        let recorded = match crate::wire::parse_line(include_bytes!("../tests/data/frozen/carry_timeline.json")) {
            Ok(doc) => doc,
            Err(e) => panic!("the recording parses: {e:?}"),
        };
        let Some(Value::List(outputs)) = recorded.get("outputs") else { panic!("the recording has no outputs") };
        assert_eq!(outputs.len(), cases.len(), "one recorded answer per case");
        for ((answer, cap), want) in cases.into_iter().zip(outputs) {
            let blob = wire::dumps(&answer);
            assert_eq!(wire::dumps(&carry_timeline(answer, TIMELINE_BUDGET, cap)), want.as_str().expect("recorded text"), "cap {cap}, answer {blob:.120}");
        }
    }

    #[test]
    fn a_small_payload_is_returned_as_it_is() {
        let v = d(vec![("state", Value::Str("ok".to_string()))]);
        assert_eq!(guard(v.clone(), 1000), v);
    }

    #[test]
    fn a_big_one_keeps_what_a_caller_decides_on_and_says_it_was_cut() {
        let v = d(vec![
            ("verdict", Value::Str("unverified".to_string())),
            ("reason", Value::Str("x".repeat(3000))),
            ("url", Value::Str(format!("https://host.example/{}", "p".repeat(4000)))),
            ("stopped_at", Value::Null),
            ("steps", Value::List(vec![d(vec![("n", Value::Int(1)), ("state", Value::Str("done".to_string())), ("detail", Value::Str("big".repeat(100)))])])),
            ("arm", Value::Null),
        ]);
        let g = guard(v, 500);
        assert_eq!(g.get("truncated"), Some(&Value::Bool(true)));
        assert_eq!(g.get("verdict").and_then(Value::as_str), Some("unverified"));
        assert_eq!(g.get("reason_truncated"), Some(&Value::Bool(true)));
        assert_eq!(g.get("url_truncated"), Some(&Value::Bool(true)));
        assert_eq!(g.get("stopped_at"), Some(&Value::Null));
        assert_eq!(g.get("arm"), Some(&Value::Null), "a null arm (a pass) is an answer and not an absence");
        let row = match g.get("steps") {
            Some(Value::List(l)) => l[0].clone(),
            other => panic!("{other:?}"),
        };
        assert!(row.get("detail").is_none() && row.get("n") == Some(&Value::Int(1)));
        let url = g.get("url").and_then(Value::as_str).unwrap();
        assert!(url.starts_with("https://host.example...(+") && url.contains("sha256"), "{url}");
        assert!(g.get("preview").and_then(Value::as_str).unwrap().chars().count() == 500);
    }
}
