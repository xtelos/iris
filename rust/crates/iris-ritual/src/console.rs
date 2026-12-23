//! The console arm's evidence (`iris/ritual_console.py`), P8-28: what the page threw and logged as an error, with whose code it was.
//!
//! COLLECTION IS AT THE CDP EVENT LEVEL (`Runtime.exceptionThrown`, `Runtime.consoleAPICalled`), never in page memory: `window` is per
//! DOCUMENT, so a page-memory collector re-initialises empty on every navigation. The window is the whole run, from the mark [`arm`] takes
//! to the read, which is the Python's `clear_events` and its next read.
//!
//! A DROPPED BUFFER IS NOT A CONSOLE ERROR. A run whose log overflowed cannot say its console was clean, and it says so through the arm
//! that owns the fact (`unverified:network`, `Read::missed`), never as a synthetic entry in this list: this list carries what the PAGE threw
//! and nothing iris wrote about itself.

use iris_cdp::log::EventData;
use iris_cdp::{codec, Browser, CdpError, Cursor, Deadline, Page};
use iris_verdict::numeric;
use iris_verdict::{pystr, text, userinfo, withhold, Value};
use std::time::Duration;

use crate::consts;
use crate::netwatch::origin_of;

/// One console event, structured: `{kind, text, url, third_party}`.
#[derive(Clone, Debug, PartialEq)]
pub struct Event {
    /// `exception` or `console.error`.
    pub kind: &'static str,
    /// The rendered message, escaped and WHOLE (a later scrub matches it whole; the cut is the sink's).
    pub text: String,
    /// The source url, escaped; `None` when the event carried none.
    pub url: Option<String>,
    /// `Some(true)` another host's code, `Some(false)` the page's own, `None` iris cannot tell.
    pub third_party: Option<bool>,
}

/// `arm_console`: turn the Runtime domain on and take the mark this run's evidence is read from (the slate is the log's end now).
///
/// # Errors
/// `Runtime.enable` failed.
pub fn arm(b: &Browser, page: &Page) -> Result<Cursor, CdpError> {
    b.call(Some(&page.session), "Runtime.enable", codec::dict(vec![]), Deadline::after(Duration::from_secs(15)))?;
    // `arm_console`'s `clear_events()`: the evidence buffer starts here, keeps the FIRST events and counts what the cap turned away
    b.evidence_arm();
    // `arm_console` clears the dialog log too (P7-20): the same kind of evidence with the same boundary
    b.clear_dialogs();
    Ok(b.cursor())
}

/// `str(x)` of a JSON-shaped value, as Python prints it.
fn py_str(v: &Value) -> String {
    match v {
        Value::Str(s) => s.clone(),
        Value::Float(f) => pystr::float_repr(*f),
        Value::Int(n) => n.to_string(),
        Value::BigInt(d) => d.clone(),
        other => numeric::py_repr(other).unwrap_or_default(),
    }
}

/// `_event_source_url`: WHERE the code that produced this event came from, or `None`. The only place the origin exists: for a cross-origin
/// throw the `exception` object is `null`, so the url is the whole of the evidence about whose code threw.
fn source_url(method: &str, params: &Value) -> Option<String> {
    let nonblank = |v: Option<&Value>| v.and_then(Value::as_str).filter(|s| !s.trim().is_empty()).map(str::to_string);
    let stack = if method == "Runtime.exceptionThrown" {
        let details = params.get("exceptionDetails");
        if let Some(u) = nonblank(details.and_then(|d| d.get("url"))) {
            return Some(u);
        }
        details.and_then(|d| d.get("stackTrace"))
    } else {
        params.get("stackTrace")
    };
    if let Some(Value::List(frames)) = stack.and_then(|s| s.get("callFrames")) {
        for f in frames {
            if let Some(u) = nonblank(f.get("url")) {
                return Some(u);
            }
        }
    }
    None
}

/// `third_party_source`: did this come from a host other than the target's? HOST granularity, the granularity `netwatch.in_scope` uses.
#[must_use]
pub fn third_party_source(target_url: Option<&str>, source: Option<&str>) -> Option<bool> {
    let target_host = origin_of(target_url?).1?;
    let source_host = origin_of(source?).1?;
    Some(target_host != source_host)
}

fn printable(s: &str) -> String {
    text::printable(s, None).into_string()
}

/// `collect_console_events` over the events since the mark.
#[must_use]
pub fn collect_events(events: &[&EventData], target_url: Option<&str>) -> Vec<Event> {
    let mut out = Vec::new();
    for e in events {
        let params = &e.params;
        let (rendered, kind) = if e.method == "Runtime.exceptionThrown" {
            let details = params.get("exceptionDetails");
            let text_ = details.and_then(|d| d.get("text")).and_then(Value::as_str).filter(|s| !s.is_empty()).unwrap_or("exception");
            let exc = details.and_then(|d| d.get("exception"));
            let desc = exc.and_then(|x| x.get("description")).and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string).or_else(|| {
                exc.and_then(|x| x.get("value")).filter(|v| crate::ax::truthy(Some(v))).map(py_str)
            });
            (printable(&format!("exception: {}", desc.as_deref().unwrap_or(text_))), "exception")
        } else if e.method == "Runtime.consoleAPICalled" && params.get("type").and_then(Value::as_str) == Some("error") {
            let parts: Vec<String> = match params.get("args") {
                Some(Value::List(args)) => args.iter().map(|a| py_str(a.get("value").or_else(|| a.get("description")).unwrap_or(&Value::Str(String::new())))).collect(),
                _ => Vec::new(),
            };
            (printable(&format!("console.error: {}", if parts.is_empty() { "(no message)".to_string() } else { parts.join(" ") })), "console.error")
        } else {
            continue;
        };
        let source = source_url(&e.method, params);
        let third_party = third_party_source(target_url, source.as_deref());
        out.push(Event { kind, text: rendered, url: source.as_deref().map(printable), third_party });
    }
    out
}

/// `render_console`: the `console_errors` strings, one per event, each ending in its origin when the event named one.
#[must_use]
pub fn render(events: &[Event]) -> Vec<String> {
    events
        .iter()
        .map(|e| match (&e.url, e.third_party) {
            (None, _) => e.text.clone(),
            (Some(u), _) if u.is_empty() => e.text.clone(),
            (Some(u), Some(true)) => format!("{} [third-party source: {u}]", e.text),
            // `false` and `None` share this rendering on purpose: the structured field is where the difference is exact
            (Some(u), _) => format!("{} [source: {u}]", e.text),
        })
        .collect()
}

/// `bound_console`: a `console_errors` string cut for printing: the text at `CONSOLE_LIMIT`, the origin at `URL_LIMIT`.
#[must_use]
pub fn bound(line: &str) -> String {
    let tails = [" [third-party source: ", " [source: "];
    let at = tails.iter().filter_map(|m| line.rfind(m).map(|i| (i, *m))).max_by_key(|(i, _)| *i);
    if let Some((i, m)) = at {
        if i > 0 && line.ends_with(']') {
            let head = &line[..i];
            let tail = &line[i + m.len()..line.len() - 1];
            // masked, THEN cut: a url shortened first can lose the `@` that says what is left is a password
            return format!("{}{m}{}]", text::cut_text(&userinfo::mask_text(head), consts::CONSOLE_LIMIT as usize), text::cut_text(&userinfo::mask_address(tail), consts::URL_LIMIT as usize));
        }
    }
    text::cut_text(&userinfo::mask_text(line), consts::CONSOLE_LIMIT as usize)
}

/// A rendered console line with the typed values taken out of what the PAGE wrote (its message and its source, leading runs included). iris's own framing (`console.error: `,
/// `exception: `, ` [source: `) is not read for runs, so a password that begins `cons` leaves it standing.
#[must_use]
pub fn scrub_line(line: &str, secrets: &[&str]) -> String {
    if secrets.is_empty() {
        return line.to_string();
    }
    let line = withhold::scrub(line, secrets, false, withhold::SHORT_PASSWORD);
    let head = ["console.error: ", "exception: "].into_iter().find(|h| line.starts_with(h)).unwrap_or("");
    let rest = &line[head.len()..];
    let source = [" [third-party source: ", " [source: "].into_iter().filter_map(|m| rest.rfind(m).map(|i| (i, m))).max_by_key(|(i, _)| *i).filter(|_| rest.ends_with(']'));
    match source {
        // the space before the marker is read with the message: a typed run that ends in a space takes it, as it does in the frozen Python's answer
        Some((i, mark)) => format!("{head}{}{}{}]", withhold::scrub_page(&rest[..=i], secrets), &mark[1..], withhold::scrub_page(&rest[i + mark.len()..rest.len() - 1], secrets)),
        None => format!("{head}{}", withhold::scrub_page(rest, secrets)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(method: &str, params: Value) -> EventData {
        EventData { method: method.to_string(), session: None, params }
    }
    fn s(x: &str) -> Value {
        Value::Str(x.to_string())
    }

    #[test]
    fn a_typed_value_leaves_the_pages_words_and_iris_framing_stands() {
        let line = "console.error: typed consol and cons, passed [source: http://h/consol.js]";
        assert_eq!(scrub_line(line, &["console1"]), "console.error: typed [redacted] and [redacted], passed [source: http://h/[redacted].js]");
        assert_eq!(scrub_line("exception: Error: exce", &["exception9"]), "exception: Error: [redacted]");
        // a typed run that ends in a space takes the separator with it (the recorded answer of the frozen Python)
        assert_eq!(scrub_line("console.error: bad abcd [source: u]", &["abcd  ef"]), "console.error: bad [redacted][source: u]");
        // nothing typed, nothing moves; a value under four characters is only ever a whole word
        assert_eq!(scrub_line(line, &[]), line);
        assert_eq!(scrub_line("console.error: abc abcd ab", &["abc"]), "console.error: [redacted] abcd ab");
    }

    #[test]
    fn an_exception_is_rendered_with_its_description_and_whose_code_threw() {
        let e = ev(
            "Runtime.exceptionThrown",
            codec::dict(vec![("exceptionDetails", codec::dict(vec![("text", s("Uncaught")), ("url", s("http://cdn.example/x.js")), ("exception", codec::dict(vec![("description", s("Error: BOOM\n at x"))]))]))]),
        );
        let got = collect_events(&[&e], Some("http://127.0.0.1:1/"));
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].third_party, Some(true));
        assert_eq!(render(&got), vec!["exception: Error: BOOM\\n at x [third-party source: http://cdn.example/x.js]".to_string()]);
    }

    #[test]
    fn a_cross_origin_throw_has_no_exception_object_and_the_text_stands_in() {
        let e = ev("Runtime.exceptionThrown", codec::dict(vec![("exceptionDetails", codec::dict(vec![("text", s("Script error."))]))]));
        assert_eq!(render(&collect_events(&[&e], None)), vec!["exception: Script error.".to_string()]);
        let none = ev("Runtime.exceptionThrown", codec::dict(vec![]));
        assert_eq!(render(&collect_events(&[&none], None)), vec!["exception: exception".to_string()]);
    }

    #[test]
    fn console_error_arguments_print_as_python_prints_them_and_other_types_are_not_errors() {
        let args = Value::List(vec![codec::dict(vec![("value", s("failed:"))]), codec::dict(vec![("value", Value::Int(500))]), codec::dict(vec![("value", Value::Bool(true))]), codec::dict(vec![("description", s("Error: x"))]), codec::dict(vec![("value", Value::Null)])]);
        let e = ev("Runtime.consoleAPICalled", codec::dict(vec![("type", s("error")), ("args", args)]));
        let log = ev("Runtime.consoleAPICalled", codec::dict(vec![("type", s("log")), ("args", Value::List(vec![]))]));
        let out = render(&collect_events(&[&e, &log], None));
        assert_eq!(out, vec!["console.error: failed: 500 True Error: x None".to_string()]);
        let empty = ev("Runtime.consoleAPICalled", codec::dict(vec![("type", s("error")), ("args", Value::List(vec![]))]));
        assert_eq!(render(&collect_events(&[&empty], None)), vec!["console.error: (no message)".to_string()]);
    }

    #[test]
    fn a_stack_frame_is_the_fallback_source_and_a_missing_target_leaves_third_party_unknown() {
        let stack = codec::dict(vec![("callFrames", Value::List(vec![codec::dict(vec![("url", s("  ")), ("lineNumber", Value::Int(1))]), codec::dict(vec![("url", s("http://127.0.0.1:1/app.js"))])]))]);
        let e = ev("Runtime.consoleAPICalled", codec::dict(vec![("type", s("error")), ("args", Value::List(vec![codec::dict(vec![("value", s("x"))])])), ("stackTrace", stack)]));
        let got = collect_events(&[&e], None);
        assert_eq!(got[0].url.as_deref(), Some("http://127.0.0.1:1/app.js"));
        assert_eq!(got[0].third_party, None);
        assert_eq!(collect_events(&[&e], Some("http://127.0.0.1:1/"))[0].third_party, Some(false));
    }

    #[test]
    fn bounding_cuts_the_text_and_the_origin_separately() {
        let long = "x".repeat(700);
        let line = format!("console.error: {long} [source: http://h/{}]", "y".repeat(400));
        let cut = bound(&line);
        assert!(cut.contains(" [source: http://h/"), "the origin suffix survives a long message");
        assert!(cut.ends_with(']'));
        assert!(cut.chars().count() < line.chars().count());
        assert_eq!(bound("short"), "short");
    }
}
