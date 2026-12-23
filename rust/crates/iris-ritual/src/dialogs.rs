//! The `unverified:dialog` arm (P8-30; the dialog is answered from the event path, T-09): what a JavaScript dialog the page raised does to a verdict, ported from
//! `ritual_attribution.dialog_demotes` / `dialog_reason` / `_dialog_clause` and `ritual_console._dialogs_of`.
//!
//! iris never accepts an `alert`, `confirm` or `prompt` on a page's behalf: it answers (dismisses) so the page is not frozen, and then what it reads
//! of the page is the page AFTER that answer, and the dialog's own text is not in the picture. So a run that answered one is never a pass. The
//! one exception is a `beforeunload` raised by iris's OWN navigation (the bounce, a sign-in hop): iris asked the page to leave and accepting is what
//! lets it, so it is logged and does not demote.

use iris_cdp::DialogRecord;
use iris_verdict::pystr;
use iris_verdict::text;
use iris_verdict::Value;

/// How many dialogs the `unverified:dialog` sentence names before it counts the rest.
const NAMED_IN_REASON: usize = 2;
/// How much of a dialog's message the sentence quotes (the log already bounds it).
const TEXT_LIMIT: usize = 120;

/// Does this logged dialog make the judge read `unverified:dialog`? An `alert`, `confirm` or `prompt` always does; a `beforeunload` iris's own
/// navigation raised does not, one the PAGE raised on a navigation iris did not start does; a kind iris does not know demotes (the conservative
/// answer).
#[must_use]
pub fn demotes(entry: &DialogRecord) -> bool {
    if entry.kind == "beforeunload" { !entry.own_navigation } else { true }
}

fn answer_word(entry: &DialogRecord) -> &'static str {
    // the log's own `answer` strings: `dismissed` / `accepted`; a held dialog has none, which the sentence words as `answered`
    match entry.answered {
        Some(false) => "dismissed",
        Some(true) => "accepted",
        None => "",
    }
}

fn clause(entry: &DialogRecord) -> String {
    let kind = entry.kind.as_str();
    let said = text::printable(&entry.message, Some(TEXT_LIMIT));
    let answer = match (kind, answer_word(entry)) {
        ("confirm", "dismissed") => "iris dismissed it (answered false)",
        ("prompt", "dismissed") => "iris dismissed it (answered null)",
        (_, "dismissed") => "iris dismissed it",
        (_, "accepted") => "iris accepted it",
        _ => "iris answered it",
    };
    if kind == "beforeunload" {
        return format!("the page raised a beforeunload dialog ({}) on a navigation iris did not start, and {answer}, so the page left", pystr::str_repr(said.as_str()));
    }
    let shown = text::printable(kind, Some(20));
    format!("the page opened {}({}) and {answer}", if shown.as_str().is_empty() { "a dialog" } else { shown.as_str() }, pystr::str_repr(said.as_str()))
}

/// The `unverified:dialog` sentence: what the page asked, what iris answered, and why it matters. `entries` are the demoting ones.
#[must_use]
pub fn reason(entries: &[&DialogRecord]) -> String {
    let named: Vec<String> = entries.iter().take(NAMED_IN_REASON).map(|e| clause(e)).collect();
    let more = entries.len().saturating_sub(named.len());
    format!(
        "{}{}; what iris read of the page is the page AFTER that answer, and the dialog's own text is not in the picture, so this is not a pass (iris never accepts an alert, confirm or prompt on a page's behalf)",
        named.join("; "),
        if more > 0 { format!(" (and {more} more dialog(s))") } else { String::new() }
    )
}

/// The `dialogs` key of a result: each dialog as the Python's log entry reads (`type`, `message`, `url`, `at`, `answer`, `own_navigation`).
#[must_use]
pub fn value(entries: &[DialogRecord]) -> Value {
    Value::List(
        entries
            .iter()
            .map(|e| {
                let answer = match answer_word(e) {
                    "" => Value::Null,
                    w => Value::Str(w.to_string()),
                };
                Value::Dict(vec![
                    ("type".into(), Value::Str(text::printable(&e.kind, Some(20)).into_string())),
                    ("message".into(), Value::Str(e.message.clone())),
                    ("url".into(), Value::Str(e.url.clone())),
                    // `round(time.time(), 3)`: the nearest double to the decimal, which a correctly rounded quotient of whole milliseconds is
                    ("at".into(), Value::Float(e.at_ms as f64 / 1000.0)),
                    ("answer".into(), answer),
                    ("own_navigation".into(), Value::Bool(e.own_navigation)),
                ])
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(kind: &str, message: &str, answered: Option<bool>, own: bool) -> DialogRecord {
        DialogRecord { seq: 1, kind: kind.to_string(), message: message.to_string(), url: "http://h/".to_string(), answered, own_navigation: own, at_ms: 1_794_914_723_351 }
    }

    #[test]
    fn only_a_beforeunload_iris_started_is_let_through() {
        assert!(demotes(&rec("alert", "x", Some(false), true)));
        assert!(demotes(&rec("confirm", "x", Some(false), false)));
        assert!(demotes(&rec("prompt", "x", Some(false), true)));
        assert!(!demotes(&rec("beforeunload", "", Some(true), true)));
        assert!(demotes(&rec("beforeunload", "", Some(false), false)));
        assert!(demotes(&rec("something-new", "x", None, true)), "a kind iris does not know demotes");
    }

    #[test]
    fn the_sentences_are_the_pythons() {
        let c = rec("confirm", "Enter the site?", Some(false), true);
        assert_eq!(
            reason(&[&c]),
            "the page opened confirm('Enter the site?') and iris dismissed it (answered false); what iris read of the page is the page AFTER that answer, and the dialog's own text is not in the picture, so this is not a pass (iris never accepts an alert, confirm or prompt on a page's behalf)"
        );
        let a = rec("alert", "hello", Some(false), true);
        assert!(reason(&[&a]).starts_with("the page opened alert('hello') and iris dismissed it; what"));
        let b = rec("beforeunload", "", Some(false), false);
        assert!(reason(&[&b]).starts_with("the page raised a beforeunload dialog ('') on a navigation iris did not start, and iris dismissed it, so the page left; what"));
        let three = [rec("alert", "1", Some(false), true), rec("alert", "2", Some(false), true), rec("alert", "3", Some(false), true)];
        let refs: Vec<&DialogRecord> = three.iter().collect();
        assert!(reason(&refs).contains("alert('2') and iris dismissed it (and 1 more dialog(s)); what"));
    }

    #[test]
    fn a_message_with_a_newline_cannot_forge_a_line() {
        let a = rec("alert", "a\nb", Some(false), true);
        assert!(reason(&[&a]).starts_with("the page opened alert('a\\\\nb')"), "{}", reason(&[&a]));
    }
}
