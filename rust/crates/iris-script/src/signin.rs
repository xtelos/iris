//! The credential-handling half of `iris/signin.py` that needs no browser (P8-39, SPEC I-5): the placeholder substitution, the checks that can prove a
//! login, and the scrubs that take a credential out of every string iris writes about a sign-in.
//!
//! **THE SHIELD STOPS THE PIXELS AND NOTHING STOPPED THE STRING.** A step typing into a password field no longer puts the typed value in a reason at all
//! (`act` withholds the detail before it is formatted), and these functions remove every FORM of the password (`withhold::forms`: repr, JSON, URL, HTML, each
//! written twice) from the text a page built from it: a dialog message, an error, a URL. A password reaches a function here only as a [`Secret`]
//! or as the `&str` its [`Secret::expose`] gives for the one call that scrubs with it.

use iris_verdict::withhold::{self, REDACTED, SHORT_PASSWORD};
use iris_verdict::Value;

use crate::credentials::Secret;

/// What a recorded flow writes where the value goes.
pub const USER_TOKEN: &str = "{{user}}";
pub const PASS_TOKEN: &str = "{{pass}}";

/// Checks that CANNOT prove a login, whatever the negative control says: `console_clean`, `not_blank`, `url` and `network_ok` need no locator, so they describe the
/// browser rather than the app; `hidden` is satisfied by ABSENCE, so it is true on any error page that does not carry the element.
pub const UNPROVABLE_CHECKS: [&str; 5] = ["console_clean", "not_blank", "url", "network_ok", "hidden"];

/// `signin.substitute(doc, user, password)`: a COPY of the flow with the credential tokens filled in.
///
/// A copy, because `doc` came from a file a caller may reuse and the returned object briefly holds a password: nothing here writes it back to disk. THE USERNAME ONLY in
/// an expectation: an assertion reports what it compared against, so `expected: "{{pass}}"` would print the credential into a reason, an artifact and a log
/// (`flow::unsubstituted` refuses the leftover rather than letting it replay silently).
#[must_use]
pub fn substitute(doc: &Value, user: &str, password: &Secret) -> Value {
    let mut out = doc.clone();
    let Some(Value::List(steps)) = out.get("steps").cloned() else { return out };
    let mut filled = Vec::with_capacity(steps.len());
    for mut step in steps {
        if let Some(Value::Str(value)) = step.get("value").cloned() {
            step.insert("value", Value::Str(value.replace(USER_TOKEN, user).replace(PASS_TOKEN, password.expose())));
        }
        if let Some(Value::Str(expected)) = step.get("expected").cloned() {
            step.insert("expected", Value::Str(expected.replace(USER_TOKEN, user)));
        }
        filled.push(step);
    }
    out.insert("steps", Value::List(filled));
    out
}

/// `signin._checks(doc)`: the check steps, which are the only thing that can say "I am signed in".
#[must_use]
pub fn checks(doc: &Value) -> Vec<&Value> {
    match doc.get("steps") {
        Some(Value::List(steps)) => steps.iter().filter(|s| matches!(s, Value::Dict(_)) && matches!(s.get("kind"), Some(Value::Str(k)) if k == "check")).collect(),
        _ => Vec::new(),
    }
}

/// `signin._terminal_check(doc)`: the LAST check step, the one that says "I am signed in". Only the last one: a recording that asserts the username box is visible before
/// typing is a good recording.
#[must_use]
pub fn terminal_check(doc: &Value) -> Option<&Value> {
    checks(doc).pop()
}

/// `signin.redact(text, password)`: every occurrence of the password, in every form, gone, before the reason leaves. A PARTIAL PREFIX is redacted too (floor three): `value_after`
/// is what the field SHOWS, so an input with `maxlength=3` puts exactly three real characters of the password in a reason.
#[must_use]
pub fn redact(text: &str, password: &Secret) -> String {
    if password.is_empty() {
        return text.to_string();
    }
    withhold::scrub(text, &[password.expose()], true, 0)
}

/// `signin.scrub_known(text, prefixes)`: every configured password out of `text`, for text built where no one knows which credential was in flight. EXACT matches only
/// by default (the three-character prefix rule would eat "pas" out of "passed" in every tool error); a sign-in path passes `prefixes`.
#[must_use]
pub fn scrub_known(text: &str, prefixes: bool, configured: &[Secret]) -> String {
    let held: Vec<&str> = configured.iter().map(Secret::expose).collect();
    withhold::scrub(text, &held, prefixes, if prefixes { 0 } else { SHORT_PASSWORD })
}

/// `signin.scrub_whole(obj, secrets)`: `obj` (a string, or a nested result) with `secrets` taken out of every string, exact matches only. For text about to be CUT: a secret is
/// removed from the whole value first, because a cut value no longer holds it whole.
#[must_use]
pub fn scrub_whole(obj: &Value, secrets: &[&str]) -> Value {
    if secrets.is_empty() {
        return obj.clone();
    }
    withhold::scrub_deep(obj, secrets, false, SHORT_PASSWORD, true, &[])
}

/// `signin.scrub_result(result, secrets, login_key="login")`: a verdict dict with every string of it scrubbed of `secrets`, through ONE door. The `login` entry also loses a
/// half-typed PREFIX (a sign-in page may log what its `oninput` saw); the rest of the result is exact only, so a password beginning `sec` leaves `second` alone.
#[must_use]
pub fn scrub_result(result: &Value, secrets: &[&str], login_key: &str) -> Value {
    if secrets.is_empty() || !matches!(result, Value::Dict(_)) {
        return result.clone();
    }
    let Value::Dict(items) = result else { return result.clone() };
    let mut out = Value::Dict(Vec::new());
    for (key, value) in items {
        let one = Value::Dict(vec![(key.clone(), value.clone())]);
        let deep = withhold::scrub_deep(&one, secrets, key == login_key, SHORT_PASSWORD, true, &[]);
        if let Value::Dict(pairs) = deep {
            for (k, v) in pairs {
                out.insert(&k, v);
            }
        }
    }
    out
}

/// `signin.describe_exception(exc, limit=300)`: `Type: message` for an exception caught around a sign-in, safe to put in a reason. The message goes through [`scrub_known`]
/// (prefixes included), `text.printable` (a newline or a bidi override) and a bound.
#[must_use]
pub fn describe_exception(class: &str, message: &str, configured: &[Secret]) -> String {
    let scrubbed = scrub_known(message, true, configured);
    let shown = iris_verdict::text::printable(&scrubbed, Some(300)).into_string();
    if shown.is_empty() { class.to_string() } else { format!("{class}: {shown}") }
}

/// `signin.REDACTED`.
pub const REDACTED_MARK: &str = REDACTED;

#[cfg(test)]
mod tests {
    use super::*;

    fn flow() -> Value {
        Value::Dict(vec![(
            "steps".into(),
            Value::List(vec![
                Value::Dict(vec![("kind".into(), Value::Str("act".into())), ("value".into(), Value::Str("{{user}}/{{pass}}".into()))]),
                Value::Dict(vec![("kind".into(), Value::Str("check".into())), ("expected".into(), Value::Str("hi {{user}} {{pass}}".into()))]),
            ]),
        )])
    }

    #[test]
    fn the_password_is_never_substituted_into_an_expectation_and_the_original_is_untouched() {
        let doc = flow();
        let out = substitute(&doc, "ann", &Secret::new("s3cret".into()));
        let steps = match out.get("steps") {
            Some(Value::List(s)) => s.clone(),
            _ => panic!(),
        };
        assert_eq!(steps[0].get("value"), Some(&Value::Str("ann/s3cret".into())));
        assert_eq!(steps[1].get("expected"), Some(&Value::Str("hi ann {{pass}}".into())));
        assert_eq!(doc, flow());
    }

    #[test]
    fn the_terminal_check_is_the_last_check_step() {
        let doc = flow();
        assert_eq!(checks(&doc).len(), 1);
        assert_eq!(terminal_check(&doc).and_then(|c| c.get("kind")), Some(&Value::Str("check".into())));
    }

    #[test]
    fn a_result_scrub_removes_the_password_from_every_string_and_a_prefix_only_under_login() {
        let r = Value::Dict(vec![
            ("reason".into(), Value::Str("typed hunter2-long in a box".into())),
            ("login".into(), Value::Dict(vec![("reason".into(), Value::Str("the field showed hun".into()))])),
            ("other".into(), Value::Str("the field showed hun".into())),
        ]);
        let out = scrub_result(&r, &["hunter2-long"], "login");
        assert_eq!(out.get("reason"), Some(&Value::Str("typed [redacted] in a box".into())));
        assert_eq!(out.get("login").and_then(|l| l.get("reason")), Some(&Value::Str("the field showed [redacted]".into())), "a prefix goes under `login`");
        assert_eq!(out.get("other"), Some(&Value::Str("the field showed hun".into())), "and nowhere else");
    }
}
