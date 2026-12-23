//! `iris/policy.py`, the half `iris doctor` describes: which targets iris will open, computed from the environment alone.

use crate::chromeurl;
use iris_verdict::pystr;
use iris_verdict::text;
use iris_verdict::Value;

pub const STATE: &str = "refused:scheme";
pub const ENV: &str = "IRIS_ALLOW_SCHEMES";
pub const WEB: &[&str] = &["http", "https"];
pub const INLINE: &[&str] = &["data"];
pub const BLANK: &str = "about:blank";
pub const ALLOWABLE: &[&str] = &["file", "view-source"];
pub const NEVER: &[&str] = &["javascript"];

fn strings(items: &[&str]) -> Value {
    Value::List(items.iter().map(|s| Value::Str((*s).to_string())).collect())
}

/// `str.strip()` with no argument.
fn strip(s: &str) -> &str {
    s.trim_matches(pystr::is_space)
}

/// `parse_allowed`: (schemes, problems) for a list of caller-named schemes.
#[must_use]
pub fn parse_allowed(values: &[&str]) -> (Vec<String>, Vec<String>) {
    let (mut schemes, mut problems) = (Vec::new(), Vec::new());
    for raw in values {
        let lowered = pystr::lower(strip(raw));
        let name = strip(lowered.trim_end_matches(':')).to_string();
        if name.is_empty() {
            continue;
        }
        if NEVER.contains(&name.as_str()) {
            problems.push(format!("{} is never allowable: it executes in the page", pystr::str_repr(&name)));
        } else if !ALLOWABLE.contains(&name.as_str()) {
            problems.push(format!(
                "{} is not an allowable scheme (allowable: {})",
                pystr::str_repr(text::printable(&name, Some(40)).as_str()),
                ALLOWABLE.join(", ")
            ));
        } else if !schemes.contains(&name) {
            schemes.push(name);
        }
    }
    (schemes, problems)
}

/// `re.split(r"[,\s]+", text)`: the pieces between runs of commas and whitespace (the empty ends are kept, as Python keeps them).
fn split_commas_and_space(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut in_sep = false;
    let mut sep_start = 0;
    for (i, c) in text.char_indices() {
        let sep = c == ',' || pystr::is_space(c);
        if sep && !in_sep {
            out.push(&text[start..i]);
            in_sep = true;
            sep_start = i;
        } else if !sep && in_sep {
            in_sep = false;
            start = i;
        }
    }
    let _ = sep_start;
    if in_sep {
        out.push("");
    } else {
        out.push(&text[start..]);
    }
    out
}

/// `policy._NAMEABLE`: scheme names iris will print in a refusal even when the target carries user information.
const NAMEABLE: &[&str] = &[
    "file", "view-source", "javascript", "about", "mailto", "tel", "ws", "wss", "filesystem", "chrome-error", "chrome-untrusted", "devtools",
    "gopher", "sms", "intent",
];

/// `policy._MAX_DEPTH`.
const MAX_DEPTH: usize = 8;

/// The refusal of a target: `{"state": "refused:scheme", "scheme", "reason", "url"}` (`policy._refusal`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetRefusal {
    pub scheme: Option<String>,
    pub reason: String,
    /// The url as it may be printed: user information replaced, escaped and bounded, or withheld.
    pub url: String,
}

fn is_class_space(c: char) -> bool {
    pystr::is_space(c)
}

/// `re.sub(r"(//)[^/?#\\]*@", r"\1***@", s)`.
fn redact_slashes(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '/' && chars.get(i + 1) == Some(&'/') {
            let mut j = i + 2;
            let mut last_at = None;
            while j < chars.len() && !matches!(chars[j], '/' | '?' | '#' | '\\') {
                if chars[j] == '@' {
                    last_at = Some(j);
                }
                j += 1;
            }
            if let Some(at) = last_at {
                out.push_str("//***@");
                i = at + 1;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// `re.sub(r"[^/:@\s?#\\]+:[^/@\s?#\\]*@", "***@", s)`.
fn redact_userinfo(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let class1 = |c: char| !matches!(c, '/' | ':' | '@' | '?' | '#' | '\\') && !is_class_space(c);
    let class2 = |c: char| !matches!(c, '/' | '@' | '?' | '#' | '\\') && !is_class_space(c);
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        let mut j = i;
        while j < chars.len() && class1(chars[j]) {
            j += 1;
        }
        if j > i && chars.get(j) == Some(&':') {
            let mut k = j + 1;
            while k < chars.len() && class2(chars[k]) {
                k += 1;
            }
            if chars.get(k) == Some(&'@') {
                out.push_str("***@");
                i = k + 1;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// `policy.redact(url, limit)`: `url` safe to print: user information replaced, control characters escaped, length bounded.
#[must_use]
pub fn redact(url: &str, limit: usize) -> String {
    let eff = chromeurl::effective(url);
    let s = redact_userinfo(&redact_slashes(&eff));
    text::printable(&s, Some(limit)).into_string()
}

/// `policy.from_environment`: (schemes, problems) the environment allows.
#[must_use]
pub fn from_environment(scheme_env: Option<&str>) -> (Vec<String>, Vec<String>) {
    let pieces = split_commas_and_space(scheme_env.unwrap_or(""));
    parse_allowed(&pieces)
}

/// `policy.allowed_for(flag_values, environ)`: the schemes this call allows beyond the web, the flag's then the environment's, no repeats.
#[must_use]
pub fn allowed_for(flag_values: &[String], scheme_env: Option<&str>) -> Vec<String> {
    let flagged = parse_allowed(&flag_values.iter().map(String::as_str).collect::<Vec<_>>()).0;
    let mut out: Vec<String> = Vec::new();
    for s in flagged.into_iter().chain(from_environment(scheme_env).0) {
        if !out.contains(&s) {
            out.push(s);
        }
    }
    out
}

/// `policy._BARE_HOST` (`\A[A-Za-z0-9][A-Za-z0-9.\-]*(?::\d{1,5})?(?:[/?#].*)?\Z`, `re.S`).
fn bare_host(eff: &str) -> bool {
    let chars: Vec<char> = eff.chars().collect();
    if !chars.first().is_some_and(char::is_ascii_alphanumeric) {
        return false;
    }
    let mut k = 1;
    while k < chars.len() && (chars[k].is_ascii_alphanumeric() || matches!(chars[k], '.' | '-')) {
        k += 1;
    }
    if k == chars.len() {
        return true;
    }
    if chars[k] == ':' {
        let mut d = k + 1;
        while d < chars.len() && pystr::is_decimal(chars[d]) {
            d += 1;
        }
        let n = d - (k + 1);
        if !(1..=5).contains(&n) {
            return false;
        }
        return d == chars.len() || matches!(chars[d], '/' | '?' | '#');
    }
    matches!(chars[k], '/' | '?' | '#')
}

/// `policy._HOSTPORT` (`\A\d{1,5}(?:[/?#]|\Z)`).
fn host_and_port(rest: &str) -> bool {
    let chars: Vec<char> = rest.chars().collect();
    let mut d = 0;
    while d < chars.len() && pystr::is_decimal(chars[d]) {
        d += 1;
    }
    (1..=5).contains(&d) && (d == chars.len() || matches!(chars[d], '/' | '?' | '#'))
}

/// `policy._judge`: `None` when this one url (not what it wraps) may be named, else `(scheme, why)`.
fn judge(url: &str, allowed: &[String]) -> Option<(Option<String>, String)> {
    let eff = chromeurl::effective(url);
    let matched = chromeurl::scheme_match(&eff);
    let scheme = matched.map(|(s, _)| pystr::lower(s));
    let name = scheme.as_deref();
    if name.is_some_and(|s| WEB.contains(&s) || INLINE.contains(&s)) || pystr::lower(&eff) == BLANK {
        return None;
    }
    if name.is_some_and(|s| NEVER.contains(&s)) {
        return Some((scheme, "javascript: runs script in the page and is never allowed, with or without a flag".to_string()));
    }
    if name.is_some_and(|s| allowed.iter().any(|a| a == s)) {
        return None;
    }
    let (Some(scheme_text), Some((_, end))) = (name, matched) else {
        let hint = if bare_host(&eff) { format!("; for a host write http://{}", redact(&crate::pyprint::encode_real(&eff), 120)) } else { String::new() };
        return Some((None, format!("the target has no scheme (iris opens an absolute http(s) url, like http://localhost:3000/){hint}")));
    };
    let rest = &eff[end..];
    if !(NAMEABLE.contains(&scheme_text) || rest.starts_with("//") || !eff.contains('@')) {
        return Some((None, "the target has no recognisable scheme (iris opens an absolute http(s) url, like http://localhost:3000/)".to_string()));
    }
    if host_and_port(rest) {
        return Some((
            scheme.clone(),
            format!(
                "{} reads as a scheme, but this looks like a host and port; write http://{}",
                pystr::str_repr(text::printable(&crate::pyprint::encode_real(scheme_text), Some(60)).as_str()),
                redact(&crate::pyprint::encode_real(&eff), 120)
            ),
        ));
    }
    if ALLOWABLE.contains(&scheme_text) {
        return Some((
            scheme.clone(),
            format!("{scheme_text}: is not a web target; pass --allow-scheme {scheme_text} (or set {ENV}={scheme_text} in the environment of whoever launched iris) to allow it"),
        ));
    }
    Some((
        scheme.clone(),
        format!("{}: is not a web target and cannot be allowed (allowable by flag: {})", text::printable(&crate::pyprint::encode_real(scheme_text), Some(60)).as_str(), ALLOWABLE.join(", ")),
    ))
}

/// `policy._refusal`: a target with no recognisable scheme that carries an `@` is not shown, only measured.
fn refusal(url: &str, scheme: Option<String>, why: &str) -> TargetRefusal {
    let eff = chromeurl::effective(url);
    let shown = if scheme.is_none() && eff.contains('@') {
        format!("<{} characters, no recognisable scheme, withheld: it carries an @ and may carry a credential>", url.chars().count())
    } else {
        redact(&crate::pyprint::encode_real(url), 200)
    };
    TargetRefusal { scheme, reason: format!("{STATE}: {why}. iris opens http and https urls by default"), url: shown }
}

/// `policy.check_target(url, allow_schemes)`: `None` when a caller may name `url` as a top-level target, else the refusal. A wrapper is
/// allowed only if what it carries is, peeled one by one to a bounded depth.
#[must_use]
pub fn check_target(url: &str, allow_schemes: &[String]) -> Option<TargetRefusal> {
    let allowed: Vec<String> = allow_schemes
        .iter()
        .map(|a| pystr::lower(a).trim_end_matches(':').to_string())
        .filter(|s| ALLOWABLE.contains(&s.as_str()))
        .collect();
    let (mut cur, mut via) = (url.to_string(), Vec::<String>::new());
    for _ in 0..MAX_DEPTH {
        if let Some((scheme, why)) = judge(&cur, &allowed) {
            let reason = if via.is_empty() { why } else { format!("inside {}: {why}", via.join(":")) };
            return Some(refusal(url, scheme, &reason));
        }
        let Some(carried) = chromeurl::inner(&cur) else { return None };
        via.push(chromeurl::scheme_of(&cur).unwrap_or_default());
        cur = carried;
    }
    Some(refusal(url, chromeurl::scheme_of(url), "wrappers are nested too deeply to follow"))
}

/// `describe(environ)`: the policy as `iris doctor` states it. `scheme_env` is `IRIS_ALLOW_SCHEMES` (`None` when unset).
#[must_use]
pub fn describe(scheme_env: Option<&str>) -> Value {
    let raw = scheme_env.unwrap_or("");
    let pieces = split_commas_and_space(raw);
    let (from_env, ignored) = parse_allowed(&pieces);
    let mut allowed: Vec<&str> = WEB.to_vec();
    allowed.extend_from_slice(INLINE);
    allowed.push(BLANK);
    Value::dict(vec![
        ("allowed_schemes".to_string(), strings(&allowed)),
        ("allowable_by_flag".to_string(), strings(ALLOWABLE)),
        ("never_allowed".to_string(), strings(NEVER)),
        ("everything_else".to_string(), Value::Str("refused".to_string())),
        ("state".to_string(), Value::Str(STATE.to_string())),
        ("flag".to_string(), Value::Str("--allow-scheme SCHEME (repeatable; not offered over MCP)".to_string())),
        ("env".to_string(), Value::Str(ENV.to_string())),
        ("env_allowed".to_string(), Value::List(from_env.into_iter().map(Value::Str).collect())),
        ("env_ignored".to_string(), Value::List(ignored.into_iter().map(Value::Str).collect())),
        (
            "host_reach".to_string(),
            Value::Str("any http(s) host is reachable, loopback and internal services included; there is no host allowlist (the SSRF half of S-01 is accepted by design)".to_string()),
        ),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_environment_list_is_split_on_commas_and_spaces_and_bad_names_are_problems() {
        let v = describe(Some("File, view-source:,javascript  bogus"));
        assert_eq!(v.get("env_allowed"), Some(&strings(&["file", "view-source"])));
        let Some(Value::List(p)) = v.get("env_ignored") else { panic!() };
        assert_eq!(p.len(), 2);
        assert_eq!(p[0], Value::Str("'javascript' is never allowable: it executes in the page".into()));
        assert_eq!(p[1], Value::Str("'bogus' is not an allowable scheme (allowable: file, view-source)".into()));
        assert_eq!(describe(None).get("env_allowed"), Some(&Value::List(vec![])));
    }

    #[test]
    fn the_split_keeps_the_empty_ends_as_python_does() {
        assert_eq!(split_commas_and_space(""), vec![""]);
        assert_eq!(split_commas_and_space(",a,"), vec!["", "a", ""]);
        assert_eq!(split_commas_and_space("a  b"), vec!["a", "b"]);
    }
}
