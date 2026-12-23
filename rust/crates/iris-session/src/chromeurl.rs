//! `iris/chromeurl.py`: how Chrome reads the front of a url (the scheme, and the url a WRAPPER scheme carries).
//!
//! The scheme is read the way the WHATWG URL parser reads it: leading and trailing C0 controls and spaces are stripped, tab and
//! newline are removed from anywhere, and the scheme is case-insensitive and runs to the first colon. `policy` (which urls a caller
//! may name) and `preflight` (which url is probed and which host the resolver spares) must read a target the SAME way, and a wrapper
//! is where two readings would diverge: `view-source:file:///etc/passwd` has the outer scheme `view-source`, and Chrome navigates to
//! the url inside it.

use iris_verdict::pystr;

/// `chromeurl.WRAPPERS`.
pub const WRAPPERS: &[&str] = &["view-source", "blob", "filesystem"];

/// `chromeurl.effective`: the string Chrome's URL parser starts from (`url.strip(chr(0)..chr(0x20))`, then tab, newline and carriage
/// return removed from anywhere).
#[must_use]
pub fn effective(url: &str) -> String {
    url.trim_matches(|c: char| u32::from(c) <= 0x20).chars().filter(|c| !matches!(c, '\t' | '\n' | '\r')).collect()
}

/// `chromeurl._SCHEME.match(text)`: `\A([A-Za-z][A-Za-z0-9+.\-]*):`. The scheme as written and the byte length it and its colon take.
#[must_use]
pub fn scheme_match(text: &str) -> Option<(&str, usize)> {
    let mut chars = text.char_indices();
    let (_, first) = chars.next()?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    for (i, c) in chars {
        if c == ':' {
            return Some((&text[..i], i + 1));
        }
        if !(c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-')) {
            return None;
        }
    }
    None
}

/// `chromeurl.scheme_of`: the lower-cased scheme Chrome would read in `url`, or `None`.
#[must_use]
pub fn scheme_of(url: &str) -> Option<String> {
    let eff = effective(url);
    scheme_match(&eff).map(|(s, _)| pystr::lower(s))
}

/// `chromeurl.inner`: the url a wrapper scheme carries (`view-source:http://h/` -> `http://h/`), else `None`.
#[must_use]
pub fn inner(url: &str) -> Option<String> {
    let eff = effective(url);
    let (scheme, end) = scheme_match(&eff)?;
    if !WRAPPERS.contains(&pystr::lower(scheme).as_str()) {
        return None;
    }
    Some(eff[end..].to_string())
}

/// `chromeurl.unwrapped`: `url` with every wrapper peeled off (at most 32), `url` itself when it wraps nothing.
#[must_use]
pub fn unwrapped(url: &str) -> String {
    let mut url = url.to_string();
    for _ in 0..32 {
        match inner(&url) {
            Some(carried) => url = carried,
            None => return url,
        }
    }
    url
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_effective_string_drops_controls_at_the_ends_and_tabs_newlines_anywhere() {
        assert_eq!(effective("\u{1} fi\nle:///x \u{0}"), "file:///x");
        assert_eq!(effective("a\u{b}b"), "a\u{b}b");
    }

    #[test]
    fn schemes_and_wrappers_are_read_as_chrome_reads_them() {
        assert_eq!(scheme_of(" JaVaScRiPt:alert(1)").as_deref(), Some("javascript"));
        assert_eq!(scheme_of("//host/x"), None);
        assert_eq!(scheme_of("1http://x"), None);
        assert_eq!(inner("view-source:http://h/").as_deref(), Some("http://h/"));
        assert_eq!(unwrapped("view-source:view-source:file:///x"), "file:///x");
        assert_eq!(inner("http://h/"), None);
    }
}
