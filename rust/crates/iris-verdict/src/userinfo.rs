//! A password in a URL (`http://user:password@host/`) never reaches iris's own printing of that URL (I-5). The BROWSER is handed the URL exactly as it was given; what iris prints or stores
//! of a URL it was given or read from the browser has the userinfo written `***@`, at the doors it leaves by.
//!
//! THE RULE IS STRUCTURAL: a URL is taken apart the way the browser's parser takes it apart, and the userinfo is masked where it stands. Nothing is remembered: no word is learned, nothing is
//! shared between calls or sessions, and a password is never replaced anywhere else in an answer (page text, a name, what a caller typed).
//!
//! TWO READINGS, BY WHO WROTE THE URL.
//!
//! * [`mask_address`] and [`mask_text`]: an address the BROWSER reported, or one written in a sentence. The browser has parsed it, so its authority is unambiguous: the userinfo is what stands
//!   before the `@` inside it, and nothing is withheld or guessed. (A part that no parser would accept as a host, `user:se/cret@h`, is still masked to its `@`.)
//! * [`mask_url`]: a URL the CALLER wrote, which may hold a raw `/ # ? \ @` in its password and so end its authority early. Where what is left cannot be an authority (`name:not-a-port`),
//!   everything up to the last `@` is the userinfo. A URL the browser reads as valid is read its way: its userinfo is masked and nothing else (`http://web:5173/@vite/client` has none, and
//!   `http://john:12/34@host` is shown as it is); only an empty port on a one-word host (`http://user:/cret@host`) is withheld ([`WITHHELD`]), as is a userinfo with no scheme.
//!
//! In a scheme other than http, https, ws, wss and ftp the userinfo is looked for only before the first `/` after `//`: `webpack-internal:///./node_modules/@x` has none.
//!
//! EVERY CUT COMES AFTER THE MASK: a URL shortened first can lose its `@`, and then nothing shows that what is left is a password.
//!
//! [`seal_value`] masks only the strings iris keeps URLs and its own sentences in ([`GIVEN_KEYS`], [`URL_KEYS`], [`REF_KEYS`], [`TEXT_KEYS`]). A name, a locator, a typed value, an
//! expectation, a path and a verdict are never rewritten. The work is linear in the length of the text, since a page chooses its own addresses.

use crate::pystr;
use crate::value::Value;

/// What stands where the userinfo was.
pub const MARK: &str = "***";

/// What stands where a URL was whose userinfo could not be told from the rest of it.
pub const WITHHELD: &str = "(url withheld: iris could not tell its user and password from its address)";

/// Keys of the RESULT ITSELF that hold what the caller named: the url, and an argument a url can be put in by mistake.
pub const GIVEN_KEYS: [&str; 4] = ["url", "navigated", "start", "initial_url"];
/// Arguments of the result itself that are names (`remote-demo@p5` among them), and can be a url given by mistake.
pub const GIVEN_NAMES: [&str; 2] = ["repo", "session"];
/// Keys whose strings are addresses iris reports.
pub const URL_KEYS: [&str; 16] = ["url", "final_url", "urls", "url_before", "url_after", "initial_url", "base_url", "navigated", "page_url", "dom_before", "dom_after", "landing", "asked", "ended", "origin", "frame"];
/// Keys whose strings are addresses read from the page, which may be relative, or names that can hold one.
pub const REF_KEYS: [&str; 6] = ["href", "src", "source", "location", "repo", "session"];
/// Keys under which every string is iris's own sentence, or a console or network record.
pub const TEXT_KEYS: [&str; 19] = [
    "reason", "why", "error", "errors", "error_text", "note", "notes", "warning", "warnings", "console", "console_errors", "console_events", "network", "preflight", "frames_unread", "write_error", "cause",
    "trouble", "server_teardown",
];
/// Keys never rewritten, nor anything under them: identity, page content, what the caller sent, and iris's own words and paths.
pub const OWN_KEYS: [&str; 20] =
    ["name", "names", "locator", "selector", "value", "values", "expected", "label", "role", "ref", "out", "path", "sidecar", "artifact_dir", "screenplay", "verdict", "state", "title", "message", "arm"];

/// The schemes whose parser takes `\` for `/` and any run of slashes, none too, before the authority.
const SPECIAL: [&str; 5] = ["http", "https", "ws", "wss", "ftp"];
/// Schemes that, written without `//`, have no authority: an `@` in one is no userinfo.
const OPAQUE: [&str; 16] = ["mailto", "data", "javascript", "about", "tel", "sms", "urn", "magnet", "sip", "xmpp", "geo", "node", "vite", "virtual", "webpack", "webpack-internal"];
/// Schemes that wrap another URL.
const WRAPPERS: [&str; 3] = ["view-source:", "blob:", "filesystem:"];

/// Who wrote the URL (see the module).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Writer {
    Caller,
    Browser,
}

#[derive(Debug, PartialEq, Eq)]
enum Found {
    Clean,
    /// The byte range of the userinfo.
    Userinfo(usize, usize),
    Unclear,
}

fn has_at(text: &str) -> bool {
    text.contains('@') || text.contains("%40") || text.contains("%2540")
}

fn is_scheme_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-')
}

fn is_scheme(s: &str) -> bool {
    s.starts_with(|c: char| c.is_ascii_alphabetic()) && s.chars().all(is_scheme_char)
}

fn is_special(scheme: &str) -> bool {
    SPECIAL.iter().any(|w| scheme.eq_ignore_ascii_case(w))
}

fn slashes(s: &str) -> usize {
    s.len() - s.trim_start_matches(['/', '\\']).len()
}

fn trim_punct(s: &str) -> &str {
    s.trim_end_matches(['.', ',', ';', ')', '}', '\'', '"', '!'])
}

/// Could `auth` be a `host` or `host:port` the browser accepts?
fn hostport_ok(auth: &str) -> bool {
    let auth = trim_punct(auth);
    let (host, port) = if auth.starts_with('[') {
        let Some(close) = auth.find(']') else { return false };
        match &auth[close + 1..] {
            "" => return true,
            after => match after.strip_prefix(':') {
                Some(port) => ("[", Some(port)),
                None => return false,
            },
        }
    } else {
        auth.split_once(':').map_or((auth, None), |(h, p)| (h, Some(p)))
    };
    !host.is_empty()
        && !host.chars().any(|c| c.is_whitespace() || matches!(c, '<' | '>' | ']' | '^' | '|' | '"' | '\'' | '`' | '{' | '}' | '\\' | '@' | ':'))
        && port.is_none_or(|p| p.is_empty() || (p.chars().all(|c| c.is_ascii_digit()) && p.parse::<u16>().is_ok()))
}

/// One bare word: not dotted, not `localhost`, not bracketed. A user name reads so, and so can a machine or a service.
fn one_word(auth: &str) -> bool {
    let name = auth.split_once(':').map_or(auth, |(h, _)| h);
    !auth.starts_with('[') && !name.contains('.') && !name.eq_ignore_ascii_case("localhost")
}

/// The last `@` of `rest` that belongs to this URL: an `@` after a nested URL begins is that URL's. In a sentence anything that could begin one ends the search, which also keeps the whole
/// reading of a sentence linear.
fn later_at(rest: &str, writer: Writer) -> Option<usize> {
    let bytes = rest.as_bytes();
    let starts = |i: usize, word: &[u8]| bytes.get(i..i + word.len()).is_some_and(|b| b.eq_ignore_ascii_case(word));
    let nested = |i: usize| match bytes[i] {
        b':' => starts(i, b"://") || (writer == Writer::Browser && (starts(i, b":/") || starts(i, b":\\"))),
        b'%' => starts(i, b"%3a%2f%2f") || starts(i, b"%253a%252f%252f"),
        _ => false,
    };
    let mut last = None;
    for (i, b) in bytes.iter().enumerate() {
        if nested(i) {
            break;
        }
        if *b == b'@' {
            last = Some(i);
        }
    }
    last
}

/// Where the userinfo of the URL `url` is. `url` begins at its scheme, its `//`, or (a string that is no URL to the browser) its first character. `colon`: a string with no scheme holds a
/// userinfo only when that has a `:` (a relative address like `logo@2x.png` is not one).
fn find(url: &str, writer: Writer, colon: bool) -> Found {
    let mut off = 0;
    while let Some(w) = WRAPPERS.iter().find(|w| url.as_bytes().get(off..off + w.len()).is_some_and(|head| head.eq_ignore_ascii_case(w.as_bytes()))) {
        off += w.len();
    }
    let u = &url[off..];
    let mut schemeless = false;
    let scheme = u.find(|c: char| !is_scheme_char(c)).filter(|n| u.as_bytes()[*n] == b':').map(|n| &u[..n]).filter(|s| is_scheme(s));
    let (start, special) = if let Some(rest) = u.strip_prefix("//") {
        (2 + slashes(rest), true)
    } else {
        match scheme {
            Some(scheme) => {
                let after = scheme.len() + 1;
                let rest = &u[after..];
                if is_special(scheme) {
                    (after + slashes(rest), true)
                } else if rest.starts_with("//") {
                    (after + 2, false)
                } else if OPAQUE.iter().any(|w| scheme.eq_ignore_ascii_case(w)) {
                    return Found::Clean;
                } else {
                    schemeless = true;
                    (0, true)
                }
            }
            None => {
                schemeless = true;
                (0, true)
            }
        }
    };
    let end = u[start..].find(|c: char| matches!(c, '/' | '?' | '#') || (special && c == '\\')).map_or(u.len(), |n| start + n);
    let (auth, rest) = (&u[start..end], &u[end..]);
    // no other scheme's parser lets a password run past the first `/`, and a path there is full of `@`
    let later = || if special { later_at(rest, writer).map(|l| end + l) } else { None };
    let caller = writer == Writer::Caller;
    let upto = match auth.rfind('@') {
        // the browser's own parse: where the host after the `@` is one it accepts, that is the userinfo and nothing past the authority is touched
        Some(at) => (!hostport_ok(&auth[at + 1..])).then(later).flatten().unwrap_or(start + at),
        None if hostport_ok(auth) => {
            // `user:/cret@host`: a valid URL to the browser, and almost certainly not what the caller meant
            return if caller && auth.ends_with(':') && one_word(auth) && later().is_some() { Found::Unclear } else { Found::Clean };
        }
        None => match (!auth.is_empty() && (caller || (auth.contains(':') && one_word(auth)))).then(later).flatten() {
            Some(l) => l,
            None => return Found::Clean,
        },
    };
    let info = &u[start..upto];
    if info.is_empty() || info == MARK || (schemeless && colon && !info.contains(':')) {
        return Found::Clean;
    }
    // with no scheme it is no URL iris can take apart with any confidence
    if schemeless {
        return Found::Unclear;
    }
    Found::Userinfo(off + start, off + upto)
}

/// A whole string that is a URL, its userinfo masked. A string with none is returned byte for byte.
fn mask_whole(url: &str, writer: Writer, colon: bool) -> String {
    // `<...>` is a sentence iris wrote in a URL's place (`iris_session::policy`)
    if !has_at(url) || url.starts_with('<') {
        return url.to_string();
    }
    // as the browser reads it: outer controls and spaces off, tabs and newlines out
    let clean: String = url.trim_matches(|c: char| u32::from(c) <= 0x20).chars().filter(|c| !matches!(c, '\t' | '\n' | '\r')).collect();
    let masked = match find(&clean, writer, colon) {
        Found::Unclear => return WITHHELD.to_string(),
        Found::Userinfo(a, b) => format!("{}{MARK}{}", &clean[..a], mask_text(&clean[b..])),
        Found::Clean => mask_text(&clean),
    };
    if masked == clean {
        url.to_string()
    } else {
        masked
    }
}

/// A URL the caller wrote, as iris may print or store it.
#[must_use]
pub fn mask_url(url: &str) -> String {
    mask_whole(url, Writer::Caller, false)
}

/// An address the browser reported, as iris may print or store it. BEFORE any cut.
#[must_use]
pub fn mask_address(url: &str) -> String {
    mask_whole(url, Writer::Browser, false)
}

/// An address read from the page, which may be relative. BEFORE any cut.
#[must_use]
pub fn mask_ref(url: &str) -> String {
    mask_whole(url, Writer::Browser, true)
}

/// Where the URL written at the start of `text` ends.
fn token_end(text: &str) -> usize {
    let mut chars = text.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        // a quote followed by what closes a list or a record is the end of a quoted URL, not part of a password
        let closes = matches!(c, '"' | '\'') && chars.peek().is_some_and(|(_, n)| matches!(n, ',' | '}' | ']'));
        if c.is_whitespace() || closes {
            return i;
        }
    }
    text.len()
}

/// Every URL written inside `text`, its userinfo masked. A URL in a sentence ends at a space. BEFORE any cut.
#[must_use]
pub fn mask_text(text: &str) -> String {
    // a URL cut before its `@` has none left to see
    if !has_at(text) && !text.contains("...(+") {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut from = 0;
    // the end of the token being read and the next cut mark in it, found once a token rather than once a URL
    let (mut end, mut cut_at) = (0, None::<usize>);
    for (colon, _) in text.match_indices(':') {
        let head = &text[..colon];
        let start = head.char_indices().rev().take_while(|(_, c)| is_scheme_char(*c)).last().map_or(colon, |(i, _)| i);
        let scheme = &text[start..colon];
        if start < from || !is_scheme(scheme) {
            continue;
        }
        let after = &text[colon + 1..];
        if !(after.starts_with("//") || (is_special(scheme) && after.starts_with(['/', '\\']))) {
            continue;
        }
        if start >= end {
            end = start + token_end(&text[start..]);
            cut_at = text[start..end].find("...(+").map(|n| start + n);
        } else if cut_at.is_some_and(|c| c < start) {
            cut_at = text[start..end].find("...(+").map(|n| start + n);
        }
        let stop = cut_at.unwrap_or(end);
        let token = &text[start..stop];
        let (a, b, with) = match find(token, Writer::Browser, false) {
            Found::Userinfo(a, b) => (start + a, start + b, MARK),
            Found::Unclear => (start, start + trim_punct(token).len(), WITHHELD),
            Found::Clean if cut_at.is_some() => {
                // `name:not-a-port` and no `@` left: a password's head
                let authority = (colon + 1 + slashes(after)).min(stop);
                let auth_end = text[authority..stop].find(['/', '\\', '?', '#']).map_or(stop, |n| authority + n);
                let auth = &text[authority..auth_end];
                if auth_end != stop || auth.starts_with('[') || !auth.contains(':') || auth.contains('@') || hostport_ok(auth) {
                    continue;
                }
                (authority, auth_end, MARK)
            }
            Found::Clean => continue,
        };
        out.push_str(&text[from..a]);
        out.push_str(with);
        from = b;
    }
    out.push_str(&text[from..]);
    mask_encoded(out)
}

/// A URL written percent-encoded inside another (`?next=http%3A%2F%2Fuser%3Apw%40host`), once or twice over.
fn mask_encoded(mut text: String) -> String {
    for (separator, at_mark, ends) in [("%3a%2f%2f", "%40", ["%2f", "%3f", "%23"]), ("%253a%252f%252f", "%2540", ["%252f", "%253f", "%2523"])] {
        let lower = text.to_ascii_lowercase();
        let bytes = lower.as_bytes();
        let mut ranges = Vec::new();
        for (found, _) in lower.match_indices(separator) {
            let start = found + separator.len();
            // one pass to the first delimiter: the next separator holds one, so no stretch is read twice
            let end = (start..bytes.len())
                .find(|&i| matches!(bytes[i], b'&' | b'#' | b'"' | b'\'' | b' ' | b'/') || (bytes[i] == b'%' && ends.iter().any(|e| bytes[i..].starts_with(e.as_bytes()))))
                .unwrap_or(bytes.len());
            if let Some(at) = lower[start..end].rfind(at_mark).filter(|at| *at > 0 && &lower[start..start + at] != MARK) {
                ranges.push((start, start + at));
            }
        }
        if ranges.is_empty() {
            continue;
        }
        let mut out = String::with_capacity(text.len());
        let mut from = 0;
        for (a, b) in ranges {
            out.push_str(&text[from..a]);
            out.push_str(MARK);
            from = b;
        }
        out.push_str(&text[from..]);
        text = out;
    }
    text
}

/// A scheme and a slash, or `//`, at the start.
fn begins_a_url(value: &str) -> bool {
    let rest = value.trim_start_matches(|c: char| is_scheme_char(c) || c == ':');
    let head = &value[..value.len() - rest.len()];
    (head.ends_with(':') && rest.starts_with(['/', '\\'])) || value.starts_with("//")
}

/// The URLs a caller handed ONE call that hold a password, each with what it is shown as. An error or a sentence that quotes one back quotes the masked form: a URL written by hand can hold a
/// space, or a raw `/`, whose end no reading of the sentence would find. It lives as long as the call and is shared with nothing.
#[derive(Default)]
pub struct Quoted(Vec<(String, String)>);

impl Quoted {
    /// From what the caller sent: each argument, or the value of a `--flag=value`.
    #[must_use]
    pub fn new<'a>(given: impl IntoIterator<Item = &'a str>) -> Quoted {
        let mut rows: Vec<(String, String)> = Vec::new();
        for arg in given {
            let value = if arg.starts_with("--") { arg.split_once('=').map_or(arg, |(_, v)| v) } else { arg };
            // only what was handed over AS a url: a sentence with an address somewhere in it is read as a sentence
            if !begins_a_url(value) && value.chars().any(char::is_whitespace) {
                continue;
            }
            // `colon`: a name with an `@` in it and no password (`remote-demo@p5`) is left as it is
            let shown = mask_whole(value, Writer::Caller, true);
            if shown == value {
                continue;
            }
            // as it stands, as Python's repr writes it and as JSON does
            for (from, to) in [(value.to_string(), shown.clone()), (pystr::str_repr_inner(value), pystr::str_repr_inner(&shown)), (pystr::json_inner(value, true), pystr::json_inner(&shown, true))] {
                if !rows.iter().any(|(f, _)| *f == from) {
                    rows.push((from, to));
                }
            }
        }
        // longest first, so one that holds another goes whole
        rows.sort_by_key(|(from, _)| std::cmp::Reverse(from.len()));
        Quoted(rows)
    }

    /// From every string of a call's parameters.
    #[must_use]
    pub fn of_value(params: &Value) -> Quoted {
        fn strings<'a>(v: &'a Value, out: &mut Vec<&'a str>) {
            match v {
                Value::Str(s) => out.push(s),
                Value::List(rows) => rows.iter().for_each(|v| strings(v, out)),
                Value::Dict(items) => items.iter().for_each(|(_, v)| strings(v, out)),
                _ => {}
            }
        }
        let mut all = Vec::new();
        strings(params, &mut all);
        Quoted::new(all)
    }

    /// `text` with every quoted URL written as it is shown.
    #[must_use]
    pub fn apply(&self, text: &str) -> String {
        self.0.iter().fold(text.to_string(), |text, (from, to)| if text.contains(from.as_str()) { text.replace(from.as_str(), to) } else { text })
    }

    /// [`seal_value`] for the answer of the call these came from. Only iris's sentences and its url fields are looked at, so a value the caller typed into a field stays as typed.
    #[must_use]
    pub fn seal_value(&self, value: &Value) -> Value {
        seal_as(value, As::Kept, 0, self)
    }
}

#[derive(Clone, Copy)]
enum As {
    Kept,
    Given,
    GivenName,
    Url,
    Ref,
    Text,
}

fn seal_as(value: &Value, how: As, depth: usize, quoted: &Quoted) -> Value {
    match value {
        Value::Str(s) => Value::Str(match how {
            As::Kept => s.clone(),
            As::Given => mask_url(&quoted.apply(s)),
            As::GivenName => mask_whole(&quoted.apply(s), Writer::Caller, true),
            As::Url => mask_address(&quoted.apply(s)),
            As::Ref => mask_ref(&quoted.apply(s)),
            As::Text => mask_text(&quoted.apply(s)),
        }),
        Value::List(rows) => Value::List(rows.iter().map(|v| seal_as(v, how, depth + 1, quoted)).collect()),
        Value::Dict(items) => Value::Dict(
            items
                .iter()
                .map(|(k, v)| {
                    let key = k.as_str();
                    if OWN_KEYS.contains(&key) {
                        return (k.clone(), v.clone());
                    }
                    let inner = if depth == 0 && GIVEN_KEYS.contains(&key) {
                        As::Given
                    } else if depth == 0 && GIVEN_NAMES.contains(&key) {
                        As::GivenName
                    } else if URL_KEYS.contains(&key) {
                        As::Url
                    } else if REF_KEYS.contains(&key) {
                        As::Ref
                    } else if TEXT_KEYS.contains(&key) || matches!(how, As::Text) {
                        As::Text
                    } else {
                        As::Kept
                    };
                    (k.clone(), seal_as(v, inner, depth + 1, quoted))
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

/// `value`, a result or a record, as it may leave iris. Keys are never rewritten.
#[must_use]
pub fn seal_value(value: &Value) -> Value {
    Quoted::default().seal_value(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(t: &str) -> Value {
        Value::Str(t.to_string())
    }

    #[test]
    fn a_urls_userinfo_is_masked_as_the_browser_reads_it() {
        for (given, shown) in [
            ("http://u:pw@127.0.0.1:5/x?a=1", "http://***@127.0.0.1:5/x?a=1"),
            ("http://token@host/a", "http://***@host/a"),
            ("ws://a:b@c@d.e/f", "ws://***@d.e/f"),
            ("  HTTP:\\\\ann:pw@127.0.0.1/x", "HTTP:\\\\***@127.0.0.1/x"),
            ("http:ann:pw@h", "http:***@h"),
            ("view-source:blob:http://a:b@h/", "view-source:blob:http://***@h/"),
            ("https://a]b@h/", "https://***@h/"),
            ("//a:b@h/", "//***@h/"),
            ("ftp://u:p%2Fw%40@h/", "ftp://***@h/"),
            ("http://u:pw@h.io/users/me@x.org", "http://***@h.io/users/me@x.org"),
        ] {
            assert_eq!(mask_url(given), shown, "{given}");
        }
    }

    #[test]
    fn raw_characters_in_a_password_are_masked_in_full_or_the_url_is_withheld() {
        for tail in ["Se/cre", "Se#cre", "Se?cre", "Se\\cre", "Se cr/e", "Se@c:r#e", "a/b?c#d\\e@f"] {
            let given = format!("http://user:{tail}@127.0.0.1:9/nope");
            assert_eq!(mask_url(&given), "http://***@127.0.0.1:9/nope", "{given}");
        }
        for tail in ["/cre", "?cre", "#cre"] {
            assert_eq!(mask_url(&format!("http://user:{tail}@host.io/")), WITHHELD, "{tail}");
        }
        // what the browser reads as a valid URL with no userinfo is shown as it reads it
        for read in ["http://john:12/34@host", "http://john.doe:12/34@host.io/"] {
            assert_eq!(mask_url(read), read);
        }
        // and a valid one with a userinfo has exactly that masked
        for (given, shown) in [("http://u:pw@web/@vite/client", "http://***@web/@vite/client"), ("http://user:Se@c/re@h", "http://***@c/re@h")] {
            assert_eq!(mask_url(given), shown);
        }
    }

    /// Ordinary addresses of local development, none with a secret: each comes back byte for byte from every reading.
    #[test]
    fn a_local_development_address_is_never_rewritten() {
        for same in [
            "http://localhost:3000/users/a@b.com",
            "http://localhost/#/reset?email=a@b.com",
            "http://localhost:5173/@vite/client",
            "http://localhost:5173/node_modules/.vite/deps/@radix-ui_react-slot.js?v=1",
            "http://localhost:3000/_next/static/chunks/node_modules_@swc_helpers.js",
            "http://127.0.0.1:5173/@fs/home/me/app/main.ts",
            "http://127.0.0.1:47155/nope.html?mail=a@b.test",
            "http://[::1]:8080/p?to=bob@x.com#at@end",
            "http://web:5173/@vite/client",
            "http://web:5173/x?u=a@b.com#c@d",
            "http://web/@vite/client",
            "http://web/a:b@c",
            "http://myapp:8080/?to=bob@x.com",
            "http://build-box:41221/vite?u=a@b.com",
            "http://printer.local/a@b",
            "http://app.local:3000/#a@b",
            "http://localhost:3000/a?next=http://localhost:3001/b@c",
            "https://unpkg.com/react@18/index.js",
            "webpack-internal:///(app-pages-browser)/./node_modules/@mui/material/Button.js",
            "webpack-internal:(pages)/./node_modules/@x/y.js",
            "webpack:///./node_modules/@x/y.js",
            "webpack://@babel/runtime/x.js",
            "file:///home/me/node_modules/@scope/pkg/index.js",
            "app://./@x/y.js",
            "vite:///@fs/home/me/x.js",
            "vite:preload/@x",
            "node:internal/modules/@x",
            "next:///_next/static/@x.js",
            "rsc://React/Server/file:///app/node_modules/@x/y.js",
            "chrome-extension://abcdef/node_modules/@x/y.js",
            "blob:http://localhost:3000/3f2a-41@x",
            "data:text/html,<a href=mailto:a@b.com>a@b</a>",
            "mailto:a@b.com",
            "about:blank",
        ] {
            assert_eq!(mask_url(same), same, "caller");
            assert_eq!(mask_address(same), same, "browser");
            for sentence in [format!("hydration failed [source: {same}]"), format!("2 failed: {same} answered 404; {same} answered 404"), format!("at {same}:12:3")] {
                assert_eq!(mask_text(&sentence), sentence);
            }
        }
        for sentence in ["POST http://localhost:3000: no account for bob@example.com (code 77)", "see http://web:5173: ask ann@corp.com", "fetch http://localhost:${PORT}/@vite/client"] {
            assert_eq!(mask_text(sentence), sentence);
        }
    }

    /// Every one holds `SEC`, and none of its readings lets it out.
    #[test]
    fn an_address_with_a_secret_is_masked_or_withheld_by_every_reading() {
        let long = format!("SEC{}", "k".repeat(900));
        for given in [
            "http://u:SEC@127.0.0.1/p".to_string(),
            "http://SEC@h/".to_string(),
            "https://u:SEC@web:5173/@vite/client".to_string(),
            "https://u:SEC@web/plain".to_string(),
            "ws://u:SEC@h".to_string(),
            "ftp://u:SEC@h/x".to_string(),
            "ssh://u:SEC@h/repo".to_string(),
            "git+ssh://SEC@host.io/org/repo.git".to_string(),
            "chrome-extension://SEC@abc/x".to_string(),
            "view-source:http://u:SEC@h/".to_string(),
            "blob:http://u:SEC@h/id".to_string(),
            "http:\\u:SEC@h/".to_string(),
            "http://u:SEC@h.io/users/me@x.org".to_string(),
            "http://u:pw@h.io/?next=http://v:SEC@b.io/".to_string(),
            "http://h.io/?next=http%3A%2F%2Fv%3ASEC%40b.io%2F".to_string(),
            "http://u:SE/SEC@host.io/".to_string(),
            "http://u:S<e>`SEC@h/".to_string(),
            format!("http://{long}@127.0.0.1/p"),
            format!("http://user:{long}@127.0.0.1/p"),
        ] {
            for shown in [mask_url(&given), mask_address(&given), mask_text(&format!("server answered 404 ({given})")), mask_text(&format!("x [source: {given}]"))] {
                assert!(!shown.contains("SEC") && (shown.contains(MARK) || shown == WITHHELD), "{given} -> {shown}");
            }
        }
        // forms only a caller writes: a browser reports none of them, and a sentence does not read them as URLs
        for given in ["http:u:SEC@h", "//u:SEC@h/", "u:SEC@h", "SEC@h", "u:SE/SEC@h"] {
            let shown = mask_url(given);
            assert!(!shown.contains("SEC"), "{given} -> {shown}");
        }
    }

    /// A page chooses its own address, and iris reads it in one pass: the quadratic shapes are a megabyte each.
    #[test]
    fn a_hostile_megabyte_of_address_is_read_in_linear_time() {
        for (what, hostile) in [
            ("encoded separators", format!("http://h.io/{}", "%3a%2f%2f".repeat(120_000))),
            ("encoded separators with an at", format!("http://h.io/{}%40", "%3a%2f%2f".repeat(120_000))),
            ("urls with no space between", format!("{}@", "http://a:b/".repeat(95_000))),
            ("backslash urls", format!("{}@", "http:\\a:b\\".repeat(90_000))),
            ("bare schemes", format!("{}@", "http:/".repeat(170_000))),
            ("colons", format!("http://u@h/{}", ":".repeat(1_000_000))),
            ("cut marks", format!("{}...(+9 chars)", "x://a:b/".repeat(130_000))),
        ] {
            let began = std::time::Instant::now();
            let _ = (mask_url(&hostile), mask_address(&hostile), mask_text(&hostile));
            let took = began.elapsed();
            println!("{what}: {} bytes in {took:?}", hostile.len());
            assert!(took < std::time::Duration::from_secs(10), "{what}: {took:?}");
        }
    }

    #[test]
    fn a_string_with_a_userinfo_and_no_scheme_is_withheld_whole() {
        for given in ["user:pw@host", ":pw@host:5", "token@host", "user:pa/ss@host", "view-source:user:pw@host/x"] {
            assert_eq!(mask_url(given), WITHHELD, "{given}");
        }
        let said = "<14 characters, no recognisable scheme, withheld: it carries an @ and may carry a credential>";
        assert_eq!(mask_url(said), said);
    }

    #[test]
    fn a_url_with_no_userinfo_is_returned_as_it_is() {
        for same in [
            "http://127.0.0.1:47155/nope.html?mail=a@b.test",
            "http://[::1]:80/a@b",
            "http://localhost:3000/users/a@b.com",
            "http://localhost/#/reset?email=a@b.com",
            "webpack://@babel/runtime/x.js",
            "https://unpkg.com/react@18/index.js",
            "http://***@h/",
            "mailto:a@b.com",
            "data:text/plain,a@b",
            "about:blank",
        ] {
            assert_eq!(mask_url(same), same);
            assert_eq!(mask_text(same), same);
        }
        for same in ["img/logo@2x.png", "logo@2x.png"] {
            assert_eq!(seal_value(&Value::dict(vec![("src".into(), s(same))])), Value::dict(vec![("src".into(), s(same))]));
        }
    }

    #[test]
    fn a_url_written_in_a_sentence_is_masked_where_it_stands() {
        for (given, shown) in [
            ("server answered 404 (http://u:pw@127.0.0.1:5/x?a=1)", "server answered 404 (http://***@127.0.0.1:5/x?a=1)"),
            ("boom [source: https://r:s%40t@h/p.html]", "boom [source: https://***@h/p.html]"),
            ("durl=http://u:UrlSecr...(+105 chars)", "durl=http://***...(+105 chars)"),
            ("malformed port in url 'http://user:Se/cre@h:1/x'", "malformed port in url 'http://***@h:1/x'"),
            ("bad 'http:\\\\a:b@h/'", "bad 'http:\\\\***@h/'"),
            ("see http://h:80, then mail a@b.com", "see http://h:80, then mail a@b.com"),
            ("server answered 404 (http://user:Se<c>r`et@h/x)", "server answered 404 (http://***@h/x)"),
            ("http: mail the man at a@b.com", "http: mail the man at a@b.com"),
            ("to http://app.io/go?next=http%3A%2F%2Fzed%3AWq9%40h%2Fx now", "to http://app.io/go?next=http%3A%2F%2F***%40h%2Fx now"),
            ("next=http://x.io/?a=http://u:pw@h", "next=http://x.io/?a=http://***@h"),
        ] {
            assert_eq!(mask_text(given), shown, "{given}");
        }
    }

    #[test]
    fn a_url_the_caller_handed_is_masked_where_it_is_quoted_back() {
        let quoted = Quoted::new(["--url=http://u:Se cret@h/", "http://u:Se/cr'et@h.io/", "remote-demo@p5", "a@b.com", "see http://h:80, then mail a@b.com"]);
        for (said, shown) in [
            ("unrecognized arguments: http://u:Se cret@h/", "unrecognized arguments: http://***@h/"),
            ("unknown repo 'http://u:Se cret@h/'; known: x", "unknown repo 'http://***@h/'; known: x"),
            ("bad \"http://u:Se/cr'et@h.io/\"", "bad \"http://***@h.io/\""),
            ("remote-demo@p5 mailed a@b.com", "remote-demo@p5 mailed a@b.com"),
            ("got see http://h:80, then mail a@b.com", "got see http://h:80, then mail a@b.com"),
        ] {
            assert_eq!(quoted.apply(said), shown);
        }
        let typed = Value::dict(vec![("value".into(), s("http://u:Se cret@h/")), ("reason".into(), s("got http://u:Se cret@h/"))]);
        let shown = Value::dict(vec![("value".into(), s("http://u:Se cret@h/")), ("reason".into(), s("got http://***@h/"))]);
        assert_eq!(quoted.seal_value(&typed), shown);
    }

    #[test]
    fn only_urls_and_iris_sentences_are_rewritten() {
        let named = |repo: &str, session: &str| Value::dict(vec![("repo".into(), s(repo)), ("session".into(), s(session))]);
        assert_eq!(seal_value(&named("http://user:pw@h/", "http://user:pw@h/")), named("http://***@h/", "http://***@h/"));
        assert_eq!(seal_value(&named("user:pw@h", "remote-demo@p5")), named(WITHHELD, "remote-demo@p5"));
        let url = "http://u:pass@h.io/";
        let row = |url: &str, said: &str, typed: &str| {
            Value::dict(vec![
                ("state".into(), s("fail:console")),
                ("verdict".into(), s("pass")),
                ("out".into(), s("/tmp/pass-shot.png")),
                ("name".into(), s("Password")),
                ("locator".into(), Value::dict(vec![("name".into(), s(typed))])),
                ("value".into(), s(typed)),
                ("text".into(), s(typed)),
                ("url".into(), s(url)),
                ("reason".into(), s(said)),
                ("console".into(), Value::List(vec![Value::dict(vec![("text".into(), s(said))])])),
                ("network".into(), Value::dict(vec![("failures".into(), Value::List(vec![Value::dict(vec![("url".into(), s(url))])]))])),
            ])
        };
        let masked = "http://***@h.io/";
        assert_eq!(seal_value(&row(url, "pass: see http://u:pass@h.io/", url)), row(masked, "pass: see http://***@h.io/", url));
    }
}
