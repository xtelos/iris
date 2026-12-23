//! Where the document ENDED against where it was asked for (P8-30; `iris/ritual_attribution.py`): `unverified:elsewhere` (another origin) and the
//! `moved` caveat (another path of the same origin), with the two comparisons that decide between them.
//!
//! The origin comparison **fails closed** (P7-25 review, HIGH). Both sides with a host compare by (scheme, IDNA host, default port normalised): another
//! port, another host and `http` to `https` are all another origin. A document with NO host (`data:`, `blob:`, `about:blank`, `chrome-error:` without an
//! authority, `file:`) has no origin to compare, which a first version read as "nothing to object to" and gave `pass` over a `data:` page a flow had
//! navigated to; now it is a DIFFERENT origin unless it is the very document asked for, and a host on one side only is always different.
//! `view-source:` is peeled from both sides first (it is not an origin); `blob:` is not (a blob is what a script made).
//!
//! The IDNA step is `host.encode("idna")` of CPython: nameprep, then punycode per label, ported whole in `crate::idna` (P8-30 review, review finding 2:
//! a first version punycoded without the mapping and read `http://stra\u{df}e.x/` and Chrome's `xn--strae-oqa` as the SAME origin, where the Python maps
//! U+00DF to `ss` and says `unverified:elsewhere`). A name the codec refuses is kept as it is and compares unequal, as in the Python.

use iris_session::chromeurl;
use iris_verdict::text;

use crate::netwatch;

/// How much of a page-chosen url a reason carries (`_MOVED_URL_LIMIT`).
const MOVED_URL_LIMIT: usize = 200;

/// `_show_url`: a url as a reason prints it: control and bidi characters escaped, length bounded.
#[must_use]
pub fn show_url(url: &str) -> String {
    text::printable(&iris_verdict::userinfo::mask_address(url), Some(MOVED_URL_LIMIT)).into_string()
}

fn is_unreserved(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~')
}

/// `_normal_escapes`: `path` with literal non-ASCII escaped, unreserved escapes decoded, other hex upper-cased.
fn normal_escapes(path: &str) -> String {
    // `quote(path, safe=chr(0x21)..chr(0x7e))`: everything outside 0x21..0x7e is percent-encoded as UTF-8, upper-case hex
    let mut quoted = String::with_capacity(path.len());
    for c in path.chars() {
        if ('\u{21}'..='\u{7e}').contains(&c) {
            quoted.push(c);
        } else {
            let mut buf = [0u8; 4];
            for byte in c.encode_utf8(&mut buf).bytes() {
                quoted.push_str(&format!("%{byte:02X}"));
            }
        }
    }
    // `_ESCAPE.sub(one, ...)`: an escape of an unreserved character decodes, every other keeps its bytes with the hex digits upper-cased
    let chars: Vec<char> = quoted.chars().collect();
    let mut out = String::with_capacity(quoted.len());
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '%' && i + 2 < chars.len() && chars[i + 1].is_ascii_hexdigit() && chars[i + 2].is_ascii_hexdigit() {
            let hex: String = chars[i + 1..=i + 2].iter().collect();
            let decoded = char::from(u8::from_str_radix(&hex, 16).expect("two hex digits"));
            if is_unreserved(decoded) {
                out.push(decoded);
            } else {
                out.push('%');
                out.push_str(&hex.to_ascii_uppercase());
            }
            i += 3;
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    out
}

/// `_normal_path`: a path with the spellings of ONE page removed (P7-15). Over-matches on purpose (the error direction is the safe one for an opt-in
/// strictness: two spellings wrongly read as the same page cost a missed move, the opposite error false-reds a healthy `/x` to `/x/`).
#[must_use]
pub fn normal_path(path: &str) -> String {
    let mut decoded = normal_escapes(path);
    for index in ["/index.html", "/index.htm"] {
        if let Some(stripped) = decoded.strip_suffix(index) {
            decoded = stripped.to_string();
            break;
        }
    }
    decoded.trim_end_matches('/').to_string()
}

/// `urllib.parse.unquote`: percent escapes decoded as UTF-8, an invalid sequence becoming U+FFFD.
fn unquote(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() && bytes[i + 1].is_ascii_hexdigit() && bytes[i + 2].is_ascii_hexdigit() {
            out.push(u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..=i + 2]).expect("ascii"), 16).expect("two hex digits"));
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `_normal_route`: a hash route reduced to what names the route: no `#!`/`#/` lead, no query, no tail slash.
fn normal_route(fragment: &str) -> String {
    let u = unquote(fragment);
    let head = u.split('?').next().unwrap_or("");
    head.trim_start_matches(['/', '!']).trim_end_matches('/').to_string()
}

/// `_idna`: `host` as Chrome's `location.href` spells it: punycode for an international name, lower-cased. A name the codec cannot encode is kept as
/// it is (it then simply compares unequal). The codec is ported whole (`crate::idna`): nameprep maps what Chrome keeps.
#[must_use]
pub fn idna(host: &str) -> String {
    crate::idna::idna(host)
}

type Key = (Option<String>, Option<String>, Option<String>);

/// `_origin_key`: `(scheme, host, port)` as the origin comparison reads `url`. A url with no authority has no host.
fn origin_key(url: &str) -> Key {
    let (scheme, host, port) = netwatch::origin_of(&chromeurl::effective(url));
    (scheme, host.map(|h| idna(&h)), port)
}

/// `_label`: how a sentence names an origin: `scheme://host:port`, or for a document with no host just `scheme:`.
fn label(url: &str, key: &Key) -> String {
    let (scheme, host, port) = key;
    if let Some(host) = host.as_deref().filter(|h| !h.is_empty()) {
        let said = format!("{}://{host}{}", scheme.as_deref().unwrap_or("None"), port.as_deref().filter(|p| !p.is_empty()).map(|p| format!(":{p}")).unwrap_or_default());
        return text::printable(&said, Some(120)).into_string();
    }
    text::printable(&format!("{}:", chromeurl::scheme_of(url).unwrap_or_else(|| "(no scheme)".to_string())), Some(40)).into_string()
}

/// `_same_hostless_document`: is `ended` the very document `asked` named, for urls with no host? Compared as strings after the spellings Chrome itself
/// changes (percent-encoding, a fragment) and nothing else.
fn same_hostless_document(asked: &str, ended: &str) -> bool {
    let plain = |u: &str| unquote(&chromeurl::effective(u)).split('#').next().unwrap_or("").to_string();
    plain(asked) == plain(ended)
}

/// `_peel_view_source`: `url` without its `view-source:` prefixes (bounded), else as it is.
fn peel_view_source(url: &str) -> String {
    let mut url = url.to_string();
    for _ in 0..16 {
        if chromeurl::scheme_of(&url).as_deref() != Some("view-source") {
            break;
        }
        match chromeurl::inner(&url) {
            Some(inner) => url = inner,
            None => break,
        }
    }
    url
}

/// The two origins of a document that ended on another origin than it was asked for, as a sentence names them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Elsewhere {
    pub asked: String,
    pub ended: String,
}

/// `ended_elsewhere(asked, ended)`: `Some` when a document asked for at `asked` ended on ANOTHER origin, else `None`. THE ONE COMPARISON.
#[must_use]
pub fn ended_elsewhere(asked: &str, ended: &str) -> Option<Elsewhere> {
    let (asked, ended) = (peel_view_source(asked), peel_view_source(ended));
    let (want, got) = (origin_key(&asked), origin_key(&ended));
    let has = |k: &Key| k.1.as_deref().is_some_and(|h| !h.is_empty());
    if has(&want) && has(&got) {
        if want == got {
            return None;
        }
    } else if !has(&want) && !has(&got) && same_hostless_document(&asked, &ended) {
        return None;
    }
    Some(Elsewhere { asked: label(&asked, &want), ended: label(&ended, &got) })
}

/// A document asked for at one path that ended on another of the SAME origin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Moved {
    pub asked: String,
    pub ended: String,
}

/// `moved_between(asked, ended)`: `Some` when a document asked for at one path ended on another of the SAME origin. The FRAGMENT is compared only
/// when the asked url HAS one (a hash route the caller addressed); a fragment the app appends to a url that asked for none is an anchor or a router's.
#[must_use]
pub fn moved_between(asked: &str, ended: &str) -> Option<Moved> {
    let (want, got) = (origin_key(asked), origin_key(ended));
    let has = |k: &Key| k.1.as_deref().is_some_and(|h| !h.is_empty());
    if !(has(&want) && has(&got)) || want != got {
        return None;
    }
    let (asked_path, ended_path) = (netwatch::path_of(asked)?, netwatch::path_of(ended)?);
    let mut moved = normal_path(&asked_path) != normal_path(&ended_path);
    if !moved {
        let asked_frag = asked.split_once('#').map_or("", |(_, f)| f);
        if !asked_frag.is_empty() {
            moved = normal_route(asked_frag) != normal_route(ended.split_once('#').map_or("", |(_, f)| f));
        }
    }
    moved.then(|| Moved { asked: asked.to_string(), ended: ended.to_string() })
}

/// `moved_note`: the caveat appended to a reason when the document ended on another path of its origin.
#[must_use]
pub fn moved_note(moved: &Moved) -> String {
    format!("the document ended on {}, not {}; iris judged the page it ended on", show_url(&moved.ended), show_url(&moved.asked))
}

/// `moved_note(moved, judged=False)`: for a caller that judged nothing (a session open): it says where the session is, and never claims a judgment that did
/// not happen.
#[must_use]
pub fn moved_note_unjudged(moved: &Moved) -> String {
    format!("the document ended on {}, not {}; the session is on the page it ended on", show_url(&moved.ended), show_url(&moved.asked))
}

/// `moved_arm_reason`: the `unverified:moved` arm's own sentence (`--stay`, or a profile's `stay`).
#[must_use]
pub fn moved_arm_reason(moved: &Moved) -> String {
    format!(
        "the document ended on {}, not {}; --stay asked iris to read a moved path as not the page it was asked about, and it judged nothing past that",
        show_url(&moved.ended),
        show_url(&moved.asked)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn another_port_host_or_scheme_is_another_origin_and_the_same_origin_is_not() {
        assert!(ended_elsewhere("http://localhost:3000/a", "http://localhost:3000/b").is_none());
        assert_eq!(ended_elsewhere("http://localhost:3000/a", "http://localhost:3001/a"), Some(Elsewhere { asked: "http://localhost:3000".into(), ended: "http://localhost:3001".into() }));
        assert!(ended_elsewhere("http://h/", "https://h/").is_some());
        assert!(ended_elsewhere("http://h:80/", "http://h/").is_none(), "the default port is normalised");
        assert!(ended_elsewhere("http://H/", "http://h/").is_none());
    }

    #[test]
    fn a_hostless_end_is_elsewhere_unless_it_is_the_very_document_asked_for() {
        assert!(ended_elsewhere("http://h/", "data:text/html,x").is_some());
        assert!(ended_elsewhere("http://h/", "chrome-error://chromewebdata/").is_some());
        assert!(ended_elsewhere("data:text/html,x", "data:text/html,x").is_none());
        assert!(ended_elsewhere("data:text/html,x", "data:text/html,y").is_some());
        assert_eq!(ended_elsewhere("http://h/", "about:blank").unwrap().ended, "about:");
    }

    #[test]
    fn view_source_is_peeled_from_both_sides() {
        assert!(ended_elsewhere("view-source:http://h/x", "http://h/x").is_none());
        assert!(ended_elsewhere("view-source:http://h/x", "http://other/x").is_some());
    }

    #[test]
    fn a_path_move_is_read_through_the_spellings_of_one_page() {
        let m = |a: &str, b: &str| moved_between(a, b).is_some();
        assert!(!m("http://h/x", "http://h/x/"));
        assert!(!m("http://h/x/index.html", "http://h/x"));
        assert!(!m("http://h/%7Euser", "http://h/~user"));
        assert!(m("http://h/%2f", "http://h//"), "an escaped slash is not a slash");
        assert!(m("http://h/a", "http://h/b"));
        assert!(!m("http://h/a", "http://h/a#frag"), "a fragment the app adds is its own business");
        assert!(m("http://h/a#diagram/overview", "http://h/a#archive?view=grid"), "a hash route the caller addressed is compared");
        assert!(!m("http://h/a#/route/", "http://h/a#route"));
        assert!(moved_between("http://h/a", "http://other/b").is_none(), "another origin is `elsewhere`, never `moved`");
        assert!(moved_between("view-source:http://h/a", "http://h/b").is_none(), "no authority on one side, no move");
    }

    #[test]
    fn the_unquote_and_the_escapes_are_urllibs() {
        assert_eq!(unquote("a%20b%e2%82%ac%zz%"), "a b\u{20ac}%zz%");
        assert_eq!(normal_escapes("/\u{e9}%41%2f%7e"), "/%C3%A9A%2F~");
        assert_eq!(normal_path("/a/index.htm"), "/a");
        assert_eq!(normal_path("/a/index.htm/"), "/a/index.htm", "the index is dropped only when it is the last segment");
        assert_eq!(normal_route("%2F!x/y?q=1"), "x/y");
    }

    #[test]
    fn an_international_host_is_punycoded_as_chrome_spells_it() {
        assert_eq!(idna("b\u{fc}cher.example"), "xn--bcher-kva.example");
        assert_eq!(idna("EXAMPLE.com"), "example.com");
        assert_eq!(idna("\u{65e5}\u{672c}\u{8a9e}.jp"), "xn--wgv71a119e.jp");
        assert!(ended_elsewhere("http://b\u{fc}cher.example/", "http://xn--bcher-kva.example/").is_none());
    }

    #[test]
    fn the_moved_note_escapes_what_the_page_chose() {
        let said = moved_note(&Moved { asked: "http://h/a".into(), ended: "http://h/b\nc".into() });
        assert_eq!(said, "the document ended on http://h/b\\nc, not http://h/a; iris judged the page it ended on");
    }
    #[test]
    fn a_url_a_page_chose_is_shown_bounded_at_two_hundred_characters() {
        let at = |n: usize| show_url(&format!("http://h/{}", "a".repeat(n - "http://h/".len())));
        assert_eq!(at(200), format!("http://h/{}", "a".repeat(191)), "exactly the limit is shown whole");
        let cut = at(201);
        assert_ne!(cut, format!("http://h/{}", "a".repeat(192)), "one over is cut and says so: {cut}");
        assert!(cut.starts_with(&format!("http://h/{}", "a".repeat(191))), "{cut}");
    }
}
