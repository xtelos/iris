//! The page scripts the settle watch sends (P8-28), assembled from the pinned assets of P8-15 (`rust/crates/iris-js/assets/`) the way
//! `iris/jsprelude.py`, `ritual_capture.py` and `ritual_canvas.py` assemble them.
//!
//! The assets are the Python's string literals byte for byte, markers (`/*@iris:NAME*/`) and `%` placeholders kept, so the assembly is
//! the whole of what this file does: `expand` replaces markers with the prelude piece (a piece may name pieces, bounded at 8 rounds), and
//! the one `%` format the digest takes is applied here. `tests/settle_contract.rs` compares every expression this builds with the one the
//! frozen Python sends (`tests/data/settle-contract.json`), byte for byte.

use crate::consts;

macro_rules! pieces {
    ($($name:literal),* $(,)?) => {
        &[$(($name, include_str!(concat!("../../iris-js/assets/jsprelude/piece.", $name, ".js")))),*]
    };
}

/// Every prelude piece, by the name a marker carries.
const PIECES: &[(&str, &str)] = pieces![
    "boxVisible", "candidates", "clipBox", "closest", "cssHidden", "deepFromPoint", "describe", "describeNode", "flatParent", "flatWalk", "frameScope",
    "nodePath", "own", "plainField", "probePoints", "renderedText", "rootOf", "scrollParent", "secretField", "shown", "shows", "slotFallback", "walkRoots", "walkText",
];

const RULES: &str = include_str!("../../iris-js/assets/ritual_capture/CONTENT_RULES_JS.js");
const DIGEST_HEAD: &str = include_str!("../../iris-js/assets/ritual_capture/CONTENT_DIGEST_EXPR.1.js");
const DIGEST_TAIL: &str = include_str!("../../iris-js/assets/ritual_capture/CONTENT_DIGEST_EXPR.2.js");
const DOM_HEAD: &str = include_str!("../../iris-js/assets/ritual_capture/DOM_CONTENT_EXPR.1.js");
const DOM_TAIL: &str = include_str!("../../iris-js/assets/ritual_capture/DOM_CONTENT_EXPR.2.js");
const ELEMENT_STATE: &str = include_str!("../../iris-js/assets/assertions/ELEMENT_STATE.js");
const VISIBLE_TEXT: &str = include_str!("../../iris-js/assets/assertions/VISIBLE_TEXT.js");
const PAINT: &str = include_str!("../../iris-js/assets/ritual_canvas/CANVAS_PAINT_EXPR.js");
const CENSUS: &str = include_str!("../../iris-js/assets/ritual_canvas/CANVAS_CENSUS_EXPR.js");

/// `ritual_capture._CHROME_SELECTOR`: the page chrome a route's own content is not.
pub const CHROME_SELECTOR: &str = "nav, header, footer, [role=\"navigation\"], [role=\"banner\"], [role=\"contentinfo\"]";

/// `jsprelude.TOP_ELEMENT_COUNT`.
pub const TOP_ELEMENT_COUNT: &str = "document.getElementsByTagName('*').length";

/// `jsprelude._js_regex_alternation(_DOUBT_FOREIGN)`: the doubt words of every language the precise shield reads, as a JS regex alternation (the prelude stays ASCII: every non-ASCII
/// character is a `\uXXXX` escape). The `plainField` piece carries it as `@@FOREIGN@@` and `jsprelude` fills it at import. 985 bytes, SHA-256 `359f31a4b02b3fbc429bb9c09e047318a7a0d897e4e199a5e2903dc9cb7a0307` (the hole of
/// `actions_readbacks:plain_reading#1` in `SITES.json`, held by `tests/page_scripts.rs`).
pub const DOUBT_FOREIGN: &str = r#"kennwort|passwor|geheim|schl\u00fcssel|schluessel|sicherheit|zugang|best\u00e4tig|bestaetig|mot de passe|mot.de.passe|identifiant|secret|cl\u00e9|code de|contrase|clave|c\u00f3digo|secreto|llave|parola d|codice|segreto|chiave|senha|segredo|chave|wachtwoord|sleutel|toegang|pincode|sifre|\u015fifre|anahtar|gizli|parola|has\u0142o|haslo|klucz|tajne|\u043f\u0430\u0440\u043e\u043b|\u0441\u0435\u043a\u0440\u0435\u0442|\u043a\u043b\u044e\u0447|\u043a\u043e\u0434|\u0442\u043e\u043a\u0435\u043d|\u043f\u0438\u043d|\u5bc6\u7801|\u5bc6\u78bc|\u53e3\u4ee4|\u5bc6\u94a5|\u5bc6\u9470|\u9a8c\u8bc1\u7801|\u9a57\u8b49\u78bc|\u79d8\u5bc6|\u5b89\u5168\u7801|\u4ee4\u724c|mima|kouling|\u30d1\u30b9\u30ef\u30fc\u30c9|\u6697\u8a3c|\u6697\u53f7|\u30ed\u30b0\u30a4\u30f3|\u5408\u8a00\u8449|\u8a8d\u8a3c|\u30ef\u30f3\u30bf\u30a4\u30e0|\u30c8\u30fc\u30af\u30f3|\u9375|\ube44\ubc00|\uc554\ud638|\u0643\u0644\u0645\u0629|\u0631\u0645\u0632|\u05e1\u05d9\u05e1\u05de|\u092a\u093e\u0938\u0935\u0930\u094d\u0921"#;

/// `jsprelude._piece`: a piece is its source with leading and trailing newlines stripped (`plainField` with its foreign words filled in).
fn piece(name: &str) -> Option<std::borrow::Cow<'static, str>> {
    PIECES.iter().find(|(n, _)| *n == name).map(|(n, s)| {
        let trimmed = s.trim_matches('\n');
        if *n == "plainField" { std::borrow::Cow::Owned(trimmed.replace("@@FOREIGN@@", DOUBT_FOREIGN)) } else { std::borrow::Cow::Borrowed(trimmed) }
    })
}

/// `jsprelude.expand`: every `/*@iris:NAME*/` replaced by that piece, until none is left (a piece named twice is defined twice).
///
/// # Panics
/// A marker that names no piece, or pieces nested more than 8 deep: both are a defect of the assets, found by the first test, never by a page.
#[must_use]
pub fn expand(source: &str) -> String {
    let mut current = source.to_string();
    for _ in 0..8 {
        let mut out = String::with_capacity(current.len());
        let mut rest = current.as_str();
        let mut changed = false;
        while let Some(at) = rest.find("/*@iris:") {
            out.push_str(&rest[..at]);
            let tail = &rest[at + "/*@iris:".len()..];
            let name_len = tail.bytes().take_while(u8::is_ascii_alphabetic).count();
            if tail[name_len..].starts_with("*/") {
                let name = &tail[..name_len];
                out.push_str(&piece(name).unwrap_or_else(|| panic!("no such prelude piece: {name:?}")));
                rest = &tail[name_len + 2..];
                changed = true;
            } else {
                out.push_str("/*@iris:");
                rest = tail;
            }
        }
        out.push_str(rest);
        if !changed {
            return out;
        }
        current = out;
    }
    panic!("prelude pieces nest more than 8 deep (a cycle?)")
}

/// `_CONTENT_RULES_JS`: the walk both content expressions share, with its two `%` holes filled (`% (_CHROME_SELECTOR, WALK_LIMIT)`).
fn content_rules() -> String {
    // the `%` format is applied to the literal BEFORE `expand` (`expand((...) % (...))`), so a `%` inside a piece is never read as a hole
    let filled = RULES.replacen("%s", CHROME_SELECTOR, 1).replacen("%d", &consts::WALK_LIMIT.to_string(), 1).replace("%%", "%");
    expand(&filled)
}

/// `ritual_capture._CONTENT_DIGEST_EXPR`: `chars|nodes|els` of the visible, non-chrome content, over the page and every open shadow root.
#[must_use]
pub fn content_digest() -> String {
    format!("{DIGEST_HEAD}{}{DIGEST_TAIL}", content_rules())
}

/// `ritual_capture._DOM_CONTENT_EXPR`: does the page show content of its own (`true`), nothing at all (`false`), or only frames (`{unread: [...]}`).
/// `% _UNREAD_FRAMES_NAMED` is applied to the whole text, so the tail's one `%d` is the 8 and a `%` in the rules would be a defect.
#[must_use]
pub fn dom_content() -> String {
    format!("{DOM_HEAD}{}{}", content_rules(), crate::pagejs::pct(DOM_TAIL, &["8".to_string()]))
}

/// `assertions._ELEMENT_STATE`: one element's read for `check visible` (`irisBoxVisible` and `irisShows`), run with `this` bound to the node.
#[must_use]
pub fn element_state() -> String {
    expand(ELEMENT_STATE)
}

/// `assertions._VISIBLE_TEXT`: the page's painted text, open shadow roots included, a credential field masked.
#[must_use]
pub fn visible_text() -> String {
    expand(VISIBLE_TEXT)
}

/// `ritual_canvas._CANVAS_PAINT_EXPR`: per canvas `{w, h, read_ok, painted}`, as JSON text.
#[must_use]
pub fn canvas_paint() -> String {
    PAINT.replace("__CAP__", &consts::CANVAS_READ_CAP.to_string())
}

/// `ritual_canvas._CANVAS_CENSUS_EXPR`: what is ON the page that a canvas claim would have to cover, and what iris could not reach to find out.
#[must_use]
pub fn canvas_census() -> String {
    expand(CENSUS)
}

/// `jsprelude.pierce_count_expr`: how many elements `DOM.getDocument` with `pierce` would serialise, stopping past `limit`.
#[must_use]
pub fn pierce_count(limit: i64) -> String {
    format!(
        "(function irisPierceCount(limit){{ var n = 0, stack = [document]; while (stack.length) {{ var root = stack.pop(), all; try {{ all = root.querySelectorAll('*'); }} catch (e) {{ continue; }} n += all.length; if (n > limit) return n; for (var i = 0; i < all.length; i++) {{ var el = all[i]; if (el.shadowRoot) stack.push(el.shadowRoot); var t = el.localName; if (t === 'iframe' || t === 'frame') {{ try {{ if (el.contentDocument) stack.push(el.contentDocument); }} catch (e) {{}} }} }} }} return n; }})({limit})"
    )
}

/// `cdpdom.evaluate_with`'s declaration for an expression run with the roots as `irisClosedList`.
#[must_use]
pub fn closed_evaluate_declaration(expression: &str) -> String {
    format!("function(){{ var irisClosedList = Array.prototype.slice.call(arguments); return ({expression}\n); }}")
}
