//! Python's `text.printable` for strings that can hold a LONE SURROGATE, which a Rust `String` cannot.
//!
//! The frozen Python reads a profile file's name with `surrogateescape` (a byte that is not UTF-8 becomes U+DC80..U+DCFF) and a JSON
//! `"\ud800"` escape as a lone surrogate, and `doctor` echoes them: `file: "\xdcff.json"`, `key: "\xd800"`. This crate stands each
//! lone surrogate U+D800..U+DFFF in a `String` as TWO characters, the noncharacter U+10FFFF followed by U+F0000 + (cp - U+D800), and
//! prints the pair the way Python prints the surrogate. A real character anywhere in the supplementary planes (U+100000 included, which
//! an earlier one-character stand-in confused with a surrogate) prints as Python prints it, `\x100000`. The one remaining collision is
//! no collision at all: a REAL U+10FFFF entering this crate (from a file name, a JSON string or a path) is written doubled
//! ([`encode_real`]), so a marker followed by a plane-15 character is always a stand-in and a doubled marker is always the character.

use std::ffi::OsStr;

use iris_verdict::text;

use iris_verdict::standin::{BASE, MARK};

/// Append the stand-in for the lone surrogate `cp` (U+D800..U+DFFF).
pub fn push_stand_in(out: &mut String, cp: u32) {
    iris_verdict::standin::push(out, cp);
}

/// Text read from OUTSIDE (a file name, a JSON string, a path) with every real U+10FFFF doubled, so that no input can be mistaken for a
/// stand-in. Call it on every string that enters the crate from the world and on nothing that was built here.
#[must_use]
pub fn encode_real(s: &str) -> String {
    if !s.contains(MARK) {
        return s.to_string();
    }
    s.chars().flat_map(|c| if c == MARK { vec![MARK, MARK] } else { vec![c] }).collect()
}

/// The surrogate a character pair stands for, when it is a stand-in pair.
fn pair(first: char, second: Option<char>) -> Option<u32> {
    if first != MARK {
        return None;
    }
    let n = second? as u32;
    (BASE..BASE + 0x800).contains(&n).then(|| 0xD800 + (n - BASE))
}

/// An escaped string, as `text::Escaped` is.
pub struct Printed(String);

impl Printed {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn into_string(self) -> String {
        self.0
    }
}

/// `text.printable(s, limit)`: a lone surrogate prints as `\xd800` (Python's `\x%02x` of its code point).
#[must_use]
pub fn printable(s: &str, limit: Option<usize>) -> Printed {
    let chars: Vec<char> = s.chars().collect();
    if !chars.contains(&MARK) {
        return Printed(text::printable(s, limit).into_string());
    }
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        if let Some(cp) = pair(chars[i], chars.get(i + 1).copied()) {
            out.push_str(&format!("\\x{cp:02x}"));
            i += 2;
        } else if chars[i] == MARK && chars.get(i + 1) == Some(&MARK) {
            out.push_str(text::printable(&MARK.to_string(), None).as_str());
            i += 2;
        } else {
            out.push_str(text::printable(&chars[i].to_string(), None).as_str());
            i += 1;
        }
    }
    Printed(match limit {
        Some(n) => text::cut_text(&out, n),
        None => out,
    })
}

/// A file name as the Python holds it (`os.fsdecode`): valid UTF-8 as it is, each byte that is not part of a valid sequence as the
/// stand-in for U+DC00 + byte.
#[cfg(unix)]
#[must_use]
pub fn fsdecode(name: &OsStr) -> String {
    use std::os::unix::ffi::OsStrExt;
    let mut out = String::new();
    let mut rest = name.as_bytes();
    loop {
        match std::str::from_utf8(rest) {
            Ok(s) => {
                out.push_str(&encode_real(s));
                return out;
            }
            Err(e) => {
                let (good, bad) = rest.split_at(e.valid_up_to());
                out.push_str(&encode_real(std::str::from_utf8(good).unwrap_or("")));
                let skip = e.error_len().unwrap_or(bad.len());
                for &b in &bad[..skip] {
                    push_stand_in(&mut out, 0xDC00 + u32::from(b));
                }
                rest = &bad[skip..];
            }
        }
    }
}

#[cfg(not(unix))]
#[must_use]
pub fn fsdecode(name: &OsStr) -> String {
    name.to_string_lossy().into_owned()
}

/// Python's sort order for such strings: by code point, a lone surrogate as the surrogate it is.
#[must_use]
pub fn sort_key(s: &str) -> Vec<u32> {
    let chars: Vec<char> = s.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        if let Some(cp) = pair(chars[i], chars.get(i + 1).copied()) {
            out.push(cp);
            i += 2;
        } else if chars[i] == MARK && chars.get(i + 1) == Some(&MARK) {
            out.push(MARK as u32);
            i += 2;
        } else {
            out.push(chars[i] as u32);
            i += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stand(cp: u32) -> String {
        let mut s = String::new();
        push_stand_in(&mut s, cp);
        s
    }

    #[test]
    fn a_lone_surrogate_prints_as_python_prints_it() {
        assert_eq!(printable(&stand(0xD800), None).as_str(), "\\xd800");
        assert_eq!(printable(&format!("a{}b", stand(0xDCFF)), None).as_str(), "a\\xdcffb");
        assert_eq!(printable("plain", Some(40)).as_str(), "plain");
        assert!(printable(&format!("{}x", stand(0xDC80).repeat(30)), Some(40)).as_str().contains("...(+"));
    }

    #[test]
    fn a_real_supplementary_character_prints_as_python_prints_it() {
        // the one-character stand-in confused U+100000..U+1007FF with a surrogate; Python prints each as the code point it is
        for (c, want) in [('\u{100000}', "\\x100000"), ('\u{1007FF}', "\\x1007ff"), ('\u{100800}', "\\x100800"), ('\u{10FFFF}', "\\x10ffff"), ('\u{F0000}', "\\xf0000")] {
            assert_eq!(printable(&c.to_string(), None).as_str(), want, "{c:?}");
        }
        // and a real U+10FFFF, alone, beside an ordinary character, or followed by the very character a stand-in's second half is, is itself
        assert_eq!(printable(&encode_real("\u{10FFFF}a"), None).as_str(), "\\x10ffffa");
        assert_eq!(printable(&encode_real("\u{10FFFF}\u{F0000}"), None).as_str(), "\\x10ffff\\xf0000");
        assert_eq!(printable(&format!("{}{}", encode_real("\u{10FFFF}"), stand(0xD800)), None).as_str(), "\\x10ffff\\xd800");
    }

    #[test]
    fn an_invalid_file_name_byte_is_the_surrogate_escape_and_sorts_by_it() {
        use std::os::unix::ffi::OsStrExt;
        let name = fsdecode(OsStr::from_bytes(b"\xff.json"));
        assert_eq!(printable(&name, None).as_str(), "\\xdcff.json");
        assert!(sort_key(&name) < sort_key("\u{e000}"), "U+DCFF sorts below U+E000");
        assert!(sort_key(&name) > sort_key("z"));
    }
}
