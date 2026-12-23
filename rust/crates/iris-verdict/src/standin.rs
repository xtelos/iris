//! The STAND-IN for a lone surrogate (P8-35): a Python `str` can hold U+D800..U+DFFF on its own (`json.loads` reads `"\ud800"` that way, and a page can put one in
//! an accessible name or a title), a Rust `String` cannot. Each lone surrogate is stood in as TWO characters, the noncharacter U+10FFFF followed by U+F0000 plus
//! the offset from U+D800, and a REAL U+10FFFF entering the crate from outside is written doubled, so a marker followed by a plane-15 character is always a
//! stand-in and a doubled marker is always the character.
//!
//! This is the one definition. `iris-session`'s `pyprint` and `iris-script`'s `pyrepr` read the same encoding for profile files and flow documents; the page-text
//! escapes of [`crate::text`] read it so a name or a title a page built from a lone surrogate prints as the Python prints it (`\xd800`), and `iris-state`'s
//! `json::loads_standin` writes it for every reply the browser sends.

/// The first character of a stand-in pair (and the one a real U+10FFFF is doubled as).
pub const MARK: char = '\u{10FFFF}';
/// The second character of a stand-in is `BASE + (surrogate - 0xD800)`.
pub const BASE: u32 = 0xF_0000;

/// Append the stand-in for the lone surrogate `cp` (U+D800..U+DFFF).
pub fn push(out: &mut String, cp: u32) {
    out.push(MARK);
    out.push(char::from_u32(BASE + (cp - 0xD800)).unwrap_or('\u{1}'));
}

/// The surrogate a character pair stands for, when it is a stand-in pair.
#[must_use]
pub fn pair(first: char, second: Option<char>) -> Option<u32> {
    if first != MARK {
        return None;
    }
    let n = second? as u32;
    (BASE..BASE + 0x800).contains(&n).then(|| 0xD800 + (n - BASE))
}

/// One unit of a stand-in string as the Python's `str` holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unit {
    Char(char),
    /// A lone surrogate, as its code point.
    Surrogate(u32),
}

/// The units of `s`: a stand-in pair is one surrogate, a doubled marker is the one real character.
#[must_use]
pub fn units(s: &str) -> Vec<Unit> {
    let chars: Vec<char> = s.chars().collect();
    let mut out = Vec::with_capacity(chars.len());
    let mut i = 0;
    while i < chars.len() {
        if let Some(cp) = pair(chars[i], chars.get(i + 1).copied()) {
            out.push(Unit::Surrogate(cp));
            i += 2;
        } else if chars[i] == MARK && chars.get(i + 1) == Some(&MARK) {
            out.push(Unit::Char(MARK));
            i += 2;
        } else {
            out.push(Unit::Char(chars[i]));
            i += 1;
        }
    }
    out
}

/// Does `s` hold the marker at all (so it can hold a stand-in or a doubled real character)?
#[must_use]
pub fn has_marker(s: &str) -> bool {
    s.contains(MARK)
}

/// `len(s)` in the Python: a stand-in pair is one character, a doubled marker is one.
#[must_use]
pub fn len(s: &str) -> usize {
    if !has_marker(s) {
        return s.chars().count();
    }
    units(s).len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pair_is_one_surrogate_and_a_doubled_marker_is_the_real_character() {
        let mut s = String::from("a");
        push(&mut s, 0xD800);
        s.push('b');
        assert_eq!(units(&s), vec![Unit::Char('a'), Unit::Surrogate(0xD800), Unit::Char('b')]);
        assert_eq!(len(&s), 3);
        assert_eq!(units("\u{10FFFF}\u{10FFFF}"), vec![Unit::Char(MARK)]);
        assert_eq!(len("\u{10FFFF}\u{10FFFF}x"), 2);
        // a marker followed by anything else is a marker
        assert_eq!(units("\u{10FFFF}a"), vec![Unit::Char(MARK), Unit::Char('a')]);
        assert_eq!(pair(MARK, Some('\u{F0000}')), Some(0xD800));
        assert_eq!(pair(MARK, Some('\u{F0800}')), None);
    }
}
