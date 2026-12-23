//! `iris/withhold.py`: a credential never reaches a string, however the string is formatted (invariant I-5).
//!
//! TWO RULES, and the second exists only because the first cannot cover everything.
//!
//! 1. NEVER PUT THE VALUE IN THE STRING AT ALL. A typed value that went into a password field has
//!    [`withhold_detail`] applied to its detail BEFORE any reason is built from it, so a `Debug` print of the detail has
//!    no secret in it to escape. Redacting after formatting was the bug: `repr` writes a backslash, a control character
//!    or a quote as an escape, so the escaped text is not the password's own text and a plain replace misses it.
//! 2. WHERE A SECRET CAN ARRIVE FROM SOMEWHERE ELSE (a dialog message the page built out of what was typed, an
//!    exception's args, a page's own error text), [`scrub`] removes it, and removes every FORM of it: [`forms`]
//!    derives the secret as `repr`, `ascii`, JSON, URL and HTML encoding write it, and those written again. That is a
//!    net, not a guarantee, which is why rule 1 is the one that matters.
//!
//! A SCRUB MATCHES WITHOUT REGARD TO CASE (a page's `text-transform: uppercase` writes a listing as
//! `TWO ZEBRA-HUNTER-7741`): every form is matched case-insensitively exactly as the Python's `re.IGNORECASE` does
//! (which is NOT Unicode case folding: it lowercases both sides one character at a time and adds a table of
//! equivalences, see `pystr` and the `unicode_tables`), a form whose case mapping changes its length is added in its
//! mapped spellings, and a form shorter than [`FORM_FLOOR`] is only ever a whole-token match.
//!
//! THE MARKER IS NOT TEXT TO SCRUB AGAIN: a pass writes a private-use sentinel for each removal and turns it into
//! `[redacted]` only at the end, so no form can eat a marker this pass wrote.
//!
//! WHAT IS DELIBERATELY NOT HERE: the secret TYPE (no `Debug`, no `Display`) lives in `iris-session` with the sign-in
//! it belongs to (SPEC workspace table); a scrub takes the secrets as `&str` and this module never prints one.

use std::collections::BTreeSet;

use crate::pystr;
use crate::text;
use crate::value::Value;

/// What a withheld or scrubbed value reads as. Not the empty string: a reason with the value silently removed looks
/// like an app that typed nothing.
pub const REDACTED: &str = "[redacted]";

/// Below this many characters a password is scrubbed only as a whole token (exact mode).
pub const SHORT_PASSWORD: usize = 4;

/// Below this many characters a FORM of a secret is removed only where it stands alone, never as a substring.
pub const FORM_FLOOR: usize = 4;

/// The shortest leading run of a secret a `prefixes` scrub removes.
pub const PREFIX_FLOOR: usize = 3;

/// The detail fields that hold what was typed or what a field held.
pub const VALUE_FIELDS: [&str; 7] = ["text", "value_before", "value_after", "value_mid", "editable_before", "editable_after", "key"];

/// The fields of a row that are COMPUTED FROM THE RAW NAME: an offline oracle for what a scrub removed from the name.
pub const NAME_DERIVATIVES: [&str; 2] = ["name_digest", "name_chars"];

/// Derivation depth: two layers is a `%r` of a string that already holds a `%r`.
pub const DEPTH: usize = 2;

/// Past this many levels `scrub_deep` returns a container as it is (`withhold._DEEP_LIMIT`).
pub const DEEP_LIMIT: usize = 40;
/// The longest form whose leading runs the cut backstop looks for (`withhold._CUT_FORM_MAX`).
pub const CUT_FORM_MAX: usize = 256;

fn form_urlencoded(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for byte in s.bytes() {
        if byte < 128 && (byte.is_ascii_alphanumeric() || matches!(byte, b'*' | b'-' | b'.' | b'_')) {
            out.push(char::from(byte));
        } else if byte == b' ' {
            out.push('+');
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Every encoder the Python's `_encoders` lists, in its order.
fn encoders() -> [Box<dyn Fn(&str) -> String>; 16] {
    [
        Box::new(pystr::str_repr_inner),
        Box::new(|s| s.replace('\\', "\\\\").replace('\'', "\\'")),
        Box::new(pystr::ascii_inner),
        Box::new(|s| pystr::json_inner(s, true)),
        Box::new(|s| pystr::json_inner(s, false)),
        Box::new(|s| pystr::quote(s, "")),
        Box::new(pystr::quote_plus),
        Box::new(form_urlencoded),
        // `encodeURIComponent` and `encodeURI`, which a page's own script writes into an address
        Box::new(|s| pystr::quote(s, "-_.!~*'()")),
        Box::new(|s| pystr::quote(s, "-_.!~*'();,/?:@&=+$#")),
        Box::new(|s| pystr::html_escape(s, true)),
        Box::new(|s| pystr::html_escape(s, false)),
        Box::new(pystr::unicode_escape),
        // iris's OWN escapers, which a page's text goes through before it is stored
        Box::new(|s| text::printable(s, None).into_string()),
        Box::new(|s| text::listing(s).into_string()),
        Box::new(|s| text::flat(s, None, false).into_string()),
    ]
}

fn longest_first(a: &String, b: &String) -> std::cmp::Ordering {
    pystr::len(b).cmp(&pystr::len(a)).then_with(|| a.cmp(b))
}

/// `withhold.forms`: every spelling of `secret` a formatter writes, longest first. `secret` itself is among them.
#[must_use]
pub fn forms(secret: &str, depth: usize) -> Vec<String> {
    if secret.is_empty() {
        return Vec::new();
    }
    let encs = encoders();
    let mut seen: BTreeSet<String> = BTreeSet::from([secret.to_string()]);
    let mut layer: BTreeSet<String> = seen.clone();
    for _ in 0..depth {
        let mut next = BTreeSet::new();
        for s in &layer {
            for enc in &encs {
                let out = enc(s);
                if !out.is_empty() && !seen.contains(&out) {
                    next.insert(out);
                }
            }
        }
        seen.extend(next.iter().cloned());
        layer = next;
    }
    let mut out: Vec<String> = seen.into_iter().collect();
    out.sort_by(longest_first);
    out
}

fn prefix_forms(secret: &str) -> BTreeSet<String> {
    let chars: Vec<char> = secret.chars().collect();
    let mut out = BTreeSet::new();
    for size in PREFIX_FLOOR..chars.len() {
        let head: String = chars[..size].iter().collect();
        out.extend(forms(&head, 1).into_iter().filter(|f| pystr::len(f) >= PREFIX_FLOOR));
    }
    out
}

// The WHATWG percent-encode sets Chrome applies to a RAW value a page writes into an address.
const FRAGMENT_SET: &str = " \"<>`";
const QUERY_SET: &str = " \"#<>";
const PATH_SET: &str = " \"#<>?`{}|^";
const USERINFO_SET: &str = " \"#<>?`{}|^/:;=@[]";

fn percent(s: &str, encode: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for c in s.chars() {
        if encode.contains(c) || (c as u32) < 0x20 || (c as u32) >= 0x7F {
            let mut buf = [0u8; 4];
            for byte in c.encode_utf8(&mut buf).bytes() {
                out.push_str(&format!("%{byte:02X}"));
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn browser_forms(s: &str) -> BTreeSet<String> {
    let query_quote = format!("{QUERY_SET}'");
    BTreeSet::from([
        percent(s, FRAGMENT_SET),
        percent(s, QUERY_SET),
        percent(s, &query_quote),
        percent(s, PATH_SET),
        percent(&s.replace('\\', "/"), PATH_SET),
        percent(s, USERINFO_SET),
    ])
}

/// `secret` and what an address would hold of it once the URL parser had dropped its tabs and newlines.
fn bases(secret: &str) -> Vec<String> {
    let stripped: String = secret.chars().filter(|c| !matches!(c, '\t' | '\n' | '\r')).collect();
    let mut out = Vec::new();
    for b in [secret.to_string(), stripped] {
        if !b.is_empty() && !out.contains(&b) {
            out.push(b);
        }
    }
    out
}

/// The spellings of `form` whose LENGTH differs (`str.upper` writes `SS` for the sharp s).
fn case_forms(form: &str) -> BTreeSet<String> {
    let n = pystr::len(form);
    [pystr::upper(form), pystr::lower(form), pystr::casefold(form)].into_iter().filter(|c| pystr::len(c) != n).collect()
}

struct Entry {
    form: String,
    folded: String,
    only: bool,
}

/// What a scrub removes: `outer` forms go from the whole string, `inner` forms (pieces of the marker itself) only
/// from the text BETWEEN markers, `runs` are the leading runs of the cut backstop.
struct Plan {
    outer: Vec<Entry>,
    inner: Vec<Entry>,
    runs: Vec<String>,
    used: BTreeSet<char>,
}

impl Plan {
    fn is_empty(&self) -> bool {
        self.outer.is_empty() && self.inner.is_empty() && self.runs.is_empty()
    }

    /// A private-use character that is in no form and not in `text`: a removal's stand-in for the marker.
    fn sentinel(&self, text: &str) -> Option<char> {
        (0xE000u32..=0xF8FF).filter_map(char::from_u32).find(|c| !self.used.contains(c) && !text.contains(*c))
    }
}

fn plan(secrets: &[&str], prefixes: bool, standalone_below: usize) -> Plan {
    let mut exact: BTreeSet<String> = BTreeSet::new();
    let mut standalone: BTreeSet<String> = BTreeSet::new();
    let mut cut_forms: BTreeSet<String> = BTreeSet::new();
    for secret in secrets {
        if secret.is_empty() {
            continue;
        }
        let short = pystr::len(secret) < standalone_below;
        let mut gathered: BTreeSet<String> = BTreeSet::new();
        for base in bases(secret) {
            gathered.extend(forms(&base, DEPTH));
            gathered.extend(browser_forms(&base));
        }
        let snapshot: Vec<String> = gathered.iter().cloned().collect();
        for form in &snapshot {
            gathered.extend(case_forms(form));
        }
        gathered.remove("");
        let mut prefixed: BTreeSet<String> = BTreeSet::new();
        if prefixes && !short {
            prefixed = prefix_forms(secret);
            let snapshot: Vec<String> = prefixed.iter().cloned().collect();
            for form in &snapshot {
                prefixed.extend(case_forms(form));
            }
        }
        for form in gathered.union(&prefixed) {
            // THE FLOOR IS ON THE FORM: a secret of any length derives short forms.
            if short || pystr::len(form) < FORM_FLOOR {
                standalone.insert(form.clone());
            } else {
                exact.insert(form.clone());
            }
        }
        if !short {
            // THE BACKSTOP FOR A CUT MADE BEFORE A SCRUB: a leading run of a secret that ends exactly where a
            // `...(+N chars)` marker begins.
            for form in &gathered {
                let chars: Vec<char> = form.chars().collect();
                if chars.len() <= CUT_FORM_MAX {
                    for n in PREFIX_FLOOR..chars.len() {
                        cut_forms.insert(chars[..n].iter().collect());
                    }
                }
            }
        }
    }
    let mut every: Vec<String> = exact.union(&standalone).cloned().collect();
    every.sort_by(longest_first);
    let (mut outer, mut inner) = (Vec::new(), Vec::new());
    for form in every {
        let only = standalone.contains(&form) && !exact.contains(&form);
        let folded = pystr::casefold(&form);
        let entry = Entry { form, folded, only };
        if REDACTED_FOLDED.contains(&entry.folded) {
            inner.push(entry);
        } else {
            outer.push(entry);
        }
    }
    let mut runs: Vec<String> = cut_forms.into_iter().collect();
    runs.sort_by(longest_first);
    let used = outer.iter().chain(inner.iter()).flat_map(|e| e.form.chars()).filter(|c| ('\u{E000}'..='\u{F8FF}').contains(c)).collect();
    Plan { outer, inner, runs, used }
}

/// The marker, case-folded: a form that is a piece of it is applied only BETWEEN markers.
const REDACTED_FOLDED: &str = "[redacted]";

/// One pattern character as `re` compiles it under IGNORECASE.
struct PChar {
    c: char,
    cased: bool,
    lo: char,
    fixes: &'static [u32],
}

impl PChar {
    fn of(c: char) -> PChar {
        let lo = pystr::sre_lower(c);
        PChar { c, cased: pystr::sre_is_cased(c), lo, fixes: pystr::sre_fixes(lo) }
    }

    fn matches(&self, t: char) -> bool {
        if !self.cased {
            return self.c == t;
        }
        let lt = pystr::sre_lower(t);
        lt == self.lo || self.fixes.contains(&(lt as u32))
    }
}

/// `re.compile(re.escape(form) [with (?<!\w) and (?!\w)], re.IGNORECASE).sub(lambda m: mark, text)`.
fn rx_sub(text: &str, form: &str, standalone: bool, mark: char) -> String {
    let t: Vec<char> = text.chars().collect();
    let p: Vec<PChar> = form.chars().map(PChar::of).collect();
    let (n, m) = (t.len(), p.len());
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < n {
        let fits = i + m <= n
            && (!standalone || i == 0 || !pystr::is_word(t[i - 1]))
            && p.iter().zip(&t[i..i + m]).all(|(pc, &tc)| pc.matches(tc))
            && (!standalone || i + m == n || !pystr::is_word(t[i + m]));
        if fits {
            out.push(mark);
            i += m;
        } else {
            out.push(t[i]);
            i += 1;
        }
    }
    out
}

/// `_sub`: `text` with every entry's form (case-insensitively) replaced by `mark`, longest first. A form is looked for
/// in the case-folded text first, and the pattern is run only on a hit; BOTH tests must pass, as in the Python.
fn sub(text: &str, entries: &[Entry], mark: char) -> String {
    let mut text = text.to_string();
    let mut folded = pystr::casefold(&text);
    for entry in entries {
        if !folded.contains(&entry.folded) {
            continue;
        }
        let after = rx_sub(&text, &entry.form, entry.only, mark);
        if after != text {
            folded = pystr::casefold(&after);
            text = after;
        }
    }
    text
}

fn sub_between_markers(text: &str, entries: &[Entry], mark: char) -> String {
    if !text.contains(REDACTED) {
        return sub(text, entries, mark);
    }
    text.split(REDACTED).map(|seg| sub(seg, entries, mark)).collect::<Vec<_>>().join(REDACTED)
}

fn core(text: &str, plan: &Plan, mark: char) -> String {
    let out = sub(text, &plan.outer, mark);
    if plan.inner.is_empty() { out } else { sub_between_markers(&out, &plan.inner, mark) }
}

/// `_apply_cut_runs`: `text` with a leading run of a secret that ends exactly at a cut marker replaced by `mark`.
fn apply_cut_runs(text: &str, runs: &[String], mark: char) -> String {
    if !text.contains("...(+") {
        return text.to_string();
    }
    let mut chars: Vec<char> = text.chars().collect();
    let spots = cut_marker_starts(&chars);
    for &at in spots.iter().rev() {
        for run in runs {
            let rc: Vec<char> = run.chars().collect();
            if !rc.is_empty() && at >= rc.len() {
                let window: String = chars[at - rc.len()..at].iter().collect();
                if pystr::lower(&window) == pystr::lower(run) {
                    chars.splice(at - rc.len()..at, [mark]);
                    break;
                }
            }
        }
    }
    chars.into_iter().collect()
}

/// `re.compile(r"\.\.\.\(\+\d+ chars\)").finditer(text)`: the start of each marker, `\d` being any Unicode decimal digit.
fn cut_marker_starts(t: &[char]) -> Vec<usize> {
    const HEAD: [char; 5] = ['.', '.', '.', '(', '+'];
    const TAIL: [char; 7] = [' ', 'c', 'h', 'a', 'r', 's', ')'];
    let mut spots = Vec::new();
    let mut i = 0;
    while i < t.len() {
        if t.len() - i >= HEAD.len() && t[i..i + HEAD.len()] == HEAD {
            let mut j = i + HEAD.len();
            while j < t.len() && pystr::is_decimal(t[j]) {
                j += 1;
            }
            if j > i + HEAD.len() && t.len() - j >= TAIL.len() && t[j..j + TAIL.len()] == TAIL {
                spots.push(i);
                i = j + TAIL.len();
                continue;
            }
        }
        i += 1;
    }
    spots
}

/// `_scrub_query_values`: a query value that DECODES to something holding a secret form becomes `mark` whole.
fn scrub_query_values(text: &str, plan: &Plan, mark: char) -> String {
    if !text.contains('%') && !text.contains('+') {
        return text.to_string();
    }
    let t: Vec<char> = text.chars().collect();
    let n = t.len();
    let key_stop = |c: char| matches!(c, '=' | '&' | '#' | '?' | ';') || pystr::is_space(c);
    let value_stop = |c: char| matches!(c, '&' | '#' | ';' | '"' | '\'' | '<' | '>' | ']' | ')') || pystr::is_space(c);
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < n {
        // `(?<=[?&#])([^=&#?\s;]+)=([^&#\s;"'<>\])]*)`
        if i > 0 && matches!(t[i - 1], '?' | '&' | '#') {
            let mut j = i;
            while j < n && !key_stop(t[j]) {
                j += 1;
            }
            if j > i && j < n && t[j] == '=' {
                let mut k = j + 1;
                while k < n && !value_stop(t[k]) {
                    k += 1;
                }
                let key: String = t[i..j].iter().collect();
                let value: String = t[j + 1..k].iter().collect();
                let unq = pystr::unquote(&value);
                let unq_plus = pystr::unquote_plus(&value);
                let twice = pystr::unquote_plus(&unq_plus);
                let hit = [unq, unq_plus, twice].iter().any(|cand| core(cand, plan, mark) != *cand);
                if hit {
                    out.push_str(&key);
                    out.push('=');
                    out.push(mark);
                } else {
                    out.extend(&t[i..k]);
                }
                i = k;
                continue;
            }
        }
        out.push(t[i]);
        i += 1;
    }
    out
}

fn scrub_with(value: &str, plan: &Plan) -> String {
    if value.is_empty() || plan.is_empty() {
        return value.to_string();
    }
    // A sentinel that cannot be found is the Python's `ValueError`, which its `except` turns into the marker.
    let Some(mark) = plan.sentinel(value) else {
        return REDACTED.to_string();
    };
    let mut out = core(value, plan, mark);
    if !plan.runs.is_empty() {
        out = apply_cut_runs(&out, &plan.runs, mark);
    }
    out = scrub_query_values(&out, plan, mark);
    out.replace(mark, REDACTED)
}

/// `withhold.scrub`: `text` with every form of every secret replaced by [`REDACTED`].
///
/// `prefixes` also removes every leading run of three or more characters of each secret (and its forms): right for a
/// reason that names a typed value and wrong as a blanket over every tool error, where it would eat "pas" out of
/// "passed". `standalone_below` floors a secret shorter than that many characters to a whole-token match, and a FORM
/// shorter than [`FORM_FLOOR`] is a whole-token match whatever the secret's length. A URL's query value that decodes
/// to a secret is removed too, in whatever spelling. Longest first ACROSS every secret and form. Never panics.
#[must_use]
pub fn scrub(text: &str, secrets: &[&str], prefixes: bool, standalone_below: usize) -> String {
    if text.is_empty() {
        return String::new();
    }
    scrub_with(text, &plan(secrets, prefixes, standalone_below))
}

/// Text the PAGE wrote, with every typed value taken out of it, leading runs included: the one rule for a quote of a console record, a dialog message, a title or an element's text.
///
/// A run of [`FORM_FLOOR`] or more characters from the start of a value of [`SHORT_PASSWORD`] or more goes wherever it stands, a run of [`PREFIX_FLOOR`] only where it stands alone, and
/// a shorter value only whole. NEVER OVER A WHOLE ANSWER: iris's own words, a path, a ref or a name the caller acts on would lose "pass" from "passed".
#[must_use]
pub fn scrub_page(text: &str, secrets: &[&str]) -> String {
    scrub(text, secrets, true, SHORT_PASSWORD)
}

/// `withhold.scrub_deep`: `obj` with every string scrubbed, keys included, as a copy (the input is not mutated).
///
/// The single choke point for a structure that leaves iris. `keys` false leaves the dict KEYS alone (for a result whose
/// keys are iris's own vocabulary). `vocabulary` names dict keys whose STRING value, at any depth, is iris's own word
/// and is kept as it is (`state`, `verb`, a `ref` token). With nothing to remove, the result equals `obj`. Past 40
/// levels a container is returned as it is.
#[must_use]
pub fn scrub_deep(obj: &Value, secrets: &[&str], prefixes: bool, standalone_below: usize, keys: bool, vocabulary: &[&str]) -> Value {
    let plan = plan(secrets, prefixes, standalone_below);
    if plan.is_empty() {
        return obj.clone();
    }
    deep(obj, &plan, 0, keys, vocabulary)
}

fn is_word(value: &Value) -> bool {
    match value {
        Value::Str(_) => true,
        Value::List(rows) => rows.iter().all(|v| matches!(v, Value::Str(_))),
        Value::Null | Value::Bool(_) | Value::Int(_) | Value::BigInt(_) | Value::Float(_) | Value::Dict(_) => false,
    }
}

fn deep(obj: &Value, plan: &Plan, depth: usize, keys: bool, vocabulary: &[&str]) -> Value {
    match obj {
        Value::Str(s) => Value::Str(scrub_with(s, plan)),
        Value::Dict(items) => {
            if depth > DEEP_LIMIT {
                return obj.clone();
            }
            let mut out = Value::Dict(Vec::new());
            for (k, v) in items {
                let key = if keys { scrub_with(k, plan) } else { k.clone() };
                let value = if vocabulary.contains(&k.as_str()) && is_word(v) { v.clone() } else { deep(v, plan, depth + 1, keys, vocabulary) };
                out.insert(&key, value);
            }
            drop_name_derivatives(obj, &mut out);
            out
        }
        Value::List(rows) => {
            if depth > DEEP_LIMIT {
                return obj.clone();
            }
            Value::List(rows.iter().map(|v| deep(v, plan, depth + 1, keys, vocabulary)).collect())
        }
        Value::Null | Value::Bool(_) | Value::Int(_) | Value::BigInt(_) | Value::Float(_) => obj.clone(),
    }
}

/// `withhold.drop_name_derivatives`: `after` (a scrubbed copy of the dict `before`) without [`NAME_DERIVATIVES`] when
/// its `name` changed.
pub fn drop_name_derivatives(before: &Value, after: &mut Value) {
    let Some(Value::Str(name)) = before.get("name") else {
        return;
    };
    if after.get("name") != Some(&Value::Str(name.clone())) {
        if let Value::Dict(items) = after {
            items.retain(|(k, _)| !NAME_DERIVATIVES.contains(&k.as_str()));
        }
    }
}

/// `withhold.withhold_detail`: a copy of a step detail with every value field replaced, and `sensitive` set.
///
/// A present value that is neither `None` nor the empty string becomes [`REDACTED`]; `None` and `""` stay, because they
/// carry no secret and the effect verdict reads them. A detail that is not a dict is returned as it is.
#[must_use]
pub fn withhold_detail(detail: &Value) -> Value {
    let Value::Dict(items) = detail else {
        return detail.clone();
    };
    let mut out = Value::Dict(items.clone());
    for key in VALUE_FIELDS {
        match out.get(key) {
            None | Some(Value::Null) => {}
            Some(Value::Str(s)) if s.is_empty() => {}
            Some(_) => out.insert(key, Value::Str(REDACTED.to_string())),
        }
    }
    out.insert("sensitive", Value::Bool(true));
    out
}
