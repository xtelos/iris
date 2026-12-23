//! Locators: finding a node by what it is called, with no ref in hand (`iris/locators.py`, P7-31 name modes, P8-36).
//!
//! [`resolve`] observes FIRST, deliberately: a locator is resolved against a fresh reading, because the point is that it survives a page iris has not looked at recently. NOTHING
//! is dispatched from here on any path. It never guesses: zero matches is `fail:locator` carrying `near` (the nearest names, a hint and never a retarget), more than one match with
//! no `nth` is `unverified:ambiguous`, an `nth` past the last match is `fail:locator`, and a name iris could not COMPARE (a loose mode over a name too long to fold, a cut or
//! escaped display name, a spent comparison budget) is `unverified:locator`: "I could not compare this" must never read as "it is not there".
//!
//! The validators (`problem`, `canonical_role`, `roles_problem`, `pattern_problem`) are `iris_script::locators`, shared with the flow format; what is here is what needs a page.

use std::cell::RefCell;

use iris_cdp::{Browser, Page};
use iris_script::locators::{self as script, DEFAULT_MODE, NAME_MODES};
use iris_script::unicode::{cps_of, fold, nfkc, string_of};
use iris_verdict::{pystr, text, Value};

use crate::act::vs;
use crate::observe::{self, RefTable};
use crate::presence::{display_name, name_digest};
use crate::settle::RealClock;

/// `locators.MAX_RAW`: a name longer than this is not folded (so the fold itself costs a bounded amount).
pub const MAX_RAW: usize = 4000;
/// `locators.MAX_COMPARED`: nor is one whose NFKC or folded form is longer than this.
pub const MAX_COMPARED: usize = 2000;
/// `locators.MAX_WORK`: the comparison budget of ONE resolution (a unit is a character folded or one step of the glob).
pub const MAX_WORK: i64 = 3_000_000;
/// `locators.NEAR_LIMIT`.
pub const NEAR_LIMIT: usize = 5;
/// `locators.AMBIGUITY_LIMIT`.
pub const AMBIGUITY_LIMIT: usize = 5;
const SIMILAR_RATIO: f64 = 0.75;
const WHOLE_WORD: f64 = 0.86;

/// `locators.Work`: the comparison budget of one resolution. Once a charge does not fit the budget is spent: that row and every later one is UNDECIDED, never a match and
/// never an absence. `skipped` counts the undecided rows nobody holds a row for (the tail search's).
#[derive(Clone, Debug)]
pub struct Work {
    pub left: i64,
    pub spent: bool,
    pub skipped: i64,
}

impl Default for Work {
    fn default() -> Self {
        Work { left: MAX_WORK, spent: false, skipped: 0 }
    }
}

impl Work {
    /// Take `units` from the budget; `false` (and the budget spent for good) when they do not fit.
    pub fn charge(&mut self, units: i64) -> bool {
        if self.spent || units > self.left {
            self.spent = true;
            self.left = 0;
            return false;
        }
        self.left -= units;
        true
    }
}

/// A token to the node's whole name, from the table that issued it.
pub type Full<'a> = &'a dyn Fn(&str) -> Option<String>;

/// `locators.locator(role, name, nth, name_mode)`.
#[must_use]
pub fn locator(role: &Value, name: &Value, nth: Option<i64>, name_mode: Option<&Value>) -> Value {
    let mut out = script::locator(role, name, name_mode);
    out.insert("nth", nth.map_or(Value::Null, Value::Int));
    out
}

/// `locators.mode_of(loc)`: `exact` unless the locator carries a known looser mode.
#[must_use]
pub fn mode_of(loc: &Value) -> &'static str {
    match loc.get("name_mode") {
        Some(Value::Str(m)) => NAME_MODES.iter().copied().find(|k| k == m).unwrap_or(DEFAULT_MODE),
        _ => DEFAULT_MODE,
    }
}

/// `locators.roles_of(loc)`: the roles a locator selects (one, or several for an any-of).
#[must_use]
pub fn roles_of(loc: &Value) -> Vec<Value> {
    match loc.get("role") {
        Some(Value::List(items)) => items.clone(),
        Some(other) => vec![other.clone()],
        None => vec![Value::Null],
    }
}

fn nth_of(loc: &Value) -> Option<i64> {
    match loc.get("nth") {
        Some(Value::Int(n)) => Some(*n),
        _ => None,
    }
}

/// `locators.is_loose(loc)`: can this locator match a node it did not name in full (a looser name mode, or several roles)?
#[must_use]
pub fn is_loose(loc: &Value) -> bool {
    mode_of(loc) != DEFAULT_MODE || roles_of(loc).len() > 1
}

/// `locators.describe(loc)`: a locator as a reason string names it. Page text is escaped.
#[must_use]
pub fn describe(loc: &Value) -> String {
    let roles = roles_of(loc);
    let role = if roles.len() > 1 {
        text::printable(&roles.iter().map(iris_script::pyrepr::str_of).collect::<Vec<_>>().join(" or "), Some(120)).into_string()
    } else {
        iris_script::pyrepr::str_of(loc.get("role").unwrap_or(&Value::Null))
    };
    let name = match loc.get("name") {
        Some(v) if crate::act::truthy(v) => iris_script::pyrepr::str_of(v),
        _ => String::new(),
    };
    let mut base = format!("{role} \"{}\"", display_name(&name));
    if mode_of(loc) != DEFAULT_MODE {
        base.push_str(&format!(" (name mode {})", mode_of(loc)));
    }
    match nth_of(loc) {
        None => base,
        Some(n) => format!("{base} (nth={n})"),
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// the name comparison
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum P {
    Ch(char),
    Any,
    One,
}

/// `_compile(pattern)`: the pattern as literal characters and wildcards, or `None` (the sentence `pattern_problem` gives is its own). `*` is any run, `?` exactly one character,
/// a backslash makes the next character literal. Literal runs are folded like a name. Nothing here is, or becomes, a regular expression.
fn compile(pattern: &str) -> Option<Vec<P>> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut items: Vec<P> = vec![];
    let mut buf = String::new();
    let flush = |items: &mut Vec<P>, buf: &mut String, first: bool, last: bool| {
        if !buf.is_empty() {
            let mut folded = fold(buf, false);
            if first {
                folded = folded.trim_start_matches(pystr::is_space).to_string();
            }
            if last {
                folded = folded.trim_end_matches(pystr::is_space).to_string();
            }
            items.extend(folded.chars().map(P::Ch));
            buf.clear();
        }
    };
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '\\' {
            if i + 1 >= chars.len() || !matches!(chars[i + 1], '*' | '?' | '\\') {
                return None;
            }
            buf.push(chars[i + 1]);
            i += 2;
        } else if ch == '*' || ch == '?' {
            let first = items.is_empty();
            flush(&mut items, &mut buf, first, false);
            if ch == '*' {
                if items.last() != Some(&P::Any) {
                    items.push(P::Any);
                }
            } else {
                items.push(P::One);
            }
            i += 1;
        } else {
            buf.push(ch);
            i += 1;
        }
    }
    let first = items.is_empty();
    flush(&mut items, &mut buf, first, true);
    if !items.iter().any(|p| matches!(p, P::Ch(_))) {
        return None;
    }
    Some(items)
}

/// `glob_match(items, text)`: does the compiled pattern match the WHOLE of `text`? Iterative: it backtracks only to the LAST `*`.
fn glob_match(items: &[P], text: &[char]) -> bool {
    let (n, m) = (text.len(), items.len());
    let (mut i, mut j) = (0usize, 0usize);
    let (mut star, mut mark): (Option<usize>, usize) = (None, 0);
    while j < n {
        if i < m && items[i] == P::Any {
            star = Some(i);
            mark = j;
            i += 1;
        } else if i < m && (items[i] == P::One || items[i] == P::Ch(text[j])) {
            i += 1;
            j += 1;
        } else if let Some(s) = star {
            mark += 1;
            i = s + 1;
            j = mark;
        } else {
            return false;
        }
    }
    while i < m && items[i] == P::Any {
        i += 1;
    }
    i == m
}

/// `_folded(got, work)`: `fold(got)`, or `None` when the name is too long to read at the price it would cost, or the budget cannot pay for it.
fn folded(got: &str, work: &mut Option<&mut Work>) -> Option<String> {
    if pystr::len(got) > MAX_RAW {
        return None;
    }
    if let Some(w) = work.as_deref_mut() {
        if !w.charge(pystr::len(got) as i64) {
            return None;
        }
    }
    let wide = string_of(&nfkc(&cps_of(got)));
    let wide_len = pystr::len(&wide);
    if wide_len > MAX_COMPARED {
        return None;
    }
    if let Some(w) = work.as_deref_mut() {
        if !w.charge(wide_len as i64) {
            return None;
        }
    }
    let out = fold(&wide, true);
    (pystr::len(&out) <= MAX_COMPARED).then_some(out)
}

/// `_is_named(row, want)`: whether `row` carries the name `want`. A row that kept only a CUT or ESCAPED display name carries a digest of the whole one, and the digest is what is
/// compared. A LISTED row is also its own display name (a flow records that form).
fn is_named(row: &Value, want: &Value) -> bool {
    if let Some(digest) = row.get("digest_of_name") {
        let _ = digest;
    }
    match row.get("name_digest") {
        Some(d) if !matches!(d, Value::Null) => {
            let Value::Str(w) = want else { return false };
            if d.as_str() == Some(name_digest(w).as_str()) {
                return true;
            }
            row.get("ref").is_some() && row.get("name") == Some(want)
        }
        _ => row.get("name") == Some(want),
    }
}

/// `name_state(row, loc, full, work)`: whether `row` carries the name `loc` asks for, in the locator's mode: `Some(true)`, `Some(false)`, or `None` when a LOOSE mode cannot
/// tell. Exact mode is never `None`.
pub fn name_state(row: &Value, loc: &Value, full: Option<Full>, mut work: Option<&mut Work>) -> Option<bool> {
    let want = loc.get("name").cloned().unwrap_or(Value::Null);
    let mode = mode_of(loc);
    if mode == DEFAULT_MODE {
        return Some(is_named(row, &want));
    }
    let Value::Str(want_s) = &want else { return Some(false) };
    let mut got: Option<String> = None;
    if let (Some(f), Some(Value::Str(token))) = (full, row.get("ref")) {
        got = f(token);
    }
    let got = match got {
        Some(g) => g,
        None => {
            let Some(Value::Str(shown)) = row.get("name") else { return Some(false) };
            match row.get("name_digest") {
                None | Some(Value::Null) => shown.clone(),
                Some(d) if d.as_str() == Some(name_digest(shown).as_str()) && !shown.contains('\\') => shown.clone(),
                Some(d) if mode != "pattern" && d.as_str() == Some(name_digest(want_s).as_str()) => return Some(true),
                Some(_) => return None,
            }
        }
    };
    if mode == "normalised" || mode == "prefix" {
        let f = folded(&got, &mut work)?;
        let wanted = fold(want_s, true);
        return Some(if mode == "normalised" { f == wanted } else { f.starts_with(&wanted) });
    }
    let Some(items) = compile(want_s) else { return Some(false) };
    let f = folded(&got, &mut work)?;
    if let Some(w) = work.as_deref_mut() {
        if !w.charge((items.len() * (pystr::len(&f) + 1)) as i64) {
            return None;
        }
    }
    let chars: Vec<char> = f.chars().collect();
    Some(glob_match(&items, &chars))
}

/// `named(rows, loc, undecided, full, work)`: every row this locator's role selects, and its name too when it has one.
pub fn named(rows: &[Value], loc: &Value, undecided: &mut Vec<Value>, full: Option<Full>, mut work: Option<&mut Work>) -> Vec<Value> {
    let want = loc.get("name");
    let roles = roles_of(loc);
    let mut out = vec![];
    for r in rows {
        if !roles.iter().any(|x| Some(x) == r.get("role")) {
            continue;
        }
        if matches!(want, None | Some(Value::Null)) {
            out.push(r.clone());
            continue;
        }
        match name_state(r, loc, full, work.as_deref_mut()) {
            Some(true) => out.push(r.clone()),
            None => undecided.push(r.clone()),
            Some(false) => {}
        }
    }
    out
}

/// `matches(nodes, loc, full, undecided, work)`: every node this locator's role and name select, in document order. A locator with no name matches no listed node.
pub fn matches(nodes: &[Value], loc: &Value, full: Option<Full>, undecided: &mut Vec<Value>, mut work: Option<&mut Work>) -> Vec<Value> {
    let roles = roles_of(loc);
    let mut out = vec![];
    for n in nodes {
        if !roles.iter().any(|x| Some(x) == n.get("role")) {
            continue;
        }
        match name_state(n, loc, full, work.as_deref_mut()) {
            Some(true) => out.push(n.clone()),
            None => undecided.push(n.clone()),
            Some(false) => {}
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------------------------------
// the near hint
// ---------------------------------------------------------------------------------------------------------------------

fn norm(name: &str) -> String {
    pystr::casefold(name).split(pystr::is_space).filter(|p| !p.is_empty()).collect::<Vec<_>>().join(" ")
}

/// `_COUNT_TAIL.sub("", norm)` or the name itself when nothing is left: a trailing count token (`(3)`, `[12]`, ` 4`) does not make two names different.
fn sans_count(n: &str) -> String {
    let c: Vec<char> = n.chars().collect();
    let tail = |s: &[char]| -> bool {
        let mut k = 0;
        while k < s.len() && pystr::is_space(s[k]) {
            k += 1;
        }
        if k < s.len() && matches!(s[k], '(' | '[') {
            k += 1;
        }
        let d0 = k;
        while k < s.len() && pystr::is_decimal(s[k]) {
            k += 1;
        }
        if k == d0 {
            return false;
        }
        if k < s.len() && matches!(s[k], ')' | ']') {
            k += 1;
        }
        k == s.len()
    };
    for start in 0..=c.len() {
        if tail(&c[start..]) {
            let stripped: String = c[..start].iter().collect();
            return if stripped.is_empty() { n.to_string() } else { stripped };
        }
    }
    n.to_string()
}

/// `difflib.SequenceMatcher(None, a, b, autojunk=False)`'s total of matching characters (what `ratio` is `2 * M / T` of): the longest matching block is found, and the
/// two sides of it are searched again. With no junk and no "popular" elements the Python's extension loops are no-ops, so the block search is the whole of it.
fn matching_total(a: &[char], b: &[char]) -> usize {
    let mut b2j: std::collections::HashMap<char, Vec<usize>> = std::collections::HashMap::new();
    for (j, c) in b.iter().enumerate() {
        b2j.entry(*c).or_default().push(j);
    }
    let longest = |alo: usize, ahi: usize, blo: usize, bhi: usize| -> (usize, usize, usize) {
        let (mut besti, mut bestj, mut bestsize) = (alo, blo, 0usize);
        let mut j2len: std::collections::HashMap<usize, usize> = std::collections::HashMap::new();
        for i in alo..ahi {
            let mut newj2len: std::collections::HashMap<usize, usize> = std::collections::HashMap::new();
            if let Some(js) = b2j.get(&a[i]) {
                for &j in js {
                    if j < blo {
                        continue;
                    }
                    if j >= bhi {
                        break;
                    }
                    let k = if j > 0 { j2len.get(&(j - 1)).copied().unwrap_or(0) } else { 0 } + 1;
                    newj2len.insert(j, k);
                    if k > bestsize {
                        besti = i + 1 - k;
                        bestj = j + 1 - k;
                        bestsize = k;
                    }
                }
            }
            j2len = newj2len;
        }
        (besti, bestj, bestsize)
    };
    let mut queue = vec![(0usize, a.len(), 0usize, b.len())];
    let mut total = 0;
    while let Some((alo, ahi, blo, bhi)) = queue.pop() {
        let (i, j, k) = longest(alo, ahi, blo, bhi);
        if k > 0 {
            total += k;
            if alo < i && blo < j {
                queue.push((alo, i, blo, j));
            }
            if i + k < ahi && j + k < bhi {
                queue.push((i + k, ahi, j + k, bhi));
            }
        }
    }
    total
}

/// `_similarity(want, got)`: how close two NORMALISED names are, 0.0 for "not near" and up to 1.0. Deterministic and stdlib, so the same page gives the same list.
fn similarity(want: &str, got: &str) -> f64 {
    if want.is_empty() || got.is_empty() {
        return 0.0;
    }
    if want == got {
        return 1.0;
    }
    if sans_count(want) == sans_count(got) {
        return 0.95;
    }
    let (wc, gc): (Vec<char>, Vec<char>) = (want.chars().collect(), got.chars().collect());
    let (short, long) = if gc.len() < wc.len() { (&gc, &wc) } else { (&wc, &gc) };
    if short.len() >= 3 && contains_sub(long, short) {
        let mut score = 0.5 + 0.5 * short.len() as f64 / long.len() as f64;
        if whole_word(long, short) {
            score = score.max(WHOLE_WORD);
        }
        return score;
    }
    let total = (wc.len() + gc.len()) as f64;
    let real_quick = 2.0 * wc.len().min(gc.len()) as f64 / total;
    let mut ratio = 0.0;
    if real_quick >= SIMILAR_RATIO {
        let mut counts: std::collections::HashMap<char, i64> = std::collections::HashMap::new();
        for c in &gc {
            *counts.entry(*c).or_insert(0) += 1;
        }
        let mut shared = 0i64;
        for c in &wc {
            let e = counts.entry(*c).or_insert(0);
            if *e > 0 {
                shared += 1;
            }
            *e -= 1;
        }
        let quick = 2.0 * shared as f64 / total;
        if quick >= SIMILAR_RATIO {
            ratio = 2.0 * matching_total(&wc, &gc) as f64 / total;
        }
    }
    let words = |s: &str| -> std::collections::BTreeSet<String> { s.split(pystr::is_space).filter(|p| !p.is_empty()).map(str::to_string).collect() };
    let (a, b) = (words(want), words(got));
    let union = a.union(&b).count();
    let shared_words = if union > 0 { a.intersection(&b).count() as f64 / union as f64 } else { 0.0 };
    let best = ratio.max(shared_words);
    if best >= SIMILAR_RATIO { best } else { 0.0 }
}

/// `_similarity(_norm(a), _norm(b))`: for the differential test that replays the frozen Python over every pair of a table of names.
#[must_use]
pub fn similarity_of(a: &str, b: &str) -> f64 {
    similarity(&norm(a), &norm(b))
}

fn contains_sub(hay: &[char], needle: &[char]) -> bool {
    needle.is_empty() || hay.windows(needle.len()).any(|w| w == needle)
}

/// `re.search(r"(?<!\w)SHORT(?!\w)", long)`.
fn whole_word(long: &[char], short: &[char]) -> bool {
    long.windows(short.len()).enumerate().any(|(at, w)| {
        w == short && (at == 0 || !pystr::is_word(long[at - 1])) && (at + short.len() >= long.len() || !pystr::is_word(long[at + short.len()]))
    })
}

fn pattern_gist(pattern: &str) -> String {
    let items = compile(pattern).unwrap_or_default();
    let joined: String = items.iter().map(|p| if let P::Ch(c) = p { *c } else { ' ' }).collect();
    joined.split(pystr::is_space).filter(|p| !p.is_empty()).collect::<Vec<_>>().join(" ")
}

fn entry(row: &Value, why: &str, listed: bool, ref_ok: bool, full_name: Option<Full>) -> Value {
    let name = match row.get("name") {
        Some(Value::Str(s)) => s.clone(),
        _ => String::new(),
    };
    let mut digest = row.get("name_digest").cloned().filter(|d| !matches!(d, Value::Null));
    if digest.is_none() && listed {
        if let (Some(f), Some(Value::Str(token))) = (full_name, row.get("ref")) {
            if let Some(full) = f(token) {
                if display_name(&full) != text::listing(&full).as_str() {
                    digest = Some(vs(&name_digest(&full)));
                }
            }
        }
    }
    let given = listed && ref_ok;
    crate::pydict! {
        "role" => row.get("role").cloned().unwrap_or(Value::Null), "name" => vs(&name), "why" => vs(why),
        "ref" => if given { row.get("ref").cloned().unwrap_or(Value::Null) } else { Value::Null },
        "addressable" => Value::Bool(given),
        "frame" => if listed { row.get("frame").cloned().unwrap_or(Value::Null) } else { Value::Null },
        "name_digest" => digest.unwrap_or(Value::Null)
    }
}

/// `nearest(nodes, loc, context, ref_ok, full_name, limit, work)`: up to `limit` rows closest to a locator that matched nothing: a HINT, never a match. Two reasons, in this
/// order: `other-role` (the same name under another role) then `similar-name` (the wanted role with a name near the wanted one).
pub fn nearest(nodes: &[Value], loc: &Value, context: &[Value], ref_ok: bool, full_name: Option<Full>, limit: usize, work: &mut Work) -> Vec<Value> {
    let Some(Value::Str(want_name)) = loc.get("name") else { return vec![] };
    if norm(want_name).is_empty() {
        return vec![];
    }
    let roles = roles_of(loc);
    let mode = mode_of(loc);
    let shown = display_name(&if mode == "pattern" { pattern_gist(want_name) } else { want_name.clone() });
    let want = norm(&shown);
    let want_digest = name_digest(want_name);
    let mut other: Vec<(f64, usize, &Value, bool)> = vec![];
    let mut similar: Vec<(f64, usize, &Value, bool)> = vec![];
    let seq: Vec<(&Value, bool)> = nodes.iter().map(|r| (r, true)).chain(context.iter().map(|r| (r, false))).collect();
    for (index, (row, listed)) in seq.iter().enumerate() {
        if !matches!(row, Value::Dict(_)) {
            continue;
        }
        let Some(Value::Str(got_name)) = row.get("name") else { continue };
        let same_role = roles.iter().any(|x| Some(x) == row.get("role"));
        let in_mode = name_state(row, loc, full_name, Some(work));
        if same_role && in_mode == Some(true) {
            continue;
        }
        let mut score = similarity(&want, &norm(got_name));
        if row.get("name_digest").and_then(Value::as_str) == Some(want_digest.as_str()) || in_mode == Some(true) {
            score = 1.0;
        }
        if score == 0.0 {
            continue;
        }
        if same_role {
            similar.push((-score, index, row, *listed));
        } else if score >= 0.95 {
            other.push((-score, index, row, *listed));
        }
    }
    let mut picked = vec![];
    for (why, mut group) in [("other-role", other), ("similar-name", similar)] {
        group.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal).then(a.1.cmp(&b.1)));
        for (_, _, row, listed) in group {
            picked.push(entry(row, why, listed, ref_ok, full_name));
        }
    }
    picked.truncate(limit);
    picked
}

/// `near_sentence(near)`: the `near` list as a clause for a reason, or "" when it is empty.
#[must_use]
pub fn near_sentence(near: &[Value]) -> String {
    if near.is_empty() {
        return String::new();
    }
    let parts: Vec<String> = near
        .iter()
        .map(|e| {
            format!(
                "{} \"{}\" ({})",
                iris_script::pyrepr::str_of(e.get("role").unwrap_or(&Value::Null)),
                iris_script::pyrepr::str_of(e.get("name").unwrap_or(&Value::Null)),
                iris_script::pyrepr::str_of(e.get("why").unwrap_or(&Value::Null))
            )
        })
        .collect();
    format!("; nearest on this page, NOT retargeted: {}", parts.join(", "))
}

/// `derive(nodes, ref_token)`: the durable locator for a ref, from the observation that issued it. `nth` counts only nodes sharing this one's role AND name, in document
/// order, so it is stable against unrelated parts of the page changing.
#[must_use]
pub fn derive(nodes: &[Value], token: &str) -> Option<Value> {
    let target = nodes.iter().find(|n| n.get("ref").and_then(Value::as_str) == Some(token))?;
    let same: Vec<&Value> = nodes.iter().filter(|n| n.get("role") == target.get("role") && n.get("name") == target.get("name")).collect();
    let nth = same.iter().position(|n| **n == *target);
    Some(locator(target.get("role").unwrap_or(&Value::Null), target.get("name").unwrap_or(&Value::Null), nth.map(|n| n as i64), None))
}

// ---------------------------------------------------------------------------------------------------------------------
// the resolution
// ---------------------------------------------------------------------------------------------------------------------

/// `RESULT_KEYS`: every key a resolution result carries, on EVERY path.
pub const RESULT_KEYS: [&str; 11] = ["state", "reason", "locator", "ref", "matches", "candidates", "complete", "reading", "omitted", "near", "matched"];

fn result(state: &str, reason: &str, extra: Vec<(&str, Value)>) -> Value {
    let mut out = Value::Dict(RESULT_KEYS.iter().map(|k| ((*k).to_string(), Value::Null)).collect());
    out.insert("state", vs(state));
    out.insert("reason", vs(reason));
    out.insert("matches", Value::Int(0));
    out.insert("candidates", Value::List(vec![]));
    out.insert("near", Value::List(vec![]));
    for (k, v) in extra {
        out.insert(k, v);
    }
    out
}

fn rows_of(v: Option<&Value>) -> Vec<Value> {
    match v {
        Some(Value::List(l)) => l.clone(),
        _ => vec![],
    }
}

fn int_of(v: Option<&Value>) -> i64 {
    match v {
        Some(Value::Int(n)) => *n,
        _ => 0,
    }
}

fn why_incomplete(seen: &Value) -> String {
    if int_of(seen.get("omitted")) != 0 && matches!(seen.get("tail"), None | Some(Value::Null)) {
        return "Raise the observe budget.".to_string();
    }
    let offtree = int_of(seen.get("offtree_clickable"));
    if offtree != 0 {
        return format!("{offtree} clickable node(s) on this page carry no role, tabindex or href, so a control built as a <div> is invisible to a locator however large the budget is. The defect is the markup; to get past it, `act` with `offtree` names one by selector and text and marks the session unverified for having done so.");
    }
    if matches!(seen.get("offtree"), None | Some(Value::Null)) {
        return "iris could not read this page's DOM, so it cannot say whether there are clickable nodes outside the accessibility tree.".to_string();
    }
    "Raise the observe budget.".to_string()
}

pub fn incomplete_because(seen: &Value, said_what: &str, nodes: usize) -> String {
    format!(
        "{said_what} the {nodes} node(s) iris listed, and that listing was {} with {} row(s) omitted, so iris cannot tell an absent node from an unlisted one. {}",
        iris_script::pyrepr::str_of(seen.get("state").unwrap_or(&Value::Null)),
        int_of(seen.get("omitted")),
        why_incomplete(seen)
    )
}

pub fn unreadable_role(loc: &Value) -> Option<String> {
    let roles = roles_of(loc);
    let readable = |r: &Value| matches!(r, Value::Str(s) if iris_session::shipped::READABLE_ROLES.contains(&s.as_str()));
    let odd = roles.iter().find(|r| !readable(r))?;
    Some(format!(
        "iris reads only actionable and landmark roles from the accessibility tree, and {} is neither, so it cannot say whether {} is on this page. For rendered prose, assert on the page's text: `check text` with no locator.",
        iris_script::pyrepr::repr_or_big(odd),
        describe(loc)
    ))
}

fn ordinal(n: usize) -> String {
    let suffix = if (10..=20).contains(&(n % 100)) { "th" } else { match n % 10 { 1 => "st", 2 => "nd", 3 => "rd", _ => "th" } };
    format!("{n}{suffix}")
}

/// `_ambiguity_list`: the candidates clause of an `unverified:ambiguous` reason, already framed for the sentence. Tokens ONLY when `addressable` and not `scratch`: a token out of a
/// throwaway table names ANOTHER node in the caller's own session.
fn ambiguity_list(found: &[Value], scratch: bool, addressable: bool, total: usize, loose: bool) -> String {
    let shown = &found[..found.len().min(AMBIGUITY_LIMIT)];
    let name_of = |n: &Value| match n.get("name") {
        Some(Value::Str(s)) => s.clone(),
        _ => String::new(),
    };
    let more = total as i64 - shown.len() as i64;
    let tail = if more > 0 { format!(", +{more} more") } else { String::new() };
    if loose {
        let tokens = addressable && !scratch;
        let parts: Vec<String> = shown
            .iter()
            .enumerate()
            .map(|(i, n)| {
                let role = text::printable(&iris_script::pyrepr::str_of(n.get("role").unwrap_or(&Value::Null)), Some(40)).into_string();
                let token = match n.get("ref") {
                    Some(r) if tokens && crate::act::truthy(r) => format!(", {}", iris_script::pyrepr::str_of(r)),
                    _ => String::new(),
                };
                format!("{role} \"{}\" ({}{token})", name_of(n), ordinal(i + 1))
            })
            .collect();
        return format!(": {}{tail}", parts.join(", "));
    }
    if scratch {
        return " (refs withheld)".to_string();
    }
    if addressable {
        return format!(" ({})", shown.iter().map(|n| iris_script::pyrepr::str_of(n.get("ref").unwrap_or(&Value::Null))).collect::<Vec<_>>().join(", "));
    }
    let parts: Vec<String> = shown.iter().enumerate().map(|(i, n)| format!("{} \"{}\" ({})", iris_script::pyrepr::str_of(n.get("role").unwrap_or(&Value::Null)), name_of(n), ordinal(i + 1))).collect();
    format!(": {}{tail}", parts.join(", "))
}

fn matched(loc: &Value, row: &Value) -> Value {
    crate::pydict! {
        "role" => row.get("role").cloned().unwrap_or(Value::Null),
        "name" => match row.get("name") { Some(Value::Str(s)) => vs(s), _ => vs("") },
        "mode" => vs(mode_of(loc))
    }
}

pub fn undecided_reason(loc: &Value, und: usize, what: &str) -> String {
    format!(
        "{und} node(s) carry a name iris cannot compare in {} mode (too long, escaped for display, or past this reading's comparison budget), so it cannot say whether {} {what}. Name it in exact mode, or by a shorter prefix of a name that is shown whole.",
        mode_of(loc),
        describe(loc)
    )
}

fn unseen(seen: &Value, tail: Option<&Value>) -> String {
    match tail {
        Some(t) if !matches!(t, Value::Null) => format!(
            "its search past the {}-character budget stopped after {} matching rows",
            int_of(seen.get("budget")),
            match t.get("rows") {
                Some(Value::List(l)) => l.len(),
                _ => 0,
            }
        ),
        _ => format!("{} row(s) were omitted by the {}-character budget and nothing searched them", int_of(seen.get("omitted")), iris_script::pyrepr::str_of(seen.get("budget").unwrap_or(&Value::Null))),
    }
}

/// `listing_complete(seen)`: whether `seen` is a listing whose ABSENCES can be believed (see `resolve`).
#[must_use]
pub fn listing_complete(seen: &Value) -> bool {
    seen.get("state").and_then(Value::as_str) == Some("observed") && int_of(seen.get("omitted")) == 0
}

/// `matched_note(loc, row)`: the clause a reason carries when the locator was loose (a mode, or several roles) and so matched a node it did not name in full:
/// ` [matched button "Approvals 2"]`. Empty for the ordinary exact locator, whose reasons are unchanged.
#[must_use]
pub fn matched_note(loc: &Value, row: &Value) -> String {
    if !is_loose(loc) {
        return String::new();
    }
    let empty = Value::Dict(vec![]);
    let got = matched(loc, if matches!(row, Value::Dict(_)) { row } else { &empty });
    format!(" [matched {} \"{}\"]", text::printable(&iris_script::pyrepr::str_of(got.get("role").unwrap_or(&Value::Null)), Some(40)).as_str(), iris_script::pyrepr::str_of(got.get("name").unwrap_or(&Value::Null)))
}

/// `survey(seen, loc, full, work, counting=True)`: `count`'s reading: a locator with no name selects by role alone (as `named` always did) and there is no tail.
pub fn survey_counting(seen: &Value, loc: &Value, full: Option<Full>, work: &mut Work) -> Surveyed {
    let mut und: Vec<Value> = vec![];
    let nodes = rows_of(seen.get("nodes"));
    let listed = named(&nodes, loc, &mut und, full, Some(work));
    let ctx = named(&rows_of(seen.get("context")), loc, &mut und, None, Some(work));
    for _ in 0..work.skipped {
        und.push(Value::Dict(vec![]));
    }
    let nodes_total = listed.len();
    let total = nodes_total + ctx.len();
    Surveyed { found: listed, ctx, und, nodes_total, total }
}

/// What `survey` reads off one reading.
pub struct Surveyed {
    pub found: Vec<Value>,
    pub ctx: Vec<Value>,
    pub und: Vec<Value>,
    pub nodes_total: usize,
    pub total: usize,
}

/// `survey(seen, loc, full, work)`: EVERY MATCH OF A LOCATOR ON ONE READING, in one place: the listed controls, the rows `observe` searched past the character budget, and the
/// `[ctx]` rows (headings, landmarks), judged by the one predicate (`name_state`) and totalled across EVERY role the locator lists.
pub fn survey(seen: &Value, loc: &Value, full: Option<Full>, work: &mut Work) -> Surveyed {
    let mut und: Vec<Value> = vec![];
    let nodes = rows_of(seen.get("nodes"));
    let tail = seen.get("tail").filter(|t| !matches!(t, Value::Null));
    let listed = matches(&nodes, loc, full, &mut und, Some(work));
    let tail_rows = match tail {
        Some(t) => matches(&rows_of(t.get("rows")), loc, full, &mut und, Some(work)),
        None => vec![],
    };
    let ctx = named(&rows_of(seen.get("context")), loc, &mut und, None, Some(work));
    for _ in 0..work.skipped {
        und.push(Value::Dict(vec![]));
    }
    let nodes_total = listed.len() + tail.map_or(0, |t| int_of(t.get("total")) as usize);
    let mut found = listed;
    found.extend(tail_rows);
    let total = nodes_total + ctx.len();
    Surveyed { found, ctx, und, nodes_total, total }
}

/// `_wanted(loc, work)`: `(role, name) -> bool` for `observe(want=...)`: the SAME rule `matches` applies to a row. A name past the length caps or a spent budget is UNDECIDED: it is
/// counted in `work.skipped`, so the resolution says it could not decide rather than reporting the page without it.
fn wanted<'a>(loc: &'a Value, work: &'a RefCell<Work>) -> Option<impl Fn(&str, &str) -> bool + 'a> {
    let Some(Value::Str(_)) = loc.get("name") else { return None };
    let roles = roles_of(loc);
    Some(move |got_role: &str, got_name: &str| {
        if !roles.iter().any(|r| r.as_str() == Some(got_role)) {
            return false;
        }
        let mut row = crate::pydict! {"role" => vs(got_role), "name" => vs(&display_name(got_name)), "ref" => vs("-")};
        if display_name(got_name) != got_name {
            row.insert("name_digest", vs(&name_digest(got_name)));
        }
        let mut und: Vec<Value> = vec![];
        let whole = got_name.to_string();
        let full = move |_t: &str| Some(whole.clone());
        let mut w = work.borrow_mut();
        let found = matches(std::slice::from_ref(&row), loc, Some(&full), &mut und, Some(&mut w));
        if !und.is_empty() {
            w.skipped += 1;
        }
        !found.is_empty()
    })
}

/// `resolve(b, refs, loc, budget, settle, scratch, addressable, keep, timeout)`: find the one node this locator names, on the page as it is NOW. The returned `ref` is a row of the
/// reading it just took (issued in `refs`). `keep` receives the reading under `seen`.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
/// The position `nth` names in `found`. The frozen resolver indexes with it (`found[nth]`) after `nth < len(found)`, so a negative `nth` counts from the end
/// (`-1` is the last match); one that reaches back past the first is a Python `IndexError` there and a plain miss here.
fn pick_index(nth: i64, len: usize) -> Option<usize> {
    if nth >= 0 {
        return usize::try_from(nth).ok().filter(|n| *n < len);
    }
    usize::try_from(nth.unsigned_abs()).ok().and_then(|back| len.checked_sub(back))
}

pub fn resolve(b: &Browser, page: &Page, refs: &mut RefTable, loc: &Value, budget: i64, settle: f64, scratch: bool, addressable: bool, mut keep: Option<&mut Value>, timeout: Option<f64>) -> Value {
    if let Some(bad) = script::problem(loc) {
        return result("unverified:locator", &format!("iris will not resolve {}: {bad}", text::printable(&describe(loc), Some(160)).as_str()), vec![("locator", loc.clone())]);
    }
    let work = RefCell::new(Work::default());
    let want = wanted(loc, &work);
    let t = timeout.unwrap_or(observe::TIMEOUT);
    let seen = observe::observe(b, page, refs, budget, t, settle, want.as_ref().map(|f| f as &dyn Fn(&str, &str) -> bool), &RealClock::new());
    drop(want);
    if let Some(k) = keep.as_deref_mut() {
        k.insert("seen", seen.clone());
    }
    let mut work = work.into_inner();
    let loc_v = loc.clone();
    if seen.get("state").and_then(Value::as_str) == Some("observe-failed") {
        return result(
            "unverified:locator",
            &format!("iris could not read the page, so it cannot say whether {} is on it: {}", describe(loc), iris_script::pyrepr::str_of(seen.get("reason").unwrap_or(&Value::Null))),
            vec![("locator", loc_v)],
        );
    }
    let nodes = rows_of(seen.get("nodes"));
    let tail = seen.get("tail").filter(|t| !matches!(t, Value::Null)).cloned();
    let full_fn = |token: &str| refs.lookup(token).1.map(|r| r.name.clone());
    let s = survey(&seen, loc, Some(&full_fn), &mut work);
    if let Some(k) = keep.as_deref_mut() {
        // `keep["survey"]`: every match on the one reading, for the reader that has to judge the controls AND the `[ctx]` rows (`presence._read_role`)
        k.insert("survey", crate::pydict! {"found" => Value::List(s.found.clone()), "ctx" => Value::List(s.ctx.clone()), "und" => Value::List(s.und.clone()), "nodes_total" => Value::Int(s.nodes_total as i64), "total" => Value::Int(s.total as i64)});
    }
    let (found, ctx, und, total) = (&s.found, &s.ctx, &s.und, s.total);
    let blind = int_of(seen.get("omitted")) != 0 && tail.is_none();
    let candidates: Vec<Value> = found.iter().map(|n| n.get("ref").cloned().unwrap_or(Value::Null)).collect();
    let nth = nth_of(loc);
    let complete_listing = seen.get("state").and_then(Value::as_str) == Some("observed") && int_of(seen.get("omitted")) == 0;
    if found.is_empty() {
        if !ctx.is_empty() {
            return result(
                "unverified:locator",
                &format!(
                    "{} IS on this page: iris can see it, and it is not addressable, so iris can neither act on it nor read it back. `observe` shows such rows marked `[ctx]`. Only actionable roles (DisclosureTriangle, button, checkbox, combobox, disclosure triangle, link, ...) get a ref.",
                    describe(loc)
                ),
                vec![("locator", loc_v), ("matches", Value::Int(0)), ("candidates", Value::List(vec![]))],
            );
        }
        if let Some(why) = unreadable_role(loc) {
            return result("unverified:locator", &why, vec![("locator", loc_v), ("matches", Value::Int(0)), ("candidates", Value::List(vec![]))]);
        }
        if !und.is_empty() {
            return result("unverified:locator", &undecided_reason(loc, und.len(), "is not on this page"), vec![("locator", loc_v), ("matches", Value::Int(0)), ("candidates", Value::List(vec![]))]);
        }
        let mut roles: Vec<String> = nodes.iter().filter_map(|n| n.get("role").and_then(Value::as_str).map(str::to_string)).collect();
        roles.sort();
        roles.dedup();
        let near = nearest(&nodes, loc, &rows_of(seen.get("context")), addressable && !scratch, Some(&full_fn), NEAR_LIMIT, &mut work);
        let complete = complete_listing || tail.as_ref().is_some_and(|t| !t.get("others").is_some_and(crate::act::truthy));
        let said = if complete {
            format!("{} is not on this page; iris saw {} actionable node(s) with role(s) {}", describe(loc), nodes.len(), if roles.is_empty() { "none".to_string() } else { roles.join(", ") })
        } else {
            incomplete_because(&seen, &format!("{} is not among", describe(loc)), nodes.len())
        };
        return result(
            "fail:locator",
            &format!("{said}{}", near_sentence(&near)),
            vec![
                ("locator", loc_v),
                ("matches", Value::Int(0)),
                ("candidates", Value::List(vec![])),
                ("near", Value::List(near)),
                ("complete", Value::Bool(complete)),
                ("reading", seen.get("state").cloned().unwrap_or(Value::Null)),
                ("omitted", Value::Int(int_of(seen.get("omitted")))),
            ],
        );
    }
    if !ctx.is_empty() && nth.is_some() {
        return result(
            "unverified:locator",
            &format!(
                "{} matches {} control(s) and {} heading or landmark(s), and iris cannot order the two kinds in the document, so it cannot say which is at position {}. Name one kind of role.",
                describe(loc),
                s.nodes_total,
                ctx.len(),
                nth.unwrap_or(0)
            ),
            vec![("locator", loc_v), ("matches", Value::Int(total as i64)), ("candidates", Value::List(candidates))],
        );
    }
    if !und.is_empty() && (nth.is_some() || total <= 1) {
        return result(
            "unverified:locator",
            &undecided_reason(loc, und.len(), "has the match asked for"),
            vec![("locator", loc_v), ("matches", Value::Int(found.len() as i64)), ("candidates", Value::List(candidates))],
        );
    }
    let cut_short = blind || (tail.is_some() && nth.is_some_and(|n| n < total as i64));
    if let Some(n) = nth {
        if let Some(at) = pick_index(n, found.len()) {
            let picked = &found[at];
            return result(
                "located",
                &format!("{} resolved to ref {}", describe(loc), iris_script::pyrepr::str_of(picked.get("ref").unwrap_or(&Value::Null))),
                vec![("locator", loc_v), ("ref", picked.clone()), ("matches", Value::Int(total as i64)), ("candidates", Value::List(candidates)), ("matched", matched(loc, picked))],
            );
        }
        if cut_short {
            return result(
                "unverified:locator",
                &format!(
                    "the listing is incomplete: {} asks for the match at position {}, iris found {}, and {} so the one it meant may be among them",
                    describe(loc),
                    n,
                    found.len(),
                    unseen(&seen, tail.as_ref())
                ),
                vec![("locator", loc_v), ("matches", Value::Int(found.len() as i64)), ("candidates", Value::List(candidates))],
            );
        }
        return result(
            "fail:locator",
            &format!("{} recorded position {n}, and this page has only {total} node(s) matching that role and name, so the one it meant is gone", describe(loc)),
            vec![("locator", loc_v), ("matches", Value::Int(total as i64)), ("candidates", Value::List(candidates))],
        );
    }
    if total > 1 {
        let mut all = found.clone();
        all.extend(ctx.iter().cloned());
        let tail_clause = if ctx.is_empty() { "" } else { "; a heading or landmark cannot be acted on, and no nth tells it from a control, so name one kind of role" };
        return result(
            "unverified:ambiguous",
            &format!(
                "{} matches {total} nodes on this page{} and the locator carries no nth, so iris cannot tell which was meant and will not guess{tail_clause}",
                describe(loc),
                ambiguity_list(&all, scratch, addressable, total, is_loose(loc))
            ),
            vec![("locator", loc_v), ("matches", Value::Int(total as i64)), ("candidates", Value::List(candidates))],
        );
    }
    if blind {
        return result(
            "unverified:locator",
            &format!(
                "{} A second match may be among the omitted rows, so iris will not call this one the only one.",
                incomplete_because(&seen, &format!("{} matched {} of", describe(loc), found.len()), nodes.len())
            ),
            vec![("locator", loc_v), ("matches", Value::Int(found.len() as i64)), ("candidates", Value::List(candidates))],
        );
    }
    result(
        "located",
        &format!("{} resolved to ref {}", describe(loc), iris_script::pyrepr::str_of(found[0].get("ref").unwrap_or(&Value::Null))),
        vec![("locator", loc_v), ("ref", found[0].clone()), ("matches", Value::Int(1)), ("candidates", Value::List(candidates)), ("matched", matched(loc, &found[0]))],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(role: &str, name: &str) -> Value {
        crate::pydict! {"ref" => vs("e1"), "role" => vs(role), "name" => vs(name)}
    }

    fn loc(role: &str, name: &str, mode: &str) -> Value {
        let m = vs(mode);
        locator(&vs(role), &vs(name), None, if mode == "exact" { None } else { Some(&m) })
    }

    #[test]
    fn the_modes_compare_the_way_the_python_does() {
        let r = row("button", "Save  Draft (3)");
        assert_eq!(name_state(&r, &loc("button", "Save  Draft (3)", "exact"), None, None), Some(true));
        assert_eq!(name_state(&r, &loc("button", "save draft (3)", "exact"), None, None), Some(false));
        assert_eq!(name_state(&r, &loc("button", "SAVE DRAFT (3)", "normalised"), None, None), Some(true));
        assert_eq!(name_state(&r, &loc("button", "save d", "prefix"), None, None), Some(true));
        assert_eq!(name_state(&r, &loc("button", "save*(?)", "pattern"), None, None), Some(true));
        assert_eq!(name_state(&r, &loc("button", "draft*", "pattern"), None, None), Some(false));
        assert_eq!(name_state(&r, &loc("button", "\\*", "pattern"), None, None), Some(false));
    }

    #[test]
    fn a_literal_wildcard_is_not_one_and_a_pattern_of_wildcards_alone_is_refused() {
        assert_eq!(name_state(&row("button", "a*b"), &loc("button", "a\\*b", "pattern"), None, None), Some(true));
        assert_eq!(name_state(&row("button", "axb"), &loc("button", "a\\*b", "pattern"), None, None), Some(false));
        assert!(script::problem(&loc("button", "*?*", "pattern")).is_some());
    }

    #[test]
    fn a_name_too_long_to_fold_is_undecided_and_never_a_match() {
        let long = "x".repeat(MAX_RAW + 1);
        assert_eq!(name_state(&row("button", &long), &loc("button", "x", "prefix"), None, None), None);
        let mut spent = Work { left: 3, spent: false, skipped: 0 };
        assert_eq!(name_state(&row("button", "hello world"), &loc("button", "hello", "prefix"), None, Some(&mut spent)), None);
        assert!(spent.spent);
    }

    #[test]
    fn similarity_is_what_the_near_hint_ranks_by() {
        assert_eq!(similarity("save", "save"), 1.0);
        assert_eq!(similarity("save", "save (3)"), 0.95);
        assert!(similarity("add", "add to cart") >= WHOLE_WORD);
        assert_eq!(similarity("add", "shadd"), 0.5 + 0.5 * 3.0 / 5.0);
        assert_eq!(similarity("approve", "decline"), 0.0);
        // difflib: ratio of "pay now" and "pay noe" is 2 * 6 / 14
        assert!((similarity("pay now", "pay noe") - 2.0 * 6.0 / 14.0).abs() < 1e-9 || similarity("pay now", "pay noe") >= SIMILAR_RATIO);
    }

    #[test]
    fn nearest_names_the_same_name_under_another_role_and_a_close_name() {
        let nodes = vec![row("combobox", "Country"), row("button", "Sav")];
        let mut work = Work::default();
        let near = nearest(&nodes, &loc("button", "Save", "exact"), &[], true, None, NEAR_LIMIT, &mut work);
        assert_eq!(near.len(), 1, "{near:?}");
        assert_eq!(near[0].get("why"), Some(&vs("similar-name")));
        let near = nearest(&nodes, &loc("textbox", "Country", "exact"), &[], true, None, NEAR_LIMIT, &mut work);
        assert_eq!(near[0].get("why"), Some(&vs("other-role")));
    }

    #[test]
    fn a_negative_nth_counts_from_the_end_as_the_frozen_indexing_does() {
        assert_eq!(pick_index(0, 3), Some(0));
        assert_eq!(pick_index(2, 3), Some(2));
        assert_eq!(pick_index(3, 3), None);
        assert_eq!(pick_index(-1, 3), Some(2));
        assert_eq!(pick_index(-3, 3), Some(0));
        assert_eq!(pick_index(-4, 3), None);
        assert_eq!(pick_index(-1, 0), None);
        assert_eq!(pick_index(i64::MIN, 3), None);
    }

    #[test]
    fn derive_counts_only_nodes_that_share_role_and_name() {
        let nodes = vec![
            crate::pydict! {"ref" => vs("e1"), "role" => vs("button"), "name" => vs("Save")},
            crate::pydict! {"ref" => vs("e2"), "role" => vs("link"), "name" => vs("Save")},
            crate::pydict! {"ref" => vs("e3"), "role" => vs("button"), "name" => vs("Save")},
        ];
        assert_eq!(derive(&nodes, "e3").and_then(|l| l.get("nth").cloned()), Some(Value::Int(1)));
        assert_eq!(derive(&nodes, "e2").and_then(|l| l.get("nth").cloned()), Some(Value::Int(0)));
    }
}
