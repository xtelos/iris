//! The refs an act added and removed, from two readings iris takes itself (`iris/refsdiff.py`, P6-24, ported by P8-35 for the acting row's results).
//!
//! An agent that clicks "Open" and gets `acted` still has to `observe` to learn that a dialog's buttons exist now and the opener is gone. [`read`] lists the interactive nodes
//! immediately BEFORE the act and again AFTER its effect settle, and [`compare`] names what is only in the second (`refs_added`) and what is only in the first (`refs_removed`).
//!
//! NOTHING HERE BURNS A REF GENERATION. Both readings go into a throwaway [`RefTable`], and the session's own table is touched in exactly one way: an ADDED node is issued a token in
//! the table's CURRENT generation ([`RefTable::adopt`]), so the id in `refs_added` is one the caller can act on the next instant and every ref the caller already holds stays good.
//! The token in a throwaway table is never reported: every table numbers from `e1`, so such a token names ANOTHER node in the session's own.
//!
//! A NODE IS THE SAME NODE when its frame, backend node id, role and name are all equal. A button relabelled in place is therefore one removed and one added, which is what an agent
//! holding a ref to the old label needs to hear: that ref no longer resolves.
//!
//! NEVER A GUESS. The diff is taken only when both readings are complete: a listing that ran out of its character budget, a page iris could not read (a dialog is open, the browser
//! stopped answering), or a frame readable on one side only would turn a node iris merely failed to list into an "added" or a "removed" one. In each of those cases the lists are `null`,
//! never `[]`, and `refs_reason` says why. `[]` means "iris compared two complete readings and found no difference".

use iris_cdp::{Browser, Page};
use iris_verdict::{text, Value};

use crate::observe::{self, Ref, RefTable};
use crate::presence::display_name;
use crate::settle::RealClock;

/// `refsdiff.READ_BUDGET`: the character budget of a reading (a listing that cuts is unusable, so it is generous).
pub const READ_BUDGET: i64 = 40_000;
/// `refsdiff.LIST_LIMIT`: rows listed per side.
pub const LIST_LIMIT: usize = 50;
/// `refsdiff.TABLE_CAP`: refs the session's table may hold in one generation before a diff stops issuing tokens.
pub const TABLE_CAP: usize = 5000;

type Identity = (Option<String>, i64, String, String);

fn identity(r: &Ref) -> Identity {
    (r.frame.clone(), r.backend_node_id, r.role.clone(), r.name.clone())
}

/// What iris listed at one moment: the nodes by identity (their tokens in `table`), or the reason it could not say.
#[derive(Clone, Debug)]
pub struct Reading {
    /// `None` when unusable. Document order.
    nodes: Option<Vec<(Identity, String)>>,
    pub why: Option<String>,
    pub unread: Vec<String>,
    /// The throwaway table the refs live in (fingerprinting reads it).
    pub table: RefTable,
}

impl Reading {
    #[must_use]
    pub fn usable(&self) -> bool {
        self.nodes.is_some()
    }

    pub fn unusable(why: &str) -> Reading {
        Reading { nodes: None, why: Some(text::cut(&text::printable(why, None), 300).into_string()), unread: Vec::new(), table: RefTable::default() }
    }

    fn node(&self, key: &Identity) -> Option<&Ref> {
        let token = &self.nodes.as_ref()?.iter().find(|(k, _)| k == key)?.1;
        self.table.get(token)
    }

    fn keys(&self) -> Vec<&Identity> {
        self.nodes.as_ref().map(|n| n.iter().map(|(k, _)| k).collect()).unwrap_or_default()
    }
}

/// `refsdiff.reading_from(seen, table)`: a [`Reading`] from an `observe` result `seen` that wrote `table`.
#[must_use]
pub fn reading_from(seen: &Value, table: RefTable) -> Reading {
    if !matches!(seen, Value::Dict(_)) || seen.get("state").and_then(Value::as_str) == Some("observe-failed") {
        return Reading::unusable("iris could not read the page (the browser stopped answering, or a dialog is open)");
    }
    if seen.get("omitted").is_some_and(|o| !matches!(o, Value::Int(0) | Value::Null)) {
        let shown = |k: &str| seen.get(k).map_or("None".to_string(), iris_script::pyrepr::str_of);
        return Reading::unusable(&format!("the listing ran out of its {}-character budget with {} row(s) omitted", shown("budget"), shown("omitted")));
    }
    let mut nodes: Vec<(Identity, String)> = Vec::new();
    for r in table.observed() {
        if r.generation == table.generation {
            let key = identity(r);
            // a dict keeps the first position and the last value of a repeated key
            match nodes.iter_mut().find(|(k, _)| *k == key) {
                Some(slot) => slot.1 = r.token.clone(),
                None => nodes.push((key, r.token.clone())),
            }
        }
    }
    let unread = match seen.get("frames_unread") {
        Some(Value::List(l)) => l.iter().map(iris_script::pyrepr::str_of).collect(),
        _ => Vec::new(),
    };
    Reading { nodes: Some(nodes), why: None, unread, table }
}

/// `refsdiff.read(b)`: list the page once, into a throwaway table. A pending dialog is a reason and no listing.
#[must_use]
pub fn read(b: &Browser, page: &Page) -> Reading {
    if b.pending_dialog().is_some() {
        return Reading::unusable("a JavaScript dialog is open, so the page cannot be listed until it is answered (the `dialog` verb)");
    }
    let mut table = RefTable::new(observe::KEEP_GENERATIONS, false);
    let seen = observe::observe(b, page, &mut table, READ_BUDGET, observe::TIMEOUT, 0.0, None, &RealClock::new());
    reading_from(&seen, table)
}

/// `refsdiff.unavailable(why)`: the diff keys for a diff that could not be taken: every list null, and the reason.
#[must_use]
pub fn unavailable(why: &str) -> Value {
    Value::Dict(vec![
        ("refs_added".into(), Value::Null),
        ("refs_added_total".into(), Value::Null),
        ("refs_removed".into(), Value::Null),
        ("refs_removed_total".into(), Value::Null),
        ("refs_reason".into(), Value::Str(text::cut(&text::printable(why, None), 400).into_string())),
    ])
}

fn row(r: &Ref, token: Option<&str>, scrub: Option<&dyn Fn(&str) -> String>) -> Value {
    let name = display_name(&r.name);
    Value::Dict(vec![
        ("ref".into(), token.map_or(Value::Null, |t| Value::Str(t.to_string()))),
        ("role".into(), Value::Str(r.role.clone())),
        ("name".into(), Value::Str(scrub.map_or(name.clone(), |f| f(&name)))),
    ])
}

/// `refsdiff._where`: the locator of the node `key` in `reading`: its display name and its position among the nodes sharing its role and name, in document order.
fn locator_of(reading: &Reading, key: &Identity) -> Value {
    let me = reading.node(key);
    let twins: Vec<&Identity> = reading.keys().into_iter().filter(|k| reading.node(k).zip(me).is_some_and(|(r, m)| r.role == m.role && r.name == m.name)).collect();
    let nth = twins.iter().position(|k| *k == key);
    Value::Dict(vec![
        ("role".into(), me.map_or(Value::Null, |m| Value::Str(m.role.clone()))),
        ("name".into(), me.map_or(Value::Null, |m| Value::Str(display_name(&m.name)))),
        ("nth".into(), nth.map_or(Value::Null, |n| Value::Int(n as i64))),
    ])
}

/// What fingerprints the refs a diff is about to issue: the browser's reader over the `after` table, or nothing (a test).
pub type Fingerprinter<'a> = &'a dyn Fn(&mut RefTable, &[String]);

/// `refsdiff.compare(before, after, refs, limit, scrub, b)`: the diff keys for two readings, issuing tokens in `refs` (the SESSION's table) for what was added.
///
/// A node that is added is given the token the table already holds for it in its current generation when it holds one (the caller listed it, or a locator act adopted it), else a new
/// token in that generation. A node that is removed is reported with the token the table holds for it, or `ref: null` when the caller never held one (it is still named by role and
/// name, so an agent learns the opener is gone). `scrub` is applied to each name.
#[must_use]
pub fn compare(before: &Reading, after: &mut Reading, refs: &mut RefTable, limit: usize, scrub: Option<&dyn Fn(&str) -> String>, fingerprint: Option<Fingerprinter<'_>>) -> Value {
    compare_with_cap(before, after, refs, limit, scrub, fingerprint, TABLE_CAP)
}

/// [`compare`] with the cap a session's table holds in one generation.
#[must_use]
pub fn compare_with_cap(before: &Reading, after: &mut Reading, refs: &mut RefTable, limit: usize, scrub: Option<&dyn Fn(&str) -> String>, fingerprint: Option<Fingerprinter<'_>>, cap: usize) -> Value {
    if !before.usable() {
        return unavailable(&format!("the reading before the act: {}", before.why.as_deref().unwrap_or("")));
    }
    if !after.usable() {
        return unavailable(&format!("the reading after the act: {}", after.why.as_deref().unwrap_or("")));
    }
    if before.unread != after.unread {
        return unavailable(&format!(
            "a frame could be read on only one side of the act (before: {} unread, after: {}), so a node in it would read as added or removed without having changed",
            before.unread.len(),
            after.unread.len()
        ));
    }
    let mut held: Vec<(Identity, String)> = Vec::new();
    for r in refs.observed() {
        if r.generation == refs.generation && r.offtree.is_none() && r.pixel.is_none() {
            let key = identity(r);
            if !held.iter().any(|(k, _)| *k == key) {
                held.push((key, r.token.clone()));
            }
        }
    }
    let held_token = |key: &Identity| held.iter().find(|(k, _)| k == key).map(|(_, t)| t.clone());
    let added: Vec<Identity> = after.keys().into_iter().filter(|k| before.node(k).is_none()).cloned().collect();
    let removed: Vec<Identity> = before.keys().into_iter().filter(|k| after.node(k).is_none()).cloned().collect();
    let shown = &added[..added.len().min(limit)];
    if let Some(fp) = fingerprint {
        let tokens: Vec<String> = shown.iter().filter(|k| held_token(k).is_none()).filter_map(|k| after.nodes.as_ref()?.iter().find(|(x, _)| x == k).map(|(_, t)| t.clone())).collect();
        fp(&mut after.table, &tokens);
    }
    let (mut added_rows, mut reason) = (Vec::new(), None::<String>);
    for key in shown {
        let mine = match held_token(key) {
            Some(t) => Some(t),
            None => {
                let src = after.node(key).cloned();
                let issued = src.and_then(|r| refs.adopt(&r, Some(cap)).map(|a| a.token.clone()));
                if let Some(t) = &issued {
                    refs.set_where(t, locator_of(after, key));
                }
                issued
            }
        };
        let Some(token) = mine else {
            reason = Some(format!("this session's ref table holds {cap} refs in one generation, so iris issued no token for the rest: `observe` starts a new generation"));
            break;
        };
        if let Some(r) = after.node(key) {
            added_rows.push(row(r, Some(&token), scrub));
        }
    }
    let removed_rows: Vec<Value> = removed.iter().take(limit).filter_map(|k| before.node(k).map(|r| row(r, held_token(k).as_deref(), scrub))).collect();
    Value::Dict(vec![
        ("refs_added".into(), Value::List(added_rows)),
        ("refs_added_total".into(), Value::Int(added.len() as i64)),
        ("refs_removed".into(), Value::List(removed_rows)),
        ("refs_removed_total".into(), Value::Int(removed.len() as i64)),
        ("refs_reason".into(), reason.map_or(Value::Null, Value::Str)),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A listing of `(frame, backend, role, name)` rows as an `observe` that wrote a throwaway table left it.
    fn reading(rows: &[(Option<&str>, i64, &str, &str)], unread: &[&str]) -> Reading {
        let mut table = RefTable::new(observe::KEEP_GENERATIONS, false);
        table.new_generation();
        for (frame, backend, role, name) in rows {
            table.add(*backend, role, name, *frame);
        }
        let seen = Value::Dict(vec![("state".into(), Value::Str("observed".into())), ("omitted".into(), Value::Int(0)), ("frames_unread".into(), Value::List(unread.iter().map(|u| Value::Str((*u).into())).collect()))]);
        reading_from(&seen, table)
    }

    fn session(rows: &[(i64, &str, &str)]) -> RefTable {
        let mut t = RefTable::default();
        t.new_generation();
        for (backend, role, name) in rows {
            t.add(*backend, role, name, None);
        }
        t
    }

    fn names(v: &Value, key: &str) -> Vec<(Option<String>, String)> {
        match v.get(key) {
            Some(Value::List(l)) => l.iter().map(|r| (r.get("ref").and_then(Value::as_str).map(str::to_string), r.get("name").and_then(Value::as_str).unwrap().to_string())).collect(),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_relabelled_button_is_one_removed_and_one_added_and_a_held_token_is_reused() {
        let before = reading(&[(None, 1, "button", "Open"), (None, 2, "link", "Home")], &[]);
        let mut after = reading(&[(None, 1, "button", "Opened"), (None, 2, "link", "Home"), (None, 3, "button", "Close")], &[]);
        let mut refs = session(&[(1, "button", "Open"), (2, "link", "Home")]);
        let diff = compare(&before, &mut after, &mut refs, LIST_LIMIT, None, None);
        assert_eq!(names(&diff, "refs_added"), vec![(Some("e3".to_string()), "Opened".to_string()), (Some("e4".to_string()), "Close".to_string())]);
        assert_eq!(names(&diff, "refs_removed"), vec![(Some("e1".to_string()), "Open".to_string())], "the removed row carries the token the caller held");
        assert_eq!((diff.get("refs_added_total"), diff.get("refs_removed_total"), diff.get("refs_reason")), (Some(&Value::Int(2)), Some(&Value::Int(1)), Some(&Value::Null)));
        assert_eq!(refs.generation, 1, "no generation was started");
        let adopted = refs.get("e3").unwrap();
        assert_eq!(adopted.where_.as_ref().and_then(|w| w.get("nth")), Some(&Value::Int(0)));
    }

    #[test]
    fn a_node_the_caller_never_held_is_removed_with_a_null_ref_and_an_unchanged_page_is_an_empty_diff_never_null() {
        let before = reading(&[(None, 1, "button", "Open"), (None, 9, "button", "Opener")], &[]);
        let mut after = reading(&[(None, 1, "button", "Open")], &[]);
        let mut refs = session(&[(1, "button", "Open")]);
        let diff = compare(&before, &mut after, &mut refs, LIST_LIMIT, None, None);
        assert_eq!(names(&diff, "refs_removed"), vec![(None, "Opener".to_string())]);
        let same = reading(&[(None, 1, "button", "Open")], &[]);
        let mut again = reading(&[(None, 1, "button", "Open")], &[]);
        let diff = compare(&same, &mut again, &mut refs, LIST_LIMIT, None, None);
        assert_eq!((diff.get("refs_added"), diff.get("refs_removed")), (Some(&Value::List(vec![])), Some(&Value::List(vec![]))), "[] means two complete readings agreed");
    }

    #[test]
    fn a_diff_is_null_with_a_reason_when_either_reading_is_not_usable_or_a_frame_was_read_on_one_side_only() {
        let ok = reading(&[(None, 1, "button", "Open")], &[]);
        let mut refs = session(&[]);
        let cut = reading_from(&Value::Dict(vec![("state".into(), Value::Str("observed-partial".into())), ("omitted".into(), Value::Int(3)), ("budget".into(), Value::Int(40000))]), RefTable::default());
        let mut after = cut.clone();
        let diff = compare(&ok, &mut after, &mut refs, LIST_LIMIT, None, None);
        assert_eq!(diff.get("refs_added"), Some(&Value::Null));
        assert_eq!(diff.get("refs_reason").and_then(Value::as_str), Some("the reading after the act: the listing ran out of its 40000-character budget with 3 row(s) omitted"));
        let failed = reading_from(&Value::Dict(vec![("state".into(), Value::Str("observe-failed".into()))]), RefTable::default());
        let diff = compare(&failed, &mut ok.clone(), &mut refs, LIST_LIMIT, None, None);
        assert!(diff.get("refs_reason").and_then(Value::as_str).is_some_and(|r| r.starts_with("the reading before the act: iris could not read the page")));
        let framed = reading(&[(None, 1, "button", "Open")], &["http://x/ (did not load)"]);
        let diff = compare(&ok, &mut framed.clone(), &mut refs, LIST_LIMIT, None, None);
        assert!(diff.get("refs_reason").and_then(Value::as_str).is_some_and(|r| r.starts_with("a frame could be read on only one side of the act (before: 0 unread, after: 1)")));
    }

    #[test]
    fn the_limit_and_the_table_cap_are_reported_not_hidden() {
        let before = reading(&[], &[]);
        let rows: Vec<(Option<&str>, i64, &str, &str)> = (1..=5).map(|i| (None, i, "button", "B")).collect();
        let mut after = reading(&rows, &[]);
        let mut refs = session(&[]);
        let diff = compare(&before, &mut after, &mut refs, 2, None, None);
        assert_eq!(names(&diff, "refs_added").len(), 2);
        assert_eq!(diff.get("refs_added_total"), Some(&Value::Int(5)), "the total counts what the list does not show");
        let mut capped = reading(&rows, &[]);
        let mut refs = session(&[]);
        let diff = compare_with_cap(&before, &mut capped, &mut refs, 50, None, None, 3);
        assert_eq!(names(&diff, "refs_added").len(), 3);
        assert!(diff.get("refs_reason").and_then(Value::as_str).is_some_and(|r| r.contains("holds 3 refs in one generation")));
    }

    #[test]
    fn a_scrub_is_applied_to_every_name_and_never_to_the_roles() {
        let before = reading(&[], &[]);
        let mut after = reading(&[(None, 1, "button", "Pay hunter2")], &[]);
        let mut refs = session(&[]);
        let scrub = |n: &str| n.replace("hunter2", "[withheld]");
        let diff = compare(&before, &mut after, &mut refs, 50, Some(&scrub), None);
        assert_eq!(names(&diff, "refs_added"), vec![(Some("e1".to_string()), "Pay [withheld]".to_string())]);
    }
}
