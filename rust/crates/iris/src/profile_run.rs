//! What a verb that takes a repo says about WHICH profile declaration answered (`cli._provenance`, `profiles.source_of`, `profiles.stamp`,
//! `profiles.demote_fallback`), shared by `serve` and `verify`.
//!
//! A profile file replaces the shipped profile of its name WHOLE. A file that exists and is refused is skipped and the shipped profile answers, and that answer is
//! about the WRONG target: so every verdict of such a run says `profile_source: local-invalid-fell-back`, and a `pass` in it is never a pass
//! (`unverified:profile-invalid`, naming the file and its first problem). The demotion is applied at the print boundary, so a verb cannot forget it.

use iris_session::listing::shipped_row;
use iris_session::localprofiles::{InvalidRow, Table};
use iris_verdict::arms::NOT_RESULT_KEYS;
use iris_verdict::Value;

/// The arm of a verdict that WOULD have been a pass over a profile iris did not honour (`profiles.INVALID_ARM`).
pub const INVALID_ARM: &str = "unverified:profile-invalid";

/// A top-level state that is the positive claim of a whole run (`profiles._POSITIVE_STATES`).
const POSITIVE_STATES: &[&str] = &["swept", "proven", "visual-match"];

/// `profiles.source_of(name)` over one read of the profiles directory: `shipped`, `local`, `local-invalid-fell-back` (a file of the name exists, is invalid and was
/// skipped, and the shipped profile answered), `sandbox` for `<remote>@<name>`, or `None` for a name nothing answers to.
#[must_use]
pub fn source_of(name: &str, table: &Table) -> Option<&'static str> {
    source_with(name, table, &|n| shipped_row(n).is_some())
}

/// [`source_of`] over a stated set of shipped names. iris ships no profile (2026-12-18), so no name is shipped and `shipped` and `local-invalid-fell-back` cannot arise in a
/// run; the mechanism stays (a test states the shipped names it needs) because the demotion it feeds is the one place a `pass` over a profile iris did not honour is stopped.
fn source_with(name: &str, table: &Table, is_shipped: &dyn Fn(&str) -> bool) -> Option<&'static str> {
    if let Some((base, _)) = name.split_once('@') {
        // a sandbox copy of a shipped profile OR of a profile file (`<file name>@<sandbox>`)
        return (table.profiles.contains_key(base) || is_shipped(base)).then_some("sandbox");
    }
    if table.profiles.contains_key(name) || table.apps.contains_key(name) {
        return Some("local");
    }
    is_shipped(name).then(|| if invalid_for(name, table).next().is_some() { "local-invalid-fell-back" } else { "shipped" })
}

fn invalid_for<'a>(name: &'a str, table: &'a Table) -> impl Iterator<Item = &'a InvalidRow> {
    table.invalid.iter().filter(move |r| r.stem.as_deref() == Some(name))
}

/// `profiles.stamp(out, name)`: say on a result which declaration the run used. A no-op for a name nothing answers to.
pub fn stamp(out: &mut Value, name: &str, table: &Table) {
    let Some(source) = source_of(name, table) else { return };
    if let Value::Dict(items) = out {
        match items.iter_mut().find(|(k, _)| k == "profile_source") {
            Some(slot) => slot.1 = Value::Str(source.to_string()),
            None => items.push(("profile_source".to_string(), Value::Str(source.to_string()))),
        }
    }
}

fn problem(row: &InvalidRow) -> String {
    match &row.key {
        Some(k) => format!("{k}: {}", row.reason),
        None => row.reason.clone(),
    }
}

/// `profiles._fallback_clause(name, short)`: the sentence that says a profile FILE was not honoured and the shipped one answered.
fn fallback_clause(name: &str, table: &Table, short: bool) -> Option<String> {
    let row = invalid_for(name, table).next()?;
    Some(if short {
        format!("profile file {} was not honoured: {}", row.file, problem(row))
    } else {
        format!(
            "the local profile file {} was NOT honoured ({}), so this ran against the SHIPPED {} profile and says nothing about the target that file describes",
            row.file,
            problem(row),
            iris_verdict::pystr::str_repr(name)
        )
    })
}

/// `profiles.demote_fallback(out, name)`: never let a `pass` stand over a profile a human wrote and iris did not honour. When `name` resolved to the SHIPPED
/// profile because a local file of that name was invalid, every `verdict: pass` in `out` (the result and every dict nested in it, but not the keys that are no
/// results) becomes `unverified` with the arm [`INVALID_ARM`], and a top-level `swept`, `proven` or `visual-match` becomes `unverified` too. A `fail:` is left
/// alone (iris looked and found something), and so is every refusal and every `unverified`. True if it changed anything: the exit code follows.
pub fn demote_fallback(out: &mut Value, name: &str, table: &Table) -> bool {
    demote_fallback_with(out, name, table, &|n| shipped_row(n).is_some())
}

fn demote_fallback_with(out: &mut Value, name: &str, table: &Table, is_shipped: &dyn Fn(&str) -> bool) -> bool {
    if source_with(name, table, is_shipped) != Some("local-invalid-fell-back") {
        return false;
    }
    let (Some(full), Some(short)) = (fallback_clause(name, table, false), fallback_clause(name, table, true)) else { return false };
    demote(out, true, &full, &short)
}

fn demote(node: &mut Value, top: bool, full: &str, short: &str) -> bool {
    let mut changed = false;
    match node {
        Value::Dict(items) => {
            let verdict_pass = items.iter().any(|(k, v)| k == "verdict" && v.as_str() == Some("pass"));
            let positive = top && items.iter().any(|(k, v)| k == "state" && v.as_str().is_some_and(|s| POSITIVE_STATES.contains(&s)));
            if verdict_pass || positive {
                if verdict_pass {
                    set(items, "verdict", Value::Str("unverified".to_string()));
                }
                if positive {
                    set(items, "state", Value::Str("unverified".to_string()));
                }
                set(items, "arm", Value::Str(INVALID_ARM.to_string()));
                let clause = if top { full } else { short };
                let reason = match items.iter().find(|(k, _)| k == "reason").map(|(_, v)| v) {
                    Some(v) if truthy(v) => format!("{} ({clause})", iris_script::pyrepr::str_of(v)),
                    _ => clause.to_string(),
                };
                set(items, "reason", Value::Str(reason));
                changed = true;
            }
            for (k, v) in items.iter_mut() {
                if v.is_container() && !NOT_RESULT_KEYS.contains(&k.as_str()) {
                    changed |= demote(v, false, full, short);
                }
            }
        }
        Value::List(list) => {
            for v in list.iter_mut() {
                if v.is_container() {
                    changed |= demote(v, false, full, short);
                }
            }
        }
        _ => {}
    }
    changed
}

fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Int(n) => *n != 0,
        Value::BigInt(_) => true,
        Value::Str(s) => !s.is_empty(),
        Value::List(l) => !l.is_empty(),
        Value::Dict(d) => !d.is_empty(),
        Value::Float(f) => *f != 0.0,
    }
}

fn set(items: &mut Vec<(String, Value)>, key: &str, value: Value) {
    match items.iter_mut().find(|(k, _)| k == key) {
        Some(slot) => slot.1 = value,
        None => items.push((key.to_string(), value)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_session::localprofiles::InvalidRow;

    fn fell_back() -> Table {
        let mut t = Table { dir: String::new(), state: "ok", note: None, profiles: Default::default(), apps: Default::default(), invalid: Vec::new(), powered: Vec::new(), listing_cut: false };
        t.invalid.push(InvalidRow { file: "demo.json".into(), stem: Some("demo".into()), key: Some("port".into()), reason: "must be a whole number".into(), standing: iris_session::localprofiles::Standing::Local, past_cap: Vec::new() });
        t
    }

    /// The names a test says are shipped (none are, in a run).
    fn shipped(name: &str) -> bool {
        matches!(name, "demo" | "demo-ok")
    }

    fn result(verdict: &str) -> Value {
        Value::Dict(vec![
            ("verdict".into(), Value::Str(verdict.into())),
            ("reason".into(), Value::Str("rendered".into())),
            ("film".into(), Value::Dict(vec![("verdict".into(), Value::Str("pass".into()))])),
            ("timeline".into(), Value::List(vec![Value::Dict(vec![("verdict".into(), Value::Str("pass".into()))])])),
        ])
    }

    #[test]
    fn a_pass_over_a_profile_that_was_not_honoured_is_unverified_and_says_which_file() {
        let t = fell_back();
        let mut v = result("pass");
        assert!(demote_fallback_with(&mut v, "demo", &t, &shipped));
        assert_eq!(v.get("verdict").and_then(Value::as_str), Some("unverified"));
        assert_eq!(v.get("arm").and_then(Value::as_str), Some(INVALID_ARM));
        let reason = v.get("reason").and_then(Value::as_str).unwrap();
        assert!(reason.starts_with("rendered (the local profile file demo.json was NOT honoured (port: must be a whole number), so this ran against the SHIPPED 'demo' profile"), "{reason}");
        // a nested pass is demoted with the short clause; the keys that are no results are not entered
        let film = v.get("film").unwrap();
        assert_eq!(film.get("verdict").and_then(Value::as_str), Some("unverified"));
        assert_eq!(film.get("reason").and_then(Value::as_str), Some("profile file demo.json was not honoured: port: must be a whole number"));
        let Some(Value::List(rows)) = v.get("timeline") else { panic!() };
        assert_eq!(rows[0].get("verdict").and_then(Value::as_str), Some("pass"), "NOT_RESULT_KEYS are never entered");
    }

    #[test]
    fn a_fail_a_refusal_and_a_run_that_was_honoured_are_left_alone() {
        let t = fell_back();
        for verdict in ["fail:console", "unverified"] {
            let mut v = result(verdict);
            let before = v.clone();
            let changed = demote_fallback_with(&mut v, "demo", &t, &shipped);
            // only the nested `pass` of the film can change, never the verdict of the run
            assert_eq!(v.get("verdict"), before.get("verdict"));
            assert!(changed, "the nested film pass is still a pass over the wrong target");
        }
        let honoured = Table { dir: String::new(), state: "ok", note: None, profiles: Default::default(), apps: Default::default(), invalid: Vec::new(), powered: Vec::new(), listing_cut: false };
        let mut v = result("pass");
        assert!(!demote_fallback_with(&mut v, "demo", &honoured, &shipped));
        assert_eq!(v.get("verdict").and_then(Value::as_str), Some("pass"));
    }

    #[test]
    fn the_source_is_said_for_every_kind_of_name_and_for_none_that_nothing_answers_to() {
        let t = fell_back();
        assert_eq!(source_with("demo", &t, &shipped), Some("local-invalid-fell-back"));
        assert_eq!(source_with("demo-ok", &t, &shipped), Some("shipped"));
        assert_eq!(source_with("demo-ok@p5", &t, &shipped), Some("sandbox"));
        assert_eq!(source_with("nope@p5", &t, &shipped), None);
        assert_eq!(source_with("nope", &t, &shipped), None);
        let mut files = fell_back();
        files.profiles.insert("mine".into(), iris_session::localprofiles::Profile { name: "mine".into(), port: 1, host: "localhost".into(), ..Default::default() });
        assert_eq!(source_with("mine", &files, &shipped), Some("local"));
        assert_eq!(source_with("mine@p5", &files, &shipped), Some("sandbox"), "a sandbox copy of a profile file");
        let mut v = Value::Dict(vec![("verdict".into(), Value::Str("pass".into()))]);
        stamp(&mut v, "mine", &files);
        stamp(&mut v, "nope", &files);
        assert_eq!(v.get("profile_source").and_then(Value::as_str), Some("local"));
    }

    #[test]
    fn iris_ships_no_profile_so_a_refused_file_never_falls_back_to_one() {
        let t = fell_back();
        assert_eq!(source_of("demo", &t), None, "an invalid file with no shipped profile of its name answers nothing");
        let mut v = result("pass");
        assert!(!demote_fallback(&mut v, "demo", &t));
        assert_eq!(v.get("verdict").and_then(Value::as_str), Some("pass"));
    }
}
