//! What `iris learn --write` does (P8-43): the writing half of `iris/localprofiles.py` (`check_write`, `write`, `document_of`, `dump`), over the reading half `iris_session::localprofiles`
//! P8-22 ported. A profile FILE is data the frozen Python reads back with `localprofiles.read`, so the bytes written here are held to what that reader accepts (D-4, "readable both
//! ways"): `tests/learn_write_roundtrip.rs` has the frozen Python load a file this module wrote, field by field.
//!
//! `write` goes through the out-path door's atomic, no-replace writer ([`iris_state::outpath::Door::write_out_atomic`]): a temp file beside the target (mode 0600, `O_NOFOLLOW`,
//! `O_EXCL`), `fsync`, and a `link(2)` that fails when the name is taken, so a file is never replaced without `--force`, never written through a symlink, and never torn. The directory is
//! made 0700 by iris. The profile directory is an `extra_root` of the door, so a write into `~/.config/iris/profiles` is contained and a dot directory of the home is not refused.

use iris_session::localprofiles::{self, Profile};
use iris_session::shipped;
use iris_state::outpath::{is_exists_refusal, makedirs, os_error_text, Door};
use iris_verdict::Value;

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

fn strs(items: &[String]) -> Value {
    Value::List(items.iter().map(|x| s(x)).collect())
}

/// `str(ProfileInvalid)`: `refused:profile-invalid: <key>: <why>`.
fn invalid_text(e: &localprofiles::Invalid) -> String {
    let at = e.key.as_ref().map_or_else(String::new, |k| format!(" {}:", iris_session::pyprint::printable(k, Some(40)).into_string()));
    format!("{}:{at} {}", localprofiles::STATE, e.why)
}

/// `localprofiles.document_of(prof)`: the canonical document for a profile a file can express, in key order. The inverse of `parse` for every field a file carries.
#[must_use]
pub fn document_of(prof: &Profile) -> Value {
    let mut doc: Vec<(String, Value)> = vec![
        ("format".to_string(), Value::Int(localprofiles::FORMAT)),
        ("name".to_string(), s(&prof.name)),
        ("port".to_string(), Value::Int(prof.port)),
        ("routes".to_string(), strs(&prof.routes)),
    ];
    let mut put = |k: &str, v: Value| doc.push((k.to_string(), v));
    if !prof.canvas_routes.is_empty() {
        put("canvas_routes", strs(&prof.canvas_routes));
    }
    if prof.settle != 0.0 {
        put("settle", Value::Float(prof.settle));
    }
    for (key, on) in [("recur", prof.recur), ("scrolls_horizontally", prof.scrolls_horizontally), ("contrast", prof.contrast), ("a11y", prof.a11y), ("stay", prof.stay)] {
        if on {
            put(key, Value::Bool(true));
        }
    }
    if !prof.optional_requests.is_empty() {
        put("optional_requests", strs(&prof.optional_requests));
    }
    if !prof.allow_hosts.is_empty() {
        put("allow_hosts", strs(&prof.allow_hosts));
    }
    if !prof.aliases.is_empty() {
        put("aliases", Value::List(prof.aliases.iter().map(|g| strs(g)).collect()));
    }
    if !prof.states.is_empty() {
        put("states", Value::List(prof.states.iter().map(|(n, r, f)| Value::Dict(vec![("name".to_string(), s(n)), ("route".to_string(), s(r)), ("flow".to_string(), s(f))])).collect()));
    }
    if let Some(ready) = &prof.ready {
        put("ready", ready.clone());
    }
    if !prof.ready_by_route.is_empty() {
        put("ready_by_route", Value::Dict(prof.ready_by_route.iter().map(|(r, spec)| (r.clone(), spec.clone())).collect()));
    }
    if prof.ready_timeout != 5.0 {
        put("ready_timeout", Value::Float(prof.ready_timeout));
    }
    Value::Dict(doc)
}

/// `localprofiles.dump(doc)`: the bytes a profile file holds, indented JSON with one trailing newline.
#[must_use]
pub fn dump(doc: &Value) -> Vec<u8> {
    format!("{}\n", iris_script::pyrepr::dumps_indent2(doc)).into_bytes()
}

fn refusal(state: &str, path: Option<&str>, shadows: Option<bool>, reason: &str) -> Value {
    Value::Dict(vec![
        ("state".to_string(), s(state)),
        ("path".to_string(), path.map_or(Value::Null, s)),
        ("shadows".to_string(), shadows.map_or(Value::Null, Value::Bool)),
        ("reason".to_string(), s(reason)),
    ])
}

fn is_shipped(name: &str) -> bool {
    shipped::PROFILES.iter().any(|p| p.name == name)
}

fn shown(path: &str) -> String {
    iris_session::pyprint::printable(path, None).into_string()
}

/// `localprofiles.check_write(doc, force)`: the refusal for writing `doc` as a profile file, or `None` when it may be written. Touches nothing.
///
/// Run BEFORE an expensive measurement (`iris learn --write` asks with a skeleton) and again by [`write`], so the answer that gates the work and the answer that gates the file cannot
/// differ. The dict is `{state, reason, path, shadows}` for a document that would not load, and `{state, path, shadows, reason}` for the two refusals about the NAME (the Python's own
/// key orders, which `--json` prints).
#[must_use]
pub fn check_write(doc: &Value, force: bool, directory: &str) -> Option<Value> {
    let prof = match localprofiles::parse(doc, None) {
        Ok(p) => p,
        Err(e) => {
            return Some(Value::Dict(vec![
                ("state".to_string(), s(localprofiles::STATE)),
                ("reason".to_string(), Value::Str(invalid_text(&e))),
                ("path".to_string(), Value::Null),
                ("shadows".to_string(), Value::Null),
            ]));
        }
    };
    let path = iris_os::path::separated(directory, &format!("{}.json", prof.name));
    let shown_path = shown(&path);
    let shadows = is_shipped(&prof.name);
    if shadows && !force {
        let name = iris_session::pyprint::printable(&prof.name, Some(40)).into_string();
        return Some(refusal(
            "refused:shadows-shipped",
            Some(&shown_path),
            Some(true),
            &format!(
                "{} would SHADOW the shipped profile {}: every call that names it would read this file instead of profiles.py. Nothing was written. Pass --force to do that on purpose",
                iris_verdict::pystr::str_repr(&name),
                prof.name
            ),
        ));
    }
    if std::fs::symlink_metadata(&path).is_ok() && !force {
        return Some(refusal("refused:profile-exists", Some(&shown_path), Some(shadows), &format!("{shown_path} already exists, and iris will not replace it: pass --force to replace it")));
    }
    None
}

/// `localprofiles.write(doc, force)`: validate `doc` under its own schema and write it as `<name>.json`. A result dict, never panics.
///
/// `state` is `written`, or `refused:profile-invalid` (the document would not load), `refused:shadows-shipped` (the name is a shipped profile and `force` was not given),
/// `refused:profile-exists` (the file is there and `force` was not given) or `refused:write` (the write door said no).
#[must_use]
pub fn write(doc: &Value, force: bool, directory: &str, door: &Door<'_>) -> Value {
    if let Some(r) = check_write(doc, force, directory) {
        return r;
    }
    let Ok(prof) = localprofiles::parse(doc, None) else { return check_write(doc, force, directory).unwrap_or(Value::Null) };
    let name = prof.name.clone();
    let path = iris_os::path::separated(directory, &format!("{name}.json"));
    let shadows = is_shipped(&name);
    let shown_path = shown(&path);
    if let Err((e, filename)) = makedirs(directory, 0o700, true) {
        let exc = os_error_text(&e, Some(&filename));
        return refusal("refused:write", Some(&shown_path), Some(shadows), &format!("could not make {shown_path} ({})", iris_session::pyprint::printable(&exc, Some(120)).into_string()));
    }
    let extra = vec![directory.to_string()];
    if let Some(err) = door.write_out_atomic(&path, &dump(&document_of(&prof)), false, &extra, !force) {
        let exists = is_exists_refusal(&err);
        let mut reason = iris_session::pyprint::printable(&err, Some(400)).into_string();
        if exists {
            reason.push_str(": pass --force to replace it");
        }
        return refusal(if exists { "refused:profile-exists" } else { "refused:write" }, Some(&shown_path), Some(shadows), &reason);
    }
    let mut reason = format!("wrote {shown_path} (mode 0600)");
    let owner = if shadows { None } else { localprofiles::origin_owner(&localprofiles::read(directory), prof.port, &prof.host, &name) };
    if let Some(owner) = owner {
        reason.push_str(&format!(
            "; NOTE: port {} is the profile {owner}'s origin, and a call that names only a url (iris shoot URL, session open --url) resolves that origin to {owner} first, so this file's allow_hosts apply only to a call that names {name} (iris verify {name}, --repo {name})",
            prof.port
        ));
    }
    if shadows {
        reason.push_str(&format!("; it SHADOWS the shipped profile {name}: every call that names it now reads this file"));
    }
    refusal("written", Some(&shown_path), Some(shadows), &reason)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(name: &str, port: i64, routes: &[&str]) -> Value {
        Value::Dict(vec![
            ("format".to_string(), Value::Int(1)),
            ("name".to_string(), s(name)),
            ("port".to_string(), Value::Int(port)),
            ("routes".to_string(), Value::List(routes.iter().map(|r| s(r)).collect())),
        ])
    }

    #[test]
    fn the_document_a_learned_profile_dumps_to_is_the_frozen_pythons_text() {
        let mut d = doc("zed", 4321, &["/", "#/a"]);
        if let Value::Dict(items) = &mut d {
            items.push(("canvas_routes".to_string(), Value::List(vec![s("#/a")])));
            items.push(("settle".to_string(), Value::Float(3.0)));
        }
        let prof = localprofiles::parse(&d, None).unwrap();
        let text = String::from_utf8(dump(&document_of(&prof))).unwrap();
        assert_eq!(text, "{\n  \"format\": 1,\n  \"name\": \"zed\",\n  \"port\": 4321,\n  \"routes\": [\n    \"/\",\n    \"#/a\"\n  ],\n  \"canvas_routes\": [\n    \"#/a\"\n  ],\n  \"settle\": 3.0\n}\n");
        // no canvases, no budget: those keys are absent, never empty
        let prof = localprofiles::parse(&doc("plain", 1234, &["/"]), None).unwrap();
        let text = String::from_utf8(dump(&document_of(&prof))).unwrap();
        assert_eq!(text, "{\n  \"format\": 1,\n  \"name\": \"plain\",\n  \"port\": 1234,\n  \"routes\": [\n    \"/\"\n  ]\n}\n");
    }

    #[test]
    fn a_document_the_reader_would_refuse_is_refused_here_with_the_readers_words() {
        let bad = Value::Dict(vec![("format".to_string(), Value::Int(1)), ("name".to_string(), s("a.b")), ("port".to_string(), Value::Int(80))]);
        let r = check_write(&bad, false, "/nowhere/profiles").unwrap();
        assert_eq!(r.get("state").and_then(Value::as_str), Some("refused:profile-invalid"));
        assert!(r.get("reason").and_then(Value::as_str).unwrap().starts_with("refused:profile-invalid: name: must be letters, digits"), "{r:?}");
        let keys: Vec<&str> = if let Value::Dict(i) = &r { i.iter().map(|(k, _)| k.as_str()).collect() } else { vec![] };
        assert_eq!(keys, ["state", "reason", "path", "shadows"], "the Python's key order for this refusal");
    }

    #[test]
    fn no_name_is_shipped_so_none_is_shadowed_and_no_name_needs_force() {
        // iris ships no profile (2026-12-18): a name can shadow nothing, and `refused:shadows-shipped` cannot arise from a table that is empty
        assert!(check_write(&doc("demo", 8100, &["/"]), false, "/nowhere/profiles").is_none());
        assert!(!is_shipped("demo"));
    }
}
