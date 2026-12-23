//! The doors that wrap `act` (`iris/actions_offtree.py`): the locator door (`act_locator`) with the refs diff it attaches, and the off-tree door (`act_offtree`, in
//! [`super::offtree`]). Both land in the SAME gated path a ref act takes: the actionability gate, the receipt, the effect reading, the dialog wrapper and the credential rules
//! are the ones a ref act has, line for line, so a refusal cannot exist on one door and not another.

use iris_script::locators as script;
use iris_verdict::{pystr, text, withhold, Value};

use super::acts::{act, ActArgs, StepHooks};
use super::dialogs::refused_dialog_open;
use super::hold::hold_refusal;
use super::pointer::PointerModel;
use super::steps::{scrub_only, scrub_result, step_result, CALLER_STEP_KEYS};
use super::vocab::VERBS;
use super::{vs, Drive, R};
use crate::locators::{self, describe, locator};
use crate::observe::{self, RefTable};
use crate::presence::display_name;
use crate::pydict;
use crate::refsdiff;

/// `actions.LOCATOR_BUDGET`: the listing budget a locator resolution reads.
pub const LOCATOR_BUDGET: i64 = 20_000;
/// `actions.MAX_NTH`.
pub const MAX_NTH: i64 = 9999;

fn role_shape(r: &str) -> bool {
    let b = r.as_bytes();
    !b.is_empty() && b.len() <= 64 && b[0].is_ascii_lowercase() && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// `actions.locator_problem(role, name, nth, name_mode)`: why this is not a locator an act can resolve, or `None`. A sentence for a reason; never raises.
#[must_use]
pub fn locator_problem(role: &Value, name: &Value, nth: Option<&Value>, name_mode: Option<&Value>) -> Option<String> {
    let several = matches!(role, Value::List(_)) || matches!(role, Value::Str(s) if s.contains(','));
    if several {
        let roles = script::canonical_role(role);
        let list: Vec<Value> = match &roles {
            Value::List(l) => l.clone(),
            other => vec![other.clone()],
        };
        if let Some(why) = script::roles_problem(&list) {
            return Some(why);
        }
    } else {
        match role {
            Value::Str(s) if !s.is_empty() => {
                if !role_shape(s) {
                    return Some(format!("{} is not an accessibility role: a role is lowercase letters, digits and hyphens (button, textbox, link ...)", text::printable(s, Some(40)).as_str()));
                }
            }
            _ => return Some("a locator act needs a role (button, textbox, link ...), and got none".to_string()),
        }
    }
    if !matches!(name, Value::Str(_)) {
        let said = match role {
            Value::Str(s) => s.clone(),
            _ => "one of those roles".to_string(),
        };
        return Some(format!("a locator act needs the accessible name too: a role alone matches no listed node, so iris would be choosing among every {said} on the page"));
    }
    if let Some(n) = nth.filter(|n| !matches!(n, Value::Null)) {
        let ok = matches!(n, Value::Int(i) if (0..=MAX_NTH).contains(i));
        if !ok {
            return Some(format!("nth must be a whole number from 0 to {MAX_NTH}, got {}", text::printable(&iris_script::pyrepr::str_of(n), Some(40)).as_str()));
        }
    }
    let nth_i = match nth {
        Some(Value::Int(i)) => Some(*i),
        _ => None,
    };
    script::problem(&locator(&script::canonical_role(role), name, nth_i, name_mode))
}

/// `actions._with_generation(res, refs, generation_before)`.
fn with_generation(mut res: Value, refs: &RefTable, before: i64) -> Value {
    res.insert("ref_generation", pydict! {"before" => Value::Int(before), "after" => Value::Int(refs.generation), "changed" => Value::Bool(refs.generation != before)});
    res
}

fn extend(res: &mut Value, pairs: Vec<(&str, Value)>) {
    for (k, v) in pairs {
        res.insert(k, v);
    }
}

/// `actions._nothing_changed`: `res` for an act that dispatched NOTHING (a locator that resolved to no single node): the diff is empty because the page was not touched.
fn nothing_changed(mut res: Value, refs: &RefTable, before: i64) -> Value {
    extend(
        &mut res,
        vec![("refs_added", Value::List(vec![])), ("refs_added_total", Value::Int(0)), ("refs_removed", Value::List(vec![])), ("refs_removed_total", Value::Int(0)), ("refs_reason", Value::Null)],
    );
    with_generation(res, refs, before)
}

/// `actions._refused_untouched`: `res` for a locator act refused before iris read the page at all: no diff was taken, so the lists are null and a fixed reason says so, never `[]`.
fn refused_untouched(mut res: Value, refs: &RefTable) -> Value {
    if let Value::Dict(items) = refsdiff::unavailable("the act was refused before iris read the page, so no diff was taken") {
        for (k, v) in items {
            res.insert(&k, v);
        }
    }
    with_generation(res, refs, refs.generation)
}

/// `actions.refs_before(b)`: the reading of the page an act's refs diff compares against (take it BEFORE the act).
pub fn refs_before(d: &mut dyn Drive) -> refsdiff::Reading {
    match d.real() {
        Some((b, page)) => refsdiff::read(b, page),
        None => refsdiff::Reading::unusable("there is no browser to list"),
    }
}

/// `actions.attach_refs(b, refs, res, before, generation_before)`: `res` with the refs this act added and removed, and the session's ref generation around it. The "after" side is one
/// listing taken NOW. Added nodes are issued tokens in the session's current generation (`RefTable::adopt`), so the ids are usable at once and no ref the caller holds goes stale.
/// A diff that cannot be taken is `null` with a reason, and the act's verdict is never touched.
pub fn attach_refs(d: &mut dyn Drive, refs: &mut RefTable, res: Value, before: &refsdiff::Reading, generation_before: i64) -> Value {
    let secrets = d.typed_secrets();
    let held: Vec<&str> = secrets.iter().filter(|s| !s.is_empty()).map(String::as_str).collect();
    let scrub = |t: &str| withhold::scrub(t, &held, false, withhold::SHORT_PASSWORD);
    let diff = match d.real() {
        Some((b, page)) => {
            let mut after = refsdiff::read(b, page);
            let fingerprint = |table: &mut RefTable, tokens: &[String]| {
                observe::fingerprint_some(b, page, table, tokens, observe::TIMEOUT);
            };
            let mut diff = refsdiff::compare(before, &mut after, refs, refsdiff::LIST_LIMIT, if held.is_empty() { None } else { Some(&scrub) }, Some(&fingerprint));
            if !held.is_empty() {
                if let Some(Value::Str(r)) = diff.get("refs_reason").cloned() {
                    diff.insert("refs_reason", vs(&scrub(&r)));
                }
            }
            diff
        }
        None => refsdiff::unavailable("the diff could not be taken"),
    };
    let mut out = res;
    if let Value::Dict(items) = diff {
        for (k, v) in items {
            out.insert(&k, v);
        }
    }
    with_generation(out, refs, generation_before)
}

/// `actions.act_locator(...)`: act on the node a role and name pick out on the page as it is NOW, with no observe first. THE RESOLUTION IS READ INTO A THROWAWAY TABLE, and the
/// session's table is touched only to adopt the one node acted on (and, after the act, the nodes it added): no generation is started, so a ref the caller took from an earlier
/// `observe` is as good after as before. NEVER A GUESS: zero matches is `fail:locator` carrying `near`, more than one match without an `nth` is `unverified:ambiguous`, an `nth`
/// past the last match is `fail:locator`. All three dispatch NOTHING.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn act_locator(
    d: &mut dyn Drive,
    refs: &mut RefTable,
    role: &Value,
    name: &Value,
    nth: Option<&Value>,
    name_mode: Option<&Value>,
    args: &ActArgs,
    pointer: Option<&mut dyn PointerModel>,
    hooks: &mut dyn StepHooks,
) -> R<Value> {
    let verb = args.verb.as_str();
    if !VERBS.contains(&verb) {
        return Ok(refused_untouched(step_result("unverified:unknown-verb", Some(verb), &format!("iris has no verb {}; known: {}", pystr::str_repr(verb), VERBS.join(", ")), vec![]), refs));
    }
    if let Some(bad) = locator_problem(role, name, nth, name_mode) {
        return Ok(refused_untouched(step_result("unverified:no-target", Some(verb), &bad, vec![]), refs));
    }
    if let Some(bad) = super::hold::hold_refusal(verb, args.hold.as_ref()) {
        return Ok(refused_untouched(step_result("unverified:bad-value", Some(verb), &bad, vec![]), refs));
    }
    let _ = hold_refusal;
    let role = script::canonical_role(role);
    if let Some(held) = d.pending_dialog() {
        let refused = refused_dialog_open(verb, &held, vec![]);
        return Ok(refused_untouched(scrub_only(d, &refused, &[]), refs));
    }
    let generation = refs.generation;
    let nth_i = match nth {
        Some(Value::Int(i)) => Some(*i),
        _ => None,
    };
    let asked = locator(&role, name, nth_i, name_mode);
    let mut scratch = RefTable::new(observe::KEEP_GENERATIONS, false);
    let mut keep = Value::Dict(vec![]);
    let found = match d.real() {
        Some((b, page)) => locators::resolve(b, page, &mut scratch, &asked, LOCATOR_BUDGET, observe::DEFAULT_SETTLE, false, false, Some(&mut keep), None),
        None => pydict! {"state" => vs("unverified:locator"), "reason" => vs("there is no browser to read the page with"), "near" => Value::List(vec![])},
    };
    let name_text = iris_script::pyrepr::str_of(name);
    let shown = locator(&role, &vs(&display_name(&name_text)), nth_i, name_mode);
    if found.get("state").and_then(Value::as_str) != Some("located") {
        let state = found.get("state").and_then(Value::as_str).unwrap_or("").to_string();
        let near = if state == "fail:locator" { found.get("near").cloned().unwrap_or(Value::List(vec![])) } else { Value::List(vec![]) };
        let step = step_result(&state, Some(verb), found.get("reason").and_then(Value::as_str).unwrap_or(""), vec![("locator", shown), ("near", near)]);
        return Ok(nothing_changed(scrub_only(d, &step, &CALLER_STEP_KEYS), refs, generation));
    }
    let token = found.get("ref").and_then(|r| r.get("ref")).and_then(Value::as_str).unwrap_or("").to_string();
    if let Some((b, page)) = d.real() {
        observe::fingerprint_some(b, page, &mut scratch, std::slice::from_ref(&token), observe::TIMEOUT);
    }
    let target = scratch.lookup(&token).1.cloned();
    let Some(target) = target else {
        return Ok(nothing_changed(step_result("unverified:locator", Some(verb), "iris resolved a node and could not find it again in its own table", vec![("locator", shown)]), refs, generation));
    };
    let mine_token = match refs.adopt(&target, Some(refsdiff::TABLE_CAP)) {
        Some(r) => r.token.clone(),
        None => {
            return Ok(nothing_changed(
                step_result(
                    "unverified:locator",
                    Some(verb),
                    &format!("this session's ref table holds {} refs in one generation, so iris issued none for {}; `observe` starts a new generation", refsdiff::TABLE_CAP, describe(&asked)),
                    vec![("locator", shown)],
                ),
                refs,
                generation,
            ));
        }
    };
    let position = match found.get("candidates") {
        Some(Value::List(c)) => c.iter().position(|t| t.as_str() == Some(token.as_str())).unwrap_or(0),
        _ => 0,
    };
    let label = display_name(&target.name);
    let resolved = pydict! {
        "role" => vs(&target.role), "name" => vs(&label), "nth" => Value::Int(position as i64),
        "matches" => found.get("matches").cloned().unwrap_or(Value::Null), "ref" => vs(&mine_token), "name_mode" => vs(locators::mode_of(&asked))
    };
    let before = match (keep.get("seen"), d.real()) {
        (Some(seen), Some(_)) => refsdiff::reading_from(seen, scratch.clone()),
        _ => refs_before(d),
    };
    let logged = if locators::mode_of(&asked) != script::DEFAULT_MODE || matches!(role, Value::List(_)) {
        locator(&role, name, nth_i, name_mode)
    } else {
        locator(&vs(&target.role), &vs(&label), Some(position as i64), None)
    };
    let mut inner = args.clone();
    inner.locator = Some(logged);
    let mut res = act(d, refs, &mine_token, &inner, pointer, hooks)?;
    res.insert("resolved", scrub_result(d, &resolved, &[]));
    res.insert("near", Value::List(vec![]));
    Ok(attach_refs(d, refs, res, &before, generation))
}
