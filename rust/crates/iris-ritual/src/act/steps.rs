//! The step record (`iris/actions_steps.py`): `step_result`, the credential handling for typed values (`sens`, `hide`, `remember_secret`, the scrub and the bound), and the
//! sticky ledger. I-5: a value typed into a credential field is NEVER put in a reason, a step detail or a log (`withhold_detail` decides BEFORE anything can format it, and
//! `scrub_typed` sweeps what a LATER step reads back, because a page can echo the password on the step after the typing).

use iris_verdict::{arms, text, withhold, Value};

use super::input::parse_key;
use super::vocab::STEP_KEYS;
use super::{truthy, vs, Drive};
use crate::console;
use crate::pydict;

/// `actions._REMEMBERED_MAX`: the cap on typed values a browser remembers for scrubbing.
pub const REMEMBERED_MAX: usize = 16;
/// `actions.SCRUB_VOCABULARY`: the dict keys whose STRING value is iris's OWN WORD and never page text, at any depth.
pub const SCRUB_VOCABULARY: [&str; 5] = ["state", "arm", "verb", "ref", "role"];
/// `actions.CALLER_STEP_KEYS`: the top-level keys of a STEP that hold what the CALLER sent and not what the page wrote.
pub const CALLER_STEP_KEYS: [&str; 1] = ["locator"];
/// `actions.CALLER_READING_KEYS`.
pub const CALLER_READING_KEYS: [&str; 1] = ["out"];
/// `actions.PAUSED_STATE`.
pub const PAUSED_STATE: &str = "paused";
/// `actions.NOTHING_ASKED_STATES`.
pub const NOTHING_ASKED_STATES: [&str; 2] = [PAUSED_STATE, "waited"];
const DID_WHAT_IT_WAS_ASKED: [&str; 7] = ["acted", "assert-ok", "paused", "observed", "waited", "navigated", "uploaded"];

/// `actions._sens(verb, track, value)`: does this step carry a credential value, so its detail must be withheld (P6-05)? `type` and `clear` read the field's contents; `press` is
/// sensitive for a SINGLE CHARACTER and for a string that is not a key at all; a named key (`Enter`) is not a secret and a flow that presses it must still save.
#[must_use]
pub fn sens(verb: &str, track: Option<&Value>, value: Option<&Value>) -> bool {
    if !track.and_then(|t| t.get("secret")).is_some_and(truthy) {
        return false;
    }
    if verb == "press" {
        return match value {
            Some(Value::Str(s)) => s.chars().count() == 1 || (!s.is_empty() && parse_key(&Value::Str(s.clone())).is_none()),
            _ => false,
        };
    }
    verb == "type" || verb == "clear"
}

/// `actions._note_secret(secret, track, *readings)`: `secret`, or true when any reading says the field is a credential. Records it on `track`.
pub fn note_secret(mut secret: bool, track: Option<&mut Value>, readings: &[&Value]) -> bool {
    let mut track = track;
    for reading in readings {
        if matches!(reading, Value::Dict(_)) && reading.get("credential_field") == Some(&Value::Bool(true)) {
            secret = true;
            if let Some(t) = track.as_deref_mut() {
                t.insert("field", Value::Bool(true));
            }
        }
    }
    if secret {
        if let Some(t) = track {
            t.insert("secret", Value::Bool(true));
        }
    }
    secret
}

/// `actions._hide(detail, secret)`: the detail as it may be reported, with no value in it when the field is a credential.
#[must_use]
pub fn hide(detail: Value, secret: bool) -> Value {
    if secret {
        withhold::withhold_detail(&detail)
    } else {
        detail
    }
}

/// `actions.remember_secret(b, value)`: remember a value typed into a credential field, so later text can be scrubbed of it. Memory only, bounded, never raises.
pub fn remember_secret(d: &mut dyn Drive, value: &Value) {
    let text = match value {
        Value::Null => return,
        Value::Str(s) => s.clone(),
        other => iris_script::pyrepr::str_of(other),
    };
    if text.is_empty() {
        return;
    }
    let mut held = d.typed_secrets();
    if !held.contains(&text) {
        held.push(text);
    }
    let skip = held.len().saturating_sub(REMEMBERED_MAX);
    d.set_typed_secrets(held.split_off(skip));
}

/// `actions.step_result`: a step with every key on EVERY path (`humanize` DEFAULTS TO FALSE and `glide_adjusted` to `[]`, never `None`: an empty list and `None` are different
/// claims), stamped with its arm. `extra` replaces or appends, in the order given.
#[must_use]
pub fn step_result(state: &str, verb: Option<&str>, reason: &str, extra: Vec<(&str, Value)>) -> Value {
    let mut out = Value::Dict(STEP_KEYS.iter().map(|k| ((*k).to_string(), Value::Null)).collect());
    for (k, v) in [
        ("state", vs(state)),
        ("verb", verb.map_or(Value::Null, vs)),
        ("reason", vs(reason)),
        ("console_errors", Value::List(vec![])),
        ("url_changed", Value::Bool(false)),
        ("dom_changed", Value::Bool(false)),
        ("dropped_events", Value::Int(0)),
        ("humanize", Value::Bool(false)),
        ("glide_adjusted", Value::List(vec![])),
        ("sensitive", Value::Bool(false)),
    ] {
        out.insert(k, v);
    }
    for (k, v) in extra {
        out.insert(k, v);
    }
    arms::stamp(&mut out);
    out
}

/// `actions._dialog_view(entry)`: `{type, message}`, both already escaped.
#[must_use]
pub fn dialog_view(entry: &Value) -> Value {
    pydict! {"type" => entry.get("type").cloned().unwrap_or(Value::Null), "message" => entry.get("message").cloned().unwrap_or(Value::Null)}
}

fn secrets_of(d: &dyn Drive) -> Vec<String> {
    d.typed_secrets().into_iter().filter(|s| !s.is_empty()).collect()
}

/// A download's url with its userinfo masked, before anything cuts it; any other field as it is.
fn masked(key: &str, text: &str) -> String {
    if key == "url" {
        iris_verdict::userinfo::mask_address(text)
    } else {
        text.to_string()
    }
}

/// `actions._download_map(dl, fn)`: `dl` with `fn(text, limit)` applied to every page string in it and in the records beneath.
fn download_map(dl: &Value, f: &dyn Fn(&str, Option<usize>) -> String) -> Value {
    let mut out = dl.clone();
    for (key, limit) in [("url", Some(text::URL_LIMIT)), ("suggestedFilename", Some(text::FILE_LIMIT)), ("name", Some(text::FILE_LIMIT))] {
        match out.get(key) {
            Some(Value::Str(s)) => {
                let cut = f(&masked(key, s), limit);
                out.insert(key, Value::Str(cut));
            }
            _ => {}
        }
    }
    let record = |rec: &Value| -> Value {
        if !matches!(rec, Value::Dict(_)) {
            return rec.clone();
        }
        let mut row = rec.clone();
        for (key, limit) in [("name", Some(text::FILE_LIMIT)), ("path", None), ("rel", None), ("suggested", Some(text::FILE_LIMIT)), ("url", Some(text::URL_LIMIT)), ("reason", None)] {
            if let Some(Value::Str(s)) = row.get(key) {
                let cut = f(&masked(key, s), limit);
                row.insert(key, Value::Str(cut));
            }
        }
        row
    };
    if let Some(one @ Value::Dict(_)) = out.get("downloaded").cloned() {
        out.insert("downloaded", record(&one));
    }
    if let Some(Value::List(rows)) = out.get("downloads").cloned() {
        out.insert("downloads", Value::List(rows.iter().take(8).map(&record).collect()));
    }
    out
}

/// `actions.popup_keys(res)`: the popup and download facts a REPLAYED step row carries, additively: nothing for a step that opened nothing and downloaded nothing (P7-28). Already
/// scrubbed and bounded: `act` returned them through `scrub_typed`.
#[must_use]
pub fn popup_keys(res: &Value) -> Vec<(&'static str, Value)> {
    let mut keys = Vec::new();
    if matches!(res, Value::Dict(_)) {
        if res.get("opened_pages").is_some_and(truthy) {
            keys.push(("opened_pages", res.get("opened_pages").cloned().unwrap_or(Value::Null)));
            keys.push(("opened_pages_total", res.get("opened_pages_total").cloned().unwrap_or(Value::Null)));
        }
        if res.get("download").is_some_and(truthy) {
            keys.push(("download", res.get("download").cloned().unwrap_or(Value::Null)));
        }
    }
    keys
}

/// `actions.scrub_popup_keys(row, scrub)`: `row`'s `opened_pages` and `download` with every string run through `scrub`, in place. For a replay that withholds secrets: the keys are
/// the page's text, and a sign-in replay's typed values must not survive in them.
pub fn scrub_popup_keys(row: &mut Value, scrub: &dyn Fn(&str) -> String) {
    if let Some(Value::List(pages)) = row.get("opened_pages").cloned() {
        let cleaned: Vec<Value> = pages
            .iter()
            .map(|p| {
                if !matches!(p, Value::Dict(_)) {
                    return p.clone();
                }
                let mut out = p.clone();
                for k in ["url", "title"] {
                    if let Some(Value::Str(s)) = p.get(k) {
                        out.insert(k, Value::Str(scrub(s)));
                    }
                }
                if let Some(dialog @ Value::Dict(_)) = p.get("dialog") {
                    let mut dd = dialog.clone();
                    let message = match dialog.get("message") {
                        Some(Value::Str(m)) => Value::Str(scrub(m)),
                        _ => Value::Null,
                    };
                    dd.insert("message", message);
                    out.insert("dialog", dd);
                }
                out
            })
            .collect();
        row.insert("opened_pages", Value::List(cleaned));
    }
    if let Some(dl @ Value::Dict(_)) = row.get("download").cloned() {
        let mut swept = dl.clone();
        if let Value::Dict(items) = &dl {
            for (k, v) in items {
                if let Value::Str(s) = v {
                    swept.insert(k, Value::Str(scrub(s)));
                }
            }
        }
        row.insert("download", download_map(&swept, &|t, _| scrub(t)));
    }
}

/// `actions.bound_step(res)`: `res` with the page text a step carries CUT for printing: the sink. Everything a step captured is kept WHOLE until here, because a typed
/// credential is removed by matching its whole value and a cut made earlier leaves a secret that straddles it as a prefix nothing matches.
#[must_use]
pub fn bound_step(res: &Value) -> Value {
    if !matches!(res, Value::Dict(_)) {
        return res.clone();
    }
    let mut out = res.clone();
    if let Some(Value::Str(r)) = out.get("reason") {
        let cut = text::cut_text(r, text::REASON_LIMIT);
        out.insert("reason", Value::Str(cut));
    }
    if let Some(Value::List(errs)) = out.get("console_errors").cloned() {
        out.insert("console_errors", Value::List(errs.iter().map(|e| e.as_str().map_or_else(|| e.clone(), |s| Value::Str(console::bound(s)))).collect()));
    }
    if let Some(dl @ Value::Dict(_)) = out.get("download").cloned() {
        out.insert("download", download_map(&dl, &|t, limit| limit.map_or_else(|| t.to_string(), |n| text::cut_text(t, n))));
    }
    if let Some(Value::List(pages)) = out.get("opened_pages").cloned() {
        let rows: Vec<Value> = pages
            .iter()
            .take(8)
            .map(|p| {
                if !matches!(p, Value::Dict(_)) {
                    return p.clone();
                }
                let mut row = p.clone();
                let cut_of = |v: Option<&Value>, n: usize| v.and_then(Value::as_str).map_or(Value::Null, |s| Value::Str(text::cut_text(s, n)));
                let address = p.get("url").and_then(Value::as_str).map(|u| Value::Str(iris_verdict::userinfo::mask_address(u)));
                row.insert("url", cut_of(address.as_ref(), text::URL_LIMIT));
                row.insert("title", cut_of(p.get("title"), text::TITLE_LIMIT));
                if let Some(dialog @ Value::Dict(_)) = p.get("dialog") {
                    let mut dd = dialog.clone();
                    dd.insert("message", cut_of(dialog.get("message"), text::FILE_LIMIT));
                    row.insert("dialog", dd);
                }
                row
            })
            .collect();
        out.insert("opened_pages", Value::List(rows));
    }
    if let Some(detail @ Value::Dict(_)) = out.get("detail").cloned() {
        if let Some(Value::Str(landed)) = detail.get("landed_on") {
            let mut dd = detail.clone();
            dd.insert("landed_on", Value::Str(text::cut_text(landed, text::FILE_LIMIT)));
            out.insert("detail", dd);
        }
    }
    out
}

/// `actions._scrub_typed(b, res, caller_keys)`: `res` with every remembered credential value removed from every string the page could have written. Applied to EVERY step, not
/// only a sensitive one, because the leak this closes arrives on the step AFTER the typing. THE LAYER IS THE WHOLE RESULT, NOT A LIST OF KEYS: four keys have a rule of their own
/// (the reason, the console, a download, the upload block) and EVERY OTHER value is swept bar iris's vocabulary. A short value is removed only as a whole token.
#[must_use]
pub fn scrub_only(d: &dyn Drive, res: &Value, caller_keys: &[&str]) -> Value {
    let secrets = secrets_of(d);
    if secrets.is_empty() || !matches!(res, Value::Dict(_)) {
        return res.clone();
    }
    let refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
    let clean = |t: &str| withhold::scrub(t, &refs, false, withhold::SHORT_PASSWORD);
    let mut out = res.clone();
    let mut handled: Vec<String> = caller_keys.iter().filter(|k| out.get(k).is_some()).map(|k| (*k).to_string()).collect();
    if let Some(Value::Str(r)) = out.get("reason") {
        let c = clean(r);
        out.insert("reason", Value::Str(c));
        handled.push("reason".to_string());
    }
    if let Some(dl @ Value::Dict(_)) = out.get("download").cloned() {
        out.insert("download", download_map(&dl, &|t, _| clean(t)));
        handled.push("download".to_string());
    }
    if let Some(block @ Value::Dict(_)) = out.get("upload").cloned() {
        out.insert("upload", withhold::scrub_deep(&block, &refs, false, withhold::SHORT_PASSWORD, true, &[]));
        handled.push("upload".to_string());
    }
    if let Some(Value::List(errs)) = out.get("console_errors").cloned() {
        if !errs.is_empty() {
            // EVERY STEP, not only the one that typed: a page that logs what was typed on each key, or from a timer, logs a run of it on a later step too
            let swept: Vec<Value> = errs.iter().map(|e| e.as_str().map_or_else(|| e.clone(), |s| Value::Str(console::scrub_line(s, &refs)))).collect();
            out.insert("console_errors", Value::List(swept));
            handled.push("console_errors".to_string());
        }
    }
    if let Value::Dict(items) = out.clone() {
        let rest = Value::Dict(items.into_iter().filter(|(k, _)| !handled.contains(k)).collect());
        if let Value::Dict(swept) = withhold::scrub_deep(&rest, &refs, false, withhold::SHORT_PASSWORD, false, &SCRUB_VOCABULARY) {
            for (k, v) in swept {
                out.insert(&k, v);
            }
        }
    }
    out
}

/// For a door that holds the remembered values and no browser (`session.require_live`'s dialog message, which is the page's text): `text` with every value in `secrets` removed,
/// leading runs included (`withhold::scrub_page`). Nothing remembered (or only empty values) leaves `text` as it is.
#[must_use]
pub fn scrub_text(secrets: &[String], text: &str) -> String {
    let refs: Vec<&str> = secrets.iter().filter(|s| !s.is_empty()).map(String::as_str).collect();
    if refs.is_empty() {
        return text.to_string();
    }
    withhold::scrub_page(text, &refs)
}

/// `actions.scrub_typed`: scrubbed and then bounded: the way every step leaves `act`.
#[must_use]
pub fn scrub_typed(d: &dyn Drive, res: &Value, caller_keys: &[&str]) -> Value {
    bound_step(&scrub_only(d, res, caller_keys))
}

/// `actions.scrub_result`: a listing or a reading (observe, look, measure) with every typed credential removed from every string the page could have written, and iris's
/// vocabulary kept. `caller_keys` names top-level keys whose value is the CALLER's.
#[must_use]
pub fn scrub_result(d: &dyn Drive, res: &Value, caller_keys: &[&str]) -> Value {
    let secrets = secrets_of(d);
    if secrets.is_empty() || !res.is_container() {
        return res.clone();
    }
    let refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
    let Value::Dict(items) = res else {
        return withhold::scrub_deep(res, &refs, false, withhold::SHORT_PASSWORD, false, &SCRUB_VOCABULARY);
    };
    let kept: Vec<(String, Value)> = items.iter().filter(|(k, _)| caller_keys.contains(&k.as_str())).cloned().collect();
    let rest = Value::Dict(items.iter().filter(|(k, _)| !caller_keys.contains(&k.as_str())).cloned().collect());
    let swept = withhold::scrub_deep(&rest, &refs, false, withhold::SHORT_PASSWORD, false, &SCRUB_VOCABULARY);
    Value::Dict(items.iter().map(|(k, v)| (k.clone(), kept.iter().find(|(kk, _)| kk == k).map_or_else(|| swept.get(k).cloned().unwrap_or_else(|| v.clone()), |(_, kv)| kv.clone()))).collect())
}

/// `actions.ledger_verdict(steps)`: the verdict for a whole session, from its steps. Worst wins, forever: `fail:*` outranks `unverified:*`, a session with no evidence
/// (or only a pause and a met wait) is `unverified`, and a state outside the vocabulary is `unverified` too. Returns the verdict and the step it came from.
#[must_use]
pub fn ledger_verdict(steps: &[Value]) -> (String, Option<Value>) {
    let steps: Vec<&Value> = steps.iter().filter(|s| s.get("state").is_some_and(truthy)).collect();
    let state_of = |s: &Value| s.get("state").and_then(Value::as_str).unwrap_or("").to_string();
    if let Some(s) = steps.iter().find(|s| state_of(s).starts_with("fail:")) {
        return (state_of(s), Some((*s).clone()));
    }
    if let Some(s) = steps.iter().find(|s| state_of(s).starts_with("unverified:")) {
        return (state_of(s), Some((*s).clone()));
    }
    if steps.is_empty() {
        return ("unverified".to_string(), None);
    }
    if steps.iter().all(|s| NOTHING_ASKED_STATES.contains(&state_of(s).as_str())) {
        return ("unverified".to_string(), None);
    }
    if let Some(s) = steps.iter().find(|s| {
        let st = state_of(s);
        !DID_WHAT_IT_WAS_ASKED.contains(&st.as_str()) && !st.starts_with("fail:") && !st.starts_with("unverified:")
    }) {
        return ("unverified".to_string(), Some((*s).clone()));
    }
    let last = steps[steps.len() - 1];
    ("acted".to_string(), Some(last.clone()))
}
