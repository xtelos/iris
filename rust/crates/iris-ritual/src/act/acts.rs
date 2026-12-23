//! The `act` door (`iris/actions_act.py`): `act` and `act_inner`, the one path a ref act takes from the gate to the step record.
//!
//! THE GATE IS FIRST AND IT IS NOT OPTIONAL. Every verb calls `check` before it dispatches anything, and a refusal returns with nothing dispatched at all: "acted" means the
//! preconditions held at the moment iris acted, not that a CDP call returned. The step answers "what did that do", not merely "did it run": url before and after, a DOM fingerprint
//! before and after, the element's own value or checkedness for the verbs that change one, and the console errors that appeared during the step. `humanize` is OFF on every
//! verification path (I-8) and is not an argument here: its glide is the recorder's (P8-46), so a caller that wants a hand takes the Python.

use iris_script::pyrepr;
use iris_verdict::{pystr, text, Value};

use super::dialogs::{dialog_step, press_landed, refused_dialog_open};
use super::gate::{check, describe_ref, Landing, DEFAULT_DEADLINE};
use super::hold::{hold_refusal, refused_stuck, release_stuck, stuck_detail, stuck_input, stuck_words, upper, with_freed, Freed};
use super::humanize::humanize_to;
use super::pacing::{moved_the_cursor, target_size, DEFAULT_SPEED};
use super::pointer::PointerModel;
use super::readbacks::{effect_verdict, EFFECT_SETTLE_SECONDS};
use super::steps::{dialog_view, remember_secret, scrub_typed, sens, step_result, CALLER_STEP_KEYS};
use super::verbs::{perform, Opts};
use super::vocab::{CREDENTIAL_STEP_STATE, DIALOG_UNCONFIRMED_STATE, INTERCEPTED_STATE, MOUSE_VERBS, OFFTREE_STATE, RELEASE_FAILED_STATE, VERBS};
use super::{truthy, vf, vs, Drive, Pt, Raise, R};
use crate::console;
use crate::measure::py_round;
use crate::observe::RefTable;
use crate::{pagejs, pydict};

/// What a step does around a dispatch that is not the verb: the popups it opened (P7-28) and the downloads it started (P7-29). Both belong to P8-37 and P8-38; a browser that
/// never turned them on has no tracker, and the Python's `begin` and `finish` then return the result as it was, which is [`NoHooks`].
pub trait StepHooks {
    /// `popups.begin` and `downloads.begin`: the marks read BEFORE the dispatch.
    fn begin(&mut self, d: &mut dyn Drive) -> Option<i64>;
    /// `downloads.finish(popups.finish(res))`.
    fn finish(&mut self, d: &mut dyn Drive, mark: Option<i64>, res: Value) -> Value;
    /// `popups.abort`: whatever raised, the tab watch is not left on.
    fn abort(&mut self, d: &mut dyn Drive);
    /// `popups.begin(b, resume=True)` and `downloads.begin(b)`: the marks of the step that ANSWERS a held dialog, which resumes the mark the dialog blocked.
    fn begin_resume(&mut self, d: &mut dyn Drive) -> Option<i64> {
        self.begin(d)
    }
    /// `popups.hold(b, mark)`: the answer did not land, so the mark is carried to the step that does.
    fn hold(&mut self, _d: &mut dyn Drive, _mark: Option<i64>) {}
}

/// No tracker: the result comes back as it was (`opened_pages` stays `null`, the Python's "could not look").
pub struct NoHooks;

impl StepHooks for NoHooks {
    fn begin(&mut self, _d: &mut dyn Drive) -> Option<i64> {
        None
    }
    fn finish(&mut self, _d: &mut dyn Drive, _mark: Option<i64>, res: Value) -> Value {
        res
    }
    fn abort(&mut self, _d: &mut dyn Drive) {}
}

/// What `act` takes beside the browser, the table and the token.
#[derive(Clone, Debug)]
pub struct ActArgs {
    pub verb: String,
    pub value: Value,
    pub fast: bool,
    pub deadline: f64,
    pub timeout: f64,
    pub speed: f64,
    pub cadence: Value,
    /// `to`: the drag's destination (a ref token or `x,y`).
    pub to: Option<Value>,
    /// `withhold`: the caller is typing a CREDENTIAL (a sign-in replay), whatever the field is.
    pub withhold: bool,
    /// `locator`: the durable form of the ref when the CALLER holds it.
    pub locator: Option<Value>,
    /// `refuse_credential`: a text verb aimed at a credential field is `refused:credential-step` with nothing dispatched (a batch never types one).
    pub refuse_credential: bool,
    pub hold: Option<Value>,
    /// `humanize`: the hand arrives first (a glide to the gate's point, then the gate re-taken). ON only under `record` and the pixel verbs (I-8), never on a verification path.
    pub humanize: bool,
    /// `nodes`: the listing that issued the ref (`sess.last_nodes`), from which a durable locator is derived for the step's log. `None` or empty derives nothing.
    pub nodes: Option<Vec<Value>>,
}

impl ActArgs {
    #[must_use]
    pub fn new(verb: &str) -> ActArgs {
        ActArgs {
            verb: verb.to_string(),
            value: Value::Null,
            fast: false,
            deadline: DEFAULT_DEADLINE,
            timeout: 15.0,
            speed: DEFAULT_SPEED,
            cadence: Value::Float(0.0),
            to: None,
            withhold: false,
            locator: None,
            refuse_credential: false,
            hold: None,
            humanize: false,
            nodes: None,
        }
    }
}

/// `actions._gate_box(gate)`: the gate's `[x, y, w, h]` as four floats, or `None` when it did not measure one.
#[must_use]
pub fn gate_box(gate: &Value) -> Option<Vec<f64>> {
    let Some(Value::List(b)) = gate.get("checked").and_then(|c| c.get("box")) else { return None };
    if b.len() != 4 {
        return None;
    }
    b.iter()
        .map(|v| match v {
            Value::Int(n) => Some(*n as f64),
            Value::Float(f) => Some(*f),
            _ => None,
        })
        .collect()
}

/// `actions._fingerprint(b, timeout)`: `[href, title, nodes, length]` or `None`.
pub fn fingerprint(d: &mut dyn Drive, timeout: f64) -> Option<Vec<Value>> {
    let raw = d.probe(&pagejs::act_fingerprint(), timeout, false).ok()?;
    let Value::Str(raw) = raw else { return None };
    match iris_state::json::loads_probe(raw.as_bytes()) {
        Ok(Value::List(l)) => Some(l),
        _ => None,
    }
}

/// `actions._console_since(b, mark)`: console errors from THIS step, without destroying anyone else's evidence. What the PAGE threw, and nothing iris wrote about itself.
pub(crate) fn console_errors_since(d: &mut dyn Drive, mark: usize) -> Vec<String> {
    let events = d.events_since(mark);
    let refs: Vec<&iris_cdp::log::EventData> = events.iter().map(AsRef::as_ref).collect();
    console::render(&console::collect_events(&refs, None))
}

/// `actions._dropped_since(b)`: how many events the browser has dropped (0 when none, or when it cannot say).
fn dropped_since(d: &mut dyn Drive) -> i64 {
    d.dropped_event_count().max(0)
}

/// `actions._blind_note(dropped)`: the sentence a step's reason adds when `dropped_events` is non-zero.
#[must_use]
pub fn blind_note(dropped: i64) -> String {
    if dropped == 0 {
        return String::new();
    }
    format!("; {dropped} CDP event(s) were dropped from iris's buffer (the cap was hit), so console_errors for this step is incomplete: iris cannot say the page threw nothing")
}

/// `actions.download_name(raw)`: a download's suggested file name reduced to a bare name: no directory, escaped, or `None`.
#[must_use]
pub fn download_name(raw: Option<&Value>) -> Option<String> {
    let Some(Value::Str(raw)) = raw else { return None };
    let last = raw.rsplit(['/', '\\']).next().unwrap_or("");
    let name = text::printable(last, None).into_string();
    let name = name.trim().to_string();
    if name.is_empty() || name == "." || name == ".." {
        None
    } else {
        Some(name)
    }
}

/// `actions._downloads_since(b, mark)`: the downloads THIS step started, as `{started, url, suggestedFilename, name, written, state, count}`; `None` when none began. Counted by
/// `guid`, never by event (`Page.` and `Browser.downloadWillBegin` both fire for one download).
pub(crate) fn downloads_since(d: &mut dyn Drive, mark: usize) -> Value {
    let mut seen: Vec<Value> = vec![];
    let mut first: Option<Value> = None;
    for e in d.events_since(mark) {
        if e.method != "Page.downloadWillBegin" && e.method != "Browser.downloadWillBegin" {
            continue;
        }
        let params = e.params.clone();
        let guid = match params.get("guid") {
            Some(g) if truthy(g) => g.clone(),
            _ => Value::List(vec![params.get("url").cloned().unwrap_or(Value::Null), params.get("suggestedFilename").cloned().unwrap_or(Value::Null)]),
        };
        if seen.contains(&guid) {
            continue;
        }
        seen.push(guid);
        if first.is_none() {
            first = Some(params);
        }
    }
    let Some(first) = first else { return Value::Null };
    let esc = |k: &str| match first.get(k) {
        Some(Value::Str(s)) if !text::printable(s, None).as_str().is_empty() => Value::Str(text::printable(s, None).into_string()),
        _ => Value::Null,
    };
    pydict! {
        "started" => Value::Bool(true), "url" => esc("url"), "suggestedFilename" => esc("suggestedFilename"),
        "name" => download_name(first.get("suggestedFilename")).map_or(Value::Null, Value::Str), "written" => Value::Bool(false),
        "state" => vs(if d.downloads_allowed() { "in-progress" } else { "refused-by-iris" }), "count" => Value::Int(seen.len() as i64)
    }
}

/// `actions._download_note(download)`: the clause a reason carries for a download, or empty. Says it out loud.
pub(crate) fn download_note(download: &Value) -> String {
    if !truthy(download) {
        return String::new();
    }
    let named = |k: &str| download.get(k).filter(|v| truthy(v)).cloned();
    let shown = pyrepr::repr_or_big(&named("suggestedFilename").or_else(|| named("url")).unwrap_or(Value::Null));
    let url = pyrepr::str_of(download.get("url").unwrap_or(&Value::Null));
    if download.get("state").and_then(Value::as_str) != Some("refused-by-iris") {
        return format!("; it started a download of {shown} ({url}), which this session saves (downloads were opted into)");
    }
    format!("; it started a download of {shown} ({url}) and iris refused it, so nothing was saved")
}

/// `actions._locator_of(refs, nodes, token, locator)`: the locator a ref act is logged with: the caller's own, else the one derived from the listing that issued the ref, else the one
/// the refs diff recorded when it adopted the node. `None` when none knows the ref.
pub fn locator_of(refs: &RefTable, token: &str, locator: Option<&Value>, nodes: Option<&[Value]>) -> Value {
    if let Some(l) = locator.filter(|l| truthy(l)) {
        return l.clone();
    }
    if let Some(found) = nodes.filter(|n| !n.is_empty()).and_then(|n| crate::locators::derive(n, token)) {
        return found;
    }
    let (status, r) = refs.lookup(token);
    match (status, r.and_then(|r| r.where_.clone())) {
        (crate::observe::Lookup::Current, Some(w)) if truthy(&w) => w,
        _ => Value::Null,
    }
}

/// `actions.act(...)`: do one thing to one ref, and report what it did. THE DIALOG WRAPPER: a held `confirm` or `prompt` blocks every page-level call, so a verb started while one
/// is open dispatches nothing and answers `refused:dialog-open`. `hold` is validated FIRST, before the dialog check and before anything is read or sent, and THE NEXT INPUT VERB IS
/// WHERE A STUCK KEY IS DEALT WITH: a key or button an earlier step could not release is released first (said on the step as `released_stuck`), and if that fails again this step
/// is refused with nothing else dispatched.
pub fn act(d: &mut dyn Drive, refs: &RefTable, token: &str, a: &ActArgs, pointer: Option<&mut dyn PointerModel>, hooks: &mut dyn StepHooks) -> R<Value> {
    let verb = a.verb.as_str();
    let in_verbs = VERBS.contains(&verb);
    if let (Some(hold), true) = (&a.hold, in_verbs) {
        if let Some(bad) = hold_refusal(verb, Some(hold)) {
            return Ok(step_result("unverified:bad-value", Some(verb), &bad, vec![]));
        }
    }
    if let Some(held) = d.pending_dialog() {
        return Ok(refused_dialog_open(verb, &held, vec![]));
    }
    let freed: Option<Freed> = if in_verbs { release_stuck(d, 5.0)? } else { None };
    if let Some(f) = &freed {
        if !f.released {
            return Ok(refused_stuck(verb, f));
        }
        if let Some(dialog) = &f.dialog {
            return Ok(with_freed(&refused_dialog_open(verb, dialog, vec![]), Some(f)));
        }
    }
    let dmark = d.dialog_mark();
    let mark = hooks.begin(d);
    let res = match act_inner(d, refs, token, a, pointer) {
        Ok(r) => r,
        Err(e) => {
            hooks.abort(d);
            return Err(e);
        }
    };
    let res = with_freed(&res, freed.as_ref());
    let res = hooks.finish(d, mark, res);
    let folded = dialog_step(&res, d, dmark);
    let caller: &[&str] = if a.locator.as_ref().is_some_and(truthy) { &CALLER_STEP_KEYS } else { &[] };
    Ok(scrub_typed(d, &folded, caller))
}

fn pt_list(p: Pt) -> Value {
    Value::List(vec![vf(p.0), vf(p.1)])
}

fn point_of(v: Option<&Value>) -> Pt {
    let at = |i: usize| match v {
        Some(Value::List(l)) => match l.get(i) {
            Some(Value::Int(n)) => *n as f64,
            Some(Value::Float(f)) => *f,
            _ => 0.0,
        },
        _ => 0.0,
    };
    (at(0), at(1))
}

/// `actions._drag_destination(b, refs, to, timeout, deadline)`: `(point, None)` or `(None, reason)`. Accepts a ref token or `"x,y"`. A REF IS GATED like the source: dropping onto
/// an element iris has not certified reports a landing it never verified.
fn drag_destination(d: &mut dyn Drive, refs: &RefTable, to: Option<&Value>, timeout: f64, deadline: f64) -> Result<Pt, String> {
    let Some(to) = to.filter(|t| !matches!(t, Value::Null)) else { return Err("drag needs a destination".to_string()) };
    let shown = pyrepr::repr_or_big(to);
    let said = pyrepr::str_of(to);
    let text = said.trim();
    if text.contains(',') {
        let parts: Vec<&str> = text.split(',').collect();
        if parts.len() == 2 {
            let (Some(x), Some(y)) = (pystr::float_from_str(parts[0]), pystr::float_from_str(parts[1])) else { return Err(format!("drag destination {shown} is not x,y coordinates")) };
            if !(x.is_finite() && y.is_finite()) {
                return Err(format!("drag destination coordinates must be finite: {shown}"));
            }
            return Ok((x, y));
        }
        return Err(format!("drag destination {shown} is not x,y coordinates"));
    }
    let gate = check(d, refs, text, deadline, timeout, &[]);
    if gate.get("state").and_then(Value::as_str) != Some("actionable") {
        return Err(format!("drag destination {shown} is not actionable: {}. Nothing was dispatched.", pyrepr::str_of(gate.get("reason").unwrap_or(&Value::Null))));
    }
    Ok(point_of(gate.get("point")))
}

fn opt(v: Option<&Value>) -> Value {
    v.cloned().unwrap_or(Value::Null)
}

/// `actions._act(...)`: one ref act, from the gate to the step record.
#[allow(clippy::too_many_lines)]
fn act_inner(d: &mut dyn Drive, refs: &RefTable, token: &str, a: &ActArgs, mut pointer: Option<&mut dyn PointerModel>) -> R<Value> {
    let verb = a.verb.as_str();
    let value = &a.value;
    let timeout = a.timeout;
    if !VERBS.contains(&verb) {
        return Ok(step_result("unverified:unknown-verb", Some(verb), &format!("iris has no verb {}; known: {}", pystr::str_repr(verb), VERBS.join(", ")), vec![]));
    }
    if verb == "type" && matches!(value, Value::Null) {
        // NOTHING DISPATCHED, and the same refusal `press` already gives a missing key. `None` only: an explicit `""` is a caller's stated intent.
        return Ok(step_result(
            "unverified:no-value",
            Some(verb),
            "type needs text and none was given; nothing was dispatched. Pass an empty string if typing nothing is what you mean.",
            vec![],
        ));
    }
    if verb == "select" && matches!(value, Value::Null) {
        return Ok(step_result(
            "unverified:no-value",
            Some(verb),
            "select needs an option and none was given; nothing was dispatched. Pass an empty string if the empty option is what you mean.",
            vec![],
        ));
    }
    let gate = check(d, refs, token, a.deadline, timeout, &[]);
    // READ OFF THE GATE, so every exit below carries it
    let gate_ref = gate.get("ref").cloned().unwrap_or(Value::Null);
    let drove = opt(gate_ref.get("offtree"));
    let drove_at = opt(gate_ref.get("pixel"));
    let field = gate.get("checked").and_then(|c| c.get("credential_field")).is_some_and(truthy);
    // P6-05: IS THIS A CREDENTIAL FIELD, known before anything is dispatched or refused
    let mut track = pydict! {"secret" => Value::Bool(a.withhold || field), "field" => Value::Bool(field)};
    d.note_gate(pydict! {
        "stage" => vs("gate"), "verb" => vs(verb), "secret" => Value::Bool(track.get("secret") == Some(&Value::Bool(true))), "field" => Value::Bool(field),
        "box" => gate_box(&gate).map_or(Value::Null, |b| Value::List(b.into_iter().map(vf).collect())), "state" => opt(gate.get("state"))
    });
    let sensitive_now = |track: &Value| sens(verb, Some(track), Some(value));
    if a.refuse_credential && track.get("secret").is_some_and(truthy) && sensitive_now(&track) {
        // A BATCH NEVER TYPES A CREDENTIAL. The reason names the verb and the element, never the value.
        let target = if truthy(&gate_ref) { describe_ref(&gate_ref) } else { "the target".to_string() };
        return Ok(step_result(
            CREDENTIAL_STEP_STATE,
            Some(verb),
            &format!("{verb} on {target} would put text into a credential field, and a batch never types a credential; nothing was dispatched. Sign in through a profile's `login` flow (`iris verify`), or act on the field on its own, where the value is withheld from every reason and every log"),
            vec![("ref", gate_ref), ("actionable", gate), ("sensitive", Value::Bool(true)), ("locator", locator_of(refs, token, a.locator.as_ref(), a.nodes.as_deref()))],
        ));
    }
    if track.get("field").is_some_and(truthy) && sensitive_now(&track) && !matches!(value, Value::Null) && value != &vs("") {
        // BEFORE ANYTHING IS DISPATCHED: a dialog the typing itself raises can echo what was typed
        remember_secret(d, value);
    }
    if gate.get("state").and_then(Value::as_str) != Some("actionable") {
        // NOTHING DISPATCHED. The refusal is the step's verdict verbatim.
        return Ok(step_result(
            gate.get("state").and_then(Value::as_str).unwrap_or(""),
            Some(verb),
            gate.get("reason").and_then(Value::as_str).unwrap_or(""),
            vec![("ref", gate_ref), ("actionable", gate.clone()), ("drove_offtree", drove), ("drove_pixel", drove_at), ("sensitive", Value::Bool(sensitive_now(&track)))],
        ));
    }
    let ref_ = gate_ref.clone();
    let target = format!("{} \"{}\"", pyrepr::str_of(ref_.get("role").unwrap_or(&Value::Null)), ref_.get("name").filter(|v| truthy(v)).map_or(String::new(), pyrepr::str_of));
    let loc = locator_of(refs, token, a.locator.as_ref(), a.nodes.as_deref());
    let before = fingerprint(d, timeout);
    // A MARK, NOT A WIPE
    let mark = d.events_len();
    let mut drag_to: Option<Pt> = None;
    // the keys every refusal below carries
    let base = |gate: &Value, extra: Vec<(&str, Value)>| -> Vec<(String, Value)> {
        let mut v: Vec<(String, Value)> = vec![
            ("ref".to_string(), ref_.clone()),
            ("locator".to_string(), loc.clone()),
            ("target".to_string(), vs(&target)),
            ("actionable".to_string(), gate.clone()),
            ("drove_offtree".to_string(), drove.clone()),
            ("drove_pixel".to_string(), drove_at.clone()),
        ];
        for (k, x) in extra {
            match v.iter_mut().find(|(kk, _)| kk == k) {
                Some(slot) => slot.1 = x,
                None => v.push((k.to_string(), x)),
            }
        }
        v
    };
    let build = |state: &str, reason: &str, pairs: Vec<(String, Value)>| -> Value { step_result(state, Some(verb), reason, pairs.iter().map(|(k, v)| (k.as_str(), v.clone())).collect()) };
    if verb == "drag" {
        // AFTER THE GATE: a `drag` at an element that cannot receive an action reports `fail:actionability` like every other verb
        if a.to.as_ref().is_none_or(|t| matches!(t, Value::Null)) {
            return Ok(build(
                "unverified:no-destination",
                "drag needs a destination: pass --to with another ref from the same observation, or x,y viewport coordinates. Nothing was dispatched.",
                base(&gate, vec![]),
            ));
        }
        match drag_destination(d, refs, a.to.as_ref(), timeout, a.deadline) {
            Ok(p) => drag_to = Some(p),
            Err(why) => {
                let pairs = vec![("ref", ref_.clone()), ("locator", loc.clone()), ("target", vs(&target)), ("actionable", gate.clone()), ("drove_offtree", drove.clone()), ("drove_pixel", drove_at.clone())];
                let pairs: Vec<(String, Value)> = pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
                return Ok(build("unverified:no-destination", &why, pairs));
            }
        }
    }
    // THE HAND ARRIVES BEFORE THE GATE'S POINT IS ACTED ON, and after the gate has passed: gliding to a control iris is about to refuse would put a cursor on screen for an action that never
    // happens. It is INSIDE the reach of the error arms below, because it dispatches up to three seconds of real CDP calls and a renderer that pinned mid-path must be a step.
    let humanize = a.humanize;
    let has_pointer = pointer.is_some();
    let mut glide_seconds: Option<f64> = None;
    let mut glide_adjusted: Vec<String> = vec![];
    let mut gate = gate;
    let mut glided: R<()> = Ok(());
    if humanize {
        match humanize_to(d, point_of(gate.get("point")), pointer.as_deref_mut().map(|p| p as &mut dyn PointerModel), a.speed, timeout, target_size(Some(&gate))) {
            Ok((seconds, notes)) => {
                glide_seconds = seconds;
                glide_adjusted = notes;
            }
            Err(e) => glided = Err(e),
        }
    }
    if glided.is_ok() && glide_seconds.is_some() {
        // THE GATE IS RE-TAKEN AFTER THE HAND ARRIVES: a glide dispatches the one thing that can change what a page is doing (real `mouseMoved` events), so the first reading is a claim about
        // an instant that has passed. One pass at deadline 0; its reading REPLACES the first (if the element moved while the hand travelled, where it is now is the honest point).
        let regate = check(d, refs, token, 0.0, timeout, &[]);
        if regate.get("state").and_then(Value::as_str) != Some("actionable") {
            let mut pairs = base(
                &regate,
                vec![("humanize", Value::Bool(true)), ("glide_seconds", glide_seconds.map_or(Value::Null, vf)), ("glide_adjusted", Value::List(glide_adjusted.iter().map(|n| vs(n)).collect()))],
            );
            pairs.retain(|(k, _)| k != "drove_pixel");
            return Ok(build(
                "unverified:moved-under-cursor",
                &format!(
                    "{target} was actionable before the cursor travelled to it and is not any more ({}). Nothing was dispatched: acting now would report this element and hit whatever moved over it.",
                    pyrepr::str_of(regate.get("reason").unwrap_or(&Value::Null))
                ),
                pairs,
            ));
        }
        gate = regate;
    }
    let glide_keys = |seconds: Option<f64>, notes: &[String]| -> Vec<(&'static str, Value)> {
        vec![("humanize", Value::Bool(humanize)), ("glide_seconds", seconds.map_or(Value::Null, vf)), ("glide_adjusted", Value::List(notes.iter().map(|n| vs(n)).collect()))]
    };
    let gate_point = point_of(gate.get("point"));
    let mut landing = Landing::new(refs, token, timeout, gate.clone());
    let performed: R<Value> = if let Err(e) = glided {
        Err(e)
    } else {
        let mut land = |d: &mut dyn Drive, p: Pt| landing.land(d, p);
        let opts = Opts {
            cadence: a.cadence.clone(),
            drag_to,
            pointer: pointer.as_deref_mut().map(|p| p as &mut dyn PointerModel),
            speed: a.speed,
            paced: humanize && has_pointer,
            land: Some(&mut land),
            secret: track.get("secret").is_some_and(truthy),
            track: Some(&mut track),
            hold: a.hold.clone(),
            point_as_given: gate.get("point").cloned(),
        };
        perform(d, &vs(verb), &ref_, gate_point, value, a.fast, timeout, opts)
    };
    let detail = match performed {
        Ok(detail) => {
            if track.get("field").is_some_and(truthy) && detail.get("sensitive").is_some_and(truthy) {
                // the field was only recognised by `perform`'s own reading: remember the value now, for the step that follows
                remember_secret(d, value);
            }
            if landing.moves > 0 {
                // its reading REPLACES the first: the point pressed is the point the last re-gate certified
                gate = landing.gate.clone();
            }
            detail
        }
        Err(Raise::Covered { gate: g, at }) => {
            if let Some(p) = pointer.as_deref_mut() {
                // the pointer DID move, so the model follows it
                p.moved_to(at);
            }
            let mut extra = vec![("detail", pydict! {"pressed" => Value::Bool(false), "pointer_at" => pt_list(at)}), ("sensitive", Value::Bool(sensitive_now(&track)))];
            extra.extend(glide_keys(glide_seconds, &glide_adjusted));
            let pairs = base(&g, extra);
            return Ok(build(
                "unverified:moved-under-cursor",
                &format!(
                    "{target} was actionable when iris aimed at it and is not once the pointer is on it ({}). iris moved the pointer there and dispatched NO press: pressing now would hit whatever appeared over it, which may be the opposite of what was asked.",
                    pyrepr::str_of(g.get("reason").unwrap_or(&Value::Null))
                ),
                pairs,
            ));
        }
        Err(Raise::Refusal { state, reason, detail }) => {
            let mut reason = reason;
            if let Some(seconds) = glide_seconds {
                // THE GLIDE CAME FIRST: a refusal that follows it cannot claim the page saw nothing, because hover handlers may have run
                reason.push_str(&format!(" The humanize glide had already dispatched mouse moves to the target ({seconds:.2}s), so the page saw the pointer arrive."));
            }
            let mut extra = vec![("detail", detail.unwrap_or(Value::Null)), ("sensitive", Value::Bool(sensitive_now(&track)))];
            extra.extend(glide_keys(glide_seconds, &glide_adjusted));
            let pairs = base(&gate, extra);
            return Ok(build(&state, &reason, pairs));
        }
        Err(Raise::UnknownKey(msg)) => {
            let mut extra = vec![("sensitive", Value::Bool(sensitive_now(&track)))];
            extra.extend(glide_keys(glide_seconds, &glide_adjusted));
            let mut pairs = base(&gate, extra);
            pairs.retain(|(k, _)| k != "drove_pixel");
            return Ok(build("unverified:unknown-key", &msg, pairs));
        }
        Err(Raise::ValueError(msg)) => {
            let mut extra = vec![("sensitive", Value::Bool(sensitive_now(&track)))];
            extra.extend(glide_keys(glide_seconds, &glide_adjusted));
            let mut pairs = base(&gate, extra);
            pairs.retain(|(k, _)| k != "drove_pixel");
            return Ok(build("unverified:bad-value", &msg, pairs));
        }
        Err(Raise::Dialog { dialog, receipt }) => {
            // A DIALOG THE DISPATCH RAISED. It is `acted` ONLY when the receipt shows the press had landed before the page blocked.
            if let (Some(p), true) = (pointer.as_deref_mut(), MOUSE_VERBS.contains(&verb)) {
                p.moved_to(gate_point);
            }
            let (landed, why) = press_landed(verb, receipt.as_ref());
            let mut detail = pydict! {
                "interrupted" => Value::Bool(true), "press_confirmed" => Value::Bool(landed), "receipt" => receipt.clone().unwrap_or(Value::Null),
                "received_by" => receipt.as_ref().and_then(|r| r.get("received_by")).cloned().unwrap_or(Value::Null)
            };
            let kind = pyrepr::str_of(dialog.get("type").unwrap_or(&Value::Null));
            let said = pyrepr::repr_or_big(dialog.get("message").unwrap_or(&Value::Null));
            let (state, mut reason) = if landed {
                (
                    if truthy(&drove) { OFFTREE_STATE } else { "acted" },
                    format!(
                        "{verb} on {target} reached the page (the receipt saw it land on the target) and the page raised a {kind} dialog ({said}) that is OPEN now: the effect is not measured, because nothing can be read while a dialog blocks the page, and any later part of this verb (a second click, the rest of the text) was not sent. Answer it with the `dialog` verb (accept or dismiss){}",
                        if truthy(&drove) { "; that node has no addressable role, so iris drove it by selector and CANNOT certify the control is reachable by keyboard or by a screen reader" } else { "" }
                    ),
                )
            } else {
                (
                    DIALOG_UNCONFIRMED_STATE,
                    format!(
                        "{verb} on {target} raised a {kind} dialog ({said}) that is OPEN now, and the press is NOT confirmed delivered: {why}. The page may never have received the {verb} (a dialog raised before the release blocks the page, and nothing after it was sent), so this step is not an action iris can vouch for. Answer the dialog with the `dialog` verb (accept or dismiss), then look at the page"
                    ),
                )
            };
            if let Some(stuck) = stuck_input(d) {
                // A HELD KEY OR BUTTON THE DIALOG KEPT FROM BEING RELEASED
                reason.push_str(&format!("; and {}: the release could not be sent while the dialog is open, so the next input verb releases it first once the dialog is answered", stuck_words(&stuck)));
                if let (Value::Dict(items), Value::Dict(more)) = (&mut detail, stuck_detail(&stuck, vec![])) {
                    items.extend(more);
                }
            }
            let mut extra = vec![("detail", detail), ("dialog_open", dialog_view(&dialog)), ("sensitive", Value::Bool(sensitive_now(&track)))];
            extra.extend(glide_keys(glide_seconds, &glide_adjusted));
            let pairs = base(&gate, extra);
            return Ok(build(state, &reason, pairs));
        }
        Err(Raise::ReleaseFailed { record, why }) => {
            // THE HOLD FINISHED AND THE RELEASE DID NOT HAPPEN. Never `acted`, with or without a footnote.
            let hold = a.hold.as_ref().map_or_else(|| "None".to_string(), format_g);
            let since = match record.get("since") {
                Some(Value::Float(f)) => *f,
                _ => 0.0,
            };
            let held_for = py_round(d.time() - since, 3);
            let detail = stuck_detail(&record, vec![("hold", opt(a.hold.as_ref())), ("held_for", vf(held_for))]);
            let mut extra = vec![("detail", detail), ("sensitive", Value::Bool(sensitive_now(&track)))];
            extra.extend(glide_keys(glide_seconds, &glide_adjusted));
            let pairs = base(&gate, extra);
            return Ok(build(
                RELEASE_FAILED_STATE,
                &format!("{verb} on {target} was held for {hold}s and the release did NOT happen: {why}. iris tried twice. {}. The session is not clean: the next input verb releases it first, or is refused if it still cannot", upper(&stuck_words(&record))),
                pairs,
            ));
        }
        Err(e @ Raise::Browser { .. }) => {
            if let Some(stuck) = stuck_input(d) {
                // THE HOLD WAS CUT SHORT AND THE RELEASE FAILED TOO
                let why = pyrepr::str_of(stuck.get("why").unwrap_or(&Value::Null));
                let mut extra = vec![("detail", stuck_detail(&stuck, vec![("partial", Value::Bool(true))])), ("sensitive", Value::Bool(sensitive_now(&track)))];
                extra.extend(glide_keys(glide_seconds, &glide_adjusted));
                let pairs = base(&gate, extra);
                return Ok(build(
                    RELEASE_FAILED_STATE,
                    &format!("iris began {verb} on {target} and the browser stopped answering: {}. The release did NOT happen either ({why}): {}", e.message(), stuck_words(&stuck)),
                    pairs,
                ));
            }
            let mut extra = vec![("detail", pydict! {"partial" => Value::Bool(true)}), ("sensitive", Value::Bool(sensitive_now(&track)))];
            extra.extend(glide_keys(glide_seconds, &glide_adjusted));
            let pairs = base(&gate, extra);
            return Ok(build(
                "unverified:dispatch-failed",
                &format!("iris began {verb} on {target} and the browser stopped answering: {}. Whether the page received it is unknown.", e.message()),
                pairs,
            ));
        }
        Err(other) => return Err(other),
    };
    // A short settle before collecting: a handler that throws or logs from a setTimeout or a promise lands after the dispatch returns
    if let Some(p) = pointer.as_deref_mut() {
        if moved_the_cursor(verb, Some(&detail), glide_seconds) {
            // the dispatch happened at `gate["point"]`, so that is where the browser's pointer now is
            p.moved_to(point_of(gate.get("point")));
        }
    }
    d.sleep(EFFECT_SETTLE_SECONDS);
    let after = fingerprint(d, timeout);
    let errs = console_errors_since(d, mark);
    let dropped = dropped_since(d);
    let download = downloads_since(d, mark);
    let (mut state, mut note) = effect_verdict(verb, &detail);
    if let Some(h) = detail.get("hold").filter(|h| !matches!(h, Value::Null)) {
        let repeats = match detail.get("repeats") {
            Some(Value::Int(n)) => format!("{n} repeat(s)"),
            _ => "pressed once".to_string(),
        };
        note = format!("; held {}s ({repeats}) and released{note}", format_g(h));
    }
    note.push_str(&download_note(&download));
    if truthy(&drove) && !state.starts_with("fail:") && state != INTERCEPTED_STATE {
        // A `fail:` FROM THE EFFECT IS LEFT ALONE, because the app being observably wrong outranks iris's own blindness
        state = OFFTREE_STATE.to_string();
        note.push_str("; that node has no addressable role, so iris drove it by selector and CANNOT certify the control is reachable by keyboard or by a screen reader. The dispatch itself happened and its effect is reported above");
    }
    let first = |f: &Option<Vec<Value>>| f.as_ref().and_then(|v| v.first().cloned()).unwrap_or(Value::Null);
    let rest_differs = match (&before, &after) {
        (Some(b), Some(a)) => b.len() > 1 && a.len() > 1 && !super::py_eq(&Value::List(b[1..].to_vec()), &Value::List(a[1..].to_vec())),
        _ => false,
    };
    let url_changed = matches!((&before, &after), (Some(b), Some(a)) if !b.is_empty() && !a.is_empty() && !super::py_eq(&b[0], &a[0]));
    let reason = format!(
        "{verb} on {target}{note}{}{}",
        if errs.is_empty() { String::new() } else { format!("; {} console error(s) appeared", errs.len()) },
        blind_note(dropped)
    );
    let fp = |f: &Option<Vec<Value>>| f.as_ref().map_or(Value::Null, |v| Value::List(v.clone()));
    let sensitive = detail.get("sensitive").is_some_and(truthy);
    Ok(step_result(
        &state,
        Some(verb),
        &reason,
        vec![
            ("ref", ref_.clone()),
            ("locator", loc),
            ("target", vs(&target)),
            ("actionable", gate),
            ("detail", detail),
            ("drove_offtree", drove),
            ("drove_pixel", drove_at),
            ("url_before", first(&before)),
            ("url_after", first(&after)),
            ("url_changed", Value::Bool(url_changed)),
            ("dom_before", fp(&before)),
            ("dom_after", fp(&after)),
            ("dom_changed", Value::Bool(rest_differs)),
            ("console_errors", Value::List(errs.iter().map(|e| vs(e)).collect())),
            ("dropped_events", Value::Int(dropped)),
            ("download", download),
            ("sensitive", Value::Bool(sensitive)),
            ("humanize", Value::Bool(humanize)),
            ("glide_seconds", glide_seconds.map_or(Value::Null, vf)),
            ("glide_adjusted", Value::List(glide_adjusted.iter().map(|n| vs(n)).collect())),
        ],
    ))
}

/// Python's `%g` of a number (`"held %gs"`): six significant digits, the shortest form.
fn format_g(v: &Value) -> String {
    let x = match v {
        Value::Int(n) => *n as f64,
        Value::Float(f) => *f,
        other => return pyrepr::str_of(other),
    };
    if x == x.trunc() && x.abs() < 1e16 {
        return format!("{}", x as i64);
    }
    let s = format!("{x:.5e}");
    let (mant, exp) = s.split_once('e').unwrap_or((&s, "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    if (-4..6).contains(&exp) {
        let decimals = (5 - exp).max(0) as usize;
        let fixed = format!("{x:.decimals$}");
        if fixed.contains('.') { fixed.trim_end_matches('0').trim_end_matches('.').to_string() } else { fixed }
    } else {
        let m = mant.trim_end_matches('0').trim_end_matches('.');
        format!("{m}e{}{:02}", if exp < 0 { '-' } else { '+' }, exp.abs())
    }
}
